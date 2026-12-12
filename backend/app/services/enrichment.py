"""Generic HTTP/JSON/Text Threat Feed Collector & Ingestion Service with synthetic fallback."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.integrations.misp import CollectedIOCRecord, MispCollector
from app.integrations.stix_taxii import StixTaxiiCollector
from app.models.threat_intel import ThreatIntelligence
from app.models.user import User
from app.security.ssrf import validate_safe_external_url
from app.services.audit_service import record_audit_log
from app.services.ioc_engine import detect_iocs_in_text, normalize_and_validate_ioc, upsert_ioc

logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SAMPLE_IOCS_PATH = _REPO_ROOT / "threat_intelligence" / "sample_data" / "sample_iocs.json"
_SAMPLE_THREATS_PATH = _REPO_ROOT / "threat_intelligence" / "sample_data" / "sample_threats.json"

MAX_FEED_BYTES = 5 * 1024 * 1024  # 5 MiB guard

BUILTIN_SYNTHETIC_FEED: list[dict[str, Any]] = [
    {
        "type": "url",
        "value": "hxxps://login-sso-verify[.]example/auth",
        "severity": "high",
        "threat_actor": "FIN-SIM-12",
        "malware_family": "PhishKit-Alpha (synthetic)",
        "campaign": "Invoice Lure Wave Q4 (synthetic)",
        "confidence": 0.86,
        "tags": ["phishkit", "sso-lure", "synthetic-feed"],
    },
    {
        "type": "ipv4",
        "value": "198.51.100.77",
        "severity": "critical",
        "threat_actor": "CRIME-SYNTH-03",
        "malware_family": "VaultCrypt-Sim",
        "campaign": "ShadowLock Drill (synthetic)",
        "confidence": 0.93,
        "tags": ["vaultcrypt-sim", "smb", "synthetic-feed"],
    },
    {
        "type": "email",
        "value": "invoice-verify[@]pay-portal-demo[.]example",
        "severity": "high",
        "threat_actor": "FIN-SIM-12",
        "malware_family": "PhishKit-Alpha (synthetic)",
        "campaign": "Invoice Lure Wave Q4 (synthetic)",
        "confidence": 0.85,
        "tags": ["phishing", "spearphish", "synthetic-feed"],
    },
]


def _severity_to_score(sev: str) -> int:
    mapping = {"critical": 90, "high": 75, "medium": 50, "low": 25}
    return mapping.get(sev.strip().lower(), 60)


class ThreatFeedCollector:
    """Collects JSON or plaintext IOC feeds via async httpx with synthetic fallback."""

    def __init__(
        self,
        feed_urls: list[str] | None = None,
        timeout: float | None = None,
    ) -> None:
        self.feed_urls = feed_urls if feed_urls is not None else settings.feed_url_list
        self.timeout = settings.collector_timeout_seconds if timeout is None else timeout

    def _load_synthetic_records(self) -> list[CollectedIOCRecord]:
        items: list[dict[str, Any]] = list(BUILTIN_SYNTHETIC_FEED)
        if _SAMPLE_IOCS_PATH.exists():
            try:
                sample_data = json.loads(_SAMPLE_IOCS_PATH.read_text(encoding="utf-8"))
                if isinstance(sample_data, list):
                    items.extend(sample_data)
            except Exception as exc:
                logger.warning("Could not load %s: %s", _SAMPLE_IOCS_PATH, exc)

        sample_threat_tags: list[str] = []
        if _SAMPLE_THREATS_PATH.exists():
            try:
                threats = json.loads(_SAMPLE_THREATS_PATH.read_text(encoding="utf-8"))
                if isinstance(threats, list) and threats:
                    sample_threat_tags = list(threats[0].get("tags") or [])
            except (OSError, json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
                logger.warning("Could not load %s: %s", _SAMPLE_THREATS_PATH, exc)

        records: list[CollectedIOCRecord] = []
        for item in items:
            raw_val = str(item.get("value", "")).strip()
            if not raw_val:
                continue
            norm = normalize_and_validate_ioc(raw_val, expected_type=item.get("type"))
            if not norm.valid or not norm.type:
                continue
            sev = str(item.get("severity") or "medium")
            score = _severity_to_score(sev)
            records.append(
                CollectedIOCRecord(
                    raw_value=raw_val,
                    normalized_value=norm.normalized_value,
                    ioc_type=norm.type,
                    provider="Synthetic HTTP/JSON Feed Corpus (Fallback)",
                    threat_type=f"Feed IOC ({sev.upper()})",
                    malware_family=item.get("malware_family"),
                    threat_actor=item.get("threat_actor"),
                    campaign=item.get("campaign"),
                    confidence=float(item.get("confidence", score / 100.0)),
                    reputation_score=score,
                    tlp="TLP:GREEN",
                    is_synthetic=True,
                    tags=list(item.get("tags") or sample_threat_tags or ["synthetic-feed"]),
                    raw_data=dict(item),
                )
            )
        return records

    async def collect(self) -> tuple[list[CollectedIOCRecord], bool]:
        """Fetch external threat feeds or fall back to sample/synthetic records."""
        if not self.feed_urls:
            return self._load_synthetic_records(), True

        collected: list[CollectedIOCRecord] = []
        any_live_success = False

        async with httpx.AsyncClient(timeout=self.timeout, verify=True, follow_redirects=False) as client:
            for url in self.feed_urls:
                try:
                    safe_url = validate_safe_external_url(url)
                    resp = await client.get(safe_url)
                    resp.raise_for_status()
                    if len(resp.content) > MAX_FEED_BYTES:
                        raise ValueError("Feed response exceeds 5 MiB safety limit.")

                    any_live_success = True
                    content_type = resp.headers.get("content-type", "").lower()
                    if "json" in content_type or resp.text.lstrip().startswith(("[", "{")):
                        payload = resp.json()
                        entries = payload if isinstance(payload, list) else payload.get("iocs", [])
                        for entry in entries:
                            if isinstance(entry, dict) and entry.get("value"):
                                norm = normalize_and_validate_ioc(
                                    str(entry["value"]), expected_type=entry.get("type")
                                )
                                if norm.valid and norm.type:
                                    collected.append(
                                        CollectedIOCRecord(
                                            raw_value=str(entry["value"]),
                                            normalized_value=norm.normalized_value,
                                            ioc_type=norm.type,
                                            provider=safe_url,
                                            threat_type=str(entry.get("threat_type") or "External Feed"),
                                            confidence=float(entry.get("confidence", 0.75)),
                                            reputation_score=int(entry.get("reputation_score", 70)),
                                            is_synthetic=False,
                                            tags=list(entry.get("tags") or ["external-feed"]),
                                            raw_data=dict(entry),
                                        )
                                    )
                    else:
                        for norm in detect_iocs_in_text(resp.text):
                            collected.append(
                                CollectedIOCRecord(
                                    raw_value=norm.raw,
                                    normalized_value=norm.normalized_value,
                                    ioc_type=norm.type or "domain",
                                    provider=safe_url,
                                    threat_type="Plaintext Feed IOC",
                                    confidence=0.70,
                                    reputation_score=65,
                                    is_synthetic=False,
                                    tags=["external-feed"],
                                    raw_data={"source_url": safe_url, "raw": norm.raw},
                                )
                            )
                except Exception as exc:
                    logger.warning("Threat feed '%s' failed (%s).", url, exc)

        if not any_live_success:
            return self._load_synthetic_records(), True
        return collected, False


async def sync_threat_intelligence(
    db: Session,
    *,
    sources: list[str] | None = None,
    actor: User | None = None,
) -> dict[str, Any]:
    """Run MISP, STIX/TAXII, and generic feed collectors, persist IOCs + ThreatIntelligence, and audit."""
    selected = {s.lower() for s in (sources or ["misp", "stix_taxii", "feed"])}
    all_records: list[CollectedIOCRecord] = []
    source_status: dict[str, dict[str, Any]] = {}

    if "misp" in selected:
        misp_records, misp_fallback = await MispCollector().collect()
        all_records.extend(misp_records)
        source_status["misp"] = {
            "collected": len(misp_records),
            "used_fallback": misp_fallback,
        }

    if "stix_taxii" in selected:
        stix_records, stix_fallback = await StixTaxiiCollector().collect()
        all_records.extend(stix_records)
        source_status["stix_taxii"] = {
            "collected": len(stix_records),
            "used_fallback": stix_fallback,
        }

    if "feed" in selected:
        feed_records, feed_fallback = await ThreatFeedCollector().collect()
        all_records.extend(feed_records)
        source_status["feed"] = {
            "collected": len(feed_records),
            "used_fallback": feed_fallback,
        }

    created_iocs = 0
    updated_iocs = 0
    intel_rows = 0

    for rec in all_records:
        ioc_row, _, created = upsert_ioc(
            db,
            raw_value=rec.raw_value,
            expected_type=rec.ioc_type,
            confidence=rec.confidence,
            risk_score=rec.reputation_score,
            threat_category=rec.threat_type,
            tags=rec.tags,
            metadata={"provider": rec.provider, "is_synthetic": rec.is_synthetic},
            actor=actor,
            source_action="IOC_FEED_SIGHTING",
            commit=False,
        )
        if created:
            created_iocs += 1
        else:
            updated_iocs += 1

        intel = ThreatIntelligence(
            ioc_id=ioc_row.id,
            provider=rec.provider,
            threat_type=rec.threat_type,
            malware_family=rec.malware_family,
            threat_actor=rec.threat_actor,
            campaign=rec.campaign,
            confidence=rec.confidence,
            reputation_score=rec.reputation_score,
            tlp=rec.tlp,
            is_synthetic=rec.is_synthetic,
            raw_data=rec.raw_data,
        )
        db.add(intel)
        intel_rows += 1

    record_audit_log(
        db,
        action="THREAT_FEED_SYNCED",
        resource_type="threat_intelligence",
        resource_id=",".join(sorted(selected)),
        actor=actor,
        detail=f"Synced {intel_rows} threat intel record(s): {created_iocs} new IOCs, {updated_iocs} updated",
        metadata={"sources": source_status},
        commit=False,
    )

    db.commit()

    return {
        "sources": source_status,
        "created_iocs": created_iocs,
        "updated_iocs": updated_iocs,
        "intel_records_added": intel_rows,
        "is_synthetic": any(v["used_fallback"] for v in source_status.values()),
    }
