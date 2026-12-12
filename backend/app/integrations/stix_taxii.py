"""STIX 2.1 / TAXII 2.1 threat intelligence collector with synthetic bundle fallback."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any

import stix2

from app.config import settings
from app.integrations.misp import CollectedIOCRecord
from app.security.ssrf import validate_safe_external_url as validate_external_collector_url
from app.services.ioc_engine import normalize_and_validate_ioc

logger = logging.getLogger(__name__)

# Matches common STIX 2.1 observable equality patterns, e.g. [ipv4-addr:value = '185.234.72.19']
_STIX_PATTERN_RE = re.compile(
    r"\[(?P<obj>[a-z0-9-]+):(?P<prop>[a-zA-Z0-9_.'-]+)\s*=\s*'(?P<val>[^']+)'\]"
)

_STIX_TYPE_HINT: dict[str, str] = {
    "ipv4-addr": "ipv4",
    "ipv6-addr": "ipv6",
    "domain-name": "domain",
    "url": "url",
    "email-addr": "email",
}

SYNTHETIC_STIX_BUNDLE: dict[str, Any] = {
    "type": "bundle",
    "id": "bundle--99999999-1111-4444-8888-000000000001",
    "objects": [
        {
            "type": "threat-actor",
            "spec_version": "2.1",
            "id": "threat-actor--99999999-1111-4444-8888-000000000002",
            "created": "2026-12-01T00:00:00.000Z",
            "modified": "2026-12-01T00:00:00.000Z",
            "name": "APT-DEMO-07",
            "threat_actor_types": ["nation-state"],
        },
        {
            "type": "malware",
            "spec_version": "2.1",
            "id": "malware--99999999-1111-4444-8888-000000000003",
            "created": "2026-12-01T00:00:00.000Z",
            "modified": "2026-12-01T00:00:00.000Z",
            "name": "GlassBeacon (synthetic)",
            "is_family": True,
        },
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--99999999-1111-4444-8888-000000000004",
            "created": "2026-12-10T10:00:00.000Z",
            "modified": "2026-12-10T10:00:00.000Z",
            "name": "GlassBeacon C2 IPv4",
            "pattern": "[ipv4-addr:value = '185.234.72.19']",
            "pattern_type": "stix",
            "valid_from": "2026-12-10T10:00:00.000Z",
            "confidence": 92,
            "labels": ["malicious-activity", "c2"],
        },
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--99999999-1111-4444-8888-000000000005",
            "created": "2026-12-10T10:00:00.000Z",
            "modified": "2026-12-10T10:00:00.000Z",
            "name": "Stage-2 Payload URL",
            "pattern": "[url:value = 'https://cdn-update.glassharbor.example/stage2.bin']",
            "pattern_type": "stix",
            "valid_from": "2026-12-10T10:00:00.000Z",
            "confidence": 89,
            "labels": ["staging", "downloader"],
        },
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--99999999-1111-4444-8888-000000000006",
            "created": "2026-12-10T10:00:00.000Z",
            "modified": "2026-12-10T10:00:00.000Z",
            "name": "GlassBeacon Implant SHA-256",
            "pattern": "[file:hashes.'SHA-256' = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08']",
            "pattern_type": "stix",
            "valid_from": "2026-12-10T10:00:00.000Z",
            "confidence": 94,
            "labels": ["malware-sample"],
        },
    ],
}


def _extract_hash_hint(prop: str) -> str | None:
    upper = prop.upper()
    if "SHA-256" in upper or "SHA256" in upper:
        return "sha256"
    if "SHA-1" in upper or "SHA1" in upper:
        return "sha1"
    if "MD5" in upper:
        return "md5"
    return None


def parse_stix_bundle(
    bundle_data: dict[str, Any] | str,
    *,
    is_synthetic: bool = False,
    provider: str = "STIX/TAXII 2.1 Feed",
) -> list[CollectedIOCRecord]:
    """Parse a STIX 2.1 Bundle using stix2 and emit normalized IOC records."""
    raw_json = json.dumps(bundle_data) if isinstance(bundle_data, dict) else bundle_data
    parsed = stix2.parse(raw_json, allow_custom=True)
    objects = getattr(parsed, "objects", None) or (
        [parsed] if getattr(parsed, "type", None) == "indicator" else []
    )

    actors = [obj.name for obj in objects if getattr(obj, "type", "") == "threat-actor"]
    malwares = [obj.name for obj in objects if getattr(obj, "type", "") == "malware"]
    default_actor = actors[0] if actors else None
    default_malware = malwares[0] if malwares else None

    records: list[CollectedIOCRecord] = []
    for obj in objects:
        if getattr(obj, "type", None) != "indicator":
            continue
        pattern = getattr(obj, "pattern", "") or ""
        for match in _STIX_PATTERN_RE.finditer(pattern):
            stix_obj = match.group("obj").lower()
            stix_prop = match.group("prop")
            raw_val = match.group("val").strip()
            expected = _STIX_TYPE_HINT.get(stix_obj) or _extract_hash_hint(stix_prop)
            norm = normalize_and_validate_ioc(raw_val, expected_type=expected)
            if not norm.valid or not norm.type:
                continue

            conf_raw = getattr(obj, "confidence", 80)
            conf = round(float(conf_raw) / 100.0, 2) if conf_raw > 1 else float(conf_raw)
            labels = list(getattr(obj, "labels", []) or ["stix2"])
            obj_dict = json.loads(obj.serialize())

            records.append(
                CollectedIOCRecord(
                    raw_value=raw_val,
                    normalized_value=norm.normalized_value,
                    ioc_type=norm.type,
                    provider=provider,
                    threat_type=getattr(obj, "name", None) or "STIX 2.1 Indicator",
                    malware_family=default_malware,
                    threat_actor=default_actor,
                    campaign="Operation Glass Harbor (synthetic)" if is_synthetic else None,
                    confidence=max(0.0, min(1.0, conf)),
                    reputation_score=int(round(conf * 100)),
                    tlp="TLP:GREEN" if is_synthetic else "TLP:AMBER",
                    is_synthetic=is_synthetic,
                    tags=labels,
                    raw_data=obj_dict,
                )
            )
    return records


class StixTaxiiCollector:
    """Collects STIX 2.1 objects from TAXII 2.1 collections with synthetic fallback."""

    def __init__(
        self,
        taxii_url: str | None = None,
        collection_id: str | None = None,
        username: str | None = None,
        password: str | None = None,
        timeout: float | None = None,
    ) -> None:
        self.taxii_url = (taxii_url if taxii_url is not None else settings.taxii_url).strip()
        self.collection_id = (
            collection_id if collection_id is not None else settings.taxii_collection_id
        ).strip()
        self.username = (username if username is not None else settings.taxii_username).strip()
        self.password = (password if password is not None else settings.taxii_password).strip()
        self.timeout = settings.collector_timeout_seconds if timeout is None else timeout

    def _fetch_taxii_sync(self) -> dict[str, Any]:
        from taxii2client.v21 import Collection

        validated_url = validate_external_collector_url(self.taxii_url)
        collection_url = (
            f"{validated_url}/collections/{self.collection_id}/"
            if self.collection_id and "/collections/" not in validated_url
            else validated_url
        )
        col = Collection(
            collection_url,
            user=self.username or None,
            password=self.password or None,
        )
        return col.get_objects()

    async def collect(self) -> tuple[list[CollectedIOCRecord], bool]:
        """Collect STIX 2.1 indicators asynchronously; returns (records, used_fallback)."""
        if not self.taxii_url:
            return (
                parse_stix_bundle(
                    SYNTHETIC_STIX_BUNDLE,
                    is_synthetic=True,
                    provider="Synthetic STIX/TAXII C2 Stream (Fallback)",
                ),
                True,
            )

        try:
            bundle = await asyncio.wait_for(
                asyncio.to_thread(self._fetch_taxii_sync),
                timeout=self.timeout,
            )
            records = parse_stix_bundle(
                bundle,
                is_synthetic=False,
                provider="STIX/TAXII 2.1 Feed",
            )
            return records, False
        except Exception as exc:
            logger.warning("STIX/TAXII collection failed (%s); using synthetic fallback.", exc)
            return (
                parse_stix_bundle(
                    SYNTHETIC_STIX_BUNDLE,
                    is_synthetic=True,
                    provider="Synthetic STIX/TAXII C2 Stream (Fallback)",
                ),
                True,
            )
