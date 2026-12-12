"""MISP threat intelligence collector with SSRF guard and synthetic fallback."""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.config import settings
from app.services.ioc_engine import normalize_and_validate_ioc

logger = logging.getLogger(__name__)

MISP_TYPE_MAP: dict[str, str] = {
    "ip-src": "ipv4",
    "ip-dst": "ipv4",
    "ip-src|port": "ipv4",
    "ip-dst|port": "ipv4",
    "domain": "domain",
    "hostname": "domain",
    "url": "url",
    "uri": "url",
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "email-src": "email",
    "email-dst": "email",
}

SYNTHETIC_MISP_ATTRIBUTES: list[dict[str, Any]] = [
    {
        "id": "misp-synth-001",
        "type": "ip-dst",
        "value": "185.234.72.19",
        "category": "Network activity",
        "threat_actor": "APT-DEMO-07",
        "malware_family": "GlassBeacon (synthetic)",
        "campaign": "Operation Glass Harbor (synthetic)",
        "confidence": 0.92,
        "reputation_score": 95,
        "tlp": "TLP:AMBER",
        "tags": ["c2-beacon", "glass-harbor-synthetic", "misp-fallback"],
    },
    {
        "id": "misp-synth-002",
        "type": "domain",
        "value": "c2-relay.glassharbor.example",
        "category": "Network activity",
        "threat_actor": "APT-DEMO-07",
        "malware_family": "GlassBeacon (synthetic)",
        "campaign": "Operation Glass Harbor (synthetic)",
        "confidence": 0.91,
        "reputation_score": 91,
        "tlp": "TLP:AMBER",
        "tags": ["c2", "apt-demo-07", "misp-fallback"],
    },
    {
        "id": "misp-synth-003",
        "type": "md5",
        "value": "e4d909c290d0fb1ca068ffaddf22cbd0",
        "category": "Payload delivery",
        "threat_actor": "APT-DEMO-07",
        "malware_family": "HarborDropper (synthetic)",
        "campaign": "Operation Glass Harbor (synthetic)",
        "confidence": 0.88,
        "reputation_score": 88,
        "tlp": "TLP:GREEN",
        "tags": ["dropper", "misp-fallback"],
    },
]


def validate_external_collector_url(url: str) -> str:
    """Validate an external collector URL against SSRF / non-HTTP schemes."""
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError(f"Unsupported collector URL scheme '{parsed.scheme}'.")
    host = (parsed.hostname or "").strip().lower()
    if not host or host == "localhost":
        raise ValueError("Collector URL cannot target localhost.")
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
            raise ValueError(f"Collector URL host '{host}' blocked by SSRF policy.")
    except ValueError as exc:
        if "blocked by SSRF policy" in str(exc):
            raise
    return url.strip().rstrip("/")


@dataclass
class CollectedIOCRecord:
    """Normalized indicator record emitted by threat intelligence collectors."""

    raw_value: str
    normalized_value: str
    ioc_type: str
    provider: str
    threat_type: str
    malware_family: str | None = None
    threat_actor: str | None = None
    campaign: str | None = None
    confidence: float = 0.75
    reputation_score: int = 75
    tlp: str = "TLP:AMBER"
    is_synthetic: bool = False
    tags: list[str] = field(default_factory=list)
    raw_data: dict[str, Any] = field(default_factory=dict)


class MispCollector:
    """Collects attributes from a live MISP server or falls back to synthetic intel."""

    def __init__(
        self,
        misp_url: str | None = None,
        api_key: str | None = None,
        verify_ssl: bool | None = None,
        timeout: float | None = None,
    ) -> None:
        self.misp_url = (misp_url if misp_url is not None else settings.misp_url).strip()
        self.api_key = (api_key if api_key is not None else settings.misp_api_key).strip()
        self.verify_ssl = settings.misp_verify_ssl if verify_ssl is None else verify_ssl
        self.timeout = settings.collector_timeout_seconds if timeout is None else timeout

    def _normalize_attributes(
        self, attributes: list[dict[str, Any]], *, is_synthetic: bool, provider: str
    ) -> list[CollectedIOCRecord]:
        records: list[CollectedIOCRecord] = []
        for attr in attributes:
            raw_val = str(attr.get("value", "")).strip()
            if not raw_val:
                continue
            if "|" in raw_val and attr.get("type", "").endswith("|port"):
                raw_val = raw_val.split("|", 1)[0]

            expected_hint = MISP_TYPE_MAP.get(str(attr.get("type", "")).lower())
            # Let IPv6 attributes pass without forcing ipv4
            if expected_hint == "ipv4" and ":" in raw_val:
                expected_hint = "ipv6"

            norm = normalize_and_validate_ioc(raw_val, expected_type=expected_hint)
            if not norm.valid or not norm.type:
                continue

            records.append(
                CollectedIOCRecord(
                    raw_value=raw_val,
                    normalized_value=norm.normalized_value,
                    ioc_type=norm.type,
                    provider=provider,
                    threat_type=str(attr.get("category") or "MISP Attribute"),
                    malware_family=attr.get("malware_family"),
                    threat_actor=attr.get("threat_actor"),
                    campaign=attr.get("campaign"),
                    confidence=float(attr.get("confidence", 0.80)),
                    reputation_score=int(attr.get("reputation_score", 80)),
                    tlp=str(attr.get("tlp") or "TLP:AMBER"),
                    is_synthetic=is_synthetic,
                    tags=list(attr.get("tags") or ["misp"]),
                    raw_data=dict(attr),
                )
            )
        return records

    async def collect(self, limit: int = 100) -> tuple[list[CollectedIOCRecord], bool]:
        """Fetch MISP attributes asynchronously; returns (records, used_fallback)."""
        if not self.misp_url or not self.api_key:
            return (
                self._normalize_attributes(
                    SYNTHETIC_MISP_ATTRIBUTES[:limit],
                    is_synthetic=True,
                    provider="Synthetic MISP Core Feed (Fallback)",
                ),
                True,
            )

        try:
            base_url = validate_external_collector_url(self.misp_url)
            headers = {
                "Authorization": self.api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
            payload = {"limit": limit, "published": True}
            async with httpx.AsyncClient(
                timeout=self.timeout, verify=self.verify_ssl
            ) as client:
                resp = await client.post(
                    f"{base_url}/attributes/restSearch",
                    headers=headers,
                    json=payload,
                )
                resp.raise_for_status()
                body = resp.json()

            raw_attrs = body.get("response", {}).get("Attribute", [])
            if not isinstance(raw_attrs, list):
                raw_attrs = []
            records = self._normalize_attributes(
                raw_attrs, is_synthetic=False, provider="MISP Threat Sharing"
            )
            return records, False
        except Exception as exc:
            logger.warning("MISP collection failed (%s); using synthetic fallback.", exc)
            return (
                self._normalize_attributes(
                    SYNTHETIC_MISP_ATTRIBUTES[:limit],
                    is_synthetic=True,
                    provider="Synthetic MISP Core Feed (Fallback)",
                ),
                True,
            )
