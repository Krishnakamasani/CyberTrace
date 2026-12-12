"""URL indicator detector with SSRF guard delegating to unified IOC engine."""

from detection.detectors._common import detect_typed_iocs, validate_typed_ioc


def detect_urls(text: str) -> list[dict]:
    """Extract normalized URL IOCs and child domain/IP IOCs from raw text."""
    return detect_typed_iocs(text, ("url",))


def validate_url(raw: str) -> dict:
    """Validate and normalize a URL indicator."""
    return validate_typed_ioc(raw, "url").to_dict()
