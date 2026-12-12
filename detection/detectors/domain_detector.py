"""IDNA / RFC domain indicator detector delegating to unified IOC engine."""

from detection.detectors._common import detect_typed_iocs, validate_typed_ioc


def detect_domains(text: str) -> list[dict]:
    """Extract normalized domain IOCs from raw text."""
    return detect_typed_iocs(text, ("domain",))


def validate_domain(raw: str) -> dict:
    """Validate and normalize a domain name using IDNA UTS-46 and RFC 1123."""
    return validate_typed_ioc(raw, "domain").to_dict()
