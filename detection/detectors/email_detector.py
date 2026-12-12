"""RFC 5322 email indicator detector delegating to unified IOC engine."""

from detection.detectors._common import detect_typed_iocs, validate_typed_ioc


def detect_emails(text: str) -> list[dict]:
    """Extract normalized email IOCs from raw text."""
    return detect_typed_iocs(text, ("email",))


def validate_email(raw: str) -> dict:
    """Validate and normalize an email indicator per RFC 5322 + IDNA."""
    return validate_typed_ioc(raw, "email").to_dict()
