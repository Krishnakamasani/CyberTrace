"""IPv4 / IPv6 indicator detector delegating to unified IOC engine."""

from detection.detectors._common import detect_typed_iocs, normalize_and_validate_ioc


def detect_ips(text: str) -> list[dict]:
    """Extract normalized IPv4 and IPv6 IOCs from raw text."""
    return detect_typed_iocs(text, ("ipv4", "ipv6"))


def validate_ip(raw: str) -> dict:
    """Validate and normalize an IPv4 or IPv6 indicator."""
    res = normalize_and_validate_ioc(raw)
    if res.valid and res.type not in {"ipv4", "ipv6"}:
        res.valid = False
        res.errors.append(f"Expected ipv4 or ipv6 but detected '{res.type}'.")
    return res.to_dict()
