"""MD5 / SHA-1 / SHA-256 hash indicator detector delegating to unified IOC engine."""

from detection.detectors._common import detect_typed_iocs, validate_typed_ioc


def detect_hashes(text: str) -> list[dict]:
    """Extract normalized MD5, SHA-1, and SHA-256 IOCs from raw text."""
    return detect_typed_iocs(text, ("md5", "sha1", "sha256"))


def validate_hash(raw: str, algorithm: str = "sha256") -> dict:
    """Validate and normalize a cryptographic file hash indicator."""
    return validate_typed_ioc(raw, algorithm.lower()).to_dict()
