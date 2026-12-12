"""Shared loader for detection/detectors wrappers."""

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.ioc_engine import (  # noqa: E402
    NormalizationResult,
    detect_iocs_in_text,
    normalize_and_validate_ioc,
)


def detect_typed_iocs(text: str, allowed_types: tuple[str, ...]) -> list[dict]:
    """Extract and normalize IOCs restricted to allowed_types."""
    return [
        item.to_dict()
        for item in detect_iocs_in_text(text)
        if item.type in allowed_types
    ]


def validate_typed_ioc(raw: str, expected_type: str) -> NormalizationResult:
    """Validate and normalize a single indicator of expected_type."""
    return normalize_and_validate_ioc(raw, expected_type=expected_type)
