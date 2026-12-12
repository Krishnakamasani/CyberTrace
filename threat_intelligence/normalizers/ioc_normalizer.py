"""Unified Threat Intelligence IOC normalizer delegating to backend ioc_engine."""

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.ioc_engine import (  # noqa: E402
    NormalizationResult,
    defang_ioc,
    detect_ioc_type,
    detect_iocs_in_text,
    normalize_and_validate_ioc,
    refang_ioc,
)


def normalize_ioc(raw: str, expected_type: str | None = None) -> dict:
    """Normalize and validate an IOC string into a canonical dictionary."""
    return normalize_and_validate_ioc(raw, expected_type=expected_type).to_dict()


__all__ = [
    "NormalizationResult",
    "defang_ioc",
    "detect_ioc_type",
    "detect_iocs_in_text",
    "normalize_and_validate_ioc",
    "normalize_ioc",
    "refang_ioc",
]
