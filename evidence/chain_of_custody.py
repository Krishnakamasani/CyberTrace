"""Chain-of-custody wrapper delegating to backend evidence_engine."""

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.evidence_engine import (  # noqa: E402
    sanitize_evidence_filename,
    store_evidence_artifact,
    verify_evidence_integrity,
)

__all__ = [
    "sanitize_evidence_filename",
    "store_evidence_artifact",
    "verify_evidence_integrity",
]
