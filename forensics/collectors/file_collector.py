"""Public safe file collector delegating to backend.app.services.evidence_engine."""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.evidence_engine import (  # noqa: E402, F401
    sanitize_evidence_filename,
    store_evidence_artifact,
    validate_evidence_magic_bytes,
)
