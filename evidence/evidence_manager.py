"""Public evidence manager facade delegating directly to backend.app.services.evidence_engine."""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.evidence_engine import (  # noqa: E402, F401
    ALLOWED_EVIDENCE_EXTENSIONS,
    DANGEROUS_EXTENSIONS,
    EVIDENCE_STORAGE_DIR,
    MAX_UPLOAD_BYTES,
    resolve_evidence,
    sanitize_evidence_filename,
    store_evidence_artifact,
    validate_evidence_magic_bytes,
    verify_evidence_integrity,
)
