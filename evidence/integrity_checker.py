"""Public evidence integrity checker delegating to backend.app.security.hashing & evidence_engine."""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.security.hashing import sha256_file_stream, verify_sha256_digest  # noqa: E402, F401
from app.services.evidence_engine import verify_evidence_integrity  # noqa: E402, F401
