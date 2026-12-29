"""Public forensic artifact analyzer delegating to backend.app.services.forensic_engine."""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.forensic_engine import inspect_evidence_artifact  # noqa: E402, F401
