"""Public system artifact collector delegating to backend.app.services.forensic_engine."""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.forensic_engine import (  # noqa: E402, F401
    build_incident_timeline,
    inspect_evidence_artifact,
)
