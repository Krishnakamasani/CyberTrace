"""Public incident triage facade delegating to backend.app.services.ai_orchestrator & incident_engine."""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.ai_orchestrator import IncidentTriageWorker  # noqa: E402, F401
from app.services.incident_engine import (  # noqa: E402, F401
    INCIDENT_LIFECYCLE,
    transition_incident_status,
)
