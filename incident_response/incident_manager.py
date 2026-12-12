"""Incident lifecycle wrapper delegating to backend incident_engine."""

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.incident_engine import (  # noqa: E402
    INCIDENT_LIFECYCLE,
    add_incident_note,
    load_playbook_template,
    transition_incident_status,
)

__all__ = [
    "INCIDENT_LIFECYCLE",
    "add_incident_note",
    "load_playbook_template",
    "transition_incident_status",
]
