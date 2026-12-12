"""Timeline Engine wrapper under forensics/timeline/timeline_engine.py."""

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.forensic_engine import build_incident_timeline  # noqa: E402

__all__ = ["build_incident_timeline"]
