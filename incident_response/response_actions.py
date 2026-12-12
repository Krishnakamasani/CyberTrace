"""Safe response actions wrapper delegating to backend incident_engine."""

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.incident_engine import execute_safe_response_action  # noqa: E402

__all__ = ["execute_safe_response_action"]
