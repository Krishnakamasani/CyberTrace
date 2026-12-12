"""MISP collector wrapper under threat_intelligence/collectors/."""

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.integrations.misp import CollectedIOCRecord, MispCollector  # noqa: E402

__all__ = ["CollectedIOCRecord", "MispCollector"]
