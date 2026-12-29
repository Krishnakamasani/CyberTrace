"""Public domain enrichment adapter delegating to backend.app.services.enrichment."""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.enrichment import sync_threat_intelligence  # noqa: E402, F401
