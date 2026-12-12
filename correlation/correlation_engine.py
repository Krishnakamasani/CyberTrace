"""Correlation Engine wrapper under correlation/correlation_engine.py."""

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.correlation_engine import (  # noqa: E402
    INCIDENT_AUTO_THRESHOLD,
    ORTHOGONAL_PLANES,
    compute_noisy_or,
    correlate_ioc_events,
)

__all__ = [
    "INCIDENT_AUTO_THRESHOLD",
    "ORTHOGONAL_PLANES",
    "compute_noisy_or",
    "correlate_ioc_events",
]
