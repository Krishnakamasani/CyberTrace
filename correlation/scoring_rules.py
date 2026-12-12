"""Scoring rules & constants wrapper under correlation/scoring_rules.py."""

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.risk_engine import (  # noqa: E402
    ASSET_ALPHA,
    ASSET_HOSTS_REF,
    CORR_WEIGHTS,
    EPSILON,
    EWMA_BETA,
    EWMA_COLD_START_N,
    EWMA_SIGMA_MIN2,
    EWMA_TAU_Z,
    GRAPH_GAMMA,
    HALF_LIFE_DAYS,
    RECENCY_TAU_HOURS,
    RISK_CAPS,
)

__all__ = [
    "ASSET_ALPHA",
    "ASSET_HOSTS_REF",
    "CORR_WEIGHTS",
    "EPSILON",
    "EWMA_BETA",
    "EWMA_COLD_START_N",
    "EWMA_SIGMA_MIN2",
    "EWMA_TAU_Z",
    "GRAPH_GAMMA",
    "HALF_LIFE_DAYS",
    "RECENCY_TAU_HOURS",
    "RISK_CAPS",
]
