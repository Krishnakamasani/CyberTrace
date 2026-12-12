"""Risk Engine wrapper under correlation/risk_engine.py."""

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.risk_engine import (  # noqa: E402
    compute_decay_factor,
    compute_ewma_burst,
    compute_feed_consensus,
    compute_graph_fan_out,
    compute_rarity_score,
    evaluate_ioc_risk,
    get_severity_level,
)

__all__ = [
    "compute_decay_factor",
    "compute_ewma_burst",
    "compute_feed_consensus",
    "compute_graph_fan_out",
    "compute_rarity_score",
    "evaluate_ioc_risk",
    "get_severity_level",
]
