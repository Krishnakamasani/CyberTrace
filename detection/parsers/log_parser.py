"""Plaintext / Syslog line parser extracting events and IOCs."""

import sys
from pathlib import Path
from typing import Any

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.ioc_engine import detect_iocs_in_text  # noqa: E402


def parse_raw_logs(raw_text: str) -> dict[str, Any]:
    """Parse line-delimited syslog/firewall text and extract normalized IOCs."""
    lines = [ln.strip() for ln in (raw_text or "").splitlines() if ln.strip()]
    events = [{"line_number": idx + 1, "message": ln} for idx, ln in enumerate(lines)]
    iocs = [item.to_dict() for item in detect_iocs_in_text(raw_text or "")]
    return {"events": events, "iocs": iocs}
