"""Safe JSON telemetry log parser extracting events and IOCs."""

import json
import sys
from pathlib import Path
from typing import Any

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.ioc_engine import detect_iocs_in_text  # noqa: E402


def parse_json_logs(raw_text: str) -> dict[str, Any]:
    """Parse JSON array or NDJSON telemetry lines and extract IOCs."""
    records: list[dict[str, Any]] = []
    stripped = (raw_text or "").strip()
    if not stripped:
        return {"events": [], "iocs": []}

    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            records = [r for r in parsed if isinstance(r, dict)]
        elif isinstance(parsed, dict):
            records = [parsed]
    except json.JSONDecodeError:
        for line in stripped.splitlines():
            line_s = line.strip()
            if not line_s:
                continue
            try:
                obj = json.loads(line_s)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                continue

    iocs = [item.to_dict() for item in detect_iocs_in_text(stripped)]
    return {"events": records, "iocs": iocs}
