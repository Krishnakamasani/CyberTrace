"""Safe CSV telemetry parser extracting structured rows and IOCs."""

import csv
import io
import sys
from pathlib import Path
from typing import Any

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.ioc_engine import detect_iocs_in_text  # noqa: E402


def parse_csv_logs(raw_text: str) -> dict[str, Any]:
    """Parse CSV log text into row dictionaries and extract embedded IOCs."""
    stripped = (raw_text or "").strip()
    if not stripped:
        return {"events": [], "iocs": []}

    reader = csv.DictReader(io.StringIO(stripped))
    rows = [dict(row) for row in reader]
    iocs = [item.to_dict() for item in detect_iocs_in_text(stripped)]
    return {"events": rows, "iocs": iocs}
