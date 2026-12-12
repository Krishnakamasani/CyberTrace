"""Browser forensic artifact parser (history/downloads JSON) extracting URLs & hashes."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.ioc_engine import detect_iocs_in_text  # noqa: E402


def parse_browser_artifacts(raw_text: str) -> dict[str, Any]:
    """Parse exported browser history/downloads JSON and extract normalized URLs/domains/hashes."""
    text = (raw_text or "").strip()
    if not text:
        return {"artifacts": [], "iocs": []}

    artifacts: list[dict[str, Any]] = []
    try:
        loaded = json.loads(text)
        rows = loaded if isinstance(loaded, list) else [loaded]
        for row in rows:
            if isinstance(row, dict):
                artifacts.append(
                    {
                        "url": row.get("url"),
                        "title": row.get("title"),
                        "visit_time": row.get("visit_time") or row.get("timestamp"),
                        "download_path": row.get("target_path") or row.get("filename"),
                        "sha256": row.get("sha256"),
                    }
                )
    except json.JSONDecodeError:
        for line in text.splitlines():
            if line.strip():
                artifacts.append({"raw": line.strip()})

    iocs = [item.to_dict() for item in detect_iocs_in_text(text)]
    return {"artifacts": artifacts, "iocs": iocs}
