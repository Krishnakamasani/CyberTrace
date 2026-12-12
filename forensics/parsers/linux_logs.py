"""Linux syslog / auth.log / auditd parser extracting structured events and IOCs."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.ioc_engine import detect_iocs_in_text  # noqa: E402

_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[^\s]+)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\s\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)


def parse_linux_logs(raw_text: str) -> dict[str, Any]:
    """Parse Linux auth.log/syslog lines into structured records and extract IOCs."""
    text = (raw_text or "").strip()
    if not text:
        return {"events": [], "iocs": []}

    events: list[dict[str, Any]] = []
    for line in text.splitlines():
        line_s = line.strip()
        if not line_s:
            continue
        m = _SYSLOG_RE.match(line_s)
        if m:
            msg = m.group("msg")
            category = "auth_failure" if "failed password" in msg.lower() else (
                "cron_job" if "cron" in m.group("proc").lower() else "syslog"
            )
            events.append(
                {
                    "timestamp": m.group("ts"),
                    "host": m.group("host"),
                    "process": m.group("proc"),
                    "pid": int(m.group("pid")) if m.group("pid") else None,
                    "category": category,
                    "message": msg,
                }
            )
        else:
            events.append({"category": "raw", "message": line_s})

    iocs = [item.to_dict() for item in detect_iocs_in_text(text)]
    return {"events": events, "iocs": iocs}
