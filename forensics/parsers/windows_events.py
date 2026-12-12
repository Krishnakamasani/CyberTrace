"""Windows Security / Sysmon Event Log parser (JSON or safe XXE-guarded XML)."""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.ioc_engine import detect_iocs_in_text  # noqa: E402

SYSMON_EVENT_LABELS = {
    1: "ProcessCreate",
    3: "NetworkConnect",
    11: "FileCreate",
    13: "RegistryValueSet",
    22: "DNSQuery",
}
WINDOWS_SECURITY_LABELS = {
    4624: "SuccessfulLogon",
    4625: "FailedLogon",
    4688: "ProcessCreation",
    4698: "ScheduledTaskCreated",
}


def parse_windows_events(raw_text: str) -> dict[str, Any]:
    """Parse Windows EVTX-exported JSON or XML events safely and extract IOCs."""
    text = (raw_text or "").strip()
    if not text:
        return {"events": [], "iocs": []}

    events: list[dict[str, Any]] = []
    if text.startswith("{") or text.startswith("["):
        try:
            loaded = json.loads(text)
            rows = loaded if isinstance(loaded, list) else [loaded]
            for row in rows:
                if not isinstance(row, dict):
                    continue
                eid = int(row.get("EventID") or row.get("event_id") or 0)
                events.append(
                    {
                        "event_id": eid,
                        "label": SYSMON_EVENT_LABELS.get(eid)
                        or WINDOWS_SECURITY_LABELS.get(eid)
                        or row.get("EventType")
                        or "WindowsEvent",
                        "timestamp": row.get("TimeCreated") or row.get("timestamp"),
                        "computer": row.get("Computer") or row.get("hostname"),
                        "user": row.get("User") or row.get("SubjectUserName"),
                        "message": row.get("Message") or json.dumps(row),
                    }
                )
        except (json.JSONDecodeError, ValueError):
            pass
    elif text.startswith("<"):
        # XXE guard: reject DOCTYPE / ENTITY declarations before parsing XML
        if re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.IGNORECASE):
            raise ValueError("XML DOCTYPE/ENTITY declarations rejected by XXE guard.")
        root = ET.fromstring(text)
        for ev_el in root.findall(".//{*}Event") or [root]:
            eid_text = ev_el.findtext(".//{*}EventID") or "0"
            eid = int(eid_text) if eid_text.isdigit() else 0
            data_fields = {
                el.attrib.get("Name", f"field_{idx}"): (el.text or "")
                for idx, el in enumerate(ev_el.findall(".//{*}Data"))
            }
            events.append(
                {
                    "event_id": eid,
                    "label": SYSMON_EVENT_LABELS.get(eid)
                    or WINDOWS_SECURITY_LABELS.get(eid)
                    or "WindowsEvent",
                    "computer": ev_el.findtext(".//{*}Computer"),
                    "data": data_fields,
                }
            )
    else:
        for line in text.splitlines():
            line_s = line.strip()
            if line_s:
                events.append({"event_id": 0, "label": "WindowsLogLine", "message": line_s})

    iocs = [item.to_dict() for item in detect_iocs_in_text(text)]
    return {"events": events, "iocs": iocs}
