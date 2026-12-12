"""Digital Forensics Analyzer Engine (PCAP, YARA, Windows/Linux Logs, Timeline)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from detection.parsers.csv_parser import parse_csv_logs
from detection.parsers.json_parser import parse_json_logs
from detection.parsers.log_parser import parse_raw_logs
from forensics.parsers.browser_artifacts import parse_browser_artifacts
from forensics.parsers.linux_logs import parse_linux_logs
from forensics.parsers.windows_events import parse_windows_events
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.integrations.scapy import analyze_pcap_file
from app.integrations.yara import scan_bytes_with_yara, scan_file_with_yara
from app.models.event import Event
from app.models.evidence import Evidence
from app.models.incident import Incident, ResponseAction
from app.models.user import User
from app.services.audit_service import record_audit_log


def inspect_evidence_artifact(
    db: Session,
    *,
    evidence: Evidence,
    actor: User,
) -> dict[str, Any]:
    """Safely inspect stored or synthetic evidence via PCAP, YARA, and log parsers."""
    storage_path = Path(evidence.storage_path) if evidence.storage_path else None
    ext = Path(evidence.filename).suffix.lower()
    analysis: dict[str, Any] = {
        "evidence_id": str(evidence.id),
        "evidence_code": evidence.evidence_code,
        "filename": evidence.filename,
        "evidence_type": evidence.evidence_type,
        "yara": {"ok": True, "matches": []},
        "parser": {},
    }

    if storage_path and storage_path.exists():
        analysis["yara"] = scan_file_with_yara(storage_path)
        if ext in {".pcap", ".pcapng"}:
            analysis["parser"] = analyze_pcap_file(storage_path)
        else:
            raw_text = storage_path.read_text(encoding="utf-8", errors="ignore")
            analysis["parser"] = parse_forensic_text(
                raw_text, parser_hint=evidence.evidence_type or ext.lstrip(".")
            )
    else:
        # Synthetic seeded evidence metadata inspection
        synthetic_probe = f"{evidence.filename} {evidence.source or ''} {evidence.custody_chain}".encode("utf-8")
        analysis["yara"] = scan_bytes_with_yara(synthetic_probe)
        analysis["parser"] = {"ok": True, "mode": "synthetic_metadata", "filename": evidence.filename}

    record_audit_log(
        db,
        action="FORENSIC_ARTIFACT_INSPECTED",
        resource_type="evidence",
        resource_id=evidence.evidence_code or str(evidence.id),
        actor=actor,
        detail=f"Forensic inspection completed on {evidence.filename}",
        commit=True,
    )
    return analysis


def parse_forensic_text(raw_text: str, parser_hint: str = "auto") -> dict[str, Any]:
    """Dispatch raw log/artifact text to the appropriate safe parser."""
    hint = parser_hint.strip().lower()
    if hint in {"windows", "evtx", "sysmon"}:
        return parse_windows_events(raw_text)
    if hint in {"linux", "linux_log", "syslog", "auth"}:
        return parse_linux_logs(raw_text)
    if hint in {"browser", "history"}:
        return parse_browser_artifacts(raw_text)
    if hint in {"csv"}:
        return parse_csv_logs(raw_text)
    if hint in {"json", "json_log"} or raw_text.lstrip().startswith(("{", "[")):
        return parse_json_logs(raw_text)
    return parse_raw_logs(raw_text)


def build_incident_timeline(db: Session, incident: Incident) -> list[dict[str, Any]]:
    """Build unified chronological attack & response timeline for an incident."""
    entries: list[dict[str, Any]] = []
    meta = incident.extra_metadata or {}

    for tl in meta.get("timeline") or []:
        entries.append(
            {
                "timestamp": tl.get("timestamp"),
                "category": "INCIDENT",
                "actor": tl.get("actor", "SYSTEM"),
                "title": tl.get("action", "Incident Update"),
                "detail": tl.get("detail", ""),
            }
        )

    event_ids = meta.get("event_ids") or []
    if event_ids:
        all_events = db.scalars(select(Event)).all()
        ev_set = set(event_ids)
        for ev in all_events:
            if str(ev.id) in ev_set:
                entries.append(
                    {
                        "timestamp": ev.timestamp.isoformat(),
                        "category": "TELEMETRY_EVENT",
                        "actor": ev.source or "SENSOR",
                        "title": ev.event_type,
                        "detail": ev.message or "",
                        "severity": ev.severity,
                    }
                )

    evd_rows = db.scalars(
        select(Evidence).where(Evidence.incident_id == incident.id)
    ).all()
    for evd in evd_rows:
        for step in evd.custody_chain or []:
            entries.append(
                {
                    "timestamp": step.get("timestamp") or evd.collected_at.isoformat(),
                    "category": "EVIDENCE_CUSTODY",
                    "actor": step.get("actor", "SYSTEM"),
                    "title": f"{evd.filename} — {step.get('step', 'Custody')}",
                    "detail": step.get("notes", ""),
                }
            )

    actions = db.scalars(
        select(ResponseAction).where(ResponseAction.incident_id == incident.id)
    ).all()
    for act in actions:
        entries.append(
            {
                "timestamp": act.created_at.isoformat(),
                "category": "RESPONSE_ACTION",
                "actor": "PLAYBOOK",
                "title": f"{act.action_type} ({act.status})",
                "detail": act.description,
            }
        )

    entries.sort(key=lambda item: str(item.get("timestamp") or ""))
    return entries
