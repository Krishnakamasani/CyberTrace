"""Programmatic ReportLab PDF Incident & Forensic Dossier Generator."""

from __future__ import annotations

import hashlib
import html
import io
import re
import uuid
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.base import utc_now
from app.models.asset import Asset
from app.models.evidence import Evidence
from app.models.incident import Incident, ResponseAction
from app.models.ioc import IOC
from app.models.mitre import MitreTechnique
from app.models.report_record import ReportRecord
from app.models.user import User
from app.security.hashing import sha256_file_stream, verify_sha256_digest
from app.services.audit_service import record_audit_log
from app.services.forensic_engine import build_incident_timeline
from app.services.mitre_engine import sort_attack_path

_REPO_ROOT = Path(__file__).resolve().parents[3]
GENERATED_REPORTS_DIR = _REPO_ROOT / "reports" / "generated"


def _styled_table(rows: list[list[str]], col_widths: list[int]) -> Table:
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return table


def generate_incident_pdf_dossier(
    db: Session,
    *,
    incident: Incident,
    actor: User,
    report_type: str = "Incident & Forensic Dossier",
    persist_to_disk: bool = False,
) -> tuple[bytes, str]:
    """Generate a commercial-grade Incident & Forensic PDF dossier via ReportLab."""
    meta = incident.extra_metadata or {}
    ioc_ids = set(meta.get("ioc_ids") or [])
    asset_ids = set(meta.get("asset_ids") or [])
    tech_ids = list(meta.get("technique_ids") or [])

    iocs = [i for i in db.scalars(select(IOC)).all() if str(i.id) in ioc_ids]
    assets = [a for a in db.scalars(select(Asset)).all() if str(a.id) in asset_ids]
    evidence_rows = db.scalars(
        select(Evidence).where(Evidence.incident_id == incident.id)
    ).all()
    actions = db.scalars(
        select(ResponseAction).where(ResponseAction.incident_id == incident.id)
    ).all()
    mitre_rows = [
        {
            "technique_id": t.technique_id,
            "name": t.name,
            "tactic_id": t.tactic_id,
            "tactic_name": t.tactic_name,
            "tactic_order": t.tactic_order,
        }
        for t in db.scalars(select(MitreTechnique)).all()
        if t.technique_id in tech_ids
    ]
    sorted_mitre = sort_attack_path(mitre_rows)
    timeline = build_incident_timeline(db, incident)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=LETTER,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36,
        title=f"{incident.incident_id} - {report_type}",
    )
    styles = getSampleStyleSheet()
    story: list[Any] = []

    now = utc_now()
    story.append(Paragraph(f"ThreatNexus SOC — {html.escape(str(report_type))}", styles["Title"]))
    story.append(
        Paragraph(
            f"Generated UTC: {html.escape(now.isoformat())} | Analyst: {html.escape(actor.username)} ({html.escape(actor.role)})",
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 10))

    story.append(Paragraph("1. Incident Summary", styles["Heading2"]))
    summary_rows = [
        ["Field", "Value"],
        ["Incident ID", incident.incident_id],
        ["Title", incident.title],
        ["Severity / Risk", f"{incident.severity} ({incident.risk_score}/100)"],
        ["Lifecycle Status", incident.status],
        ["Priority", f"P{incident.priority}"],
        ["Affected Assets", ", ".join(a.hostname for a in assets) or "None"],
    ]
    story.append(_styled_table(summary_rows, [140, 390]))
    story.append(Spacer(1, 10))

    story.append(Paragraph("2. Correlated Indicators of Compromise (IOCs)", styles["Heading2"]))
    ioc_table: list[list[str]] = [["Normalized Value", "Type", "Risk", "Sightings", "Category"]]
    for i in iocs:
        ioc_table.append(
            [
                i.normalized_value[:48],
                i.type.upper(),
                f"{i.risk_score} ({i.risk_level})",
                str(i.sighting_count),
                i.threat_category or "-",
            ]
        )
    if len(ioc_table) == 1:
        ioc_table.append(["No linked IOCs", "-", "-", "-", "-"])
    story.append(_styled_table(ioc_table, [175, 55, 95, 55, 150]))
    story.append(Spacer(1, 10))

    story.append(Paragraph("3. MITRE ATT&CK Kill-Chain Mapping", styles["Heading2"]))
    mitre_table: list[list[str]] = [["Order", "Tactic", "Technique ID", "Technique Name"]]
    for m in sorted_mitre:
        mitre_table.append(
            [str(m["tactic_order"]), m["tactic_name"], m["technique_id"], m["name"]]
        )
    if len(mitre_table) == 1:
        mitre_table.append(["-", "None mapped", "-", "-"])
    story.append(_styled_table(mitre_table, [45, 130, 85, 270]))
    story.append(Spacer(1, 10))

    story.append(Paragraph("4. Digital Evidence & SHA-256 Chain of Custody", styles["Heading2"]))
    evd_table: list[list[str]] = [["Code", "Filename", "Integrity", "SHA-256 (Prefix)"]]
    for evd in evidence_rows:
        evd_table.append(
            [
                evd.evidence_code or "-",
                evd.filename,
                evd.integrity_status,
                evd.sha256[:32] + "...",
            ]
        )
    if len(evd_table) == 1:
        evd_table.append(["-", "No evidence attached", "-", "-"])
    story.append(_styled_table(evd_table, [105, 145, 115, 165]))
    story.append(Spacer(1, 10))

    story.append(Paragraph("5. Response Actions & Chronological Timeline", styles["Heading2"]))
    act_table: list[list[str]] = [["Timestamp / Type", "Status / Actor", "Detail"]]
    for act in actions:
        act_table.append([act.action_type, act.status, act.description[:95]])
    for tl in timeline[:12]:
        act_table.append(
            [str(tl.get("timestamp", ""))[:19], str(tl.get("actor", "SYSTEM")), f"{tl.get('title')}: {tl.get('detail')}"[:95]]
        )
    if len(act_table) == 1:
        act_table.append(["-", "-", "No timeline events recorded"])
    story.append(_styled_table(act_table, [130, 95, 305]))

    doc.build(story)
    pdf_bytes = buffer.getvalue()
    safe_inc_id = re.sub(r"[^A-Za-z0-9._-]", "_", incident.incident_id)
    filename = f"{safe_inc_id}_dossier.pdf"
    digest = hashlib.sha256(pdf_bytes).hexdigest()
    record_uuid = uuid.uuid4()
    report_code = f"RPT-{now.year}-{record_uuid.hex[:6].upper()}"

    if persist_to_disk:
        GENERATED_REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        stored_path = GENERATED_REPORTS_DIR / f"{record_uuid}.pdf"
        stored_path.write_bytes(pdf_bytes)
        report_row = ReportRecord(
            id=record_uuid,
            report_code=report_code,
            report_type=report_type,
            title=f"{report_type} — {incident.incident_id}",
            subject_id=incident.incident_id,
            incident_uuid=incident.id,
            org_id=getattr(incident, "org_id", "default-org") or "default-org",
            created_by=actor.id,
            filename=filename,
            storage_path=str(stored_path),
            size_bytes=len(pdf_bytes),
            sha256=digest,
            is_synthetic=bool((incident.extra_metadata or {}).get("is_synthetic", False)),
            created_at=now,
        )
        db.add(report_row)

    record_audit_log(
        db,
        action="REPORT_GENERATED",
        resource_type="report",
        resource_id=report_code if persist_to_disk else incident.incident_id,
        actor=actor,
        detail=f"Generated ReportLab PDF dossier ({len(pdf_bytes)} bytes, sha256={digest[:16]}...) for {incident.incident_id}",
        commit=True,
    )
    return pdf_bytes, filename


def resolve_report_record(db: Session, identifier: str) -> ReportRecord | None:
    """Resolve ReportRecord by UUID or report_code."""
    try:
        rpt_uuid = uuid.UUID(identifier)
        found = db.get(ReportRecord, rpt_uuid)
        if found is not None:
            return found
    except ValueError:
        pass
    return db.scalar(select(ReportRecord).where(ReportRecord.report_code == identifier))


def load_verified_report_bytes(record: ReportRecord) -> bytes:
    """Verify stored report exists on disk and matches recorded SHA-256 via hmac.compare_digest."""
    path = Path(record.storage_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Stored PDF file missing for report {record.report_code}.")
    recomputed = sha256_file_stream(path)
    if not verify_sha256_digest(record.sha256, recomputed):
        raise ValueError(f"Report integrity mismatch for {record.report_code}.")
    return path.read_bytes()
