"""ReportLab PDF Incident & Forensic Investigation Dossier API routes (GAP-007)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.report_record import ReportRecord
from app.models.user import User
from app.schemas.report import ReportRecordOut
from app.security.authorization import assert_same_org, require_permission
from app.services.incident_engine import resolve_incident
from app.services.report_engine import (
    generate_incident_pdf_dossier,
    load_verified_report_bytes,
    resolve_report_record,
)

router = APIRouter(prefix="/api/reports", tags=["PDF Reporting"])


@router.get("")
def list_reports(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    report_type: str | None = Query(default=None, max_length=64),
    current_user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    """List persisted PDF report metadata scoped by organization (GAP-007)."""
    org_id = getattr(current_user, "org_id", "default-org") or "default-org"
    stmt = select(ReportRecord).where(ReportRecord.org_id == org_id)
    count_stmt = select(func.count(ReportRecord.id)).where(ReportRecord.org_id == org_id)

    if report_type and report_type.strip():
        rt = report_type.strip()
        stmt = stmt.where(ReportRecord.report_type == rt)
        count_stmt = count_stmt.where(ReportRecord.report_type == rt)

    total = db.scalar(count_stmt) or 0
    offset = (page - 1) * page_size
    rows = db.scalars(
        stmt.order_by(ReportRecord.created_at.desc()).offset(offset).limit(page_size)
    ).all()
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "rows": [ReportRecordOut.model_validate(r) for r in rows],
    }


@router.get("/{identifier}/download")
def download_persisted_report(
    identifier: str,
    current_user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    """Verify stored PDF existence & SHA-256 integrity before streaming (GAP-007)."""
    record = resolve_report_record(db, identifier)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report record not found.")
    assert_same_org(
        current_user, record.org_id, db=db, resource_type="report", resource_id=record.report_code
    )
    try:
        pdf_bytes = load_verified_report_bytes(record)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{record.filename}"',
            "X-Report-Code": record.report_code,
            "X-Report-SHA256": record.sha256,
        },
    )


@router.post("/incident/{identifier}")
def generate_incident_report_pdf(
    identifier: str,
    report_type: str = Query(default="Incident & Forensic Dossier", max_length=64),
    current_user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    """Generate, persist (with SHA-256 metadata), and stream a ReportLab PDF dossier."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )

    pdf_bytes, filename = generate_incident_pdf_dossier(
        db,
        incident=inc,
        actor=current_user,
        report_type=report_type,
        persist_to_disk=True,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
