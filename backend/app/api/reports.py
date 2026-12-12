"""ReportLab PDF Incident & Forensic Investigation Dossier API routes."""

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.user import User
from app.security.authorization import require_permission
from app.services.incident_engine import resolve_incident
from app.services.report_engine import generate_incident_pdf_dossier

router = APIRouter(prefix="/api/reports", tags=["PDF Reporting"])


@router.post("/incident/{identifier}")
def generate_incident_report_pdf(
    identifier: str,
    current_user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    """Generate and stream a ReportLab Incident & Forensic PDF dossier."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    pdf_bytes, filename = generate_incident_pdf_dossier(
        db,
        incident=inc,
        actor=current_user,
        persist_to_disk=False,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
