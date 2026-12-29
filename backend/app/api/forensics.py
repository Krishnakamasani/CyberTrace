"""Digital Forensics Parsing, PCAP/YARA Inspection & Timeline API routes."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.user import User
from app.schemas.report import ForensicParseRequest
from app.security.authorization import assert_same_org, require_permission
from app.services.evidence_engine import resolve_evidence
from app.services.forensic_engine import (
    build_incident_timeline,
    inspect_evidence_artifact,
    parse_forensic_text,
)
from app.services.incident_engine import resolve_incident

router = APIRouter(prefix="/api/forensics", tags=["Digital Forensics"])


@router.post("/parse")
def parse_logs_endpoint(
    payload: ForensicParseRequest,
    _user: User = Depends(require_permission("evidence:read")),
):
    """Parse Windows, Linux, JSON, CSV, browser, or raw logs and extract IOCs."""
    try:
        return parse_forensic_text(payload.raw_text, parser_hint=payload.parser_hint)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/inspect/{identifier}")
def inspect_artifact_endpoint(
    identifier: str,
    current_user: User = Depends(require_permission("evidence:read")),
    db: Session = Depends(get_db),
):
    """Run safe Scapy PCAP / YARA / log inspection on a stored evidence artifact."""
    evd = resolve_evidence(db, identifier)
    if evd is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found.")
    assert_same_org(
        current_user, evd.org_id, db=db, resource_type="evidence", resource_id=evd.evidence_code or str(evd.id)
    )
    return inspect_evidence_artifact(db, evidence=evd, actor=current_user)


@router.get("/timeline/{incident_identifier}")
def get_incident_timeline(
    incident_identifier: str,
    current_user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    """Return merged chronological forensic & response timeline for an incident."""
    inc = resolve_incident(db, incident_identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )
    return {
        "incident_id": inc.incident_id,
        "timeline": build_incident_timeline(db, inc),
    }
