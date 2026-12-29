"""Digital Evidence Acquisition & SHA-256 Chain of Custody API routes."""

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database.connection import get_db
from app.models.evidence import Evidence
from app.models.user import User
from app.schemas.evidence import EvidenceOut, EvidenceVerifyRequest
from app.security.authorization import assert_same_org, require_permission
from app.security.rate_limit import client_ip_from_request, rate_limiter
from app.services.evidence_engine import (
    MAX_UPLOAD_BYTES,
    resolve_evidence,
    store_evidence_artifact,
    verify_evidence_integrity,
)
from app.services.incident_engine import resolve_incident
from app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api/evidence", tags=["Evidence & Chain of Custody"])


@router.get("")
def list_evidence(
    current_user: User = Depends(require_permission("evidence:read")),
    db: Session = Depends(get_db),
):
    """List digital evidence artifacts and custody chains scoped by organization."""
    org_id = getattr(current_user, "org_id", "default-org") or "default-org"
    rows = db.scalars(
        select(Evidence).where(Evidence.org_id == org_id).order_by(Evidence.collected_at.desc())
    ).all()
    return {"total": len(rows), "rows": [EvidenceOut.model_validate(r) for r in rows]}


@router.get("/{identifier}", response_model=EvidenceOut)
def get_evidence(
    identifier: str,
    current_user: User = Depends(require_permission("evidence:read")),
    db: Session = Depends(get_db),
):
    """Get a single evidence artifact by UUID or evidence_code."""
    evd = resolve_evidence(db, identifier)
    if evd is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found.")
    assert_same_org(
        current_user, evd.org_id, db=db, resource_type="evidence", resource_id=evd.evidence_code or str(evd.id)
    )
    return EvidenceOut.model_validate(evd)


@router.post("/upload", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED)
async def upload_evidence(
    request: Request,
    incident_id: str = Form(...),
    evidence_type: str = Form("ARTIFACT"),
    source: str = Form("SOC Upload"),
    file: UploadFile = File(...),
    current_user: User = Depends(require_permission("evidence:write")),
    db: Session = Depends(get_db),
):
    """Safely store an uploaded forensic artifact and compute 64 KiB chunked SHA-256."""
    rate_limiter.check(
        f"upload:{current_user.id}:{client_ip_from_request(request)}",
        limit=settings.rate_limit_upload_per_min,
        window_seconds=60,
    )
    inc = resolve_incident(db, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )

    content = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Evidence file exceeds 20 MiB upload cap.",
        )

    try:
        evd = store_evidence_artifact(
            db,
            incident=inc,
            raw_filename=file.filename or "artifact.bin",
            content=content,
            evidence_type=evidence_type,
            source=source,
            actor=current_user,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return EvidenceOut.model_validate(evd)


@router.post("/{identifier}/verify", response_model=EvidenceOut)
def verify_evidence(
    identifier: str,
    payload: EvidenceVerifyRequest | None = None,
    current_user: User = Depends(require_permission("evidence:write")),
    db: Session = Depends(get_db),
):
    """Perform constant-time SHA-256 integrity verification and update custody chain."""
    evd = resolve_evidence(db, identifier)
    if evd is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found.")
    assert_same_org(
        current_user, evd.org_id, db=db, resource_type="evidence", resource_id=evd.evidence_code or str(evd.id)
    )

    updated = verify_evidence_integrity(
        db,
        evidence=evd,
        actor=current_user,
        candidate_sha256=payload.sha256 if payload else None,
    )
    ws_manager.emit_sync(
        event_type="evidence_verified",
        org_id=evd.org_id,
        payload={
            "evidence_code": updated.evidence_code,
            "filename": updated.filename,
            "integrity_status": updated.integrity_status,
        },
    )
    return EvidenceOut.model_validate(updated)
