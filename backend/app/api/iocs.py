"""IOC detection, normalization, lookup, and atomic upsert API routes."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.ioc import IOC
from app.models.user import User
from app.schemas.ioc import (
    IOCCreateRequest,
    IOCDetectTextRequest,
    IOCNormalizeRequest,
    IOCOut,
    IOCUpsertResponse,
)
from app.security.authorization import require_permission
from app.services.ioc_engine import (
    detect_iocs_in_text,
    normalize_and_validate_ioc,
    upsert_ioc,
)

router = APIRouter(prefix="/api/iocs", tags=["IOC Engine"])


@router.get("")
def list_iocs(
    q: str = Query(default="", max_length=255),
    ioc_type: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    _user: User = Depends(require_permission("iocs:read")),
    db: Session = Depends(get_db),
):
    """List and search normalized IOCs with pagination."""
    stmt = select(IOC)
    count_stmt = select(func.count(IOC.id))

    search = q.strip().lower()
    if search:
        like_pat = f"%{search}%"
        filter_expr = or_(
            func.lower(IOC.normalized_value).like(like_pat),
            func.lower(IOC.value).like(like_pat),
            func.lower(func.coalesce(IOC.threat_category, "")).like(like_pat),
        )
        stmt = stmt.where(filter_expr)
        count_stmt = count_stmt.where(filter_expr)

    if ioc_type:
        stmt = stmt.where(IOC.type == ioc_type.strip().lower())
        count_stmt = count_stmt.where(IOC.type == ioc_type.strip().lower())

    if risk_level:
        stmt = stmt.where(IOC.risk_level == risk_level.strip().upper())
        count_stmt = count_stmt.where(IOC.risk_level == risk_level.strip().upper())

    total = db.scalar(count_stmt) or 0
    offset = (page - 1) * page_size
    rows = db.scalars(
        stmt.order_by(IOC.risk_score.desc(), IOC.last_seen.desc())
        .offset(offset)
        .limit(page_size)
    ).all()

    return {
        "rows": [IOCOut.model_validate(r) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/{ioc_id}", response_model=IOCOut)
def get_ioc(
    ioc_id: uuid.UUID,
    _user: User = Depends(require_permission("iocs:read")),
    db: Session = Depends(get_db),
):
    """Fetch a single IOC by UUID."""
    ioc = db.get(IOC, ioc_id)
    if ioc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IOC not found.")
    return IOCOut.model_validate(ioc)


@router.post("/normalize")
def normalize_ioc_endpoint(
    payload: IOCNormalizeRequest,
    _user: User = Depends(require_permission("iocs:read")),
):
    """Detect, refang, normalize, and validate a single IOC without persisting."""
    return normalize_and_validate_ioc(
        payload.value, expected_type=payload.type
    ).to_dict()


@router.post("/detect")
def detect_iocs_endpoint(
    payload: IOCDetectTextRequest,
    _user: User = Depends(require_permission("iocs:read")),
):
    """Extract, normalize, and deduplicate IOCs from unstructured text or logs."""
    detected = detect_iocs_in_text(payload.text)
    return {
        "count": len(detected),
        "iocs": [item.to_dict() for item in detected],
    }


@router.post("", response_model=IOCUpsertResponse, status_code=status.HTTP_201_CREATED)
def create_or_upsert_ioc(
    payload: IOCCreateRequest,
    current_user: User = Depends(require_permission("iocs:write")),
    db: Session = Depends(get_db),
):
    """Normalize and atomically upsert an IOC (ON CONFLICT DO UPDATE) + child IOCs."""
    try:
        ioc_row, norm, created = upsert_ioc(
            db,
            raw_value=payload.value,
            expected_type=payload.type,
            confidence=payload.confidence,
            risk_score=payload.risk_score,
            threat_category=payload.threat_category,
            tags=payload.tags,
            metadata=payload.metadata,
            actor=current_user,
            commit=False,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    # Persist extracted child IOCs (domain/IP from URL or domain from email)
    for child in norm.child_iocs:
        try:
            upsert_ioc(
                db,
                raw_value=child["value"],
                expected_type=child["type"],
                confidence=max(0.5, payload.confidence - 0.1),
                risk_score=max(25, payload.risk_score - 10),
                threat_category=payload.threat_category or "Extracted Child IOC",
                tags=sorted(set(payload.tags + ["extracted-child"])),
                metadata={"parent_ioc_normalized": ioc_row.normalized_value},
                actor=current_user,
                source_action="IOC_CHILD_EXTRACTED",
                commit=False,
            )
        except ValueError:
            pass

    db.commit()
    db.refresh(ioc_row)
    return IOCUpsertResponse(
        ioc=IOCOut.model_validate(ioc_row),
        created=created,
        normalization=norm.to_dict(),
    )
