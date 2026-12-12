"""Threat Intelligence feed collection & enrichment endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.threat_intel import ThreatIntelligence
from app.models.user import User
from app.schemas.ioc import FeedSyncRequest, ThreatIntelOut
from app.security.authorization import require_permission
from app.services.enrichment import sync_threat_intelligence

router = APIRouter(prefix="/api/intelligence", tags=["Threat Intelligence"])


@router.get("", response_model=list[ThreatIntelOut])
def list_threat_intelligence(
    limit: int = Query(default=100, ge=1, le=500),
    _user: User = Depends(require_permission("intel:read")),
    db: Session = Depends(get_db),
):
    """List collected ThreatIntelligence records."""
    rows = db.scalars(
        select(ThreatIntelligence)
        .order_by(ThreatIntelligence.collected_at.desc())
        .limit(limit)
    ).all()
    return [ThreatIntelOut.model_validate(r) for r in rows]


@router.post("/sync")
async def trigger_feed_sync(
    payload: FeedSyncRequest | None = None,
    current_user: User = Depends(require_permission("intel:sync")),
    db: Session = Depends(get_db),
):
    """Trigger MISP, STIX/TAXII, and feed collectors (with synthetic fallback)."""
    sources = payload.sources if payload is not None else ["misp", "stix_taxii", "feed"]
    return await sync_threat_intelligence(db, sources=sources, actor=current_user)
