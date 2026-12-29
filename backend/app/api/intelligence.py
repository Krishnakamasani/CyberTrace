"""Threat Intelligence feed collection, connectivity checks, and catalog endpoints (GAP-008)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database.connection import get_db
from app.models.threat_intel import ThreatIntelligence
from app.models.user import User
from app.schemas.ioc import FeedSyncRequest, ThreatIntelOut
from app.security.authorization import require_permission
from app.security.ssrf import validate_safe_external_url
from app.services.enrichment import sync_threat_intelligence

router = APIRouter(prefix="/api/intelligence", tags=["Threat Intelligence"])


async def _probe_feed_url(url: str, *, verify_ssl: bool = True) -> tuple[str, str]:
    """Perform SSRF-validated, timeout-bounded connectivity probe."""
    if not url.strip():
        return "NOT_CONFIGURED", "Feed URL not configured; using synthetic fallback."
    try:
        safe_url = validate_safe_external_url(url)
    except ValueError as exc:
        return "BLOCKED_SSRF", str(exc)

    timeout = min(3.0, max(1.0, float(settings.collector_timeout_seconds)))
    try:
        async with httpx.AsyncClient(
            timeout=timeout, verify=verify_ssl, follow_redirects=False
        ) as client:
            resp = await client.head(safe_url)
            if resp.status_code < 500:
                return "REACHABLE", f"HTTP {resp.status_code}"
            return "UNREACHABLE", f"HTTP {resp.status_code}"
    except httpx.HTTPError as exc:
        return "UNREACHABLE", type(exc).__name__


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


@router.get("/feeds")
async def get_feed_connectors_status(
    check_live: bool = Query(default=False),
    _user: User = Depends(require_permission("intel:read")),
    db: Session = Depends(get_db),
):
    """Return Threat Intel feed status from actual DB sync records and optional live probe (GAP-008)."""
    rows = db.scalars(select(ThreatIntelligence)).all()
    by_provider: dict[str, list[ThreatIntelligence]] = defaultdict(list)
    for row in rows:
        by_provider[row.provider].append(row)

    connectors: list[dict[str, Any]] = []
    configs = [
        ("MISP", settings.misp_url, settings.misp_verify_ssl),
        ("STIX/TAXII", settings.taxii_url, True),
    ]
    for feed_url in settings.feed_url_list:
        configs.append(("HTTP_FEED", feed_url, True))

    for kind, url, verify_ssl in configs:
        if not url.strip():
            health = "NOT_CONFIGURED"
            detail = "No external endpoint configured; synthetic fallback available."
        elif check_live:
            health, detail = await _probe_feed_url(url, verify_ssl=verify_ssl)
        else:
            health = "UNVERIFIED"
            detail = "Configured; pass check_live=true to run connectivity probe."
        matching = [
            r for prov, items in by_provider.items() if kind.lower() in prov.lower() for r in items
        ]
        latest_dt = max((r.collected_at for r in matching), default=None)
        last_sync = latest_dt.isoformat() if latest_dt is not None else None
        connectors.append(
            {
                "id": f"CONN-{kind}",
                "name": f"{kind} Connector",
                "type": kind,
                "configured": bool(url.strip()),
                "health": health,
                "detail": detail,
                "record_count": len(matching),
                "last_sync": last_sync,
                "is_synthetic": any(r.is_synthetic for r in matching) or not bool(url.strip()),
            }
        )

    synthetic_rows = [r for r in rows if r.is_synthetic]
    synth_latest = max((r.collected_at for r in synthetic_rows), default=None)
    connectors.append(
        {
            "id": "CONN-SYNTHETIC",
            "name": "DEMO / SYNTHETIC INTELLIGENCE Fallback",
            "type": "SYNTHETIC",
            "configured": True,
            "health": "SYNTHETIC_FALLBACK",
            "detail": "Offline demonstration intelligence dataset",
            "record_count": len(synthetic_rows),
            "last_sync": synth_latest.isoformat() if synth_latest is not None else None,
            "is_synthetic": True,
        }
    )
    return {"total": len(connectors), "rows": connectors}


def _aggregate_catalog(
    db: Session,
    *,
    field_name: str,
    q: str,
    page: int,
    page_size: int,
) -> dict[str, Any]:
    rows = db.scalars(select(ThreatIntelligence)).all()
    grouped: dict[str, dict[str, Any]] = {}
    for r in rows:
        key = getattr(r, field_name, None)
        if not key or not str(key).strip():
            continue
        name = str(key).strip()
        if name not in grouped:
            grouped[name] = {
                "name": name,
                "record_count": 0,
                "ioc_ids": set(),
                "providers": set(),
                "max_confidence": 0.0,
                "is_synthetic": False,
                "latest_seen": r.collected_at,
            }
        entry = grouped[name]
        entry["record_count"] += 1
        entry["ioc_ids"].add(str(r.ioc_id))
        entry["providers"].add(r.provider)
        entry["max_confidence"] = max(entry["max_confidence"], float(r.confidence))
        entry["is_synthetic"] = entry["is_synthetic"] or bool(r.is_synthetic)
        if r.collected_at > entry["latest_seen"]:
            entry["latest_seen"] = r.collected_at

    search = q.strip().lower()
    items = [
        {
            "name": v["name"],
            "record_count": v["record_count"],
            "ioc_count": len(v["ioc_ids"]),
            "providers": sorted(v["providers"]),
            "confidence": round(v["max_confidence"], 2),
            "is_synthetic": v["is_synthetic"],
            "latest_seen": v["latest_seen"].isoformat(),
        }
        for v in grouped.values()
        if not search or search in v["name"].lower()
    ]
    items.sort(key=lambda x: (-x["ioc_count"], x["name"]))
    total = len(items)
    start = (page - 1) * page_size
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "rows": items[start : start + page_size],
    }


@router.get("/actors")
def list_threat_actors(
    q: str = Query(default="", max_length=128),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    _user: User = Depends(require_permission("intel:read")),
    db: Session = Depends(get_db),
):
    """List threat actors aggregated from stored ThreatIntelligence rows (GAP-008)."""
    return _aggregate_catalog(db, field_name="threat_actor", q=q, page=page, page_size=page_size)


@router.get("/malware")
def list_malware_families(
    q: str = Query(default="", max_length=128),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    _user: User = Depends(require_permission("intel:read")),
    db: Session = Depends(get_db),
):
    """List malware families aggregated from stored ThreatIntelligence rows (GAP-008)."""
    return _aggregate_catalog(db, field_name="malware_family", q=q, page=page, page_size=page_size)


@router.get("/campaigns")
def list_campaigns(
    q: str = Query(default="", max_length=128),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    _user: User = Depends(require_permission("intel:read")),
    db: Session = Depends(get_db),
):
    """List campaigns aggregated from stored ThreatIntelligence rows (GAP-008)."""
    return _aggregate_catalog(db, field_name="campaign", q=q, page=page, page_size=page_size)
