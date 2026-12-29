"""SOC Analytics, Historical Trends (GAP-002), & Explainable Risk Math API routes."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.event import Event
from app.models.evidence import Evidence
from app.models.incident import Incident
from app.models.ioc import IOC
from app.models.threat_intel import ThreatIntelligence
from app.models.user import User
from app.schemas.report import RiskEvaluateRequest
from app.security.authorization import require_permission
from app.services.risk_engine import evaluate_ioc_risk

router = APIRouter(prefix="/api/analytics", tags=["Analytics & Risk Math"])

_RANGE_DAYS = {"24h": 1, "7d": 7, "30d": 30, "90d": 90}


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _bucket_floor(dt: datetime, bucket: str) -> datetime:
    u = _to_utc(dt)
    if bucket == "hour":
        return u.replace(minute=0, second=0, microsecond=0)
    return u.replace(hour=0, minute=0, second=0, microsecond=0)


def _bucket_label(dt: datetime, bucket: str) -> str:
    if bucket == "hour":
        return dt.strftime("%Y-%m-%dT%H:00:00Z")
    return dt.strftime("%Y-%m-%d")


@router.get("/overview")
def get_analytics_overview(
    current_user: User = Depends(require_permission("iocs:read")),
    db: Session = Depends(get_db),
):
    """Aggregate IOC, Incident, Event, Evidence, and ThreatIntel metrics."""
    org_id = getattr(current_user, "org_id", "default-org") or "default-org"
    iocs = db.scalars(select(IOC)).all()
    incidents = db.scalars(select(Incident).where(Incident.org_id == org_id)).all()
    events = db.scalars(select(Event)).all()
    evidence = db.scalars(select(Evidence).where(Evidence.org_id == org_id)).all()
    intel = db.scalars(select(ThreatIntelligence)).all()

    ioc_by_type = dict(Counter(i.type for i in iocs))
    ioc_by_severity = dict(Counter(i.risk_level for i in iocs))
    incidents_by_status = dict(Counter(inc.status for inc in incidents))
    incidents_by_severity = dict(Counter(inc.severity for inc in incidents))

    avg_risk = round(sum(i.risk_score for i in iocs) / len(iocs), 2) if iocs else 0.0
    return {
        "counts": {
            "iocs": len(iocs),
            "incidents": len(incidents),
            "events": len(events),
            "evidence": len(evidence),
            "threat_intel": len(intel),
        },
        "avg_ioc_risk": avg_risk,
        "ioc_by_type": ioc_by_type,
        "ioc_by_severity": ioc_by_severity,
        "incidents_by_status": incidents_by_status,
        "incidents_by_severity": incidents_by_severity,
    }


@router.get("/trends")
def get_analytics_trends(
    from_dt: datetime | None = Query(default=None, alias="from"),
    to_dt: datetime | None = Query(default=None, alias="to"),
    bucket: str = Query(default="day"),
    range_preset: str = Query(default="30d", alias="range"),
    current_user: User = Depends(require_permission("iocs:read")),
    db: Session = Depends(get_db),
):
    """Compute UTC time-series trends from real DB records (GAP-002).

    Formulas:
    - MTTD (minutes): mean((incident.created_at - min(linked_event.timestamp)) / 60)
      for incidents opened in the bucket that link to >= 1 event.
    - MTTR (hours): mean((incident.updated_at - incident.created_at) / 3600)
      for incidents closed in the bucket.
    """
    bucket_norm = bucket.strip().lower()
    if bucket_norm not in {"hour", "day"}:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid bucket; allowed values are 'hour' or 'day'.",
        )

    now = datetime.now(timezone.utc)
    if to_dt is not None:
        end_utc = _to_utc(to_dt)
    else:
        end_utc = now

    if from_dt is not None:
        start_utc = _to_utc(from_dt)
    else:
        days = _RANGE_DAYS.get(range_preset.strip().lower())
        if days is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid range preset; allowed: 24h, 7d, 30d, 90d.",
            )
        start_utc = end_utc - timedelta(days=days)

    if start_utc > end_utc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="'from' timestamp must be <= 'to' timestamp.",
        )
    if (end_utc - start_utc).days > 366:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Time range cannot exceed 366 days.",
        )

    org_id = getattr(current_user, "org_id", "default-org") or "default-org"
    events = db.scalars(select(Event)).all()
    incidents = db.scalars(select(Incident).where(Incident.org_id == org_id)).all()
    iocs = db.scalars(select(IOC)).all()

    event_by_id = {str(e.id): e for e in events}
    step = timedelta(hours=1) if bucket_norm == "hour" else timedelta(days=1)
    cursor = _bucket_floor(start_utc, bucket_norm)
    end_floor = _bucket_floor(end_utc, bucket_norm)

    # Zero-fill every bucket in [start, end]
    buckets: dict[str, dict[str, Any]] = {}
    ordered_keys: list[str] = []
    while cursor <= end_floor and len(ordered_keys) < 1000:
        key = _bucket_label(cursor, bucket_norm)
        ordered_keys.append(key)
        buckets[key] = {
            "date": key,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total_events": 0,
            "incidents_opened": 0,
            "incidents_closed": 0,
            "avg_risk": 0.0,
            "mttd_minutes": 0.0,
            "mttr_hours": 0.0,
            "_risk_sum": 0.0,
            "_risk_n": 0,
            "_mttd_samples": [],
            "_mttr_samples": [],
        }
        cursor += step

    for ev in events:
        ts = _to_utc(ev.timestamp)
        if ts < start_utc or ts > end_utc:
            continue
        key = _bucket_label(_bucket_floor(ts, bucket_norm), bucket_norm)
        if key not in buckets:
            continue
        sev = (ev.severity or "LOW").strip().lower()
        if sev in {"critical", "high", "medium", "low"}:
            buckets[key][sev] += 1
        buckets[key]["total_events"] += 1

    for ioc in iocs:
        ts = _to_utc(ioc.last_seen)
        if ts < start_utc or ts > end_utc:
            continue
        key = _bucket_label(_bucket_floor(ts, bucket_norm), bucket_norm)
        if key in buckets:
            buckets[key]["_risk_sum"] += float(ioc.risk_score)
            buckets[key]["_risk_n"] += 1

    mttd_all: list[float] = []
    mttr_all: list[float] = []
    for inc in incidents:
        created = _to_utc(inc.created_at)
        if start_utc <= created <= end_utc:
            open_key = _bucket_label(_bucket_floor(created, bucket_norm), bucket_norm)
            if open_key in buckets:
                buckets[open_key]["incidents_opened"] += 1
                meta = inc.extra_metadata or {}
                ev_ids = [str(eid) for eid in (meta.get("event_ids") or [])]
                linked_times = [
                    _to_utc(event_by_id[eid].timestamp)
                    for eid in ev_ids
                    if eid in event_by_id
                ]
                if linked_times:
                    earliest = min(linked_times)
                    mttd = max(0.0, (created - earliest).total_seconds() / 60.0)
                    buckets[open_key]["_mttd_samples"].append(mttd)
                    mttd_all.append(mttd)

        if (inc.status or "").upper() == "CLOSED":
            closed_at = _to_utc(inc.updated_at)
            if start_utc <= closed_at <= end_utc:
                close_key = _bucket_label(_bucket_floor(closed_at, bucket_norm), bucket_norm)
                if close_key in buckets:
                    buckets[close_key]["incidents_closed"] += 1
                    mttr = max(0.0, (closed_at - created).total_seconds() / 3600.0)
                    buckets[close_key]["_mttr_samples"].append(mttr)
                    mttr_all.append(mttr)

    series: list[dict[str, Any]] = []
    for key in ordered_keys:
        b = buckets[key]
        risk_n = b.pop("_risk_n")
        risk_sum = b.pop("_risk_sum")
        mttd_samples = b.pop("_mttd_samples")
        mttr_samples = b.pop("_mttr_samples")
        b["avg_risk"] = round(risk_sum / risk_n, 2) if risk_n else 0.0
        b["mttd_minutes"] = (
            round(sum(mttd_samples) / len(mttd_samples), 2) if mttd_samples else 0.0
        )
        b["mttr_hours"] = (
            round(sum(mttr_samples) / len(mttr_samples), 2) if mttr_samples else 0.0
        )
        series.append(b)

    return {
        "bucket": bucket_norm,
        "from": start_utc.isoformat(),
        "to": end_utc.isoformat(),
        "totals": {
            "events": sum(s["total_events"] for s in series),
            "incidents_opened": sum(s["incidents_opened"] for s in series),
            "incidents_closed": sum(s["incidents_closed"] for s in series),
            "avg_mttd_minutes": round(sum(mttd_all) / len(mttd_all), 2) if mttd_all else 0.0,
            "avg_mttr_hours": round(sum(mttr_all) / len(mttr_all), 2) if mttr_all else 0.0,
        },
        "series": series,
    }


@router.post("/risk-evaluate")
def evaluate_risk_endpoint(
    payload: RiskEvaluateRequest,
    _user: User = Depends(require_permission("iocs:read")),
):
    """Evaluate the 6-contributor explainable IOC risk engine on demand."""
    return evaluate_ioc_risk(payload.model_dump())
