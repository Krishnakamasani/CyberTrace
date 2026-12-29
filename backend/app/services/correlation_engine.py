"""Plane-Grouped Max-Capped Noisy-OR Correlation Engine & Incident Escalation."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.event import Event
from app.models.incident import Incident, ResponseAction
from app.models.ioc import IOC
from app.models.user import User
from app.services.audit_service import record_audit_log
from app.services.risk_engine import get_severity_level
from app.services.ws_manager import ws_manager

ORTHOGONAL_PLANES = (
    "ThreatIntel",
    "EndpointProcess",
    "NetworkFlow",
    "MITRE Chain",
    "AIVerdict",
)
PLANE_CAP = 0.85
LOG_BOOST = 0.05
INCIDENT_AUTO_THRESHOLD = 75.0


def _canonical_plane(plane: str | None) -> str:
    if not plane:
        return "NetworkFlow"
    normalized = plane.strip()
    if normalized == "MITREChain":
        return "MITRE Chain"
    if normalized in ORTHOGONAL_PLANES:
        return normalized
    return "NetworkFlow"


def compute_noisy_or(signals: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Aggregate multi-plane evidence via bounded plane-grouped Noisy-OR.

    Prevents single-plane alert floods (e.g. 500 firewall pings) from crossing
    the incident threshold, while cross-plane corroboration reliably crosses 75+.
    """
    grouped: dict[str, list[float]] = defaultdict(list)
    for sig in signals or []:
        if not isinstance(sig, dict):
            continue
        plane = _canonical_plane(sig.get("plane"))
        prob = max(0.0, min(1.0, float(sig.get("prob", 0.0) or 0.0)))
        grouped[plane].append(prob)

    survival_prob = 1.0
    plane_breakdown: list[dict[str, Any]] = []

    for plane, probs in grouped.items():
        max_p = max(probs)
        boosted = max_p + LOG_BOOST * math.log(1.0 + max(0, len(probs) - 1))
        effective_prob = min(PLANE_CAP, boosted)
        survival_prob *= 1.0 - effective_prob
        plane_breakdown.append(
            {
                "plane": plane,
                "count": len(probs),
                "effective_prob": round(effective_prob, 4),
            }
        )

    probability = 0.0 if not grouped else (1.0 - survival_prob)
    score = round(probability * 100.0, 2)
    return {
        "probability": round(probability, 6),
        "score": score,
        "meets_incident_threshold": score >= INCIDENT_AUTO_THRESHOLD,
        "plane_breakdown": plane_breakdown,
    }


def correlate_ioc_events(
    db: Session,
    *,
    ioc: IOC,
    actor: User | None = None,
    auto_create_incident: bool = True,
) -> dict[str, Any]:
    """Correlate events & intel for an IOC across planes; auto-escalate if I_score >= 75."""
    events = db.scalars(
        select(Event).where(Event.ioc_id == ioc.id).order_by(Event.timestamp.asc())
    ).all()

    signals: list[dict[str, Any]] = []
    if ioc.risk_score > 0:
        signals.append(
            {"plane": "ThreatIntel", "prob": min(0.85, ioc.risk_score / 110.0)}
        )

    asset_ids: list[str] = []
    user_ids: list[str] = []
    event_ids: list[str] = []
    for ev in events:
        event_ids.append(str(ev.id))
        if ev.asset_id and str(ev.asset_id) not in asset_ids:
            asset_ids.append(str(ev.asset_id))
        if ev.user_id and str(ev.user_id) not in user_ids:
            user_ids.append(str(ev.user_id))
        signals.append(
            {
                "plane": ev.plane or "NetworkFlow",
                "prob": ev.signal_prob if ev.signal_prob is not None else 0.45,
            }
        )

    noisy_or = compute_noisy_or(signals)
    created_incident: Incident | None = None

    if auto_create_incident and noisy_or["meets_incident_threshold"]:
        existing = db.scalars(select(Incident)).all()
        matched = next(
            (
                inc
                for inc in existing
                if str(ioc.id) in (inc.extra_metadata.get("ioc_ids") or [])
                or (ioc.ioc_code and ioc.ioc_code in (inc.extra_metadata.get("ioc_codes") or []))
            ),
            None,
        )
        if matched is None:
            seq = len(existing) + 1
            inc_code = f"INC-2026-{seq:04d}"
            score_int = int(round(noisy_or["score"]))
            created_incident = Incident(
                incident_id=inc_code,
                title=f"Correlated Multi-Plane Threat: {ioc.normalized_value}",
                description=(
                    f"Auto-correlated across {len(noisy_or['plane_breakdown'])} evidence plane(s) "
                    f"with Noisy-OR score {noisy_or['score']}."
                ),
                severity=get_severity_level(max(ioc.risk_score, score_int)),
                status="TRIAGED",
                priority=1 if score_int >= 75 else 2,
                risk_score=max(ioc.risk_score, score_int),
                org_id=(getattr(actor, "org_id", None) or "default-org") if actor else "default-org",
                extra_metadata={
                    "ioc_ids": [str(ioc.id)],
                    "asset_ids": asset_ids,
                    "user_ids": user_ids,
                    "event_ids": event_ids,
                    "signals": signals,
                    "noisy_or": noisy_or,
                    "timeline": [],
                    "notes": [],
                },
            )
            db.add(created_incident)
            db.flush()
            db.add(
                ResponseAction(
                    incident_id=created_incident.id,
                    action_type="IOC_EGRESS_BLOCK",
                    status="RECOMMENDED",
                    description=f"Simulate containment block for {ioc.normalized_value} ({ioc.type})",
                )
            )
            record_audit_log(
                db,
                action="INCIDENT_AUTO_CORRELATED",
                resource_type="incident",
                resource_id=created_incident.incident_id,
                actor=actor,
                detail=f"Auto-escalated {inc_code} from {ioc.normalized_value} (Noisy-OR={noisy_or['score']})",
                commit=False,
            )
            db.commit()
            db.refresh(created_incident)
            ws_manager.emit_sync(
                event_type="alert",
                org_id=created_incident.org_id,
                payload={
                    "incident_id": created_incident.incident_id,
                    "title": created_incident.title,
                    "severity": created_incident.severity,
                    "risk_score": created_incident.risk_score,
                },
            )

    return {
        "ioc_id": str(ioc.id),
        "normalized_value": ioc.normalized_value,
        "noisy_or": noisy_or,
        "event_count": len(events),
        "incident_id": created_incident.incident_id if created_incident else None,
    }
