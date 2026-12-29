"""Investigation Workspace & Multi-Agent AI Orchestration API routes."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.asset import Asset
from app.models.evidence import Evidence
from app.models.ioc import IOC
from app.models.user import User
from app.schemas.report import InvestigationOrchestrateRequest
from app.security.authorization import assert_same_org, require_permission
from app.services.ai_orchestrator import orchestrate_investigation
from app.services.correlation_engine import compute_noisy_or
from app.services.forensic_engine import build_incident_timeline
from app.services.incident_engine import resolve_incident

router = APIRouter(prefix="/api/investigation", tags=["Investigation & Multi-Agent AI"])


@router.get("/{identifier}")
def get_investigation_context(
    identifier: str,
    current_user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    """Aggregate IOCs, Assets, Evidence, Noisy-OR, and Timeline for an incident."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )

    meta = inc.extra_metadata or {}
    ioc_ids = set(meta.get("ioc_ids") or [])
    asset_ids = set(meta.get("asset_ids") or [])

    iocs = [
        {"id": str(i.id), "normalized_value": i.normalized_value, "type": i.type, "risk_score": i.risk_score, "risk_level": i.risk_level}
        for i in db.scalars(select(IOC)).all()
        if str(i.id) in ioc_ids
    ]
    assets = [
        {"id": str(a.id), "hostname": a.hostname, "criticality": a.criticality, "ip_address": a.ip_address}
        for a in db.scalars(select(Asset)).all()
        if str(a.id) in asset_ids
    ]
    evidence = [
        {"id": str(e.id), "evidence_code": e.evidence_code, "filename": e.filename, "integrity_status": e.integrity_status}
        for e in db.scalars(select(Evidence).where(Evidence.incident_id == inc.id)).all()
    ]
    signals = meta.get("signals") or [{"plane": "ThreatIntel", "prob": min(0.85, inc.risk_score / 110.0)}]

    return {
        "incident_id": inc.incident_id,
        "title": inc.title,
        "status": inc.status,
        "severity": inc.severity,
        "risk_score": inc.risk_score,
        "iocs": iocs,
        "assets": assets,
        "evidence": evidence,
        "noisy_or": compute_noisy_or(signals),
        "timeline": build_incident_timeline(db, inc),
    }


@router.post("/{identifier}/orchestrate")
async def orchestrate_investigation_endpoint(
    identifier: str,
    payload: InvestigationOrchestrateRequest | None = None,
    current_user: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
):
    """Run partitioned AI workers (ReportReader, MITREMapper, IncidentTriage, ForensicNarrative)."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )

    meta = inc.extra_metadata or {}
    asset_ids = set(meta.get("asset_ids") or [])
    assets = [a for a in db.scalars(select(Asset)).all() if str(a.id) in asset_ids]
    max_crit = max((a.criticality for a in assets), default=1.0)
    evidence_names = [
        e.filename for e in db.scalars(select(Evidence).where(Evidence.incident_id == inc.id)).all()
    ]
    ioc_ids = set(meta.get("ioc_ids") or [])
    ioc_vals = [
        i.normalized_value for i in db.scalars(select(IOC)).all() if str(i.id) in ioc_ids
    ]

    narrative_text = (payload.narrative_input if payload else "") or (
        f"{inc.description or ''} Indicators: {', '.join(ioc_vals)}. "
        f"Techniques: {', '.join(meta.get('technique_ids') or [])}."
    )
    signals = meta.get("signals") or [{"plane": "ThreatIntel", "prob": min(0.85, inc.risk_score / 110.0)}]

    return await orchestrate_investigation(
        incident_id=inc.incident_id,
        title=inc.title,
        narrative_input=narrative_text,
        signals=signals,
        ioc_risk_score=inc.risk_score,
        max_asset_criticality=max_crit,
        assets=[a.hostname for a in assets],
        evidence=evidence_names,
    )
