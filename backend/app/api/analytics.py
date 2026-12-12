"""SOC Analytics & Explainable Risk Math Evaluation API routes."""

from collections import Counter

from fastapi import APIRouter, Depends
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


@router.get("/overview")
def get_analytics_overview(
    _user: User = Depends(require_permission("iocs:read")),
    db: Session = Depends(get_db),
):
    """Aggregate IOC, Incident, Event, Evidence, and ThreatIntel metrics."""
    iocs = db.scalars(select(IOC)).all()
    incidents = db.scalars(select(Incident)).all()
    events = db.scalars(select(Event)).all()
    evidence = db.scalars(select(Evidence)).all()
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


@router.post("/risk-evaluate")
def evaluate_risk_endpoint(
    payload: RiskEvaluateRequest,
    _user: User = Depends(require_permission("iocs:read")),
):
    """Evaluate the 6-contributor explainable IOC risk engine on demand."""
    return evaluate_ioc_risk(payload.model_dump())
