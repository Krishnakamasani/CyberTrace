"""API router exports for ThreatNexus Backend."""

from app.api.analytics import router as analytics_router
from app.api.auth import router as auth_router
from app.api.evidence import router as evidence_router
from app.api.forensics import router as forensics_router
from app.api.incidents import router as incidents_router
from app.api.intelligence import router as intelligence_router
from app.api.investigation import router as investigation_router
from app.api.iocs import graph_router
from app.api.iocs import router as iocs_router
from app.api.mitre import router as mitre_router
from app.api.reports import router as reports_router
from app.api.settings import router as settings_router
from app.api.ws import router as ws_router

__all__ = [
    "analytics_router",
    "auth_router",
    "evidence_router",
    "forensics_router",
    "graph_router",
    "incidents_router",
    "intelligence_router",
    "investigation_router",
    "iocs_router",
    "mitre_router",
    "reports_router",
    "settings_router",
    "ws_router",
]
