"""FastAPI application entrypoint for ThreatNexus Backend."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.api import (
    analytics_router,
    auth_router,
    evidence_router,
    forensics_router,
    incidents_router,
    intelligence_router,
    investigation_router,
    iocs_router,
    mitre_router,
    reports_router,
)
from app.config import settings
from app.database.connection import engine

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

for router in (
    auth_router,
    iocs_router,
    intelligence_router,
    incidents_router,
    evidence_router,
    forensics_router,
    investigation_router,
    mitre_router,
    reports_router,
    analytics_router,
):
    app.include_router(router)


@app.get("/api/health", tags=["Health"])
def health_check():
    """Verify API and database liveness."""
    db_status = "ok"
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        db_status = "unreachable"
    return {
        "status": "ok",
        "database": db_status,
        "version": settings.app_version,
    }
