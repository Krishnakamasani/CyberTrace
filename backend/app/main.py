"""FastAPI application entrypoint for ThreatNexus Backend."""

import logging
import sys
from pathlib import Path

# Ensure repository root (containing detection/, forensics/, etc.) is importable
# regardless of whether uvicorn is launched from repo root or backend/.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from fastapi import FastAPI, Request, Response  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.api import (  # noqa: E402
    analytics_router,
    auth_router,
    evidence_router,
    forensics_router,
    graph_router,
    incidents_router,
    intelligence_router,
    investigation_router,
    iocs_router,
    mitre_router,
    reports_router,
    settings_router,
    ws_router,
)
from app.config import settings  # noqa: E402
from app.database.connection import engine  # noqa: E402

_IS_PROD = settings.environment.strip().lower() == "production"
_DOCS_ENABLED = settings.expose_docs and not _IS_PROD

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    docs_url="/api/docs" if _DOCS_ENABLED else None,
    redoc_url="/api/redoc" if _DOCS_ENABLED else None,
    openapi_url="/api/openapi.json" if _DOCS_ENABLED else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:
    """Attach baseline HTTP security headers and suppress server version leaks."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.url.path.startswith("/api/auth"):
        response.headers.setdefault("Cache-Control", "no-store")
    if "server" in response.headers:
        del response.headers["server"]
    return response


for router in (
    auth_router,
    iocs_router,
    graph_router,
    intelligence_router,
    incidents_router,
    evidence_router,
    forensics_router,
    investigation_router,
    mitre_router,
    reports_router,
    analytics_router,
    settings_router,
    ws_router,
):
    app.include_router(router)


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    """Return clean JSON on unexpected 500 errors without exposing stack traces."""
    logging.getLogger("threatnexus.api").exception("Unhandled API exception: %s", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})


@app.get("/api/health", tags=["Health"])
def health_check():
    """Verify API and database liveness along with build revision metadata."""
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
        "commit": settings.app_commit_sha,
    }
