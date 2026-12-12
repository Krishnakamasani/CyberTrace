"""MITRE ATT&CK Enterprise Matrix & Text-to-Technique Mapping routes."""

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.models.user import User
from app.security.authorization import require_permission
from app.services.mitre_engine import (
    CANONICAL_TECHNIQUES,
    MITRE_TACTICS,
    map_text_to_techniques,
)

router = APIRouter(prefix="/api/mitre", tags=["MITRE ATT&CK"])


class MitreMapRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50_000)


@router.get("/matrix")
def get_mitre_matrix(
    _user: User = Depends(require_permission("iocs:read")),
):
    """Return ordered MITRE ATT&CK tactics (1..14) and canonical techniques."""
    return {
        "tactics": MITRE_TACTICS,
        "techniques": CANONICAL_TECHNIQUES,
    }


@router.post("/map")
def map_mitre_endpoint(
    payload: MitreMapRequest,
    _user: User = Depends(require_permission("iocs:read")),
):
    """Map telemetry/advisory text to kill-chain-ordered MITRE techniques."""
    matches = map_text_to_techniques(payload.text)
    return {"count": len(matches), "techniques": matches}
