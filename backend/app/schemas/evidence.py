"""Pydantic schemas for Digital Forensics Evidence & Integrity Verification."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EvidenceVerifyRequest(BaseModel):
    """Constant-time SHA-256 verification payload."""

    sha256: str | None = Field(default=None, min_length=64, max_length=64)


class EvidenceOut(BaseModel):
    """Evidence DTO with SHA-256 and JSONB custody chain."""

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: uuid.UUID
    evidence_code: str | None = None
    incident_id: uuid.UUID
    filename: str
    evidence_type: str | None = None
    source: str | None = None
    sha256: str
    size_bytes: int
    integrity_status: str
    collected_by: uuid.UUID | None = None
    custody_chain: list[dict[str, Any]] = Field(default_factory=list)
    collected_at: datetime
