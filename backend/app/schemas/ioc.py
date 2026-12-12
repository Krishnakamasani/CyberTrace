"""Pydantic schemas for IOC detection, normalization, upsert, and ThreatIntel feeds."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class IOCNormalizeRequest(BaseModel):
    """Single IOC detection & normalization payload."""

    value: str = Field(..., min_length=1, max_length=2048)
    type: str | None = None


class IOCDetectTextRequest(BaseModel):
    """Unstructured text / log IOC extraction payload."""

    text: str = Field(..., min_length=1, max_length=100_000)


class IOCCreateRequest(BaseModel):
    """Create or atomically upsert an IOC."""

    value: str = Field(..., min_length=1, max_length=2048)
    type: str | None = None
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    risk_score: int = Field(default=50, ge=0, le=100)
    threat_category: str | None = Field(default=None, max_length=128)
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class IOCOut(BaseModel):
    """Canonical IOC DTO."""

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: uuid.UUID
    ioc_code: str | None = None
    value: str
    normalized_value: str
    type: str
    confidence: float
    risk_score: int
    risk_level: str
    sighting_count: int
    first_seen: datetime
    last_seen: datetime
    threat_category: str | None = None
    tags: list[str] = Field(default_factory=list)
    is_private: bool
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="extra_metadata")


class IOCUpsertResponse(BaseModel):
    """Response returned when creating or upserting an IOC."""

    ioc: IOCOut
    created: bool
    normalization: dict[str, Any]


class FeedSyncRequest(BaseModel):
    """Selective threat feed collection trigger."""

    sources: list[str] = Field(default_factory=lambda: ["misp", "stix_taxii", "feed"])


class ThreatIntelOut(BaseModel):
    """ThreatIntelligence record DTO."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    intel_code: str | None = None
    ioc_id: uuid.UUID
    provider: str
    threat_type: str | None = None
    malware_family: str | None = None
    threat_actor: str | None = None
    campaign: str | None = None
    confidence: float
    reputation_score: int | None = None
    tlp: str
    is_synthetic: bool
    raw_data: dict[str, Any] = Field(default_factory=dict)
    collected_at: datetime
