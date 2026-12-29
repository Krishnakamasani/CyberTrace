"""Pydantic schemas for Forensics Parsing, Investigation Orchestration, and Risk Math."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ReportRecordOut(BaseModel):
    """Persisted PDF report metadata DTO (GAP-007)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    report_code: str
    report_type: str
    title: str
    subject_id: str
    incident_uuid: uuid.UUID
    org_id: str
    created_by: uuid.UUID | None = None
    filename: str
    size_bytes: int
    sha256: str
    is_synthetic: bool
    created_at: datetime


class UserSettingsIn(BaseModel):
    """User preferences payload (GAP-009)."""

    theme: str = Field(default="dark", pattern=r"^(dark|dim|system)$")
    utc_timestamps: bool = False
    notifications: dict[str, Any] = Field(default_factory=dict)


class OrgSettingsIn(BaseModel):
    """Admin-only organization settings payload (GAP-009)."""

    api_timeout_ms: int = Field(default=15000, ge=1000, le=120000)
    min_alert_severity: str = Field(default="HIGH", pattern=r"^(LOW|MEDIUM|HIGH|CRITICAL)$")
    require_reauth_destructive: bool = True


class SettingsUpdateRequest(BaseModel):
    """Combined settings update payload (GAP-009)."""

    user_settings: UserSettingsIn | None = None
    org_settings: OrgSettingsIn | None = None


class ApiKeyRotateRequest(BaseModel):
    """API key rotation request (GAP-009)."""

    name: str = Field(default="primary", min_length=1, max_length=64)


class ApiKeyOut(BaseModel):
    """Masked API key DTO (never exposes raw secret or hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    org_id: str
    name: str
    key_prefix: str
    last4: str
    is_revoked: bool
    created_at: datetime
    revoked_at: datetime | None = None


class ForensicParseRequest(BaseModel):
    """Log/artifact text parsing request."""

    raw_text: str = Field(..., min_length=1, max_length=200_000)
    parser_hint: str = Field(default="auto", max_length=32)


class InvestigationOrchestrateRequest(BaseModel):
    """Multi-agent AI investigation orchestration request."""

    narrative_input: str = Field(default="", max_length=100_000)


class RiskEvaluateRequest(BaseModel):
    """Live 6-contributor IOC risk evaluation payload."""

    ioc_type: str = "ipv4"
    confidence: float = 0.8
    delta_days: float = 0.0
    delta_hours: float = 1.0
    feed_records: list[dict[str, Any]] = Field(default_factory=list)
    asset_criticalities: list[float] = Field(default_factory=list)
    affected_hosts: int = 0
    ewma_series: list[float] = Field(default_factory=list)
    current_event_count: float = 0.0
    prior_mean: float = 1.0
    prior_var: float = 1.0
    total_hosts: int = 15
    hosts_with_entity: int = 1
    distinct_targets: int = 0
    has_yara_match: bool = False
    has_malware_family: bool = False
    has_active_campaign: bool = False
    has_suspicious_tag: bool = False
    mitre_confidences: list[float] = Field(default_factory=list)
    asset_names: list[str] = Field(default_factory=list)
