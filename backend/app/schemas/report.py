"""Pydantic schemas for Forensics Parsing, Investigation Orchestration, and Risk Math."""

from typing import Any

from pydantic import BaseModel, Field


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
