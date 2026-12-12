"""Pydantic schemas for Incidents, Transitions, Response Actions, and Notes."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class IncidentTransitionRequest(BaseModel):
    """7-stage lifecycle transition payload."""

    next_status: str = Field(..., min_length=2, max_length=32)
    comment: str = Field(default="", max_length=1000)
    reason: str = Field(default="", max_length=1000)


class IncidentNoteRequest(BaseModel):
    """Investigation note payload."""

    text: str = Field(..., min_length=1, max_length=5000)


class ResponseActionUpdateRequest(BaseModel):
    """Safe response action status update."""

    status: str = Field(default="SIMULATED")


class ResponseActionOut(BaseModel):
    """ResponseAction DTO."""

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: uuid.UUID
    action_code: str | None = None
    incident_id: uuid.UUID
    action_type: str
    status: str
    description: str
    created_at: datetime


class IncidentOut(BaseModel):
    """Canonical Incident DTO."""

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: uuid.UUID
    incident_id: str
    title: str
    description: str | None = None
    severity: str
    status: str
    priority: int
    risk_score: int
    assigned_to: uuid.UUID | None = None
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="extra_metadata")
    created_at: datetime
    updated_at: datetime
