"""Pydantic schemas for authentication, 4-role RBAC users, and AuditLog."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.security.authorization import Role


class LoginRequest(BaseModel):
    """Login request accepting email or username via identifier/email."""

    email: str = Field(..., min_length=1, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class RegisterUserRequest(BaseModel):
    """Admin-only user creation payload."""

    username: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    email: EmailStr
    full_name: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=8, max_length=72)
    role: Role = Role.VIEWER
    org_id: str = Field(default="default-org", min_length=1, max_length=64)
    department: str | None = Field(default=None, max_length=128)


class RoleUpdateRequest(BaseModel):
    """Admin-only role update payload."""

    role: Role


class UserOut(BaseModel):
    """Public user DTO (never exposes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_code: str | None = None
    username: str
    email: str
    full_name: str
    role: str
    org_id: str = "default-org"
    department: str | None = None
    avatar_initials: str | None = None
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    """JWT login response."""

    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user: UserOut


class AuditLogOut(BaseModel):
    """Immutable AuditLog DTO."""

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: uuid.UUID
    actor_id: uuid.UUID | None = None
    actor_username: str
    actor_role: str
    action: str
    resource_type: str
    resource_id: str | None = None
    detail: str | None = None
    ip_address: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="extra_metadata")
    created_at: datetime
