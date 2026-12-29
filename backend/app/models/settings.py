"""Persisted UserSettings, OrgSettings, and hashed ApiKey models (GAP-009)."""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, JSONBType, UUIDType, utc_now


class UserSettings(Base):
    """Per-user UI & notification preferences."""

    __tablename__ = "user_settings"

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True
    )
    org_id: Mapped[str] = mapped_column(String(64), nullable=False, default="default-org", index=True)
    theme: Mapped[str] = mapped_column(String(16), nullable=False, default="dark")
    utc_timestamps: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    notifications: Mapped[dict] = mapped_column(JSONBType, nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class OrgSettings(Base):
    """Organization-scoped security & API settings (ADMIN managed)."""

    __tablename__ = "org_settings"

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    api_timeout_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=15000)
    min_alert_severity: Mapped[str] = mapped_column(String(16), nullable=False, default="HIGH")
    require_reauth_destructive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class ApiKey(Base):
    """Hashed API key metadata (stores SHA-256 digest only; raw key shown once on creation)."""

    __tablename__ = "api_keys"

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[str] = mapped_column(String(64), nullable=False, default="default-org", index=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(64), nullable=False, default="primary")
    key_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    last4: Mapped[str] = mapped_column(String(4), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
