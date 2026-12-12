"""SQLAlchemy DeclarativeBase and cross-dialect PostgreSQL JSONB/UUID helpers."""

from datetime import datetime, timezone

from sqlalchemy import JSON, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


# Emits native JSONB on PostgreSQL and standard JSON on SQLite tests.
JSONBType = JSON().with_variant(JSONB(), "postgresql")
UUIDType = Uuid(as_uuid=True)


class Base(DeclarativeBase):
    """Base declarative class for all ThreatNexus ORM models."""
