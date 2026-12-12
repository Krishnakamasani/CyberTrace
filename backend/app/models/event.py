"""Event ORM model capturing security telemetry correlated to IOCs, Assets, and Users."""

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Float, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, JSONBType, UUIDType, utc_now


class Event(Base):
    """Normalized security telemetry event across detection planes."""

    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_metadata_gin", "metadata", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    event_code: Mapped[str | None] = mapped_column(String(32), unique=True, nullable=True)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="LOW", index=True)
    source: Mapped[str | None] = mapped_column(String(128), nullable=True)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    plane: Mapped[str | None] = mapped_column(String(64), nullable=True)
    signal_prob: Mapped[float | None] = mapped_column(Float, nullable=True)
    ioc_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("iocs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    extra_metadata: Mapped[dict] = mapped_column("metadata", JSONBType, nullable=False, default=dict)
