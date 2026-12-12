"""IOC ORM model with unique (normalized_value, type) deduplication and JSONB GIN indexes."""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, JSONBType, UUIDType, utc_now


class IOC(Base):
    """Normalized Indicator of Compromise with explainable risk and JSONB metadata."""

    __tablename__ = "iocs"
    __table_args__ = (
        Index("uq_iocs_normalized_value_type", "normalized_value", "type", unique=True),
        Index("ix_iocs_metadata_gin", "metadata", postgresql_using="gin"),
        Index("ix_iocs_tags_gin", "tags", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    ioc_code: Mapped[str | None] = mapped_column(String(32), unique=True, nullable=True)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(1024), nullable=False, index=True)
    type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="LOW", index=True)
    sighting_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    threat_category: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tags: Mapped[list] = mapped_column(JSONBType, nullable=False, default=list)
    is_private: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    extra_metadata: Mapped[dict] = mapped_column("metadata", JSONBType, nullable=False, default=dict)

    threat_intel_records = relationship(
        "ThreatIntelligence", back_populates="ioc", cascade="all, delete-orphan"
    )
