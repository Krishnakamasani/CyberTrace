"""ThreatIntelligence ORM model storing external and synthetic feed enrichments."""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, JSONBType, UUIDType, utc_now


class ThreatIntelligence(Base):
    """Threat intelligence attribution and raw provider payload linked to an IOC."""

    __tablename__ = "threat_intelligence"
    __table_args__ = (
        Index("ix_threat_intel_raw_data_gin", "raw_data", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    intel_code: Mapped[str | None] = mapped_column(String(32), unique=True, nullable=True)
    ioc_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("iocs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    threat_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    malware_family: Mapped[str | None] = mapped_column(String(128), nullable=True)
    threat_actor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    campaign: Mapped[str | None] = mapped_column(String(128), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    reputation_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tlp: Mapped[str] = mapped_column(String(32), nullable=False, default="TLP:AMBER")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    raw_data: Mapped[dict] = mapped_column(JSONBType, nullable=False, default=dict)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    ioc = relationship("IOC", back_populates="threat_intel_records")
