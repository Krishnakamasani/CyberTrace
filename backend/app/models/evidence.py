"""Evidence ORM model with SHA-256 verification and JSONB custody chain."""

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, JSONBType, UUIDType, utc_now


class Evidence(Base):
    """Digital forensic artifact with immutable SHA-256 hash and chain of custody."""

    __tablename__ = "evidence"
    __table_args__ = (
        Index("ix_evidence_custody_chain_gin", "custody_chain", postgresql_using="gin"),
        Index("ix_evidence_metadata_gin", "metadata", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    evidence_code: Mapped[str | None] = mapped_column(String(32), unique=True, nullable=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    evidence_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source: Mapped[str | None] = mapped_column(String(128), nullable=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    integrity_status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    org_id: Mapped[str] = mapped_column(String(64), nullable=False, default="default-org", index=True)
    collected_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    storage_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    custody_chain: Mapped[list] = mapped_column(JSONBType, nullable=False, default=list)
    extra_metadata: Mapped[dict] = mapped_column("metadata", JSONBType, nullable=False, default=dict)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
