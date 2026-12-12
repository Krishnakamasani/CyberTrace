"""Asset ORM model representing monitored enterprise endpoints and infrastructure."""

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Float, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, JSONBType, UUIDType, utc_now


class Asset(Base):
    """Monitored endpoint, server, gateway, or database asset."""

    __tablename__ = "assets"
    __table_args__ = (
        Index("ix_assets_metadata_gin", "metadata", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    asset_code: Mapped[str | None] = mapped_column(String(32), unique=True, nullable=True)
    hostname: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    asset_type: Mapped[str] = mapped_column(String(64), nullable=False, default="workstation")
    criticality: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    os: Mapped[str | None] = mapped_column(String(128), nullable=True)
    owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    department: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE")
    extra_metadata: Mapped[dict] = mapped_column("metadata", JSONBType, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
