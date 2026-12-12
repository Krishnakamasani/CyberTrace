"""MITRE ATT&CK technique and tactic mapping ORM model."""

import uuid

from sqlalchemy import Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, JSONBType, UUIDType


class MitreTechnique(Base):
    """MITRE ATT&CK Enterprise technique with kill-chain ordering and rule weights."""

    __tablename__ = "mitre_techniques"
    __table_args__ = (
        Index("ix_mitre_metadata_gin", "metadata", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    technique_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    tactic_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    tactic_name: Mapped[str] = mapped_column(String(128), nullable=False)
    tactic_order: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    parent_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    platforms: Mapped[list] = mapped_column(JSONBType, nullable=False, default=list)
    rule_weights: Mapped[list] = mapped_column(JSONBType, nullable=False, default=list)
    vector: Mapped[list] = mapped_column(JSONBType, nullable=False, default=list)
    extra_metadata: Mapped[dict] = mapped_column("metadata", JSONBType, nullable=False, default=dict)
