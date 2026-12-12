"""Initial ThreatNexus schema for 9 PostgreSQL/JSONB models and GIN indexes.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-12 00:00:00+00:00
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _jsonb_type() -> sa.JSON:
    return sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def _uuid_type() -> sa.Uuid:
    return sa.Uuid(as_uuid=True)


def upgrade() -> None:
    jsonb = _jsonb_type()
    uuid_t = _uuid_type()

    # 1. users
    op.create_table(
        "users",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("user_code", sa.String(length=32), nullable=True),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=128), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False, server_default="VIEWER"),
        sa.Column("department", sa.String(length=128), nullable=True),
        sa.Column("avatar_initials", sa.String(length=8), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("metadata", jsonb, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("user_code"),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    op.create_index("ix_users_role", "users", ["role"], unique=False)
    op.create_index("ix_users_metadata_gin", "users", ["metadata"], postgresql_using="gin")

    # 2. assets
    op.create_table(
        "assets",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("asset_code", sa.String(length=32), nullable=True),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("asset_type", sa.String(length=64), nullable=False, server_default="workstation"),
        sa.Column("criticality", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column("os", sa.String(length=128), nullable=True),
        sa.Column("owner", sa.String(length=128), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("department", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="ACTIVE"),
        sa.Column("metadata", jsonb, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("asset_code"),
    )
    op.create_index("ix_assets_hostname", "assets", ["hostname"], unique=True)
    op.create_index("ix_assets_ip_address", "assets", ["ip_address"], unique=False)
    op.create_index("ix_assets_metadata_gin", "assets", ["metadata"], postgresql_using="gin")

    # 3. iocs
    op.create_table(
        "iocs",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("ioc_code", sa.String(length=32), nullable=True),
        sa.Column("value", sa.String(length=2048), nullable=False),
        sa.Column("normalized_value", sa.String(length=1024), nullable=False),
        sa.Column("type", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.5"),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("risk_level", sa.String(length=16), nullable=False, server_default="LOW"),
        sa.Column("sighting_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("threat_category", sa.String(length=128), nullable=True),
        sa.Column("tags", jsonb, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("is_private", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("metadata", jsonb, nullable=False, server_default=sa.text("'{}'")),
        sa.UniqueConstraint("ioc_code"),
    )
    op.create_index("ix_iocs_normalized_value", "iocs", ["normalized_value"], unique=False)
    op.create_index("ix_iocs_type", "iocs", ["type"], unique=False)
    op.create_index("ix_iocs_risk_score", "iocs", ["risk_score"], unique=False)
    op.create_index("ix_iocs_risk_level", "iocs", ["risk_level"], unique=False)
    op.create_index("uq_iocs_normalized_value_type", "iocs", ["normalized_value", "type"], unique=True)
    op.create_index("ix_iocs_metadata_gin", "iocs", ["metadata"], postgresql_using="gin")
    op.create_index("ix_iocs_tags_gin", "iocs", ["tags"], postgresql_using="gin")

    # 4. threat_intelligence
    op.create_table(
        "threat_intelligence",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("intel_code", sa.String(length=32), nullable=True),
        sa.Column("ioc_id", uuid_t, sa.ForeignKey("iocs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider", sa.String(length=128), nullable=False),
        sa.Column("threat_type", sa.String(length=128), nullable=True),
        sa.Column("malware_family", sa.String(length=128), nullable=True),
        sa.Column("threat_actor", sa.String(length=128), nullable=True),
        sa.Column("campaign", sa.String(length=128), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.5"),
        sa.Column("reputation_score", sa.Integer(), nullable=True),
        sa.Column("tlp", sa.String(length=32), nullable=False, server_default="TLP:AMBER"),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("raw_data", jsonb, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("intel_code"),
    )
    op.create_index("ix_threat_intelligence_ioc_id", "threat_intelligence", ["ioc_id"], unique=False)
    op.create_index("ix_threat_intelligence_provider", "threat_intelligence", ["provider"], unique=False)
    op.create_index("ix_threat_intel_raw_data_gin", "threat_intelligence", ["raw_data"], postgresql_using="gin")

    # 5. events
    op.create_table(
        "events",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("event_code", sa.String(length=32), nullable=True),
        sa.Column("event_type", sa.String(length=128), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="LOW"),
        sa.Column("source", sa.String(length=128), nullable=True),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column("plane", sa.String(length=64), nullable=True),
        sa.Column("signal_prob", sa.Float(), nullable=True),
        sa.Column("ioc_id", uuid_t, sa.ForeignKey("iocs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("asset_id", uuid_t, sa.ForeignKey("assets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("user_id", uuid_t, sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("metadata", jsonb, nullable=False, server_default=sa.text("'{}'")),
        sa.UniqueConstraint("event_code"),
    )
    op.create_index("ix_events_event_type", "events", ["event_type"], unique=False)
    op.create_index("ix_events_timestamp", "events", ["timestamp"], unique=False)
    op.create_index("ix_events_severity", "events", ["severity"], unique=False)
    op.create_index("ix_events_ioc_id", "events", ["ioc_id"], unique=False)
    op.create_index("ix_events_asset_id", "events", ["asset_id"], unique=False)
    op.create_index("ix_events_user_id", "events", ["user_id"], unique=False)
    op.create_index("ix_events_metadata_gin", "events", ["metadata"], postgresql_using="gin")

    # 6. incidents + response_actions
    op.create_table(
        "incidents",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("incident_id", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="MEDIUM"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="NEW"),
        sa.Column("priority", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("assigned_to", uuid_t, sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("metadata", jsonb, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_incidents_incident_id", "incidents", ["incident_id"], unique=True)
    op.create_index("ix_incidents_severity", "incidents", ["severity"], unique=False)
    op.create_index("ix_incidents_status", "incidents", ["status"], unique=False)
    op.create_index("ix_incidents_assigned_to", "incidents", ["assigned_to"], unique=False)
    op.create_index("ix_incidents_metadata_gin", "incidents", ["metadata"], postgresql_using="gin")

    op.create_table(
        "response_actions",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("action_code", sa.String(length=32), nullable=True),
        sa.Column("incident_id", uuid_t, sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="RECOMMENDED"),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("metadata", jsonb, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("action_code"),
    )
    op.create_index("ix_response_actions_incident_id", "response_actions", ["incident_id"], unique=False)
    op.create_index("ix_response_actions_metadata_gin", "response_actions", ["metadata"], postgresql_using="gin")

    # 7. evidence
    op.create_table(
        "evidence",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("evidence_code", sa.String(length=32), nullable=True),
        sa.Column("incident_id", uuid_t, sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("evidence_type", sa.String(length=64), nullable=True),
        sa.Column("source", sa.String(length=128), nullable=True),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("integrity_status", sa.String(length=32), nullable=False, server_default="PENDING"),
        sa.Column("collected_by", uuid_t, sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("storage_path", sa.String(length=512), nullable=True),
        sa.Column("custody_chain", jsonb, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("metadata", jsonb, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("evidence_code"),
    )
    op.create_index("ix_evidence_incident_id", "evidence", ["incident_id"], unique=False)
    op.create_index("ix_evidence_sha256", "evidence", ["sha256"], unique=False)
    op.create_index("ix_evidence_custody_chain_gin", "evidence", ["custody_chain"], postgresql_using="gin")
    op.create_index("ix_evidence_metadata_gin", "evidence", ["metadata"], postgresql_using="gin")

    # 8. mitre_techniques
    op.create_table(
        "mitre_techniques",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("technique_id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("tactic_id", sa.String(length=32), nullable=False),
        sa.Column("tactic_name", sa.String(length=128), nullable=False),
        sa.Column("tactic_order", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("parent_id", sa.String(length=32), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("platforms", jsonb, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("rule_weights", jsonb, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("vector", jsonb, nullable=False, server_default=sa.text("'[]'")),
        sa.Column("metadata", jsonb, nullable=False, server_default=sa.text("'{}'")),
    )
    op.create_index("ix_mitre_techniques_technique_id", "mitre_techniques", ["technique_id"], unique=True)
    op.create_index("ix_mitre_techniques_tactic_id", "mitre_techniques", ["tactic_id"], unique=False)
    op.create_index("ix_mitre_metadata_gin", "mitre_techniques", ["metadata"], postgresql_using="gin")

    # 9. audit_logs
    op.create_table(
        "audit_logs",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("actor_id", uuid_t, sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("actor_username", sa.String(length=64), nullable=False),
        sa.Column("actor_role", sa.String(length=32), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=True),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("metadata", jsonb, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_audit_logs_actor_id", "audit_logs", ["actor_id"], unique=False)
    op.create_index("ix_audit_logs_actor_username", "audit_logs", ["actor_username"], unique=False)
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"], unique=False)
    op.create_index("ix_audit_logs_resource_id", "audit_logs", ["resource_id"], unique=False)
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"], unique=False)
    op.create_index("ix_audit_logs_metadata_gin", "audit_logs", ["metadata"], postgresql_using="gin")


def downgrade() -> None:
    op.drop_table("audit_logs")
    op.drop_table("mitre_techniques")
    op.drop_table("evidence")
    op.drop_table("response_actions")
    op.drop_table("incidents")
    op.drop_table("events")
    op.drop_table("threat_intelligence")
    op.drop_table("iocs")
    op.drop_table("assets")
    op.drop_table("users")
