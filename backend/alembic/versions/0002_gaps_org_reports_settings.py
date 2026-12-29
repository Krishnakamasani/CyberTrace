"""Add org_id tenant isolation columns plus report_records, user_settings, org_settings, and api_keys.

Revision ID: 0002_gaps_org_reports_settings
Revises: 0001_initial_schema
Create Date: 2026-12-14 00:00:00+00:00
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_gaps_org_reports_settings"
down_revision: Union[str, Sequence[str], None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _jsonb_type() -> sa.JSON:
    return sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def _uuid_type() -> sa.Uuid:
    return sa.Uuid(as_uuid=True)


def upgrade() -> None:
    jsonb = _jsonb_type()
    uuid_t = _uuid_type()

    for tbl in ("users", "incidents", "evidence"):
        op.add_column(
            tbl,
            sa.Column("org_id", sa.String(length=64), nullable=False, server_default="default-org"),
        )
        op.create_index(f"ix_{tbl}_org_id", tbl, ["org_id"], unique=False)

    op.create_table(
        "report_records",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("report_code", sa.String(length=32), nullable=False),
        sa.Column("report_type", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("subject_id", sa.String(length=64), nullable=False),
        sa.Column("incident_uuid", uuid_t, sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("org_id", sa.String(length=64), nullable=False, server_default="default-org"),
        sa.Column("created_by", uuid_t, sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("storage_path", sa.String(length=512), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("report_code"),
    )
    op.create_index("ix_report_records_report_code", "report_records", ["report_code"], unique=True)
    op.create_index("ix_report_records_subject_id", "report_records", ["subject_id"], unique=False)
    op.create_index("ix_report_records_incident_uuid", "report_records", ["incident_uuid"], unique=False)
    op.create_index("ix_report_records_org_id", "report_records", ["org_id"], unique=False)
    op.create_index("ix_report_records_sha256", "report_records", ["sha256"], unique=False)

    op.create_table(
        "user_settings",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("user_id", uuid_t, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("org_id", sa.String(length=64), nullable=False, server_default="default-org"),
        sa.Column("theme", sa.String(length=16), nullable=False, server_default="dark"),
        sa.Column("utc_timestamps", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("notifications", jsonb, nullable=False, server_default=sa.text("'{}'")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("user_id"),
    )
    op.create_index("ix_user_settings_user_id", "user_settings", ["user_id"], unique=True)
    op.create_index("ix_user_settings_org_id", "user_settings", ["org_id"], unique=False)

    op.create_table(
        "org_settings",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("org_id", sa.String(length=64), nullable=False),
        sa.Column("api_timeout_ms", sa.Integer(), nullable=False, server_default="15000"),
        sa.Column("min_alert_severity", sa.String(length=16), nullable=False, server_default="HIGH"),
        sa.Column("require_reauth_destructive", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("updated_by", uuid_t, sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("org_id"),
    )
    op.create_index("ix_org_settings_org_id", "org_settings", ["org_id"], unique=True)

    op.create_table(
        "api_keys",
        sa.Column("id", uuid_t, primary_key=True, nullable=False),
        sa.Column("org_id", sa.String(length=64), nullable=False, server_default="default-org"),
        sa.Column("created_by", uuid_t, sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("name", sa.String(length=64), nullable=False, server_default="primary"),
        sa.Column("key_prefix", sa.String(length=16), nullable=False),
        sa.Column("last4", sa.String(length=4), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("is_revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("key_hash"),
    )
    op.create_index("ix_api_keys_org_id", "api_keys", ["org_id"], unique=False)
    op.create_index("ix_api_keys_key_hash", "api_keys", ["key_hash"], unique=True)


def downgrade() -> None:
    op.drop_table("api_keys")
    op.drop_table("org_settings")
    op.drop_table("user_settings")
    op.drop_table("report_records")
    for tbl in ("evidence", "incidents", "users"):
        op.drop_index(f"ix_{tbl}_org_id", table_name=tbl)
        op.drop_column(tbl, "org_id")
