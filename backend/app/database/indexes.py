"""PostgreSQL GIN & composite deduplication index registry and helper."""

from sqlalchemy import text
from sqlalchemy.engine import Engine

GIN_INDEX_DEFINITIONS = [
    ("ix_users_metadata_gin", "users", "metadata"),
    ("ix_assets_metadata_gin", "assets", "metadata"),
    ("ix_iocs_metadata_gin", "iocs", "metadata"),
    ("ix_iocs_tags_gin", "iocs", "tags"),
    ("ix_threat_intel_raw_data_gin", "threat_intelligence", "raw_data"),
    ("ix_events_metadata_gin", "events", "metadata"),
    ("ix_incidents_metadata_gin", "incidents", "metadata"),
    ("ix_response_actions_metadata_gin", "response_actions", "metadata"),
    ("ix_evidence_custody_chain_gin", "evidence", "custody_chain"),
    ("ix_evidence_metadata_gin", "evidence", "metadata"),
    ("ix_mitre_metadata_gin", "mitre_techniques", "metadata"),
    ("ix_audit_logs_metadata_gin", "audit_logs", "metadata"),
]


def ensure_postgres_gin_indexes(engine: Engine) -> int:
    """Create PostgreSQL GIN indexes idempotently when running on PostgreSQL."""
    if engine.dialect.name != "postgresql":
        return 0
    created = 0
    with engine.begin() as conn:
        for index_name, table_name, column_name in GIN_INDEX_DEFINITIONS:
            stmt = text(
                f'CREATE INDEX IF NOT EXISTS "{index_name}" '
                f'ON "{table_name}" USING gin ("{column_name}")'
            )
            conn.execute(stmt)
            created += 1
    return created
