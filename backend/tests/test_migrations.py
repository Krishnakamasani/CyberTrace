"""Tests verifying 9 PostgreSQL/JSONB models, GIN indexes, and Alembic migrations."""

from pathlib import Path

from alembic import command
from alembic.config import Config

from app.database.base import Base
from app.database.indexes import GIN_INDEX_DEFINITIONS
from app.models import (  # noqa: F401
    Asset,
    AuditLog,
    Event,
    Evidence,
    IOC,
    Incident,
    MitreTechnique,
    ResponseAction,
    ThreatIntelligence,
    User,
)

EXPECTED_TABLES = {
    "users",
    "assets",
    "iocs",
    "threat_intelligence",
    "events",
    "incidents",
    "response_actions",
    "evidence",
    "mitre_techniques",
    "audit_logs",
}


def test_all_nine_models_registered_in_metadata():
    assert EXPECTED_TABLES.issubset(set(Base.metadata.tables.keys()))
    ioc_table = Base.metadata.tables["iocs"]
    index_names = {idx.name for idx in ioc_table.indexes}
    assert "uq_iocs_normalized_value_type" in index_names
    assert "ix_iocs_metadata_gin" in index_names
    assert "ix_iocs_tags_gin" in index_names


def test_alembic_postgresql_offline_sql_contains_jsonb_and_gin(capsys):
    backend_dir = Path(__file__).resolve().parents[1]
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg.set_main_option(
        "sqlalchemy.url", "postgresql+psycopg://threatnexus:password@localhost:5432/threatnexus"
    )

    command.upgrade(cfg, "head", sql=True)
    sql_output = capsys.readouterr().out

    assert "JSONB" in sql_output
    assert "uq_iocs_normalized_value_type" in sql_output
    for index_name, _, _ in GIN_INDEX_DEFINITIONS:
        assert index_name in sql_output
    assert "USING gin" in sql_output


def test_alembic_upgrade_and_downgrade_sqlite(tmp_path: Path):
    backend_dir = Path(__file__).resolve().parents[1]
    db_path = tmp_path / "alembic_test.db"
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_path}")

    command.upgrade(cfg, "head")
    assert db_path.exists()
    command.downgrade(cfg, "base")
