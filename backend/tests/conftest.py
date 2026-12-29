"""Shared pytest fixtures for ThreatNexus unit, PostgreSQL integration, and security tests."""

import os
import sys
import uuid
from pathlib import Path
from urllib.parse import urlparse

import psycopg
import pytest
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from alembic import command

_BACKEND_DIR = Path(__file__).resolve().parents[1]
_REPO_ROOT = _BACKEND_DIR.parent
for path_str in (str(_BACKEND_DIR), str(_REPO_ROOT)):
    if path_str not in sys.path:
        sys.path.insert(0, path_str)

from app.database.base import Base  # noqa: E402
from app.database.connection import get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.user import User  # noqa: E402
from app.security.authorization import Role  # noqa: E402
from app.security.password import hash_password  # noqa: E402
from app.security.rate_limit import rate_limiter  # noqa: E402

_ALLOWED_TEST_HOSTS = {"localhost", "127.0.0.1", "::1", "postgres", "db"}


def _assert_safe_local_postgres_url(url: str) -> str:
    """Refuse to run DB tests unless URL clearly targets a local/test PostgreSQL instance."""
    parsed = urlparse(url.replace("postgresql+psycopg://", "postgresql://"))
    if parsed.scheme not in {"postgresql", "postgres"}:
        raise RuntimeError(f"Refusing non-PostgreSQL integration URL: {parsed.scheme}")
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_TEST_HOSTS:
        raise RuntimeError(f"Refusing to run tests against non-local database host: {host!r}")
    db_name = (parsed.path or "").lstrip("/").lower()
    if not ("test" in db_name or "threatnexus" in db_name):
        raise RuntimeError(f"Refusing to run tests against unrecognized database name: {db_name!r}")
    return url


@pytest.fixture(autouse=True)
def _reset_rate_limiter_per_test():
    """Ensure sliding-window rate limits do not leak across independent tests."""
    rate_limiter.reset()
    yield
    rate_limiter.reset()


@pytest.fixture()
def db_session(tmp_path: Path) -> Session:
    """Provide an isolated SQLite session for fast unit/model tests."""
    db_file = tmp_path / "test_threatnexus.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(
        bind=engine, autocommit=False, autoflush=False, expire_on_commit=False
    )
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def client(db_session: Session) -> TestClient:
    """Provide a FastAPI TestClient wired to the isolated SQLite session."""

    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture(scope="session")
def pg_test_database():
    """Create a random per-run PostgreSQL 16 database, run Alembic upgrade head, and drop on exit."""
    base_url = os.environ.get(
        "TEST_DATABASE_URL",
        os.environ.get(
            "DATABASE_URL",
            "postgresql+psycopg://threatnexus:threatnexus_local_dev@localhost:5432/threatnexus",
        ),
    )
    _assert_safe_local_postgres_url(base_url)

    parsed = urlparse(base_url.replace("postgresql+psycopg://", "postgresql://"))
    admin_db = (parsed.path or "/postgres").lstrip("/") or "postgres"
    user = parsed.username or "threatnexus"
    password = parsed.password or ""
    host = parsed.hostname or "localhost"
    port = parsed.port or 5432

    ephemeral_db = f"threatnexus_test_{uuid.uuid4().hex[:8]}"
    admin_conninfo = f"host={host} port={port} dbname={admin_db} user={user} password={password}"

    try:
        with psycopg.connect(admin_conninfo, autocommit=True) as conn:
            conn.execute(f'CREATE DATABASE "{ephemeral_db}"')
    except Exception as exc:
        pytest.skip(f"Local PostgreSQL test instance unavailable: {exc}")

    ephemeral_url = f"postgresql+psycopg://{user}:{password}@{host}:{port}/{ephemeral_db}"
    alembic_cfg = Config(str(_BACKEND_DIR / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_BACKEND_DIR / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", ephemeral_url)
    command.upgrade(alembic_cfg, "head")

    engine = create_engine(ephemeral_url, pool_pre_ping=True)
    try:
        yield {"url": ephemeral_url, "engine": engine, "alembic_cfg": alembic_cfg, "db_name": ephemeral_db}
    finally:
        engine.dispose()
        with psycopg.connect(admin_conninfo, autocommit=True) as conn:
            conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                (ephemeral_db,),
            )
            conn.execute(f'DROP DATABASE IF EXISTS "{ephemeral_db}"')


@pytest.fixture()
def pg_db_session(pg_test_database) -> Session:
    """Provide a real PostgreSQL session, truncating all tables after each test."""
    engine = pg_test_database["engine"]
    TestingSession = sessionmaker(
        bind=engine, autocommit=False, autoflush=False, expire_on_commit=False
    )
    session = TestingSession()
    try:
        yield session
    finally:
        session.rollback()
        session.close()
        with engine.begin() as conn:
            conn.execute(
                text(
                    "TRUNCATE TABLE api_keys, org_settings, user_settings, report_records, "
                    "audit_logs, response_actions, evidence, events, "
                    "threat_intelligence, incidents, iocs, mitre_techniques, assets, users "
                    "RESTART IDENTITY CASCADE"
                )
            )


@pytest.fixture()
def pg_client(pg_db_session: Session) -> TestClient:
    """Provide a FastAPI TestClient backed by real PostgreSQL 16."""

    def _override_get_db():
        try:
            yield pg_db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def _create_role_users(session: Session) -> dict[str, User]:
    specs = [
        ("admin", "admin@threatnexus.demo", "Elena Vance", Role.ADMIN, "Admin#Test123"),
        ("analyst01", "analyst@threatnexus.demo", "Marcus Cole", Role.ANALYST, "Analyst#Test123"),
        ("responder01", "responder@threatnexus.demo", "Kai Mercer", Role.RESPONDER, "Responder#Test123"),
        ("viewer01", "viewer@threatnexus.demo", "Priya Nair", Role.VIEWER, "Viewer#Test123"),
    ]
    users: dict[str, User] = {}
    for username, email, full_name, role, raw_pw in specs:
        user = User(
            username=username,
            email=email,
            full_name=full_name,
            password_hash=hash_password(raw_pw),
            role=role.value,
            department="SOC",
            avatar_initials="TN",
        )
        session.add(user)
        users[role.value] = user
    session.commit()
    for user in users.values():
        session.refresh(user)
    return users


@pytest.fixture()
def seeded_users(db_session: Session) -> dict[str, User]:
    """Seed one user for each of the 4 RBAC roles (SQLite)."""
    return _create_role_users(db_session)


@pytest.fixture()
def pg_seeded_users(pg_db_session: Session) -> dict[str, User]:
    """Seed one user for each of the 4 RBAC roles (PostgreSQL)."""
    return _create_role_users(pg_db_session)


def login_and_get_headers(client: TestClient, email: str, password: str) -> dict[str, str]:
    """Authenticate against /api/auth/login and return Bearer header."""
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
