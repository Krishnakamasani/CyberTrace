"""Shared pytest fixtures for ThreatNexus Core Backend tests."""

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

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


@pytest.fixture()
def db_session(tmp_path: Path) -> Session:
    """Provide a clean isolated database session per test."""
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
    """Provide a FastAPI TestClient wired to the isolated test DB."""

    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture()
def seeded_users(db_session: Session) -> dict[str, User]:
    """Seed one user for each of the 4 RBAC roles."""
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
        db_session.add(user)
        users[role.value] = user
    db_session.commit()
    for user in users.values():
        db_session.refresh(user)
    return users


def login_and_get_headers(client: TestClient, email: str, password: str) -> dict[str, str]:
    """Authenticate against /api/auth/login and return Bearer header."""
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
