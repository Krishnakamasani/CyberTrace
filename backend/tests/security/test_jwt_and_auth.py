"""Security tests for JWT validation, password policy, login enumeration, rate limiting, and production secret checks."""

from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient

from app.config import Settings, settings
from app.security.jwt import create_access_token
from tests.conftest import login_and_get_headers


def test_jwt_rejects_wrong_secret_missing_sub_wrong_type_and_wrong_issuer(client: TestClient, seeded_users):
    viewer = seeded_users["VIEWER"]
    now = datetime.now(timezone.utc)
    base = {
        "sub": str(viewer.id),
        "username": viewer.username,
        "email": viewer.email,
        "role": viewer.role,
        "iss": "threatnexus",
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
    }

    wrong_secret = jwt.encode(base, "completely-different-secret-key-123456", algorithm="HS256")
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {wrong_secret}"}).status_code == 401

    no_sub = dict(base)
    del no_sub["sub"]
    assert (
        client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {jwt.encode(no_sub, settings.jwt_secret, algorithm='HS256')}"},
        ).status_code
        == 401
    )

    wrong_type = jwt.encode({**base, "type": "refresh"}, settings.jwt_secret, algorithm="HS256")
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {wrong_type}"}).status_code == 401

    wrong_iss = jwt.encode({**base, "iss": "evil-issuer"}, settings.jwt_secret, algorithm="HS256")
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {wrong_iss}"}).status_code == 401


def test_inactive_user_token_rejected(client: TestClient, db_session, seeded_users):
    viewer = seeded_users["VIEWER"]
    token, _ = create_access_token(
        subject=str(viewer.id), username=viewer.username, email=viewer.email, role=viewer.role
    )
    viewer.is_active = False
    db_session.commit()

    resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401


def test_login_no_user_enumeration_and_rate_limiting(client: TestClient, seeded_users):
    unknown = client.post("/api/auth/login", json={"email": "nobody@threatnexus.demo", "password": "WrongPassword1"})
    wrong_pw = client.post("/api/auth/login", json={"email": "viewer@threatnexus.demo", "password": "WrongPassword1"})
    assert unknown.status_code == 401
    assert wrong_pw.status_code == 401
    assert unknown.json()["detail"] == wrong_pw.json()["detail"]

    # Exceed sliding-window limit (20/min) -> 429
    for _ in range(18):
        client.post("/api/auth/login", json={"email": "viewer@threatnexus.demo", "password": "WrongPassword1"})
    limited = client.post("/api/auth/login", json={"email": "viewer@threatnexus.demo", "password": "WrongPassword1"})
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers


def test_production_config_rejects_default_or_short_jwt_secret(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings(_env_file=None, environment="production", jwt_secret="short-secret")
    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings(_env_file=None, environment="production")
    valid = Settings(
        _env_file=None,
        environment="production",
        jwt_secret="9d7f2a8c4e1b6f3d0a5c8e2b7f4a1d9c6e3b0a7f5d2c8e1b4a6f9c0d3e7b2a5f",
    )
    assert valid.environment == "production"


def test_user_out_never_exposes_password_hash(client: TestClient, seeded_users):
    hdr = login_and_get_headers(client, "admin@threatnexus.demo", "Admin#Test123")
    resp = client.get("/api/auth/users", headers=hdr)
    assert resp.status_code == 200
    body = resp.text
    assert "password_hash" not in body
    assert "$2b$" not in body
