"""Tests for PyJWT authentication, bcrypt hashing, 4-role RBAC, and AuditLog."""

from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models.audit_log import AuditLog
from app.security.authorization import ROLE_PERMISSIONS, Role
from app.security.password import hash_password, verify_password
from tests.conftest import login_and_get_headers


def test_bcrypt_password_hashing_and_limits():
    pw_hash = hash_password("SecureSOC#2026")
    assert pw_hash.startswith("$2")
    assert verify_password("SecureSOC#2026", pw_hash) is True
    assert verify_password("WrongPassword", pw_hash) is False

    with pytest.raises(ValueError):
        hash_password("short")
    with pytest.raises(ValueError):
        hash_password("x" * 73)


def test_jwt_validation_rejects_alg_none_and_expired(client: TestClient, seeded_users):
    viewer = seeded_users["VIEWER"]

    # Expired token rejected
    expired_payload = {
        "sub": str(viewer.id),
        "username": viewer.username,
        "email": viewer.email,
        "role": viewer.role,
        "iss": "threatnexus",
        "type": "access",
        "iat": int((datetime.now(timezone.utc) - timedelta(hours=2)).timestamp()),
        "exp": int((datetime.now(timezone.utc) - timedelta(hours=1)).timestamp()),
    }
    expired_token = jwt.encode(expired_payload, settings.jwt_secret, algorithm="HS256")
    r_exp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
    assert r_exp.status_code == 401

    # Unsigned alg=none token rejected
    none_token = jwt.encode(
        {**expired_payload, "exp": int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())},
        "",
        algorithm="none",
    )
    r_none = client.get("/api/auth/me", headers={"Authorization": f"Bearer {none_token}"})
    assert r_none.status_code == 401


def test_login_and_audit_log_trail(client: TestClient, db_session: Session, seeded_users):
    bad = client.post(
        "/api/auth/login",
        json={"email": "analyst@threatnexus.demo", "password": "WrongPassword1"},
    )
    assert bad.status_code == 401

    headers = login_and_get_headers(client, "admin@threatnexus.demo", "Admin#Test123")
    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["role"] == "ADMIN"

    logs = db_session.scalars(select(AuditLog).order_by(AuditLog.created_at.asc())).all()
    actions = [entry.action for entry in logs]
    assert "AUTH_LOGIN_FAILED" in actions
    assert "AUTH_LOGIN" in actions


def test_four_role_rbac_enforcement(client: TestClient, seeded_users):
    assert set(ROLE_PERMISSIONS.keys()) == {
        Role.ADMIN,
        Role.ANALYST,
        Role.RESPONDER,
        Role.VIEWER,
    }

    admin_hdr = login_and_get_headers(client, "admin@threatnexus.demo", "Admin#Test123")
    analyst_hdr = login_and_get_headers(client, "analyst@threatnexus.demo", "Analyst#Test123")
    responder_hdr = login_and_get_headers(client, "responder@threatnexus.demo", "Responder#Test123")
    viewer_hdr = login_and_get_headers(client, "viewer@threatnexus.demo", "Viewer#Test123")

    # ADMIN-only endpoints
    assert client.get("/api/audit-logs", headers=admin_hdr).status_code == 200
    assert client.get("/api/audit-logs", headers=analyst_hdr).status_code == 403
    assert client.get("/api/audit-logs", headers=responder_hdr).status_code == 403
    assert client.get("/api/audit-logs", headers=viewer_hdr).status_code == 403

    # ANALYST and ADMIN can create IOCs; RESPONDER and VIEWER cannot
    assert (
        client.post("/api/iocs", json={"value": "198.51.100.25"}, headers=analyst_hdr).status_code
        == 201
    )
    assert (
        client.post("/api/iocs", json={"value": "198.51.100.26"}, headers=responder_hdr).status_code
        == 403
    )
    assert (
        client.post("/api/iocs", json={"value": "198.51.100.27"}, headers=viewer_hdr).status_code
        == 403
    )

    # All 4 roles can read IOCs
    for hdr in (admin_hdr, analyst_hdr, responder_hdr, viewer_hdr):
        assert client.get("/api/iocs", headers=hdr).status_code == 200

    # ADMIN can update a user's role across the 4 roles
    responder_id = str(seeded_users["RESPONDER"].id)
    role_resp = client.patch(
        f"/api/auth/users/{responder_id}/role",
        json={"role": "ANALYST"},
        headers=admin_hdr,
    )
    assert role_resp.status_code == 200
    assert role_resp.json()["role"] == "ANALYST"

    # RBAC denials should be recorded in AuditLog
    audit_resp = client.get("/api/audit-logs?action=RBAC_DENIED", headers=admin_hdr)
    assert audit_resp.status_code == 200
    assert audit_resp.json()["total"] >= 3
