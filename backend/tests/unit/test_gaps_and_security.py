"""Comprehensive tests for GAP-001..GAP-009, BOLA/org isolation, and security regressions."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketDisconnect

from app.database.base import utc_now
from app.models.asset import Asset
from app.models.audit_log import AuditLog
from app.models.event import Event
from app.models.incident import Incident
from app.models.ioc import IOC
from app.models.report_record import ReportRecord
from app.models.settings import ApiKey
from app.models.threat_intel import ThreatIntelligence
from app.models.user import User
from app.security.password import hash_password
from tests.conftest import login_and_get_headers


def _seed_user(db: Session, *, username: str, email: str, role: str, org_id: str = "default-org") -> User:
    u = User(
        username=username,
        email=email,
        full_name=f"{username} Full",
        password_hash=hash_password("StrongPass#123"),
        role=role,
        org_id=org_id,
        is_active=True,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def test_gap001_websocket_auth_rejects_url_token_and_allows_first_message(
    client: TestClient, db_session: Session
):
    _seed_user(db_session, username="wsanalyst", email="ws@threatnexus.demo", role="ANALYST")
    tok_resp = client.post(
        "/api/auth/login",
        json={"email": "ws@threatnexus.demo", "password": "StrongPass#123"},
    )
    assert tok_resp.status_code == 200
    token = tok_resp.json()["access_token"]

    # URL token MUST be rejected (close 4401)
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/api/ws/alerts?token={token}"):
            pass
    assert exc_info.value.code == 4401

    # First-message JSON auth succeeds and responds to heartbeat ping
    with client.websocket_connect("/api/ws/alerts") as ws:
        ws.send_json({"type": "auth", "token": token})
        auth_ok = ws.receive_json()
        assert auth_ok["event_type"] == "auth_ok"
        assert auth_ok["payload"]["username"] == "wsanalyst"

        ws.send_text("ping")
        pong = ws.receive_json()
        assert pong["event_type"] == "heartbeat"
        assert pong["payload"]["pong"] is True


def test_gap002_analytics_trends_utc_zero_fill_and_mttd_mttr(client: TestClient, db_session: Session):
    _seed_user(db_session, username="tanalyst", email="ta@threatnexus.demo", role="ANALYST")
    hdr = login_and_get_headers(client, "ta@threatnexus.demo", "StrongPass#123")

    now = datetime.now(timezone.utc)
    ioc = IOC(
        value="203.0.113.55",
        normalized_value="203.0.113.55",
        type="ipv4",
        confidence=0.9,
        risk_score=82,
        risk_level="CRITICAL",
        first_seen=now - timedelta(hours=2),
        last_seen=now - timedelta(minutes=10),
    )
    db_session.add(ioc)
    db_session.flush()

    ev = Event(
        event_code="EVT-TREND-1",
        event_type="C2_BEACON",
        timestamp=now - timedelta(minutes=30),
        severity="CRITICAL",
        source="edr",
        message="beacon",
        ioc_id=ioc.id,
        plane="NetworkFlow",
        signal_prob=0.8,
    )
    db_session.add(ev)
    db_session.flush()

    inc = Incident(
        incident_id="INC-2026-9001",
        title="Trend Test Incident",
        severity="CRITICAL",
        status="CLOSED",
        priority=1,
        risk_score=82,
        org_id="default-org",
        extra_metadata={"event_ids": [str(ev.id)], "ioc_ids": [str(ioc.id)]},
        created_at=now - timedelta(minutes=20),
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    resp = client.get("/api/analytics/trends?range=7d&bucket=day", headers=hdr)
    assert resp.status_code == 200
    body = resp.json()
    assert body["bucket"] == "day"
    assert len(body["series"]) >= 7
    assert body["totals"]["events"] == 1
    assert body["totals"]["incidents_opened"] == 1
    assert body["totals"]["incidents_closed"] == 1
    assert body["totals"]["avg_mttd_minutes"] >= 9.5
    assert body["totals"]["avg_mttr_hours"] >= 0.3

    bad_bucket = client.get("/api/analytics/trends?bucket=week", headers=hdr)
    assert bad_bucket.status_code == 422


def test_gap003_and_gap005_ioc_filters_validation_graph_and_events(client: TestClient, db_session: Session):
    _seed_user(db_session, username="iocuser", email="ioc@threatnexus.demo", role="ANALYST")
    hdr = login_and_get_headers(client, "ioc@threatnexus.demo", "StrongPass#123")

    ast = Asset(hostname="FIN-SRV-01", ip_address="10.0.5.10", criticality=1.8)
    db_session.add(ast)
    ioc1 = IOC(
        value="198.51.100.10",
        normalized_value="198.51.100.10",
        type="ipv4",
        confidence=0.9,
        risk_score=85,
        risk_level="CRITICAL",
        threat_category="C2",
    )
    ioc2 = IOC(
        value="bad.example",
        normalized_value="bad.example",
        type="domain",
        confidence=0.7,
        risk_score=45,
        risk_level="MEDIUM",
        threat_category="Phish",
    )
    db_session.add_all([ioc1, ioc2])
    db_session.flush()

    ev = Event(
        event_code="EVT-G-1",
        event_type="DNS_C2",
        timestamp=utc_now(),
        severity="CRITICAL",
        source="dns",
        message="c2 lookup",
        ioc_id=ioc1.id,
        asset_id=ast.id,
    )
    db_session.add(ev)
    db_session.commit()

    # GAP-005 multi-value filter & whitelisted sort
    r = client.get("/api/iocs?types=ipv4,domain&risk_levels=CRITICAL,MEDIUM&sort_by=risk_score&sort_dir=asc", headers=hdr)
    assert r.status_code == 200
    assert r.json()["total"] == 2
    assert r.json()["rows"][0]["normalized_value"] == "bad.example"

    # Reject invalid sort_by or type with 422
    assert client.get("/api/iocs?sort_by=password_hash", headers=hdr).status_code == 422
    assert client.get("/api/iocs?types=bogus", headers=hdr).status_code == 422

    # GAP-003 events & graph
    ev_resp = client.get(f"/api/iocs/{ioc1.id}/events", headers=hdr)
    assert ev_resp.status_code == 200
    assert ev_resp.json()["total"] == 1
    assert ev_resp.json()["rows"][0]["asset"]["hostname"] == "FIN-SRV-01"

    gr_resp = client.get(f"/api/graph/ioc/{ioc1.id}?depth=2", headers=hdr)
    assert gr_resp.status_code == 200
    graph_data = gr_resp.json()
    node_ids = {n["id"] for n in graph_data["nodes"]}
    assert str(ioc1.id) in node_ids
    assert str(ast.id) in node_ids
    assert all(e["source"] in node_ids and e["target"] in node_ids for e in graph_data["edges"])


def test_gap004_and_gap006_incident_patch_notes_idor_and_playbooks(client: TestClient, db_session: Session):
    admin = _seed_user(db_session, username="incadmin", email="incadmin@threatnexus.demo", role="ADMIN")
    a1 = _seed_user(db_session, username="a1", email="a1@threatnexus.demo", role="ANALYST")
    _seed_user(db_session, username="a2", email="a2@threatnexus.demo", role="ANALYST")
    _seed_user(db_session, username="viewer1", email="v1@threatnexus.demo", role="VIEWER")
    other_org = _seed_user(db_session, username="other", email="other@threatnexus.demo", role="ADMIN", org_id="org-two")

    a1_hdr = login_and_get_headers(client, "a1@threatnexus.demo", "StrongPass#123")
    a2_hdr = login_and_get_headers(client, "a2@threatnexus.demo", "StrongPass#123")
    admin_hdr = login_and_get_headers(client, "incadmin@threatnexus.demo", "StrongPass#123")
    viewer_hdr = login_and_get_headers(client, "v1@threatnexus.demo", "StrongPass#123")
    other_hdr = login_and_get_headers(client, "other@threatnexus.demo", "StrongPass#123")

    inc = Incident(
        incident_id="INC-2026-7777",
        title="Test Incident",
        severity="HIGH",
        status="TRIAGED",
        priority=2,
        risk_score=70,
        org_id="default-org",
        extra_metadata={"notes": [], "playbook_steps": [{"id": "PB-1", "label": "Step 1", "completed": False}]},
    )
    db_session.add(inc)
    db_session.commit()

    # GAP-004: Viewer forbidden, lifecycle status forbidden in PATCH, valid PATCH logs diff
    assert client.patch("/api/incidents/INC-2026-7777", json={"priority": 1}, headers=viewer_hdr).status_code == 403
    assert client.patch("/api/incidents/INC-2026-7777", json={"status": "CLOSED"}, headers=a1_hdr).status_code == 422
    assert client.patch("/api/incidents/INC-2026-7777", json={"assigned_to": str(other_org.id)}, headers=a1_hdr).status_code == 404

    patched = client.patch(
        "/api/incidents/INC-2026-7777",
        json={"priority": 1, "severity": "CRITICAL", "assigned_to": str(admin.id)},
        headers=a1_hdr,
    )
    assert patched.status_code == 200
    assert patched.json()["priority"] == 1
    assert patched.json()["severity"] == "CRITICAL"

    # Cross-org BOLA blocked
    assert client.get("/api/incidents/INC-2026-7777", headers=other_hdr).status_code == 403

    # GAP-006: Add note as a1 -> a2 cannot edit/delete -> a1 or admin can edit/delete
    added = client.post("/api/incidents/INC-2026-7777/notes", json={"text": "Original note"}, headers=a1_hdr)
    assert added.status_code == 200
    note_id = added.json()["metadata"]["notes"][0]["id"]

    assert client.patch(
        f"/api/incidents/INC-2026-7777/notes/{note_id}", json={"text": "Hijack"}, headers=a2_hdr
    ).status_code == 403
    assert client.delete(
        f"/api/incidents/INC-2026-7777/notes/{note_id}", headers=a2_hdr
    ).status_code == 403

    edited = client.patch(
        f"/api/incidents/INC-2026-7777/notes/{note_id}", json={"text": "Updated by author"}, headers=a1_hdr
    )
    assert edited.status_code == 200
    assert edited.json()["metadata"]["notes"][0]["text"] == "Updated by author"

    pb = client.patch(
        "/api/incidents/INC-2026-7777/playbooks/PB-1", json={"completed": True}, headers=a1_hdr
    )
    assert pb.status_code == 200
    assert pb.json()["metadata"]["playbook_steps"][0]["completed"] is True

    deleted = client.delete(f"/api/incidents/INC-2026-7777/notes/{note_id}", headers=admin_hdr)
    assert deleted.status_code == 200
    assert deleted.json()["metadata"]["notes"] == []
    assert a1.id is not None


def test_gap007_persisted_reports_and_integrity_check(client: TestClient, db_session: Session):
    _seed_user(db_session, username="rptuser", email="rpt@threatnexus.demo", role="ANALYST")
    other_org = _seed_user(db_session, username="rptother", email="rptother@threatnexus.demo", role="ANALYST", org_id="org-two")
    hdr = login_and_get_headers(client, "rpt@threatnexus.demo", "StrongPass#123")
    other_hdr = login_and_get_headers(client, "rptother@threatnexus.demo", "StrongPass#123")

    inc = Incident(
        incident_id="INC-2026-8888",
        title="Report Incident",
        severity="HIGH",
        status="INVESTIGATING",
        priority=2,
        risk_score=65,
        org_id="default-org",
    )
    db_session.add(inc)
    db_session.commit()

    gen = client.post("/api/reports/incident/INC-2026-8888", headers=hdr)
    assert gen.status_code == 200
    assert gen.content.startswith(b"%PDF")

    listed = client.get("/api/reports", headers=hdr)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    row = listed.json()["rows"][0]
    rpt_code = row["report_code"]
    assert len(row["sha256"]) == 64

    # Cross-org download blocked
    assert client.get(f"/api/reports/{rpt_code}/download", headers=other_hdr).status_code == 403

    # Valid download succeeds
    dl = client.get(f"/api/reports/{rpt_code}/download", headers=hdr)
    assert dl.status_code == 200
    assert dl.content.startswith(b"%PDF")

    # Tampering stored PDF triggers 409 conflict
    rec = db_session.scalar(select(ReportRecord).where(ReportRecord.report_code == rpt_code))
    assert rec is not None
    stored = Path(rec.storage_path)
    stored.write_bytes(b"TAMPERED_BYTES")
    tamper_resp = client.get(f"/api/reports/{rpt_code}/download", headers=hdr)
    assert tamper_resp.status_code == 409

    # Cleanup generated test PDF
    stored.unlink(missing_ok=True)
    assert other_org.id is not None


def test_gap008_and_gap009_intel_catalog_settings_and_hashed_api_keys(
    client: TestClient, db_session: Session
):
    _seed_user(db_session, username="adm", email="adm@threatnexus.demo", role="ADMIN")
    _seed_user(db_session, username="anl", email="anl@threatnexus.demo", role="ANALYST")
    adm_hdr = login_and_get_headers(client, "adm@threatnexus.demo", "StrongPass#123")
    anl_hdr = login_and_get_headers(client, "anl@threatnexus.demo", "StrongPass#123")

    ioc = IOC(
        value="198.51.100.77",
        normalized_value="198.51.100.77",
        type="ipv4",
        confidence=0.9,
        risk_score=80,
        risk_level="CRITICAL",
    )
    db_session.add(ioc)
    db_session.flush()
    db_session.add(
        ThreatIntelligence(
            ioc_id=ioc.id,
            provider="DEMO / SYNTHETIC",
            threat_actor="APT-DEMO-07",
            malware_family="GlassBeacon (synthetic)",
            campaign="Operation Glass Harbor (synthetic)",
            confidence=0.92,
            is_synthetic=True,
        )
    )
    db_session.commit()

    feeds = client.get("/api/intelligence/feeds", headers=anl_hdr)
    assert feeds.status_code == 200
    assert any(f["health"] in {"NOT_CONFIGURED", "SYNTHETIC_FALLBACK"} for f in feeds.json()["rows"])

    actors = client.get("/api/intelligence/actors", headers=anl_hdr)
    assert actors.status_code == 200
    assert actors.json()["rows"][0]["name"] == "APT-DEMO-07"

    # GAP-009: Non-admin cannot change org_settings or rotate API keys
    assert (
        client.put(
            "/api/settings",
            json={"org_settings": {"api_timeout_ms": 5000, "min_alert_severity": "CRITICAL", "require_reauth_destructive": True}},
            headers=anl_hdr,
        ).status_code
        == 403
    )
    assert client.post("/api/settings/api-keys/rotate", json={"name": "primary"}, headers=anl_hdr).status_code == 403

    # Non-admin can save user_settings
    usave = client.put(
        "/api/settings",
        json={"user_settings": {"theme": "dim", "utc_timestamps": True, "notifications": {"criticalAlerts": True}}},
        headers=anl_hdr,
    )
    assert usave.status_code == 200
    assert usave.json()["user_settings"]["theme"] == "dim"

    # Admin rotates API key: returned ONCE, only SHA-256 stored in DB
    rot = client.post("/api/settings/api-keys/rotate", json={"name": "primary"}, headers=adm_hdr)
    assert rot.status_code == 200
    raw_token = rot.json()["one_time_token"]
    assert raw_token.startswith("tnx_")
    key_id = uuid.UUID(rot.json()["api_key"]["id"])

    db_key = db_session.get(ApiKey, key_id)
    assert db_key is not None
    assert db_key.key_hash == hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    assert raw_token not in db_key.key_hash

    # GET /api/settings never returns raw secret
    got = client.get("/api/settings", headers=adm_hdr)
    assert got.status_code == 200
    assert raw_token not in str(got.json())

    # Revoke key
    rev = client.delete(f"/api/settings/api-keys/{key_id}", headers=adm_hdr)
    assert rev.status_code == 200
    assert rev.json()["api_key"]["is_revoked"] is True

    # AuditLog recorded rotation & revocation
    logs = db_session.scalars(select(AuditLog)).all()
    actions = {entry.action for entry in logs}
    assert "API_KEY_ROTATED" in actions
    assert "API_KEY_REVOKED" in actions
