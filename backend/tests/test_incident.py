"""Tests for 7-Stage Incident Lifecycle, Safe Playbooks, Multi-Agent AI, and ReportLab PDF."""

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.incident import Incident, ResponseAction
from scripts.seed_database import seed_all
from tests.conftest import login_and_get_headers


def test_seven_stage_incident_lifecycle_and_reopen_rule(
    client: TestClient, db_session: Session
):
    seed_all(db_session)
    analyst_hdr = login_and_get_headers(client, "analyst@threatnexus.demo", "Analyst#Demo1")
    responder_hdr = login_and_get_headers(client, "responder@threatnexus.demo", "Responder#Demo1")

    # INC-2026-0037 starts at NEW; skipping to CONTAINED must fail with 400
    bad_skip = client.post(
        "/api/incidents/INC-2026-0037/transition",
        json={"next_status": "CONTAINED"},
        headers=analyst_hdr,
    )
    assert bad_skip.status_code == 400

    # Walk all 7 stages step-by-step: NEW -> TRIAGED -> INVESTIGATING -> CONTAINED -> ERADICATED -> RECOVERED -> CLOSED
    for next_stage in ("TRIAGED", "INVESTIGATING", "CONTAINED", "ERADICATED", "RECOVERED", "CLOSED"):
        ok = client.post(
            "/api/incidents/INC-2026-0037/transition",
            json={"next_status": next_stage, "comment": f"Advancing to {next_stage}"},
            headers=responder_hdr,
        )
        assert ok.status_code == 200, ok.text
        assert ok.json()["status"] == next_stage

    # Reopening CLOSED -> INVESTIGATING without written reason must fail
    no_reason = client.post(
        "/api/incidents/INC-2026-0037/transition",
        json={"next_status": "INVESTIGATING", "reason": "   "},
        headers=analyst_hdr,
    )
    assert no_reason.status_code == 400

    with_reason = client.post(
        "/api/incidents/INC-2026-0037/transition",
        json={"next_status": "INVESTIGATING", "reason": "New C2 telemetry observed"},
        headers=analyst_hdr,
    )
    assert with_reason.status_code == 200
    assert with_reason.json()["status"] == "INVESTIGATING"


def test_response_actions_rbac_and_playbooks(client: TestClient, db_session: Session):
    seed_all(db_session)
    analyst_hdr = login_and_get_headers(client, "analyst@threatnexus.demo", "Analyst#Demo1")
    responder_hdr = login_and_get_headers(client, "responder@threatnexus.demo", "Responder#Demo1")

    pb = client.get("/api/incidents/playbooks/malware", headers=analyst_hdr)
    assert pb.status_code == 200
    assert pb.json()["name"] == "malware"

    inc = db_session.scalar(select(Incident).where(Incident.incident_id == "INC-2026-0042"))
    action = db_session.scalar(
        select(ResponseAction).where(ResponseAction.incident_id == inc.id)
    )
    assert action is not None

    # ANALYST lacks incidents:respond permission -> 403
    denied = client.post(
        f"/api/incidents/INC-2026-0042/actions/{action.id}",
        json={"status": "SIMULATED"},
        headers=analyst_hdr,
    )
    assert denied.status_code == 403

    # RESPONDER succeeds
    allowed = client.post(
        f"/api/incidents/INC-2026-0042/actions/{action.id}",
        json={"status": "SIMULATED"},
        headers=responder_hdr,
    )
    assert allowed.status_code == 200
    assert allowed.json()["status"] == "SIMULATED"


def test_multi_agent_orchestration_and_pdf_dossier(client: TestClient, db_session: Session):
    seed_all(db_session)
    analyst_hdr = login_and_get_headers(client, "analyst@threatnexus.demo", "Analyst#Demo1")

    orch = client.post(
        "/api/investigation/INC-2026-0042/orchestrate",
        json={
            "narrative_input": "Outbound PowerShell beacon to 185.234.72.19 and LSASS dump on FINANCE-WKS-07"
        },
        headers=analyst_hdr,
    )
    assert orch.status_code == 200, orch.text
    data = orch.json()
    assert data["ai_mode"] == "deterministic_fallback"
    assert data["is_synthetic"] is True
    assert data["workers"]["report_reader"]["ioc_count"] >= 1
    assert data["workers"]["mitre_mapper"]["technique_count"] >= 2
    assert data["workers"]["incident_triage"]["priority"] == 1

    # ReportLab PDF generation
    pdf_resp = client.post("/api/reports/incident/INC-2026-0042", headers=analyst_hdr)
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")

    audit = db_session.scalar(
        select(AuditLog).where(AuditLog.action == "REPORT_GENERATED")
    )
    assert audit is not None
