"""Real PostgreSQL 16 integration tests (Alembic migrations, concurrency, lifecycle, forensics, analytics)."""

from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient
from scripts.seed_database import seed_all
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from alembic import command
from app.integrations.scapy import analyze_pcap_file
from app.integrations.yara import scan_bytes_with_yara
from app.models.audit_log import AuditLog
from app.models.ioc import IOC
from app.services.ioc_engine import upsert_ioc
from tests.conftest import login_and_get_headers


def test_alembic_second_upgrade_is_noop(pg_test_database):
    command.upgrade(pg_test_database["alembic_cfg"], "head")
    with pg_test_database["engine"].connect() as conn:
        rev = conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one()
    assert rev == "0002_gaps_org_reports_settings"


def test_postgres_concurrent_ioc_deduplication_single_row(pg_test_database, pg_db_session: Session):
    seed_all(pg_db_session)
    SessionMaker = sessionmaker(bind=pg_test_database["engine"], autocommit=False, autoflush=False)

    def _insert_worker():
        with SessionMaker() as s:
            upsert_ioc(s, raw_value="198.51.100.200", expected_type="ipv4", confidence=0.88, risk_score=77, commit=True)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_insert_worker)
        f2 = pool.submit(_insert_worker)
        f1.result()
        f2.result()

    rows = pg_db_session.scalars(
        select(IOC).where(IOC.normalized_value == "198.51.100.200", IOC.type == "ipv4")
    ).all()
    assert len(rows) == 1
    assert rows[0].sighting_count == 2


def test_incident_lifecycle_gates_audit_logs_and_role_checks(pg_client: TestClient, pg_db_session: Session):
    seed_all(pg_db_session)
    analyst_hdr = login_and_get_headers(pg_client, "analyst@threatnexus.demo", "Analyst#Demo1")
    viewer_hdr = login_and_get_headers(pg_client, "viewer@threatnexus.demo", "Viewer#Demo1")

    # Viewer cannot transition
    assert (
        pg_client.post(
            "/api/incidents/INC-2026-0037/transition",
            json={"next_status": "TRIAGED"},
            headers=viewer_hdr,
        ).status_code
        == 403
    )

    # Skipping NEW -> CONTAINED rejected
    skip = pg_client.post(
        "/api/incidents/INC-2026-0037/transition",
        json={"next_status": "CONTAINED"},
        headers=analyst_hdr,
    )
    assert skip.status_code == 400

    # Legal forward progression NEW -> TRIAGED -> ... -> CLOSED
    for stage in ("TRIAGED", "INVESTIGATING", "CONTAINED", "ERADICATED", "RECOVERED", "CLOSED"):
        r = pg_client.post(
            "/api/incidents/INC-2026-0037/transition",
            json={"next_status": stage, "comment": f"Advance to {stage}"},
            headers=analyst_hdr,
        )
        assert r.status_code == 200, f"Stage {stage}: {r.text}"
        assert r.json()["status"] == stage

    # Backward transition CLOSED -> RECOVERED rejected
    back = pg_client.post(
        "/api/incidents/INC-2026-0037/transition",
        json={"next_status": "RECOVERED"},
        headers=analyst_hdr,
    )
    assert back.status_code == 400

    # Reopening CLOSED without reason rejected; with reason succeeds
    no_reason = pg_client.post(
        "/api/incidents/INC-2026-0037/transition",
        json={"next_status": "INVESTIGATING", "reason": ""},
        headers=analyst_hdr,
    )
    assert no_reason.status_code == 400
    reopened = pg_client.post(
        "/api/incidents/INC-2026-0037/transition",
        json={"next_status": "INVESTIGATING", "reason": "New C2 telemetry observed"},
        headers=analyst_hdr,
    )
    assert reopened.status_code == 200
    assert reopened.json()["status"] == "INVESTIGATING"

    # AuditLog rows written for transitions
    actions = pg_db_session.scalars(
        select(AuditLog.action).where(AuditLog.resource_id == "INC-2026-0037")
    ).all()
    assert "INCIDENT_TRIAGED" in actions
    assert "INCIDENT_CLOSED" in actions


def test_evidence_chunked_hash_malformed_pcap_and_pdf_report(
    pg_client: TestClient, pg_db_session: Session, tmp_path: Path
):
    seed_all(pg_db_session)
    responder_hdr = login_and_get_headers(pg_client, "responder@threatnexus.demo", "Responder#Demo1")

    # Malformed PCAP does not crash analyzer
    bad_pcap = tmp_path / "truncated.pcap"
    bad_pcap.write_bytes(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00TRUNCATED_GARBAGE")
    res = analyze_pcap_file(bad_pcap)
    assert isinstance(res, dict)
    assert "ok" in res

    # YARA scan returns deterministic structure
    yara_res = scan_bytes_with_yara(b"powershell -EncodedCommand ZQBjAGgAbwA=", timeout_sec=1.0)
    assert yara_res["ok"] is True

    # Upload valid log evidence and verify chunked SHA-256 matches hashlib.sha256
    payload = b"2026-12-12T10:00:00Z beacon 185.234.72.19\n" * 5000
    expected_sha = hashlib.sha256(payload).hexdigest()
    up = pg_client.post(
        "/api/evidence/upload",
        data={"incident_id": "INC-2026-0042", "evidence_type": "LOG", "source": "FINANCE-WKS-07"},
        files={"file": ("beacon_trace.log", payload, "text/plain")},
        headers=responder_hdr,
    )
    assert up.status_code == 201, up.text
    evd = up.json()
    assert evd["sha256"] == expected_sha
    assert evd["integrity_status"] == "VERIFIED"

    # Tamper 1 byte verification -> INTEGRITY CHECK FAILED
    tamper_hex = ("0" if expected_sha[0] != "0" else "1") + expected_sha[1:]
    fail_verify = pg_client.post(
        f"/api/evidence/{evd['id']}/verify",
        json={"sha256": tamper_hex},
        headers=responder_hdr,
    )
    assert fail_verify.status_code == 200
    assert fail_verify.json()["integrity_status"] == "INTEGRITY CHECK FAILED"

    # PDF report contains %PDF and incident ID
    pdf_resp = pg_client.post("/api/reports/incident/INC-2026-0042", headers=responder_hdr)
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")
    assert len(pdf_resp.content) > 500

    # Clean up disk file
    from app.models.evidence import Evidence
    row = pg_db_session.get(Evidence, __import__("uuid").UUID(evd["id"]))
    if row and row.storage_path:
        Path(row.storage_path).unlink(missing_ok=True)


def test_analytics_overview_matches_seeded_db_and_pagination_contract(
    pg_client: TestClient, pg_db_session: Session
):
    seed_all(pg_db_session)
    hdr = login_and_get_headers(pg_client, "viewer@threatnexus.demo", "Viewer#Demo1")

    ov = pg_client.get("/api/analytics/overview", headers=hdr)
    assert ov.status_code == 200
    counts = ov.json()["counts"]
    assert counts["iocs"] >= 5
    assert counts["incidents"] == 5
    assert counts["evidence"] == 5

    # Pagination boundaries
    page1 = pg_client.get("/api/iocs", params={"page": 1, "page_size": 2}, headers=hdr)
    assert page1.status_code == 200
    assert len(page1.json()["rows"]) <= 2
    assert pg_client.get("/api/iocs", params={"page": 0}, headers=hdr).status_code == 422
    assert pg_client.get("/api/iocs", params={"page_size": 999}, headers=hdr).status_code == 422
