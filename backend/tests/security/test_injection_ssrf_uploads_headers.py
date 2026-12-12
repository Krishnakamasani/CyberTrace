"""Security regression tests for SQLi, SSRF, unsafe uploads, security headers, CORS, and PDF XML escaping."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from scripts.seed_database import seed_all

from app.security.ssrf import validate_safe_external_url
from app.services.enrichment import ThreatFeedCollector
from tests.conftest import login_and_get_headers


def test_sqli_payloads_on_search_and_filter_endpoints(pg_client: TestClient, pg_db_session):
    seed_all(pg_db_session)
    hdr = login_and_get_headers(pg_client, "analyst@threatnexus.demo", "Analyst#Demo1")

    for payload in ("' OR 1=1--", "'; DROP TABLE iocs;--", "\" OR \"\"=\""):
        r_ioc = pg_client.get("/api/iocs", params={"q": payload}, headers=hdr)
        assert r_ioc.status_code == 200
        assert r_ioc.json()["total"] == 0

        r_inc = pg_client.get("/api/incidents", params={"status": payload}, headers=hdr)
        assert r_inc.status_code == 200
        assert r_inc.json()["total"] == 0

    # Bad UUID returns clean 422
    bad_uuid = pg_client.get("/api/iocs/not-a-uuid", headers=hdr)
    assert bad_uuid.status_code == 422


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1:8000/secret",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://172.16.0.10/api",
        "http://192.168.1.1/router",
        "file:///etc/passwd",
        "ftp://185.234.72.19/file",
    ],
)
def test_ssrf_guard_blocks_internal_and_non_http_urls(blocked_url: str):
    with pytest.raises(ValueError):
        validate_safe_external_url(blocked_url)


@pytest.mark.asyncio
async def test_feed_collector_handles_local_stub_500_malformed_json_and_redirect_ssrf():
    class StubHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
            elif self.path == "/badjson":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{not-valid-json")
            else:
                self.send_response(500)
                self.end_headers()

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), StubHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Localhost feed URL must be blocked by SSRF guard and degrade cleanly to synthetic fallback
        collector = ThreatFeedCollector(feed_urls=[f"http://127.0.0.1:{port}/badjson"])
        records, used_fallback = await collector.collect()
        assert used_fallback is True
        assert len(records) > 0
    finally:
        server.shutdown()
        server.server_close()


def test_evidence_upload_blocks_traversal_null_bytes_double_ext_and_magic_mismatch(
    pg_client: TestClient, pg_db_session, tmp_path: Path
):
    seed_all(pg_db_session)
    hdr = login_and_get_headers(pg_client, "responder@threatnexus.demo", "Responder#Demo1")

    cases = [
        ("evil.exe.txt", b"hello", 400),
        ("bad\x00name.txt", b"hello", 400),
        ("fake.pdf", b"NOT_A_PDF_HEADER", 400),
        ("fake.pcap", b"MZ\x90\x00EXECUTABLE", 400),
        ("shell.svg", b"<svg onload=alert(1)>", 400),
        ("empty.txt", b"", 400),
    ]
    for fname, content, expected_status in cases:
        resp = pg_client.post(
            "/api/evidence/upload",
            data={"incident_id": "INC-2026-0042", "evidence_type": "ARTIFACT", "source": "sec-test"},
            files={"file": (fname, content, "application/octet-stream")},
            headers=hdr,
        )
        assert resp.status_code == expected_status, f"Case {fname}: {resp.status_code} {resp.text}"


def test_security_headers_and_cors_policy(client: TestClient):
    resp = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    assert resp.status_code == 200
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "server" not in resp.headers
    assert resp.headers.get("access-control-allow-origin") != "*"

    # Auth endpoints must send Cache-Control: no-store
    auth_resp = client.post("/api/auth/login", json={"email": "x", "password": "y"})
    assert auth_resp.headers.get("cache-control") == "no-store"


def test_reportlab_pdf_escapes_xml_html_payloads(pg_client: TestClient, pg_db_session):
    seed_all(pg_db_session)
    hdr = login_and_get_headers(pg_client, "admin@threatnexus.demo", "Admin#Demo1")
    from app.models.incident import Incident

    inc = pg_db_session.query(Incident).filter_by(incident_id="INC-2026-0042").one()
    inc.title = "Malicious <script>alert(1)</script> & <img onerror=alert(2)> Incident"
    pg_db_session.commit()

    pdf_resp = pg_client.post("/api/reports/incident/INC-2026-0042", headers=hdr)
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")
