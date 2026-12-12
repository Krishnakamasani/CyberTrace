"""Tests for Digital Forensics, Scapy PCAP, YARA fallback, Parsers, and SHA-256 Custody."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from scapy.all import DNS, DNSQR, IP, TCP, UDP, wrpcap
from sqlalchemy.orm import Session

from app.integrations.scapy import analyze_pcap_file
from app.integrations.yara import scan_bytes_with_yara
from forensics.parsers.browser_artifacts import parse_browser_artifacts
from forensics.parsers.linux_logs import parse_linux_logs
from forensics.parsers.windows_events import parse_windows_events
from scripts.seed_database import seed_all
from tests.conftest import login_and_get_headers


def test_scapy_pcap_analysis_and_yara_fallback(tmp_path: Path):
    pcap_path = tmp_path / "sample_beacon.pcap"
    pkts = [
        IP(src="10.20.4.42", dst="185.234.72.19") / TCP(sport=51234, dport=443),
        IP(src="10.20.4.42", dst="8.8.8.8") / UDP(sport=53000, dport=53) / DNS(qd=DNSQR(qname="c2-relay.glassharbor.example")),
    ]
    wrpcap(str(pcap_path), pkts)

    pcap_res = analyze_pcap_file(pcap_path)
    assert pcap_res["ok"] is True
    assert pcap_res["packet_count"] == 2
    assert "c2-relay.glassharbor.example" in pcap_res["dns_queries"]
    extracted_vals = {i["normalized_value"] for i in pcap_res["extracted_iocs"]}
    assert "185.234.72.19" in extracted_vals
    assert "c2-relay.glassharbor.example" in extracted_vals

    yara_res = scan_bytes_with_yara(b"powershell -EncodedCommand ZQBjAGgAbwA= GlassBeacon 185.234.72.19")
    assert yara_res["ok"] is True
    matched_rules = {m["rule"] for m in yara_res["matches"]}
    assert "rule_glassbeacon_c2_tls" in matched_rules
    assert "rule_harbordropper_ps" in matched_rules


def test_windows_linux_and_browser_parsers():
    win = parse_windows_events(
        '[{"EventID": 4688, "Computer": "FINANCE-WKS-07", "Message": "powershell connecting to 185.234.72.19"}]'
    )
    assert win["events"][0]["label"] == "ProcessCreation"
    assert any(i["normalized_value"] == "185.234.72.19" for i in win["iocs"])

    with pytest.raises(ValueError):
        parse_windows_events('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Event/>')

    lin = parse_linux_logs("Dec 11 10:15:01 VPN-GW-02 sshd[1234]: Failed password for admin from 203.0.113.44 port 22")
    assert lin["events"][0]["category"] == "auth_failure"
    assert any(i["normalized_value"] == "203.0.113.44" for i in lin["iocs"])

    br = parse_browser_artifacts('[{"url": "hxxps://cdn-update.glassharbor[.]example/stage2.bin", "title": "Update"}]')
    assert any(i["normalized_value"] == "https://cdn-update.glassharbor.example/stage2.bin" for i in br["iocs"])


def test_evidence_upload_sanitization_sha256_verification_and_timeline(
    client: TestClient, db_session: Session, tmp_path: Path
):
    seed_all(db_session)
    responder_hdr = login_and_get_headers(client, "responder@threatnexus.demo", "Responder#Demo1")

    pcap_file = tmp_path / "capture.pcap"
    wrpcap(str(pcap_file), [IP(src="10.20.4.42", dst="185.234.72.19") / TCP(dport=443)])

    # Path traversal filename must be stripped via Path(name).name
    upload = client.post(
        "/api/evidence/upload",
        data={"incident_id": "INC-2026-0042", "evidence_type": "PCAP", "source": "FINANCE-WKS-07"},
        files={"file": ("../../malicious_path/capture.pcap", pcap_file.read_bytes(), "application/octet-stream")},
        headers=responder_hdr,
    )
    assert upload.status_code == 201, upload.text
    evd = upload.json()
    assert evd["filename"] == "capture.pcap"
    assert evd["integrity_status"] == "VERIFIED"
    evd_id = evd["id"]

    # Clean up stored file after inspection test
    inspect_resp = client.post(f"/api/forensics/inspect/{evd_id}", headers=responder_hdr)
    assert inspect_resp.status_code == 200
    assert inspect_resp.json()["parser"]["ok"] is True

    # Tampered SHA-256 verification must fail constant-time check
    tampered = client.post(
        f"/api/evidence/{evd_id}/verify",
        json={"sha256": "a" * 64},
        headers=responder_hdr,
    )
    assert tampered.status_code == 200
    assert tampered.json()["integrity_status"] == "INTEGRITY CHECK FAILED"

    # Re-verify against real disk artifact restores VERIFIED
    restored = client.post(f"/api/evidence/{evd_id}/verify", headers=responder_hdr)
    assert restored.status_code == 200
    assert restored.json()["integrity_status"] == "VERIFIED"

    # Timeline merges incident, telemetry events, custody steps, and response actions
    tl = client.get("/api/forensics/timeline/INC-2026-0042", headers=responder_hdr)
    assert tl.status_code == 200
    categories = {e["category"] for e in tl.json()["timeline"]}
    assert {"INCIDENT", "TELEMETRY_EVENT", "EVIDENCE_CUSTODY", "RESPONSE_ACTION"}.issubset(categories)

    # Clean up uploaded test file from evidence/storage
    from app.models.evidence import Evidence
    evd_row = db_session.get(Evidence, __import__("uuid").UUID(evd_id))
    if evd_row and evd_row.storage_path:
        Path(evd_row.storage_path).unlink(missing_ok=True)
