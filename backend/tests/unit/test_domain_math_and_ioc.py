"""Pure unit tests for IOC normalization/validation, Risk Engine, Noisy-OR, EWMA, MITRE, and Filename sanitization."""

import math

import pytest

from app.services.correlation_engine import compute_noisy_or
from app.services.evidence_engine import sanitize_evidence_filename, validate_evidence_magic_bytes
from app.services.ioc_engine import normalize_and_validate_ioc
from app.services.mitre_engine import MITRE_TACTICS, sort_attack_path
from app.services.risk_engine import (
    compute_decay_factor,
    compute_ewma_burst,
    compute_rarity_score,
    evaluate_ioc_risk,
    get_severity_level,
)


def test_ioc_ipv4_ipv6_normalization_and_traps():
    # Leading-zero octal trap stripped safely to decimal IPv4
    octal = normalize_and_validate_ioc("010.0.0.1", expected_type="ipv4")
    assert octal.valid is True
    assert octal.normalized_value == "10.0.0.1"
    assert octal.is_private is True

    # Port stripped on IPv4
    with_port = normalize_and_validate_ioc("185.234.72.19:443", expected_type="ipv4")
    assert with_port.valid is True
    assert with_port.normalized_value == "185.234.72.19"
    assert with_port.is_private is False

    # RFC1918 flagged private
    priv = normalize_and_validate_ioc("10.20.4.42", expected_type="ipv4")
    assert priv.valid is True
    assert priv.is_private is True

    # Loopback / multicast / unspecified rejected
    for bad_ip in ("127.0.0.1", "0.0.0.0", "224.0.0.1", "::1"):
        res = normalize_and_validate_ioc(bad_ip)
        assert res.valid is False

    # IPv6 compressed lowercase
    v6 = normalize_and_validate_ioc("2001:0DB8:0000:0000:0000:0000:0000:0001")
    assert v6.valid is True
    assert v6.type == "ipv6"
    assert v6.normalized_value == "2001:db8::1"


def test_ioc_domain_url_hash_email_validation():
    # Domain refang, trailing dot, lowercase
    dom = normalize_and_validate_ioc("C2[.]GlassHarbor[.]Example.")
    assert dom.valid is True
    assert dom.type == "domain"
    assert dom.normalized_value == "c2.glassharbor.example"

    # IP-looking string must not validate as domain
    ip_as_dom = normalize_and_validate_ioc("185.234.72.19", expected_type="domain")
    assert ip_as_dom.valid is False

    # Label > 63 or total > 253 rejected
    long_label = "a" * 64 + ".example.com"
    assert normalize_and_validate_ioc(long_label, expected_type="domain").valid is False
    long_total = ".".join(["a" * 60] * 5) + ".com"
    assert len(long_total) > 253
    assert normalize_and_validate_ioc(long_total, expected_type="domain").valid is False

    # URL refang, default port strip, child extraction, dangerous schemes rejected
    url_res = normalize_and_validate_ioc("hxxps://Evil[.]Example:443/Stage2.bin")
    assert url_res.valid is True
    assert url_res.type == "url"
    assert url_res.normalized_value == "https://evil.example/Stage2.bin"
    assert any(c["type"] == "domain" and c["value"] == "evil.example" for c in url_res.child_iocs)

    for bad_scheme in ("javascript:alert(1)", "data:text/html,<script>alert(1)</script>"):
        assert normalize_and_validate_ioc(bad_scheme).valid is False

    # Hash prefix strip + empty-file SHA-256 flagged and rejected
    good_hash = normalize_and_validate_ioc("sha256:" + "a" * 64)
    assert good_hash.valid is True
    assert good_hash.type == "sha256"
    assert good_hash.normalized_value == "a" * 64

    empty_h = normalize_and_validate_ioc("sha256:E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")
    assert empty_h.valid is False
    assert empty_h.type == "sha256"
    assert "EMPTY_FILE_HASH" in empty_h.flags

    # Email extracts domain child IOC
    em = normalize_and_validate_ioc("Actor <verify@pay-portal.example>")
    assert em.valid is True
    assert em.type == "email"
    assert em.normalized_value == "verify@pay-portal.example"
    assert any(c["type"] == "domain" and c["value"] == "pay-portal.example" for c in em.child_iocs)


def test_risk_engine_caps_bands_decay_and_edge_cases():
    # Caps: 30/20/20/15/10/5, total <= 100
    full = evaluate_ioc_risk(
        {
            "ioc_type": "ipv4",
            "confidence": 1.0,
            "delta_days": 0.0,
            "delta_hours": 0.0,
            "feed_records": [{"weight": 1.0, "confidence": 1.0, "score": 1.0}],
            "asset_criticalities": [2.0, 0.5],
            "affected_hosts": 10,
            "ewma_series": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
            "current_event_count": 50,
            "total_hosts": 100,
            "hosts_with_entity": 1,
            "distinct_targets": 10,
            "has_yara_match": True,
            "has_malware_family": True,
            "has_active_campaign": True,
            "mitre_confidences": [1.0],
        }
    )
    b = full["breakdown"]
    assert 0 <= b["rep"] <= 30
    assert 0 <= b["asset"] <= 20
    assert 0 <= b["corr"] <= 20
    assert 0 <= b["mal"] <= 15
    assert 0 <= b["rec"] <= 10
    assert 0 <= b["mitre"] <= 5
    assert sum(b.values()) == full["risk_score"]
    assert full["risk_score"] <= 100

    # Severity band edges 24/25, 49/50, 74/75
    assert get_severity_level(24) == "LOW"
    assert get_severity_level(25) == "MEDIUM"
    assert get_severity_level(49) == "MEDIUM"
    assert get_severity_level(50) == "HIGH"
    assert get_severity_level(74) == "HIGH"
    assert get_severity_level(75) == "CRITICAL"

    # Zero enrichment must not divide by zero
    zero_res = evaluate_ioc_risk({"ioc_type": "domain", "feed_records": []})
    assert zero_res["risk_score"] >= 0
    assert zero_res["risk_level"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

    # Decay clock skew & half-life
    assert compute_decay_factor(-5.0, "ipv4") == 1.0
    assert math.isclose(compute_decay_factor(7.0, "ipv4"), 0.5, rel_tol=1e-6)

    # Max criticality not diluted by mean
    c_single = evaluate_ioc_risk({"asset_criticalities": [2.0], "affected_hosts": 1})["breakdown"]["asset"]
    c_with_vms = evaluate_ioc_risk(
        {"asset_criticalities": [2.0, 0.2, 0.2, 0.2, 0.2], "affected_hosts": 1}
    )["breakdown"]["asset"]
    assert c_single == c_with_vms

    # EWMA variance floor + cold-start + rarity single-host safe
    burst = compute_ewma_burst(series=[0, 0, 0, 0, 0, 0, 0, 0, 0, 0], current_count=5)
    assert math.isfinite(burst["z_score"])
    assert 0.0 <= burst["s_burst"] <= 1.0

    cold = compute_ewma_burst(series=[1, 2], current_count=3, prior_mean=2.0, prior_var=1.5)
    assert math.isfinite(cold["z_score"])

    assert 0.0 <= compute_rarity_score(total_hosts=0, hosts_with_entity=0) <= 1.0
    assert 0.0 <= compute_rarity_score(total_hosts=1, hosts_with_entity=1) <= 1.0


def test_noisy_or_reference_values_and_plane_flood_cap():
    flood = compute_noisy_or([{"plane": "NetworkFlow", "prob": 0.45} for _ in range(500)])
    assert flood["probability"] <= 0.85
    assert flood["score"] <= 85.0

    expected = {1: 45.0, 2: 69.75, 3: 83.36, 4: 90.85, 5: 94.97}
    planes = ["ThreatIntel", "EndpointProcess", "NetworkFlow", "MITRE Chain", "AIVerdict"]
    for m, exp_score in expected.items():
        res = compute_noisy_or([{"plane": planes[i], "prob": 0.45} for i in range(m)])
        assert abs(res["score"] - exp_score) <= 0.05


def test_mitre_kill_chain_ordering_has_14_tactics():
    assert len(MITRE_TACTICS) == 14
    unsorted = [
        {"technique_id": "T1041", "tactic_order": 13},
        {"technique_id": "T1566.001", "tactic_order": 3},
        {"technique_id": "T1059.001", "tactic_order": 4},
    ]
    ordered = sort_attack_path(unsorted)
    assert [t["tactic_order"] for t in ordered] == [3, 4, 13]


def test_evidence_filename_and_magic_byte_validation():
    assert sanitize_evidence_filename("../../etc/capture.pcap") == "capture.pcap"
    for bad in ("bad\x00.pcap", "payload.exe.txt", "shell.php.pdf", "script.js", "", ".."):
        with pytest.raises(ValueError):
            sanitize_evidence_filename(bad)

    with pytest.raises(ValueError):
        validate_evidence_magic_bytes(".pdf", b"NOT_A_PDF")
    with pytest.raises(ValueError):
        validate_evidence_magic_bytes(".pcap", b"MZ\x90\x00")
    validate_evidence_magic_bytes(".pdf", b"%PDF-1.4\n...")
