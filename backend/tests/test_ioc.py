"""Tests for regex/IDNA/RFC IOC detection, normalization, and ON CONFLICT upsert."""

from detection.detectors.domain_detector import validate_domain
from detection.detectors.email_detector import validate_email
from detection.detectors.hash_detector import validate_hash
from detection.detectors.ip_detector import validate_ip
from detection.detectors.url_detector import validate_url
from fastapi.testclient import TestClient

from app.services.ioc_engine import detect_iocs_in_text, normalize_and_validate_ioc
from tests.conftest import login_and_get_headers


def test_ipv4_and_ipv6_normalization_and_edge_cases():
    # Octal trap + port strip
    v4 = validate_ip("010.001.002.003:443")
    assert v4["valid"] is True
    assert v4["normalized_value"] == "10.1.2.3"
    assert v4["is_private"] is True

    # Defanged public IPv4
    pub = normalize_and_validate_ioc("185[.]234(.)72[.]19:8443")
    assert pub.valid is True
    assert pub.type == "ipv4"
    assert pub.normalized_value == "185.234.72.19"
    assert pub.is_private is False

    # Rejected special ranges
    assert validate_ip("127.0.0.1")["valid"] is False
    assert validate_ip("0.0.0.0")["valid"] is False
    assert validate_ip("224.0.0.1")["valid"] is False

    # RFC 5952 IPv6 canonicalization + bracket/port strip
    v6 = normalize_and_validate_ioc("[2001:0DB8:0000:0000:0000:0000:0000:0042]:443")
    assert v6.valid is True
    assert v6.type == "ipv6"
    assert v6.normalized_value == "2001:db8::42"

    # Loopback IPv6 rejected
    assert normalize_and_validate_ioc("::1").valid is False


def test_domain_idna_and_rfc_validation():
    idn = validate_domain("münchen[.]DE.")
    assert idn["valid"] is True
    assert idn["normalized_value"] == "xn--mnchen-3ya.de"

    # Reject pure IP as domain and oversized labels / numeric TLDs
    assert validate_domain("185.234.72.19")["valid"] is False
    assert validate_domain("bad.123")["valid"] is False
    assert validate_domain(("a" * 64) + ".example")["valid"] is False


def test_url_ssrf_guard_and_child_extraction():
    url_res = validate_url("hxxps://C2-Relay.GlassHarbor[.]Example:443/stage2/drop.bin?a=1")
    assert url_res["valid"] is True
    assert url_res["normalized_value"] == "https://c2-relay.glassharbor.example/stage2/drop.bin?a=1"
    assert url_res["child_iocs"] == [{"value": "c2-relay.glassharbor.example", "type": "domain"}]

    assert validate_url("javascript:alert(1)")["valid"] is False
    assert validate_url("file:///etc/passwd")["valid"] is False
    assert validate_url("http://localhost:8000/admin")["valid"] is False
    assert validate_url("http://127.0.0.1/secret")["valid"] is False


def test_hashes_and_empty_file_hash_guard():
    h = validate_hash("SHA256:9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08", "sha256")
    assert h["valid"] is True
    assert h["normalized_value"] == "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

    empty_sha256 = validate_hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256")
    assert empty_sha256["valid"] is False
    assert "EMPTY_FILE_HASH" in empty_sha256["flags"]

    zero_md5 = validate_hash("0" * 32, "md5")
    assert zero_md5["valid"] is False


def test_email_rfc5322_and_bulk_text_detection():
    em = validate_email('"Finance Lure" <Invoice.Verify[@]Pay-Portal[.]Example>')
    assert em["valid"] is True
    assert em["normalized_value"] == "Invoice.Verify@pay-portal.example"
    assert em["child_iocs"] == [{"value": "pay-portal.example", "type": "domain"}]

    sample_log = (
        "Alert beacon to 185[.]234[.]72[.]19:443 from hxxps://cdn.evil-demo[.]example/bin "
        "contacting soc[@]evil-demo[.]example hash sha256: e4d909c290d0fb1ca068ffaddf22cbd0"
    )
    extracted = detect_iocs_in_text(sample_log)
    found_pairs = {(i.normalized_value, i.type) for i in extracted}
    assert ("185.234.72.19", "ipv4") in found_pairs
    assert ("https://cdn.evil-demo.example/bin", "url") in found_pairs
    assert ("soc@evil-demo.example", "email") in found_pairs
    assert ("e4d909c290d0fb1ca068ffaddf22cbd0", "md5") in found_pairs


def test_ioc_upsert_deduplication_and_sighting_increment(client: TestClient, seeded_users):
    headers = login_and_get_headers(client, "analyst@threatnexus.demo", "Analyst#Test123")

    first = client.post(
        "/api/iocs",
        json={"value": "185.234.72.19", "risk_score": 87, "tags": ["c2"]},
        headers=headers,
    )
    assert first.status_code == 201
    assert first.json()["created"] is True
    assert first.json()["ioc"]["sighting_count"] == 1

    # Resubmit defanged variant with port -> normalizes to same key and increments sighting_count
    second = client.post(
        "/api/iocs",
        json={"value": "185[.]234[.]72[.]19:443", "risk_score": 87, "tags": ["beacon"]},
        headers=headers,
    )
    assert second.status_code == 201
    assert second.json()["created"] is False
    assert second.json()["ioc"]["sighting_count"] == 2
    assert set(second.json()["ioc"]["tags"]) == {"beacon", "c2"}
