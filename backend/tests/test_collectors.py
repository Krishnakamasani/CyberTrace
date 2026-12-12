"""Tests for MISP, STIX/TAXII, and generic feed collectors + synthetic fallback."""

import asyncio

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.integrations.misp import MispCollector, validate_external_collector_url
from app.integrations.stix_taxii import StixTaxiiCollector, parse_stix_bundle
from app.models.audit_log import AuditLog
from app.models.threat_intel import ThreatIntelligence
from app.services.enrichment import ThreatFeedCollector
from tests.conftest import login_and_get_headers


def test_collector_ssrf_guard():
    with pytest.raises(ValueError):
        validate_external_collector_url("file:///etc/passwd")
    with pytest.raises(ValueError):
        validate_external_collector_url("http://127.0.0.1:8080/feed")
    with pytest.raises(ValueError):
        validate_external_collector_url("http://169.254.169.254/latest/meta-data/")


def test_misp_stix_and_feed_collectors_synthetic_fallback():
    misp_records, misp_fb = asyncio.run(MispCollector(misp_url="", api_key="").collect())
    assert misp_fb is True
    assert len(misp_records) >= 3
    assert all(r.is_synthetic for r in misp_records)

    stix_records, stix_fb = asyncio.run(StixTaxiiCollector(taxii_url="").collect())
    assert stix_fb is True
    assert len(stix_records) >= 3
    assert any(r.normalized_value == "185.234.72.19" for r in stix_records)

    feed_records, feed_fb = asyncio.run(ThreatFeedCollector(feed_urls=[]).collect())
    assert feed_fb is True
    assert len(feed_records) >= 5  # Builtin + sample_iocs.json


def test_custom_stix2_bundle_parsing():
    bundle = {
        "type": "bundle",
        "id": "bundle--11111111-1111-4111-8111-111111111111",
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--11111111-1111-4111-8111-111111111112",
                "created": "2026-12-01T00:00:00.000Z",
                "modified": "2026-12-01T00:00:00.000Z",
                "pattern": "[domain-name:value = 'Evil-Relay.Example.']",
                "pattern_type": "stix",
                "valid_from": "2026-12-01T00:00:00.000Z",
                "confidence": 85,
            }
        ],
    }
    parsed = parse_stix_bundle(bundle, is_synthetic=False)
    assert len(parsed) == 1
    assert parsed[0].normalized_value == "evil-relay.example"
    assert parsed[0].ioc_type == "domain"


def test_intelligence_sync_endpoint_persists_iocs_intel_and_audit(
    client: TestClient, db_session: Session, seeded_users
):
    analyst_hdr = login_and_get_headers(client, "analyst@threatnexus.demo", "Analyst#Test123")
    resp = client.post(
        "/api/intelligence/sync",
        json={"sources": ["misp", "stix_taxii", "feed"]},
        headers=analyst_hdr,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["is_synthetic"] is True
    assert body["created_iocs"] >= 5
    assert body["intel_records_added"] >= 9

    intel_rows = db_session.scalars(select(ThreatIntelligence)).all()
    assert len(intel_rows) == body["intel_records_added"]

    audit = db_session.scalar(
        select(AuditLog).where(AuditLog.action == "THREAT_FEED_SYNCED")
    )
    assert audit is not None
