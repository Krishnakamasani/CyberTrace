"""Tests for Plane-Grouped Noisy-OR Correlation, MITRE Kill-Chain, and 5-Scenario Seed."""

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.event import Event
from app.models.incident import Incident
from app.models.ioc import IOC
from app.services.correlation_engine import compute_noisy_or
from app.services.mitre_engine import compute_mitre_confidence, map_text_to_techniques, sort_attack_path
from scripts.seed_database import seed_all
from tests.conftest import login_and_get_headers


def test_noisy_or_prevents_single_plane_flood_and_rewards_cross_plane():
    # 500 identical weak pings on a single plane must remain bounded <= 0.85 (and < 75 for weak signals)
    flood_signals = [{"plane": "NetworkFlow", "prob": 0.10} for _ in range(500)]
    flood_res = compute_noisy_or(flood_signals)
    assert flood_res["probability"] <= 0.85
    assert flood_res["score"] < 75.0
    assert flood_res["meets_incident_threshold"] is False

    # Even 500 strong alerts on one plane stay capped at 85.0 (1 plane)
    max_single = compute_noisy_or([{"plane": "NetworkFlow", "prob": 0.85} for _ in range(50)])
    assert max_single["probability"] <= 0.85

    # Corroboration across 4 orthogonal planes reliably crosses 75+
    cross_plane = compute_noisy_or(
        [
            {"plane": "ThreatIntel", "prob": 0.55},
            {"plane": "EndpointProcess", "prob": 0.55},
            {"plane": "NetworkFlow", "prob": 0.55},
            {"plane": "MITRE Chain", "prob": 0.55},
        ]
    )
    assert cross_plane["score"] >= 75.0
    assert cross_plane["meets_incident_threshold"] is True


def test_mitre_confidence_and_kill_chain_ordering():
    conf = compute_mitre_confidence(
        matched_rule_weights=[1.0, 0.9],
        all_rule_weights=[1.0, 0.9, 0.8],
        context_vector=[0.9, 0.85, 0.85, 0.9],
        technique_vector=[0.95, 0.85, 0.85, 0.95],
    )
    assert 0.5 < conf <= 1.0

    mapped = map_text_to_techniques(
        "Spearphishing attachment launched PowerShell encodedcommand then LSASS credential dump and C2 HTTPS beacon"
    )
    orders = [m["tactic_order"] for m in mapped]
    assert orders == sorted(orders)
    assert any(m["technique_id"] == "T1071.001" for m in mapped)

    unordered = [
        {"technique_id": "T1041", "tactic_id": "TA0010", "tactic_order": 13},
        {"technique_id": "T1566.001", "tactic_id": "TA0001", "tactic_order": 3},
    ]
    ordered = sort_attack_path(unordered)
    assert [t["technique_id"] for t in ordered] == ["T1566.001", "T1041"]


def test_seed_database_five_coherent_scenarios_and_idempotency(db_session: Session):
    first = seed_all(db_session)
    assert first["scenarios"] == 5
    incidents = db_session.scalars(select(Incident)).all()
    assert len(incidents) == 5

    primary = db_session.scalar(select(Incident).where(Incident.incident_id == "INC-2026-0042"))
    assert primary is not None
    assert primary.risk_score >= 75
    assert primary.severity == "CRITICAL"

    primary_ioc = db_session.scalar(select(IOC).where(IOC.normalized_value == "185.234.72.19"))
    assert primary_ioc is not None
    assert primary_ioc.risk_score >= 75

    # Re-running seed_all must not duplicate incidents or users
    seed_all(db_session)
    assert len(db_session.scalars(select(Incident)).all()) == 5


def test_correlate_ioc_auto_creates_incident(client: TestClient, db_session: Session, seeded_users):
    asset = Asset(hostname="TEST-APP-01", asset_type="server", criticality=1.9)
    ioc = IOC(value="198.51.100.99", normalized_value="198.51.100.99", type="ipv4", risk_score=85, risk_level="CRITICAL")
    db_session.add_all([asset, ioc])
    db_session.flush()
    db_session.add_all(
        [
            Event(event_type="EDR Process", severity="CRITICAL", plane="EndpointProcess", signal_prob=0.7, ioc_id=ioc.id, asset_id=asset.id),
            Event(event_type="C2 Flow", severity="CRITICAL", plane="NetworkFlow", signal_prob=0.7, ioc_id=ioc.id, asset_id=asset.id),
        ]
    )
    db_session.commit()

    hdr = login_and_get_headers(client, "analyst@threatnexus.demo", "Analyst#Test123")
    resp = client.post(f"/api/incidents/correlate/{ioc.id}", headers=hdr)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["noisy_or"]["meets_incident_threshold"] is True
    assert body["incident_id"] is not None
