"""Tests for the 6-contributor explainable Risk Engine and Analytics API."""

import math

from fastapi.testclient import TestClient

from app.services.risk_engine import (
    compute_decay_factor,
    compute_ewma_burst,
    compute_feed_consensus,
    compute_rarity_score,
    evaluate_ioc_risk,
)
from tests.conftest import login_and_get_headers


def test_primary_scenario_risk_score_and_bounds():
    res = evaluate_ioc_risk(
        {
            "ioc_type": "ipv4",
            "confidence": 0.92,
            "delta_days": 1.25,
            "delta_hours": 2.0,
            "feed_records": [
                {"weight": 1.0, "confidence": 0.92, "score": 0.95},
                {"weight": 0.9, "confidence": 0.9, "score": 0.92},
            ],
            "asset_criticalities": [1.8, 1.3, 1.5],
            "affected_hosts": 3,
            "asset_names": ["FINANCE-WKS-07", "FINANCE-WKS-03", "GW-EDGE-01"],
            "ewma_series": [2, 3, 1, 4, 2, 3, 2, 5, 2, 3, 2, 4],
            "current_event_count": 14,
            "prior_mean": 2.5,
            "prior_var": 1.2,
            "total_hosts": 16,
            "hosts_with_entity": 1,
            "distinct_targets": 4,
            "has_yara_match": True,
            "has_malware_family": True,
            "has_active_campaign": True,
            "mitre_confidences": [0.95],
        }
    )
    assert res["risk_score"] >= 75
    assert res["risk_level"] == "CRITICAL"
    b = res["breakdown"]
    assert 0 <= b["rep"] <= 30
    assert 0 <= b["asset"] <= 20
    assert 0 <= b["corr"] <= 20
    assert 0 <= b["mal"] <= 15
    assert 0 <= b["rec"] <= 10
    assert 0 <= b["mitre"] <= 5
    assert sum(b.values()) == res["risk_score"]


def test_math_edge_cases_clock_skew_epsilon_cold_start_and_single_host():
    # Negative delta_days (clock skew) must clamp D(t) to 1.0
    assert compute_decay_factor(-5.0, "ipv4") == 1.0
    assert math.isclose(compute_decay_factor(7.0, "ipv4"), 0.5, rel_tol=1e-6)
    assert compute_decay_factor(30.0, "sha256") > compute_decay_factor(30.0, "ipv4")

    # Zero feed records returns 0 cleanly
    assert compute_feed_consensus([]) == 0.0

    # Constant zero traffic doesn't divide by zero due to sigmaMin2 = 0.25
    ewma = compute_ewma_burst(series=[0, 0, 0], current_count=1, prior_mean=0.0, prior_var=0.0)
    assert math.isfinite(ewma["z_score"])
    assert 0.0 < ewma["s_burst"] < 1.0

    # Single-host environment rarity never divides by ln(1) = 0
    assert 0.0 <= compute_rarity_score(total_hosts=1, hosts_with_entity=1) <= 1.0
    assert compute_rarity_score(total_hosts=0, hosts_with_entity=0) == 0.0


def test_max_asset_criticality_not_diluted():
    single_crit = evaluate_ioc_risk({"asset_criticalities": [2.0], "affected_hosts": 1})
    with_benign = evaluate_ioc_risk({"asset_criticalities": [2.0, 0.2, 0.2, 0.2], "affected_hosts": 1})
    assert single_crit["breakdown"]["asset"] == with_benign["breakdown"]["asset"]


def test_analytics_risk_evaluate_and_overview_endpoints(client: TestClient, seeded_users):
    hdr = login_and_get_headers(client, "viewer@threatnexus.demo", "Viewer#Test123")
    r_eval = client.post(
        "/api/analytics/risk-evaluate",
        json={"ioc_type": "domain", "confidence": 0.9, "has_malware_family": True},
        headers=hdr,
    )
    assert r_eval.status_code == 200
    assert r_eval.json()["breakdown"]["mal"] == 10

    r_ov = client.get("/api/analytics/overview", headers=hdr)
    assert r_ov.status_code == 200
    assert "counts" in r_ov.json()
