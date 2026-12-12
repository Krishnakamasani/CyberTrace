"""Deterministic & Explainable 6-Contributor IOC Risk Engine (R_ioc in [0, 100])."""

from __future__ import annotations

import math
from typing import Any

EPSILON = 1e-6

RISK_CAPS: dict[str, int] = {
    "rep": 30,
    "asset": 20,
    "corr": 20,
    "mal": 15,
    "rec": 10,
    "mitre": 5,
}

HALF_LIFE_DAYS: dict[str, float] = {
    "ipv4": 7.0,
    "ipv6": 7.0,
    "domain": 30.0,
    "md5": 180.0,
    "sha1": 180.0,
    "sha256": 180.0,
    "url": 14.0,
    "email": 30.0,
}

ASSET_ALPHA = 0.8
ASSET_HOSTS_REF = 3.0

EWMA_BETA = 0.2
EWMA_SIGMA_MIN2 = 0.25
EWMA_TAU_Z = 3.0
EWMA_COLD_START_N = 10

CORR_WEIGHTS = {"burst": 0.45, "rare": 0.35, "graph": 0.20}
GRAPH_GAMMA = 0.5
RECENCY_TAU_HOURS = 72.0


def _js_round(value: float) -> int:
    """Round non-negative floats half-up to match frontend Math.round parity."""
    if value <= 0:
        return 0
    return int(math.floor(value + 0.5))


def get_severity_level(score: int | float) -> str:
    """Map [0..100] risk score to LOW / MEDIUM / HIGH / CRITICAL."""
    s = max(0, min(100, _js_round(float(score))))
    if s >= 75:
        return "CRITICAL"
    if s >= 50:
        return "HIGH"
    if s >= 25:
        return "MEDIUM"
    return "LOW"


def compute_decay_factor(delta_days: float, ioc_type: str = "ipv4") -> float:
    """Temporal exponential decay D(t) in (0, 1]; clamps negative skew to 0."""
    half_life = HALF_LIFE_DAYS.get(ioc_type.lower(), HALF_LIFE_DAYS["ipv4"])
    dt = max(0.0, float(delta_days or 0.0))
    return math.exp(-(math.log(2.0) / half_life) * dt)


def compute_feed_consensus(records: list[dict[str, Any]] | None = None) -> float:
    """Weighted reputation consensus S_rep in [0, 1] with epsilon zero-division guard."""
    if not records:
        return 0.0
    num = 0.0
    den = 0.0
    for rec in records:
        w = max(0.0, float(rec.get("weight", 0.0) or 0.0))
        c = max(0.0, min(1.0, float(rec.get("confidence", 0.0) or 0.0)))
        s = max(0.0, min(1.0, float(rec.get("score", 0.0) or 0.0)))
        num += w * c * s
        den += w * c
    return max(0.0, min(1.0, num / (den + EPSILON)))


def compute_reputation_contributor(
    records: list[dict[str, Any]] | None,
    delta_days: float,
    ioc_type: str = "ipv4",
) -> dict[str, Any]:
    """Compute C_rep in [0, 30]."""
    s_rep = compute_feed_consensus(records)
    decay = compute_decay_factor(delta_days, ioc_type)
    score = max(0, min(RISK_CAPS["rep"], _js_round(RISK_CAPS["rep"] * s_rep * decay)))
    return {"score": score, "s_rep": s_rep, "decay": decay}


def compute_ewma_burst(
    *,
    series: list[float] | None = None,
    current_count: float = 0.0,
    prior_mean: float = 1.0,
    prior_var: float = 1.0,
) -> dict[str, float]:
    """Incremental O(1)-per-event EWMA burst z-score with cold-start prior & variance floor."""
    mu = float(prior_mean)
    variance = max(0.0, float(prior_var))
    hist = series or []

    for val in hist:
        x = float(val or 0.0)
        mu = EWMA_BETA * x + (1.0 - EWMA_BETA) * mu
        variance = EWMA_BETA * ((x - mu) ** 2) + (1.0 - EWMA_BETA) * variance

    n_obs = len(hist)
    blend = min(1.0, n_obs / float(EWMA_COLD_START_N))
    mu_eff = blend * mu + (1.0 - blend) * float(prior_mean)
    var_eff = blend * variance + (1.0 - blend) * float(prior_var)

    x_curr = float(current_count or 0.0)
    z_score = (x_curr - mu_eff) / math.sqrt(var_eff + EWMA_SIGMA_MIN2)
    # Guard exp overflow on extreme negative z-scores
    exponent = max(-60.0, min(60.0, -(z_score - EWMA_TAU_Z)))
    s_burst = 1.0 / (1.0 + math.exp(exponent))

    return {
        "mu": mu_eff,
        "variance": var_eff,
        "z_score": z_score,
        "s_burst": s_burst,
    }


def compute_rarity_score(total_hosts: int = 1, hosts_with_entity: int = 1) -> float:
    """Laplace-smoothed IDF rarity score S_rare in [0, 1] using N_hosts + 2 denominator."""
    n_total = max(0, int(total_hosts))
    n_entity = max(0, min(n_total, int(hosts_with_entity)))
    den = math.log(n_total + 2)
    if den <= 0.0:
        return 0.0
    num = math.log((n_total + 1) / (n_entity + 1))
    return max(0.0, min(1.0, num / den))


def compute_graph_fan_out(distinct_targets: int = 0) -> float:
    """Lateral fan-out score S_graph in [0, 1)."""
    d = max(0.0, float(distinct_targets or 0.0))
    return 1.0 - math.exp(-GRAPH_GAMMA * d)


def evaluate_ioc_risk(payload: dict[str, Any] | None) -> dict[str, Any]:
    """Compute explainable 6-contributor IOC risk score R_ioc in [0, 100]."""
    data = payload or {}
    ioc_type = str(data.get("ioc_type") or data.get("iocType") or "ipv4").lower()
    confidence = float(data.get("confidence", 0.0) or 0.0)
    delta_days = float(data.get("delta_days", data.get("deltaDays", 0.0)) or 0.0)
    delta_hours = float(data.get("delta_hours", data.get("deltaHours", 0.0)) or 0.0)
    feed_records = data.get("feed_records", data.get("feedRecords", [])) or []
    asset_criticalities = data.get("asset_criticalities", data.get("assetCriticalities", [])) or []
    affected_hosts = int(data.get("affected_hosts", data.get("affectedHosts", 0)) or 0)
    ewma_series = data.get("ewma_series", data.get("ewmaSeries", [])) or []
    current_event_count = float(data.get("current_event_count", data.get("currentEventCount", 0)) or 0.0)
    prior_mean = float(data.get("prior_mean", data.get("priorMean", 1.0)) or 1.0)
    prior_var = float(data.get("prior_var", data.get("priorVar", 1.0)) or 1.0)
    total_hosts = int(data.get("total_hosts", data.get("totalHosts", 15)) or 15)
    hosts_with_entity = int(data.get("hosts_with_entity", data.get("hostsWithEntity", 1)) or 1)
    distinct_targets = int(data.get("distinct_targets", data.get("distinctTargets", 0)) or 0)
    has_yara_match = bool(data.get("has_yara_match", data.get("hasYaraMatch", False)))
    has_malware_family = bool(data.get("has_malware_family", data.get("hasMalwareFamily", False)))
    has_active_campaign = bool(data.get("has_active_campaign", data.get("hasActiveCampaign", False)))
    has_suspicious_tag = bool(data.get("has_suspicious_tag", data.get("hasSuspiciousTag", False)))
    mitre_confs = data.get("mitre_confidences", data.get("mitreConfidences", [])) or []
    asset_names = data.get("asset_names", data.get("assetNames", [])) or []

    # 1. C_rep [0..30]
    rep_res = compute_reputation_contributor(feed_records, delta_days, ioc_type)
    c_rep = rep_res["score"]

    # 2. C_asset [0..20] using max_a C_a (never mean)
    max_crit = max((float(c) for c in asset_criticalities), default=0.0)
    f_hosts = min(1.0, max(0, affected_hosts) / ASSET_HOSTS_REF)
    c_asset = min(
        RISK_CAPS["asset"],
        max(0, _js_round(RISK_CAPS["asset"] * (1.0 - math.exp(-ASSET_ALPHA * f_hosts * max_crit)))),
    )

    # 3. C_corr [0..20]
    has_activity = current_event_count > 0 or len(ewma_series) > 0 or distinct_targets > 0
    ewma = compute_ewma_burst(
        series=ewma_series,
        current_count=current_event_count,
        prior_mean=prior_mean,
        prior_var=prior_var,
    )
    s_rare = compute_rarity_score(total_hosts, hosts_with_entity) if has_activity else 0.0
    s_graph = compute_graph_fan_out(distinct_targets)
    a_beh = (
        CORR_WEIGHTS["burst"] * ewma["s_burst"]
        + CORR_WEIGHTS["rare"] * s_rare
        + CORR_WEIGHTS["graph"] * s_graph
        if has_activity
        else 0.0
    )
    c_corr = min(RISK_CAPS["corr"], max(0, _js_round(RISK_CAPS["corr"] * a_beh)))

    # 4. C_mal [0..15]
    if (has_yara_match or has_malware_family) and has_active_campaign:
        c_mal = RISK_CAPS["mal"]
        mal_reason = "Confirmed malware/YARA + active campaign attribution"
    elif has_malware_family:
        c_mal = 10
        mal_reason = "Malware family attribution only"
    elif has_suspicious_tag:
        c_mal = 5
        mal_reason = "Suspicious unattributed indicator tag"
    else:
        c_mal = 0
        mal_reason = "No malware, YARA, or suspicious tag match"

    # 5. C_rec [0..10]
    clamped_conf = max(0.0, min(1.0, confidence))
    clamped_hours = max(0.0, delta_hours)
    c_rec = min(
        RISK_CAPS["rec"],
        max(0, _js_round(RISK_CAPS["rec"] * clamped_conf * math.exp(-clamped_hours / RECENCY_TAU_HOURS))),
    )

    # 6. C_mitre [0..5]
    max_mitre = max((float(m) for m in mitre_confs), default=0.0)
    c_mitre = min(
        RISK_CAPS["mitre"],
        max(0, _js_round(RISK_CAPS["mitre"] * max(0.0, min(1.0, max_mitre)))),
    )

    risk_score = min(100, c_rep + c_asset + c_corr + c_mal + c_rec + c_mitre)
    risk_level = get_severity_level(risk_score)
    asset_label = ", ".join(asset_names) if asset_names else "None"

    contributors = [
        {
            "key": "rep",
            "label": "Threat Intel Reputation & Decay",
            "score": c_rep,
            "cap": RISK_CAPS["rep"],
            "formula": "round(30 * S_rep * exp(-ln2/t_half * max(0, dt)))",
            "inputs_summary": f"{len(feed_records)} feed(s), S_rep={rep_res['s_rep']:.2f}, D(t)={rep_res['decay']:.2f}, dt={max(0.0, delta_days):.1f}d",
        },
        {
            "key": "asset",
            "label": "Affected Asset Criticality",
            "score": c_asset,
            "cap": RISK_CAPS["asset"],
            "formula": "round(20 * (1 - exp(-alpha * f_hosts * max(C_a))))",
            "inputs_summary": f"{affected_hosts} host(s), max C_a={max_crit:.1f} ({asset_label})",
        },
        {
            "key": "corr",
            "label": "Behavioral Velocity & Correlation",
            "score": c_corr,
            "cap": RISK_CAPS["corr"],
            "formula": "round(20 * (0.45*S_burst + 0.35*S_rare + 0.20*S_graph))",
            "inputs_summary": f"z={ewma['z_score']:.2f}, S_burst={ewma['s_burst']:.2f}, S_rare={s_rare:.2f}, S_graph={s_graph:.2f}",
        },
        {
            "key": "mal",
            "label": "Malware / YARA / Campaign",
            "score": c_mal,
            "cap": RISK_CAPS["mal"],
            "formula": "15 (mal/YARA+campaign) | 10 (family) | 5 (tag) | 0",
            "inputs_summary": mal_reason,
        },
        {
            "key": "rec",
            "label": "Recency & Extraction Confidence",
            "score": c_rec,
            "cap": RISK_CAPS["rec"],
            "formula": "round(10 * confidence * exp(-dt_hours / 72))",
            "inputs_summary": f"confidence={round(clamped_conf * 100)}%, age={clamped_hours:.1f}h",
        },
        {
            "key": "mitre",
            "label": "MITRE ATT&CK Association",
            "score": c_mitre,
            "cap": RISK_CAPS["mitre"],
            "formula": "round(5 * max_j M_conf(T_j))",
            "inputs_summary": f"{len(mitre_confs)} technique(s), max M_conf={max_mitre:.2f}",
        },
    ]

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "breakdown": {
            "rep": c_rep,
            "asset": c_asset,
            "corr": c_corr,
            "mal": c_mal,
            "rec": c_rec,
            "mitre": c_mitre,
        },
        "contributors": contributors,
        "diagnostics": {
            "s_rep": rep_res["s_rep"],
            "decay": rep_res["decay"],
            "max_crit": max_crit,
            "ewma": ewma,
            "s_rare": s_rare,
            "s_graph": s_graph,
            "a_beh": a_beh,
            "max_mitre": max_mitre,
        },
    }
