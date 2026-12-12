"""Idempotent 5-scenario ThreatNexus database seeder scored by real math engines."""

from __future__ import annotations

import hashlib
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_DIR = _REPO_ROOT / "backend"
for _p in (str(_BACKEND_DIR), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.database.base import Base, utc_now  # noqa: E402
from app.database.connection import SessionLocal, engine  # noqa: E402
from app.database.indexes import ensure_postgres_gin_indexes  # noqa: E402
from app.models import (  # noqa: E402
    Asset,
    Event,
    Evidence,
    Incident,
    MitreTechnique,
    ResponseAction,
    ThreatIntelligence,
    User,
)
from app.security.authorization import Role  # noqa: E402
from app.security.password import hash_password  # noqa: E402
from app.services.audit_service import record_audit_log  # noqa: E402
from app.services.correlation_engine import compute_noisy_or  # noqa: E402
from app.services.ioc_engine import upsert_ioc  # noqa: E402
from app.services.mitre_engine import (  # noqa: E402
    CANONICAL_TECHNIQUES,
    TACTIC_BY_ID,
    compute_mitre_confidence,
)
from app.services.risk_engine import evaluate_ioc_risk  # noqa: E402

SEED_USERS = [
    ("USR-0001", "admin", "admin@threatnexus.demo", "Elena Vance (Demo Admin)", Role.ADMIN, "SOC Leadership", "EV", "Admin#Demo1"),
    ("USR-0002", "analyst01", "analyst@threatnexus.demo", "analyst01 (Marcus Cole)", Role.ANALYST, "Incident Triage", "MC", "Analyst#Demo1"),
    ("USR-0003", "responder01", "responder@threatnexus.demo", "Kai Mercer (Responder)", Role.RESPONDER, "Incident Response", "KM", "Responder#Demo1"),
    ("USR-0004", "viewer01", "viewer@threatnexus.demo", "Priya Nair (Viewer)", Role.VIEWER, "Risk Oversight", "PN", "Viewer#Demo1"),
]

SEED_ASSETS = [
    ("AST-0001", "FINANCE-WKS-07", "workstation", 1.8, "Windows 11 Enterprise", "analyst01", "10.20.4.42", "Corporate Finance"),
    ("AST-0002", "FINANCE-WKS-03", "workstation", 1.3, "Windows 11 Enterprise", "cmoreau", "10.20.4.18", "Accounts Payable"),
    ("AST-0003", "GW-EDGE-01", "gateway", 1.5, "Hardened Linux Gateway", "nlindqvist", "172.16.1.1", "Perimeter Security"),
    ("AST-0004", "DC-CORE-01", "server", 2.0, "Windows Server 2022", "admin", "10.10.0.10", "Identity Core"),
    ("AST-0005", "ERP-DB-PROD-01", "database", 2.0, "Ubuntu 24.04 LTS / PostgreSQL 16", "admin", "10.30.2.15", "Core Storage"),
    ("AST-0006", "VPN-GW-02", "gateway", 1.6, "Hardened Linux", "dbrooks", "172.16.2.1", "Remote Identity"),
    ("AST-0007", "ENG-BUILD-04", "server", 1.4, "Ubuntu 24.04 LTS", "nlindqvist", "10.40.8.24", "Detection Engineering"),
]


def _build_scenarios() -> list[dict[str, Any]]:
    """Return 5 coherent attack scenarios including canonical 185.234.72.19."""
    return [
        {
            "incident_id": "INC-2026-0042",
            "title": "Operation Glass Harbor — Outbound C2 Beaconing from Finance Workstation",
            "status": "INVESTIGATING",
            "priority": 1,
            "assigned_username": "analyst01",
            "primary_asset": "FINANCE-WKS-07",
            "assets": ["FINANCE-WKS-07", "FINANCE-WKS-03", "GW-EDGE-01"],
            "techniques": ["T1566.001", "T1059.001", "T1547.001", "T1003.001", "T1071.001", "T1041"],
            "ioc": {
                "value": "185.234.72.19",
                "type": "ipv4",
                "category": "C2 Infrastructure",
                "tags": ["c2-beacon", "glass-harbor-synthetic", "t1071.001"],
                "actor": "APT-DEMO-07",
                "malware": "GlassBeacon (synthetic)",
                "campaign": "Operation Glass Harbor (synthetic)",
                "risk_input": {
                    "ioc_type": "ipv4",
                    "confidence": 0.92,
                    "delta_days": 1.25,
                    "delta_hours": 2.0,
                    "feed_records": [{"weight": 1.0, "confidence": 0.92, "score": 0.95}],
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
                    "has_suspicious_tag": True,
                },
            },
            "signals": [
                {"plane": "ThreatIntel", "prob": 0.85},
                {"plane": "EndpointProcess", "prob": 0.78},
                {"plane": "NetworkFlow", "prob": 0.82},
                {"plane": "MITRE Chain", "prob": 0.75},
                {"plane": "AIVerdict", "prob": 0.80},
            ],
            "events": [
                ("Spearphishing Attachment Opened", "CRITICAL", "Sysmon", "EndpointProcess", 0.72),
                ("C2 HTTPS Beaconing Burst (z=4.1)", "CRITICAL", "Suricata", "NetworkFlow", 0.82),
            ],
            "evidence": ("EVD-2026-0042-01", "network_capture.pcap", "PCAP", b"SYNTHETIC_PCAP_185_234_72_19_GLASS_HARBOR"),
            "actions": [
                ("HOST_ISOLATION", "RECOMMENDED", "Isolate FINANCE-WKS-07 from corporate VLAN (SIMULATED)"),
                ("IOC_EGRESS_BLOCK", "SIMULATED", "Perimeter egress block for 185.234.72.19 on GW-EDGE-01 (SIMULATED)"),
            ],
        },
        {
            "incident_id": "INC-2026-0041",
            "title": "Spearphishing Invoice Link Targeting Accounts Payable",
            "status": "CONTAINED",
            "priority": 2,
            "assigned_username": "responder01",
            "primary_asset": "FINANCE-WKS-03",
            "assets": ["FINANCE-WKS-03"],
            "techniques": ["T1566.002", "T1078"],
            "ioc": {
                "value": "hxxps://login-sso-verify[.]example/auth",
                "type": "url",
                "category": "Credential Harvesting",
                "tags": ["phishkit", "sso-lure"],
                "actor": "FIN-SIM-12",
                "malware": "PhishKit-Alpha (synthetic)",
                "campaign": "Invoice Lure Wave Q4 (synthetic)",
                "risk_input": {
                    "ioc_type": "url",
                    "confidence": 0.86,
                    "delta_days": 2.1,
                    "delta_hours": 9.0,
                    "feed_records": [{"weight": 0.9, "confidence": 0.86, "score": 0.88}],
                    "asset_criticalities": [1.3],
                    "affected_hosts": 1,
                    "asset_names": ["FINANCE-WKS-03"],
                    "ewma_series": [1, 1, 2, 1, 1],
                    "current_event_count": 7,
                    "total_hosts": 16,
                    "hosts_with_entity": 2,
                    "distinct_targets": 2,
                    "has_yara_match": False,
                    "has_malware_family": True,
                    "has_active_campaign": True,
                    "has_suspicious_tag": True,
                },
            },
            "signals": [
                {"plane": "ThreatIntel", "prob": 0.72},
                {"plane": "NetworkFlow", "prob": 0.65},
                {"plane": "AIVerdict", "prob": 0.68},
            ],
            "events": [
                ("SSO Credential Harvesting Redirect", "HIGH", "WebProxy", "NetworkFlow", 0.65),
            ],
            "evidence": ("EVD-2026-0041-01", "proxy_phish_trace.json", "JSON_LOG", b"SYNTHETIC_PHISH_PROXY_TRACE"),
            "actions": [
                ("URL_BLOCKLIST", "SIMULATED", "Sinkhole login-sso-verify.example in DNS resolver (SIMULATED)"),
            ],
        },
        {
            "incident_id": "INC-2026-0040",
            "title": "Simulated VaultCrypt Ransomware Staging on ERP-DB-PROD-01",
            "status": "TRIAGED",
            "priority": 1,
            "assigned_username": "analyst01",
            "primary_asset": "ERP-DB-PROD-01",
            "assets": ["ERP-DB-PROD-01", "DC-CORE-01"],
            "techniques": ["T1021.002", "T1486", "T1490"],
            "ioc": {
                "value": "198.51.100.77",
                "type": "ipv4",
                "category": "Ransomware Relay",
                "tags": ["vaultcrypt-sim", "smb"],
                "actor": "CRIME-SYNTH-03",
                "malware": "VaultCrypt-Sim",
                "campaign": "ShadowLock Drill (synthetic)",
                "risk_input": {
                    "ioc_type": "ipv4",
                    "confidence": 0.93,
                    "delta_days": 1.0,
                    "delta_hours": 4.0,
                    "feed_records": [{"weight": 1.0, "confidence": 0.93, "score": 0.94}],
                    "asset_criticalities": [2.0, 2.0],
                    "affected_hosts": 2,
                    "asset_names": ["ERP-DB-PROD-01", "DC-CORE-01"],
                    "ewma_series": [1, 1, 2, 1, 2, 1, 2, 1, 2, 1],
                    "current_event_count": 11,
                    "total_hosts": 16,
                    "hosts_with_entity": 1,
                    "distinct_targets": 3,
                    "has_yara_match": True,
                    "has_malware_family": True,
                    "has_active_campaign": True,
                    "has_suspicious_tag": True,
                },
            },
            "signals": [
                {"plane": "ThreatIntel", "prob": 0.84},
                {"plane": "EndpointProcess", "prob": 0.85},
                {"plane": "MITRE Chain", "prob": 0.80},
            ],
            "events": [
                ("Shadow Copy Deletion Attempt", "CRITICAL", "EDR", "EndpointProcess", 0.85),
            ],
            "evidence": ("EVD-2026-0040-01", "vaultcrypt_yara_hits.txt", "YARA_REPORT", b"VaultCrypt vssadmin delete shadows"),
            "actions": [
                ("SMB_LATERAL_CONTAIN", "RECOMMENDED", "Block SMB lateral movement to ERP-DB-PROD-01 (SIMULATED)"),
            ],
        },
        {
            "incident_id": "INC-2026-0039",
            "title": "Credential Spraying Burst Against VPN Concentrator",
            "status": "ERADICATED",
            "priority": 2,
            "assigned_username": "responder01",
            "primary_asset": "VPN-GW-02",
            "assets": ["VPN-GW-02", "DC-CORE-01"],
            "techniques": ["T1110", "T1078"],
            "ioc": {
                "value": "203.0.113.44",
                "type": "ipv4",
                "category": "Brute Force Source",
                "tags": ["ssh-spray", "auth-anomaly"],
                "actor": "CLOUD-DRIFT-DEMO",
                "malware": None,
                "campaign": "Token Spray Pulse (synthetic)",
                "risk_input": {
                    "ioc_type": "ipv4",
                    "confidence": 0.78,
                    "delta_days": 3.0,
                    "delta_hours": 18.0,
                    "feed_records": [{"weight": 0.8, "confidence": 0.78, "score": 0.75}],
                    "asset_criticalities": [1.6, 2.0],
                    "affected_hosts": 2,
                    "asset_names": ["VPN-GW-02", "DC-CORE-01"],
                    "ewma_series": [3, 4, 2, 3, 4],
                    "current_event_count": 18,
                    "total_hosts": 16,
                    "hosts_with_entity": 2,
                    "distinct_targets": 2,
                    "has_yara_match": False,
                    "has_malware_family": False,
                    "has_active_campaign": True,
                    "has_suspicious_tag": True,
                },
            },
            "signals": [
                {"plane": "ThreatIntel", "prob": 0.65},
                {"plane": "NetworkFlow", "prob": 0.74},
            ],
            "events": [
                ("Failed VPN Auth Spray Burst", "HIGH", "VPN-GW-02", "NetworkFlow", 0.74),
            ],
            "evidence": ("EVD-2026-0039-01", "vpn_auth_failures.log", "LINUX_LOG", b"Failed password for admin from 203.0.113.44"),
            "actions": [
                ("CREDENTIAL_ROTATION", "DONE", "Rotated targeted VPN service credentials (SIMULATED)"),
            ],
        },
        {
            "incident_id": "INC-2026-0037",
            "title": "Unauthorized Cron Persistence on Engineering Build Host",
            "status": "NEW",
            "priority": 3,
            "assigned_username": "analyst01",
            "primary_asset": "ENG-BUILD-04",
            "assets": ["ENG-BUILD-04"],
            "techniques": ["T1059.004", "T1053", "T1048"],
            "ioc": {
                "value": "c2-relay.glassharbor.example",
                "type": "domain",
                "category": "C2 Domain",
                "tags": ["c2", "cron-persistence"],
                "actor": "APT-DEMO-07",
                "malware": "CronPivot-Demo",
                "campaign": "Operation Glass Harbor (synthetic)",
                "risk_input": {
                    "ioc_type": "domain",
                    "confidence": 0.85,
                    "delta_days": 4.0,
                    "delta_hours": 14.0,
                    "feed_records": [{"weight": 0.9, "confidence": 0.85, "score": 0.82}],
                    "asset_criticalities": [1.4],
                    "affected_hosts": 1,
                    "asset_names": ["ENG-BUILD-04"],
                    "ewma_series": [1, 0, 1, 1],
                    "current_event_count": 5,
                    "total_hosts": 16,
                    "hosts_with_entity": 1,
                    "distinct_targets": 1,
                    "has_yara_match": False,
                    "has_malware_family": True,
                    "has_active_campaign": True,
                    "has_suspicious_tag": True,
                },
            },
            "signals": [
                {"plane": "EndpointProcess", "prob": 0.68},
                {"plane": "NetworkFlow", "prob": 0.58},
            ],
            "events": [
                ("Suspicious Crontab Modification & DNS TXT Probe", "MEDIUM", "auditd", "EndpointProcess", 0.68),
            ],
            "evidence": ("EVD-2026-0037-01", "eng_cron_audit.log", "LINUX_LOG", b"CRON[4112]: curl https://c2-relay.glassharbor.example"),
            "actions": [
                ("HOST_AUDIT", "RECOMMENDED", "Inspect /etc/cron.d on ENG-BUILD-04 (SIMULATED)"),
            ],
        },
    ]


def seed_all(db: Session) -> dict[str, int]:
    """Idempotently populate 4 RBAC users, assets, MITRE techniques, and 5 coherent scenarios."""
    now = utc_now()
    user_map: dict[str, User] = {}
    for code, username, email, full_name, role, dept, initials, raw_pw in SEED_USERS:
        existing = db.scalar(select(User).where(User.email == email))
        if existing is None:
            existing = User(
                user_code=code,
                username=username,
                email=email,
                full_name=full_name,
                password_hash=hash_password(raw_pw),
                role=role.value,
                department=dept,
                avatar_initials=initials,
            )
            db.add(existing)
            db.flush()
        user_map[username] = existing

    asset_map: dict[str, Asset] = {}
    for code, hostname, atype, crit, os_name, owner, ip, dept in SEED_ASSETS:
        existing_asset = db.scalar(select(Asset).where(Asset.hostname == hostname))
        if existing_asset is None:
            existing_asset = Asset(
                asset_code=code,
                hostname=hostname,
                asset_type=atype,
                criticality=crit,
                os=os_name,
                owner=owner,
                ip_address=ip,
                department=dept,
            )
            db.add(existing_asset)
            db.flush()
        asset_map[hostname] = existing_asset

    mitre_confs: dict[str, float] = {}
    for tech in CANONICAL_TECHNIQUES:
        tactic = TACTIC_BY_ID[tech["tactic_id"]]
        existing_tech = db.scalar(
            select(MitreTechnique).where(MitreTechnique.technique_id == tech["technique_id"])
        )
        if existing_tech is None:
            existing_tech = MitreTechnique(
                technique_id=tech["technique_id"],
                name=tech["name"],
                tactic_id=tech["tactic_id"],
                tactic_name=tactic["name"],
                tactic_order=tactic["order"],
                description=tech["description"],
                platforms=tech["platforms"],
                rule_weights=tech["rule_weights"],
                vector=tech["vector"],
            )
            db.add(existing_tech)
            db.flush()
        mitre_confs[tech["technique_id"]] = compute_mitre_confidence(
            matched_rule_weights=tech["rule_weights"],
            all_rule_weights=tech["rule_weights"],
            context_vector=[0.9, 0.9, 0.9, 0.95],
            technique_vector=tech["vector"],
        )

    scenarios = _build_scenarios()
    created_incidents = 0
    for idx, sc in enumerate(scenarios):
        ioc_spec = sc["ioc"]
        risk_input = dict(ioc_spec["risk_input"])
        risk_input["mitre_confidences"] = [mitre_confs[t] for t in sc["techniques"] if t in mitre_confs]
        risk_eval = evaluate_ioc_risk(risk_input)

        ioc_row, _, _ = upsert_ioc(
            db,
            raw_value=ioc_spec["value"],
            expected_type=ioc_spec["type"],
            confidence=risk_input["confidence"],
            risk_score=risk_eval["risk_score"],
            threat_category=ioc_spec["category"],
            tags=ioc_spec["tags"],
            metadata={
                "risk_breakdown": risk_eval["breakdown"],
                "risk_contributors": risk_eval["contributors"],
                "risk_diagnostics": risk_eval["diagnostics"],
                "primary_scenario": idx == 0,
            },
            actor=user_map["admin"],
            commit=False,
        )

        # Attach ThreatIntelligence record if not present
        existing_ti = db.scalar(
            select(ThreatIntelligence).where(
                ThreatIntelligence.ioc_id == ioc_row.id,
                ThreatIntelligence.provider == "Synthetic Scenario Feed",
            )
        )
        if existing_ti is None:
            db.add(
                ThreatIntelligence(
                    ioc_id=ioc_row.id,
                    provider="Synthetic Scenario Feed",
                    threat_type=ioc_spec["category"],
                    malware_family=ioc_spec["malware"],
                    threat_actor=ioc_spec["actor"],
                    campaign=ioc_spec["campaign"],
                    confidence=risk_input["confidence"],
                    reputation_score=risk_eval["risk_score"],
                    tlp="TLP:AMBER",
                    is_synthetic=True,
                    raw_data={"scenario_incident": sc["incident_id"], "risk_breakdown": risk_eval["breakdown"]},
                )
            )

        existing_inc = db.scalar(
            select(Incident).where(Incident.incident_id == sc["incident_id"])
        )
        if existing_inc is None:
            created_incidents += 1
            noisy_or = compute_noisy_or(sc["signals"])
            assignee = user_map[sc["assigned_username"]]
            primary_asset = asset_map[sc["primary_asset"]]

            event_ids: list[str] = []
            for e_idx, (ev_type, ev_sev, ev_src, ev_plane, ev_prob) in enumerate(sc["events"]):
                ev = Event(
                    event_type=ev_type,
                    timestamp=now - timedelta(hours=4 - e_idx),
                    severity=ev_sev,
                    source=ev_src,
                    message=f"{ev_type} observed on {primary_asset.hostname} linked to {ioc_row.normalized_value}",
                    plane=ev_plane,
                    signal_prob=ev_prob,
                    ioc_id=ioc_row.id,
                    asset_id=primary_asset.id,
                    user_id=assignee.id,
                    extra_metadata={"scenario": sc["incident_id"]},
                )
                db.add(ev)
                db.flush()
                event_ids.append(str(ev.id))

            inc = Incident(
                incident_id=sc["incident_id"],
                title=sc["title"],
                description=f"Coherent synthetic SOC scenario correlating {ioc_row.normalized_value} ({risk_eval['risk_score']} {risk_eval['risk_level']}).",
                severity=risk_eval["risk_level"],
                status=sc["status"],
                priority=sc["priority"],
                risk_score=risk_eval["risk_score"],
                assigned_to=assignee.id,
                extra_metadata={
                    "ioc_ids": [str(ioc_row.id)],
                    "asset_ids": [str(asset_map[a].id) for a in sc["assets"]],
                    "user_ids": [str(assignee.id)],
                    "event_ids": event_ids,
                    "technique_ids": sc["techniques"],
                    "signals": sc["signals"],
                    "noisy_or": noisy_or,
                    "playbook_steps": [
                        {"id": "PB-1", "stage": "TRIAGED", "label": "Validate IOC & assign analyst", "completed": True},
                        {"id": "PB-2", "stage": "CONTAINED", "label": "Simulate host/egress containment", "completed": sc["status"] in {"CONTAINED", "ERADICATED", "RECOVERED", "CLOSED"}},
                    ],
                    "notes": [],
                    "timeline": [
                        {
                            "timestamp": (now - timedelta(hours=3)).isoformat(),
                            "actor": assignee.username,
                            "action": "Scenario Initialized",
                            "detail": f"Linked {ioc_row.normalized_value} to {primary_asset.hostname}",
                        }
                    ],
                },
            )
            db.add(inc)
            db.flush()

            for act_type, act_status, act_desc in sc["actions"]:
                db.add(
                    ResponseAction(
                        incident_id=inc.id,
                        action_type=act_type,
                        status=act_status,
                        description=act_desc,
                    )
                )

            evd_code, evd_name, evd_type, evd_bytes = sc["evidence"]
            digest = hashlib.sha256(evd_bytes).hexdigest()
            db.add(
                Evidence(
                    evidence_code=evd_code,
                    incident_id=inc.id,
                    filename=evd_name,
                    evidence_type=evd_type,
                    source=primary_asset.hostname,
                    sha256=digest,
                    size_bytes=len(evd_bytes),
                    integrity_status="VERIFIED",
                    collected_by=assignee.id,
                    custody_chain=[
                        {
                            "step": "Acquisition",
                            "actor": assignee.username,
                            "timestamp": (now - timedelta(hours=2)).isoformat(),
                            "status": "COMPLETE",
                            "notes": f"Collected synthetic artifact {evd_name}",
                        }
                    ],
                )
            )

    record_audit_log(
        db,
        action="DATABASE_SEEDED",
        resource_type="system",
        resource_id="seed_database",
        actor=user_map["admin"],
        detail=f"Seeded 4 RBAC users, {len(SEED_ASSETS)} assets, and 5 attack scenarios ({created_incidents} new)",
        commit=False,
    )
    db.commit()
    return {"users": len(user_map), "assets": len(asset_map), "scenarios": len(scenarios)}


def seed() -> dict[str, int]:
    """Create schema if needed, ensure GIN indexes, and seed database."""
    Base.metadata.create_all(bind=engine)
    ensure_postgres_gin_indexes(engine)
    with SessionLocal() as db:
        return seed_all(db)


if __name__ == "__main__":
    summary = seed()
    print(f"ThreatNexus database seed completed: {summary}")
