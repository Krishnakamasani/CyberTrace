"""MITRE ATT&CK Confidence Scoring (M_conf) & Enterprise Kill-Chain Engine."""

from __future__ import annotations

from typing import Any

import numpy as np

from app.services.risk_engine import EPSILON

MITRE_BASE_WEIGHT = 0.60
MITRE_CTX_WEIGHT = 0.40

# Official MITRE ATT&CK Enterprise Tactic Kill-Chain Order (1..14)
MITRE_TACTICS: list[dict[str, Any]] = [
    {"id": "TA0043", "name": "Reconnaissance", "order": 1},
    {"id": "TA0042", "name": "Resource Development", "order": 2},
    {"id": "TA0001", "name": "Initial Access", "order": 3},
    {"id": "TA0002", "name": "Execution", "order": 4},
    {"id": "TA0003", "name": "Persistence", "order": 5},
    {"id": "TA0004", "name": "Privilege Escalation", "order": 6},
    {"id": "TA0005", "name": "Defense Evasion", "order": 7},
    {"id": "TA0006", "name": "Credential Access", "order": 8},
    {"id": "TA0007", "name": "Discovery", "order": 9},
    {"id": "TA0008", "name": "Lateral Movement", "order": 10},
    {"id": "TA0009", "name": "Collection", "order": 11},
    {"id": "TA0011", "name": "Command and Control", "order": 12},
    {"id": "TA0010", "name": "Exfiltration", "order": 13},
    {"id": "TA0040", "name": "Impact", "order": 14},
]

TACTIC_BY_ID = {t["id"]: t for t in MITRE_TACTICS}

CANONICAL_TECHNIQUES: list[dict[str, Any]] = [
    {
        "technique_id": "T1595.002",
        "name": "Active Scanning: Vulnerability Scanning",
        "tactic_id": "TA0043",
        "platforms": ["PRE"],
        "rule_weights": [0.7, 0.5],
        "vector": [0.9, 0.1, 0.2, 0.2],
        "keywords": ["scan", "sweep", "probe", "enumeration"],
        "description": "Perimeter reconnaissance scanning for exposed services.",
    },
    {
        "technique_id": "T1583.001",
        "name": "Acquire Infrastructure: Domains",
        "tactic_id": "TA0042",
        "platforms": ["PRE"],
        "rule_weights": [0.8, 0.6],
        "vector": [0.7, 0.2, 0.3, 0.8],
        "keywords": ["domain", "dns", "c2-relay", "lookalike"],
        "description": "Adversary acquisition of staging or C2 domains.",
    },
    {
        "technique_id": "T1566.001",
        "name": "Phishing: Spearphishing Attachment",
        "tactic_id": "TA0001",
        "platforms": ["Windows", "macOS", "Linux"],
        "rule_weights": [1.0, 0.85, 0.7],
        "vector": [0.8, 0.7, 0.4, 0.6],
        "keywords": ["phishing", "attachment", "spearphish", "macro", "invoice"],
        "description": "Delivery of malicious document attachments via email.",
    },
    {
        "technique_id": "T1566.002",
        "name": "Phishing: Spearphishing Link",
        "tactic_id": "TA0001",
        "platforms": ["Windows", "macOS", "SaaS"],
        "rule_weights": [0.95, 0.8],
        "vector": [0.75, 0.6, 0.3, 0.7],
        "keywords": ["phishkit", "sso-lure", "oauth", "url", "link"],
        "description": "Spearphishing links directing targets to credential portals.",
    },
    {
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic_id": "TA0001",
        "platforms": ["Linux", "Windows", "Containers"],
        "rule_weights": [0.9, 0.8],
        "vector": [0.85, 0.4, 0.3, 0.5],
        "keywords": ["exploit", "misconfiguration", "web", "rce"],
        "description": "Exploitation of internet-facing software vulnerabilities.",
    },
    {
        "technique_id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic_id": "TA0002",
        "platforms": ["Windows"],
        "rule_weights": [1.0, 0.9, 0.75],
        "vector": [0.9, 0.95, 0.6, 0.7],
        "keywords": ["powershell", "encodedcommand", "iex", "script", "stage-2"],
        "description": "Abuse of PowerShell for payload staging and execution.",
    },
    {
        "technique_id": "T1059.004",
        "name": "Command and Scripting Interpreter: Unix Shell",
        "tactic_id": "TA0002",
        "platforms": ["Linux", "macOS"],
        "rule_weights": [0.9, 0.75],
        "vector": [0.8, 0.85, 0.5, 0.6],
        "keywords": ["bash", "sh", "unix", "shell", "curl"],
        "description": "Execution of malicious shell commands on Unix systems.",
    },
    {
        "technique_id": "T1547.001",
        "name": "Boot or Logon Autostart Execution: Registry Run Keys",
        "tactic_id": "TA0003",
        "platforms": ["Windows"],
        "rule_weights": [0.95, 0.8],
        "vector": [0.7, 0.9, 0.8, 0.5],
        "keywords": ["registry", "run key", "persistence", "sysmon event 13"],
        "description": "Establishing persistence via Windows Registry Run keys.",
    },
    {
        "technique_id": "T1053",
        "name": "Scheduled Task/Job",
        "tactic_id": "TA0003",
        "platforms": ["Windows", "Linux"],
        "rule_weights": [0.85, 0.7],
        "vector": [0.65, 0.8, 0.75, 0.4],
        "keywords": ["cron", "schtasks", "scheduled task", "crontab"],
        "description": "Abuse of task scheduling for recurring execution.",
    },
    {
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactic_id": "TA0004",
        "platforms": ["Windows", "Linux", "SaaS"],
        "rule_weights": [0.85, 0.75],
        "vector": [0.6, 0.5, 0.7, 0.8],
        "keywords": ["valid account", "login", "vpn", "off-hours", "token"],
        "description": "Use of compromised legitimate credentials.",
    },
    {
        "technique_id": "T1027",
        "name": "Obfuscated Files or Information",
        "tactic_id": "TA0005",
        "platforms": ["Windows", "Linux"],
        "rule_weights": [0.85, 0.7],
        "vector": [0.75, 0.8, 0.5, 0.6],
        "keywords": ["obfuscated", "base64", "encoded", "packed"],
        "description": "Concealing payloads or scripts to evade signature checks.",
    },
    {
        "technique_id": "T1003.001",
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic_id": "TA0006",
        "platforms": ["Windows"],
        "rule_weights": [1.0, 0.9, 0.85],
        "vector": [0.85, 0.95, 0.9, 0.6],
        "keywords": ["lsass", "credential dump", "memory access", "mimikatz"],
        "description": "Reading credential material from LSASS process memory.",
    },
    {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic_id": "TA0006",
        "platforms": ["Windows", "Linux", "SaaS"],
        "rule_weights": [0.9, 0.8],
        "vector": [0.7, 0.4, 0.5, 0.85],
        "keywords": ["brute force", "password spray", "ssh-spray", "failed login"],
        "description": "Repeated authentication guesses against exposed services.",
    },
    {
        "technique_id": "T1046",
        "name": "Network Service Discovery",
        "tactic_id": "TA0007",
        "platforms": ["Windows", "Linux"],
        "rule_weights": [0.8, 0.65],
        "vector": [0.7, 0.4, 0.6, 0.75],
        "keywords": ["port scan", "service discovery", "nmap"],
        "description": "Enumerating listening ports and services on internal hosts.",
    },
    {
        "technique_id": "T1021.002",
        "name": "Remote Services: SMB/Windows Admin Shares",
        "tactic_id": "TA0008",
        "platforms": ["Windows"],
        "rule_weights": [0.9, 0.8],
        "vector": [0.8, 0.75, 0.85, 0.7],
        "keywords": ["smb", "admin share", "lateral", "psexec"],
        "description": "Lateral movement over SMB administrative shares.",
    },
    {
        "technique_id": "T1071.001",
        "name": "Application Layer Protocol: Web Protocols",
        "tactic_id": "TA0011",
        "platforms": ["Windows", "Linux", "macOS"],
        "rule_weights": [1.0, 0.95, 0.85],
        "vector": [0.95, 0.85, 0.85, 0.95],
        "keywords": ["https", "http", "beacon", "c2", "outbound", "tls", "185.234.72.19"],
        "description": "Command-and-control beaconing over HTTP/HTTPS.",
    },
    {
        "technique_id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic_id": "TA0011",
        "platforms": ["Windows", "Linux"],
        "rule_weights": [0.9, 0.8],
        "vector": [0.85, 0.8, 0.6, 0.85],
        "keywords": ["download", "stage2", "dropper", "payload"],
        "description": "Transferring tools or second-stage binaries from external hosts.",
    },
    {
        "technique_id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic_id": "TA0010",
        "platforms": ["Windows", "Linux"],
        "rule_weights": [0.95, 0.85],
        "vector": [0.9, 0.8, 0.85, 0.95],
        "keywords": ["exfiltration", "exfil", "archive", "c2 channel"],
        "description": "Data theft transmitted over the active C2 channel.",
    },
    {
        "technique_id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactic_id": "TA0010",
        "platforms": ["Windows", "Linux"],
        "rule_weights": [0.85, 0.75],
        "vector": [0.75, 0.5, 0.7, 0.9],
        "keywords": ["dns txt", "alternative protocol", "exfil-sim"],
        "description": "Exfiltrating data over non-C2 protocols like DNS TXT.",
    },
    {
        "technique_id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic_id": "TA0040",
        "platforms": ["Windows", "Linux"],
        "rule_weights": [1.0, 0.9],
        "vector": [0.95, 0.95, 0.9, 0.7],
        "keywords": ["ransomware", "encrypt", "vaultcrypt", "lock"],
        "description": "Encrypting host or storage data for extortion impact.",
    },
    {
        "technique_id": "T1490",
        "name": "Inhibit System Recovery",
        "tactic_id": "TA0040",
        "platforms": ["Windows", "Linux"],
        "rule_weights": [0.95, 0.85],
        "vector": [0.9, 0.9, 0.85, 0.6],
        "keywords": ["shadow copy", "vssadmin", "recovery", "backup"],
        "description": "Deleting backups or shadow copies to block recovery.",
    },
]


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    """Compute bounded cosine similarity in [-1, 1] using NumPy."""
    length = min(len(vec_a), len(vec_b))
    if length == 0:
        return 0.0
    a = np.asarray(vec_a[:length], dtype=float)
    b = np.asarray(vec_b[:length], dtype=float)
    denom = float(np.linalg.norm(a) * np.linalg.norm(b))
    if denom <= EPSILON:
        return 0.0
    return max(-1.0, min(1.0, float(np.dot(a, b) / denom)))


def compute_mitre_confidence(
    *,
    matched_rule_weights: list[float],
    all_rule_weights: list[float],
    context_vector: list[float] | None = None,
    technique_vector: list[float] | None = None,
) -> float:
    """Compute M_conf(T_j) in [0, 1] combining rule coverage and context cosine."""
    matched_sum = sum(max(0.0, float(w or 0.0)) for w in matched_rule_weights)
    all_sum = sum(max(0.0, float(w or 0.0)) for w in all_rule_weights)
    coverage = min(1.0, matched_sum / (all_sum + EPSILON))
    sim = max(0.0, cosine_similarity(context_vector or [], technique_vector or []))
    conf = coverage * (MITRE_BASE_WEIGHT + MITRE_CTX_WEIGHT * sim)
    return max(0.0, min(1.0, round(conf, 4)))


def map_text_to_techniques(
    text: str,
    context_vector: list[float] | None = None,
) -> list[dict[str, Any]]:
    """Match narrative/telemetry text to MITRE ATT&CK techniques ordered by kill chain."""
    lowered = (text or "").lower()
    ctx = context_vector or [0.85, 0.8, 0.75, 0.85]
    matches: list[dict[str, Any]] = []

    for tech in CANONICAL_TECHNIQUES:
        hits = [kw for kw in tech["keywords"] if kw in lowered]
        if not hits:
            continue
        all_weights = tech["rule_weights"]
        matched_count = min(len(all_weights), max(1, len(hits)))
        matched_weights = all_weights[:matched_count]
        conf = compute_mitre_confidence(
            matched_rule_weights=matched_weights,
            all_rule_weights=all_weights,
            context_vector=ctx,
            technique_vector=tech["vector"],
        )
        tactic = TACTIC_BY_ID[tech["tactic_id"]]
        matches.append(
            {
                "technique_id": tech["technique_id"],
                "name": tech["name"],
                "tactic_id": tech["tactic_id"],
                "tactic_name": tactic["name"],
                "tactic_order": tactic["order"],
                "matched_keywords": hits,
                "confidence": conf,
            }
        )

    matches.sort(key=lambda m: (m["tactic_order"], -m["confidence"]))
    return matches


def sort_attack_path(techniques: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort evidenced techniques strictly by MITRE Enterprise kill-chain order (1..14)."""
    return sorted(
        techniques,
        key=lambda t: (
            int(t.get("tactic_order") or TACTIC_BY_ID.get(t.get("tactic_id", ""), {}).get("order", 99)),
            str(t.get("technique_id", "")),
        ),
    )
