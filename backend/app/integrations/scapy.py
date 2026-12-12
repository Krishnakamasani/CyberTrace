"""Safe Scapy L3/L4/DNS/HTTP PCAP packet header analyzer."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from app.services.ioc_engine import normalize_and_validate_ioc

MAX_PCAP_BYTES = 50 * 1024 * 1024  # 50 MiB safety limit
MAX_PACKETS_INSPECTED = 25_000


def analyze_pcap_file(path: Path) -> dict[str, Any]:
    """Inspect L3/L4/DNS headers from a .pcap file safely inside try/except.

    Never executes packet payloads; extracts src/dst IPs, ports, protocols,
    DNS queries, and flow counts.
    """
    if not path.exists() or not path.is_file():
        return {"ok": False, "error": f"PCAP file not found: {path.name}", "flows": []}
    if path.stat().st_size > MAX_PCAP_BYTES:
        return {"ok": False, "error": "PCAP exceeds 50 MiB safety limit.", "flows": []}

    try:
        from scapy.all import DNS, DNSQR, IP, TCP, UDP, IPv6, rdpcap  # type: ignore

        packets = rdpcap(str(path), count=MAX_PACKETS_INSPECTED)
    except Exception as exc:
        return {
            "ok": False,
            "error": f"Unable to parse PCAP headers: {exc}",
            "packet_count": 0,
            "flows": [],
            "dns_queries": [],
            "extracted_iocs": [],
        }

    src_ips: Counter[str] = Counter()
    dst_ips: Counter[str] = Counter()
    protocols: Counter[str] = Counter()
    dst_ports: Counter[int] = Counter()
    flows: Counter[tuple[str, str, int, str]] = Counter()
    dns_queries: set[str] = set()

    for pkt in packets:
        try:
            src_ip = None
            dst_ip = None
            if IP in pkt:
                src_ip = str(pkt[IP].src)
                dst_ip = str(pkt[IP].dst)
            elif IPv6 in pkt:
                src_ip = str(pkt[IPv6].src)
                dst_ip = str(pkt[IPv6].dst)

            if src_ip:
                src_ips[src_ip] += 1
            if dst_ip:
                dst_ips[dst_ip] += 1

            proto = "OTHER"
            dport = 0
            if TCP in pkt:
                proto = "TCP"
                dport = int(pkt[TCP].dport)
                protocols["TCP"] += 1
            elif UDP in pkt:
                proto = "UDP"
                dport = int(pkt[UDP].dport)
                protocols["UDP"] += 1
            else:
                protocols["IP"] += 1

            if dport:
                dst_ports[dport] += 1
            if src_ip and dst_ip:
                flows[(src_ip, dst_ip, dport, proto)] += 1

            if DNS in pkt and pkt.haslayer(DNSQR):
                qname = pkt[DNSQR].qname
                if isinstance(qname, bytes):
                    qname = qname.decode("utf-8", errors="ignore")
                cleaned = str(qname).rstrip(".").strip()
                if cleaned:
                    dns_queries.add(cleaned)
        except (AttributeError, TypeError, ValueError):
            continue

    extracted_iocs: list[dict[str, Any]] = []
    seen_iocs: set[tuple[str, str]] = set()
    for candidate in list(dst_ips.keys()) + list(src_ips.keys()) + sorted(dns_queries):
        norm = normalize_and_validate_ioc(candidate)
        if norm.valid and norm.type and not norm.is_private:
            key = (norm.normalized_value, norm.type)
            if key not in seen_iocs:
                seen_iocs.add(key)
                extracted_iocs.append(norm.to_dict())

    top_flows = [
        {
            "src_ip": s,
            "dst_ip": d,
            "dst_port": p,
            "protocol": pr,
            "packet_count": cnt,
        }
        for (s, d, p, pr), cnt in flows.most_common(50)
    ]

    return {
        "ok": True,
        "filename": path.name,
        "packet_count": len(packets),
        "protocols": dict(protocols),
        "top_dst_ports": [{"port": p, "count": c} for p, c in dst_ports.most_common(10)],
        "dns_queries": sorted(dns_queries),
        "flows": top_flows,
        "extracted_iocs": extracted_iocs,
    }
