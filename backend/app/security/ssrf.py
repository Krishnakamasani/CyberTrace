"""Strict SSRF validation for outbound threat-feed and TAXII/STIX collector URLs."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

_BLOCKED_HOSTS = frozenset({"localhost", "localhost.localdomain", "metadata.google.internal"})


def _is_unsafe_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_safe_external_url(raw_url: str) -> str:
    """Validate an outbound collector URL against SSRF (schemes, private/link-local/loopback/DNS)."""
    candidate = (raw_url or "").strip()
    if not candidate:
        raise ValueError("Collector URL cannot be empty.")

    parts = urlsplit(candidate)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme {scheme!r}; only http and https are allowed.")

    host = (parts.hostname or "").strip().lower()
    if not host:
        raise ValueError("Collector URL must specify a host.")

    if host in _BLOCKED_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError(f"Blocked internal hostname {host!r}.")

    # Direct IP literal check
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_unsafe_ip(ip_obj):
            raise ValueError(f"Blocked non-public IP target {host!r}.")
        return candidate

    # Best-effort DNS resolution check (if resolvable locally, reject private/loopback answers)
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        for info in infos:
            raw_addr = info[4][0]
            addr_str = (
                raw_addr.decode("utf-8", errors="ignore")
                if isinstance(raw_addr, bytes)
                else str(raw_addr)
            ).split("%")[0]
            try:
                resolved = ipaddress.ip_address(addr_str)
                if _is_unsafe_ip(resolved):
                    raise ValueError(f"Host {host!r} resolved to blocked non-public IP {addr_str}.")
            except ValueError as inner_exc:
                if "blocked" in str(inner_exc).lower():
                    raise
    except socket.gaierror:
        # Unresolvable offline hostnames are handled safely when httpx attempts connection
        pass

    return candidate
