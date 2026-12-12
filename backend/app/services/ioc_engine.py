"""Regex / IDNA / RFC IOC Detector, Normalizer, Validator, and PostgreSQL Upsert Engine."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from email.utils import parseaddr
from typing import Any
from urllib.parse import quote, unquote, urlsplit, urlunsplit

import idna
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.database.base import utc_now
from app.models.ioc import IOC
from app.models.user import User
from app.services.audit_service import record_audit_log

SUPPORTED_IOC_TYPES = frozenset(
    {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email"}
)

# Exact hash length regexes
MD5_REGEX = re.compile(r"^[a-f0-9]{32}$", re.IGNORECASE)
SHA1_REGEX = re.compile(r"^[a-f0-9]{40}$", re.IGNORECASE)
SHA256_REGEX = re.compile(r"^[a-f0-9]{64}$", re.IGNORECASE)

EMPTY_FILE_HASHES = {
    "md5": "d41d8cd98f00b204e9800998ecf8427e",
    "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}

# RFC 1035 / 1123 label regex (after IDNA punycode encoding)
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# RFC 5322 practical local-part regex (unquoted)
_EMAIL_LOCAL_RE = re.compile(
    r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$"
)
_HASH_PREFIX_RE = re.compile(r"^(md5|sha1|sha256)\s*:\s*", re.IGNORECASE)
_IPV4_TEXT_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$")
_ALLOWED_URL_SCHEMES = frozenset({"http", "https"})

# Bulk extraction regexes (operate on refanged or raw text)
_URL_CANDIDATE_RE = re.compile(
    r"(?:hxxps?|https?)(?:\[:\/\/\]|(?:\[:\]|:)//)"
    r"(?:[^\s<>\"'\[\]\(\)]|\[\.\]|\(\.\)|\{\.\}|\[:\]|\[@\]|\[\w+\])+",
    re.IGNORECASE,
)
_EMAIL_CANDIDATE_RE = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+(?:@|\[@\]|\(at\)|\[at\])"
    r"[A-Za-z0-9.-]+(?:\[\.\]|\(\.\)|\.)[A-Za-z]{2,63}",
    re.IGNORECASE,
)
_SHA256_CANDIDATE_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{64}(?![A-Fa-f0-9])")
_SHA1_CANDIDATE_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{40}(?![A-Fa-f0-9])")
_MD5_CANDIDATE_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{32}(?![A-Fa-f0-9])")
_IPV4_CANDIDATE_RE = re.compile(
    r"(?<![\d.])\d{1,3}(?:(?:\[\.\]|\(\.\)|\.)){1}\d{1,3}"
    r"(?:(?:\[\.\]|\(\.\)|\.)){1}\d{1,3}(?:(?:\[\.\]|\(\.\)|\.)){1}\d{1,3}(?::\d{1,5})?(?![\d.])"
)
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{0,4}(?::[A-Fa-f0-9]{1,4})?(?![A-Fa-f0-9:])"
)
_DOMAIN_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9@./-])(?:[^\W_][\w-]{0,61}(?:\[\.\]|\(\.\)|\.))+[A-Za-z\u0080-\uffff]{2,63}\.?(?![A-Za-z0-9-])"
)


@dataclass
class NormalizationResult:
    """Structured result of IOC detection, refanging, normalization, and validation."""

    valid: bool
    raw: str
    normalized_value: str
    type: str | None
    is_private: bool = False
    steps: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    child_iocs: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "raw": self.raw,
            "normalized_value": self.normalized_value,
            "type": self.type,
            "is_private": self.is_private,
            "steps": self.steps,
            "errors": self.errors,
            "flags": self.flags,
            "child_iocs": self.child_iocs,
        }


def refang_ioc(raw: str) -> tuple[str, list[str]]:
    """Refang obfuscated IOC strings (hxxp, [://], [.], (.), [@], etc.)."""
    text = (raw or "").strip()
    steps: list[str] = []

    if re.search(r"hxxps?", text, re.IGNORECASE):
        text = re.sub(
            r"hxxps?",
            lambda m: "https" if m.group(0).lower() == "hxxps" else "http",
            text,
            flags=re.IGNORECASE,
        )
        steps.append("Replaced hxxp/hxxps scheme obfuscation")

    if "[://]" in text or "[:]" in text:
        text = text.replace("[://]", "://").replace("[:]", ":")
        steps.append("Removed bracketed colon/scheme separators")

    if re.search(r"(\[\.\]|\(\.\)|\{\.\})", text):
        text = (
            text.replace("[.]", ".")
            .replace("(.)", ".")
            .replace("{.}", ".")
        )
        steps.append("Replaced obfuscated dot markers ([.], (.), {.})")

    if re.search(r"(\[@\]|\(at\)|\[at\])", text, re.IGNORECASE):
        text = re.sub(r"\[@\]|\(at\)|\[at\]", "@", text, flags=re.IGNORECASE)
        steps.append("Replaced obfuscated @ marker")

    return text, steps


def defang_ioc(value: str) -> str:
    """Defang an IOC for safe rendering/export."""
    text = (value or "").strip()
    text = re.sub(r"^https://", "hxxps://", text, flags=re.IGNORECASE)
    text = re.sub(r"^http://", "hxxp://", text, flags=re.IGNORECASE)
    return text.replace(".", "[.]").replace("@", "[@]")


def _strip_ipv4_octal_zeros(candidate: str) -> tuple[str, bool]:
    """Strip leading zeros from IPv4 decimal octets to prevent octal trap."""
    segments = candidate.split(".")
    if len(segments) != 4:
        return candidate, False
    cleaned: list[str] = []
    changed = False
    for seg in segments:
        if not seg.isdigit():
            return candidate, False
        stripped = str(int(seg, 10))
        if stripped != seg:
            changed = True
        cleaned.append(stripped)
    return ".".join(cleaned), changed


def _validate_ip_object(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[bool, bool, list[str]]:
    """Reject multicast, unspecified, and loopback IPs; flag private RFC 1918/ULA ranges."""
    errors: list[str] = []
    if ip_obj.is_multicast:
        errors.append(f"Multicast IP address '{ip_obj}' is not a valid IOC.")
    if ip_obj.is_unspecified:
        errors.append(f"Unspecified IP address '{ip_obj}' is rejected.")
    if ip_obj.is_loopback:
        errors.append(f"Loopback IP address '{ip_obj}' is rejected.")
    is_private = bool(ip_obj.is_private or ip_obj.is_link_local)
    return len(errors) == 0, is_private, errors


def _normalize_ipv4(refanged: str, steps: list[str]) -> NormalizationResult | None:
    candidate = refanged
    port_match = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$", candidate)
    if port_match:
        port_num = int(port_match.group(2))
        if not (1 <= port_num <= 65535):
            return NormalizationResult(
                valid=False,
                raw=refanged,
                normalized_value=candidate,
                type="ipv4",
                steps=steps,
                errors=[f"Invalid transport port :{port_num} on IPv4 address."],
            )
        candidate = port_match.group(1)
        steps.append(f"Stripped transport port :{port_num}")

    if not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", candidate):
        return None

    canonical, had_leading_zeros = _strip_ipv4_octal_zeros(candidate)
    if had_leading_zeros:
        steps.append("Stripped leading zeros from IPv4 octets (octal trap prevention)")

    try:
        ip_obj = ipaddress.IPv4Address(canonical)
    except ipaddress.AddressValueError as exc:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=canonical,
            type="ipv4",
            steps=steps,
            errors=[f"Invalid IPv4 address: {exc}"],
        )

    valid, is_private, errors = _validate_ip_object(ip_obj)
    if is_private:
        steps.append("Tagged RFC 1918 / link-local IPv4 range as is_private=True")
    steps.append("Validated canonical dotted-quad IPv4")
    return NormalizationResult(
        valid=valid,
        raw=refanged,
        normalized_value=str(ip_obj),
        type="ipv4",
        is_private=is_private,
        steps=steps,
        errors=errors,
    )


def _normalize_ipv6(refanged: str, steps: list[str]) -> NormalizationResult | None:
    candidate = refanged.strip()
    if candidate.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d{1,5}))?$", candidate)
        if not m:
            return NormalizationResult(
                valid=False,
                raw=refanged,
                normalized_value=candidate,
                type="ipv6",
                steps=steps,
                errors=["Malformed bracketed IPv6 literal."],
            )
        candidate = m.group(1)
        steps.append("Stripped IPv6 brackets")
        if m.group(2):
            port_num = int(m.group(2))
            if not (1 <= port_num <= 65535):
                return NormalizationResult(
                    valid=False,
                    raw=refanged,
                    normalized_value=candidate,
                    type="ipv6",
                    steps=steps,
                    errors=[f"Invalid transport port :{port_num} on IPv6 address."],
                )
            steps.append(f"Stripped transport port :{port_num}")

    if ":" not in candidate:
        return None

    try:
        ip_obj = ipaddress.IPv6Address(candidate)
    except ipaddress.AddressValueError:
        return None

    compressed = ip_obj.compressed.lower()
    valid, is_private, errors = _validate_ip_object(ip_obj)
    if is_private:
        steps.append("Tagged private/ULA/link-local IPv6 range as is_private=True")
    steps.append("Converted IPv6 to RFC 5952 canonical compressed lowercase")
    return NormalizationResult(
        valid=valid,
        raw=refanged,
        normalized_value=compressed,
        type="ipv6",
        is_private=is_private,
        steps=steps,
        errors=errors,
    )


def _normalize_hash(refanged: str, steps: list[str]) -> NormalizationResult | None:
    cleaned = refanged.strip()
    prefix_match = _HASH_PREFIX_RE.match(cleaned)
    explicit_prefix = None
    if prefix_match:
        explicit_prefix = prefix_match.group(1).lower()
        cleaned = cleaned[prefix_match.end():].strip()
        steps.append(f"Stripped '{explicit_prefix}:' algorithm prefix")

    lowered = cleaned.lower()
    detected_type: str | None = None
    if SHA256_REGEX.match(lowered):
        detected_type = "sha256"
    elif SHA1_REGEX.match(lowered):
        detected_type = "sha1"
    elif MD5_REGEX.match(lowered):
        detected_type = "md5"
    else:
        return None

    if explicit_prefix and explicit_prefix != detected_type:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=lowered,
            type=detected_type,
            steps=steps,
            errors=[
                f"Hash prefix '{explicit_prefix}:' disagrees with {detected_type.upper()} digest length."
            ],
        )

    steps.append(f"Lowercased {detected_type.upper()} hexadecimal digest")
    flags: list[str] = []
    errors: list[str] = []

    if set(lowered) <= {"0"} or set(lowered) <= {"f"}:
        flags.append("CONSTANT_DUMMY_HASH")
        errors.append(f"Constant dummy {detected_type.upper()} hash rejected.")

    if lowered == EMPTY_FILE_HASHES[detected_type]:
        flags.append("EMPTY_FILE_HASH")
        errors.append(
            f"Empty-file {detected_type.upper()} hash flagged as EMPTY_FILE_HASH and rejected."
        )

    return NormalizationResult(
        valid=len(errors) == 0,
        raw=refanged,
        normalized_value=lowered,
        type=detected_type,
        steps=steps,
        errors=errors,
        flags=flags,
    )


def _normalize_domain(refanged: str, steps: list[str]) -> NormalizationResult:
    candidate = refanged.strip().rstrip(".").lower()
    if candidate != refanged.strip().lower():
        steps.append("Stripped trailing DNS root dot")
    steps.append("Lowercased domain candidate")

    # Reject pure IPv4/IPv6 strings masquerading as domains
    if _IPV4_TEXT_RE.match(candidate):
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=candidate,
            type="domain",
            steps=steps,
            errors=["IPv4 literal cannot be classified as a domain name."],
        )

    try:
        ascii_domain = idna.encode(candidate, uts46=True).decode("ascii").lower()
    except idna.IDNAError as exc:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=candidate,
            type="domain",
            steps=steps,
            errors=[f"IDNA validation failed: {exc}"],
        )

    if ascii_domain != candidate:
        steps.append("Encoded Unicode domain via IDNA UTS-46 to ASCII Punycode")

    if len(ascii_domain) > 253 or len(ascii_domain) == 0:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=ascii_domain,
            type="domain",
            steps=steps,
            errors=["Domain total length must be between 1 and 253 characters."],
        )

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=ascii_domain,
            type="domain",
            steps=steps,
            errors=["Domain must contain at least two DNS labels (e.g. host.tld)."],
        )

    for label in labels:
        if not (1 <= len(label) <= 63) or not _DOMAIN_LABEL_RE.match(label):
            return NormalizationResult(
                valid=False,
                raw=refanged,
                normalized_value=ascii_domain,
                type="domain",
                steps=steps,
                errors=[f"Invalid DNS label '{label}' (RFC 1123 length 1-63 chars)."],
            )

    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=ascii_domain,
            type="domain",
            steps=steps,
            errors=[f"Invalid TLD '{tld}'."],
        )

    steps.append("Validated RFC 1123 domain labels and TLD")
    return NormalizationResult(
        valid=True,
        raw=refanged,
        normalized_value=ascii_domain,
        type="domain",
        steps=steps,
    )


def _normalize_url(refanged: str, steps: list[str]) -> NormalizationResult:
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", refanged)
    if not scheme_match:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=refanged,
            type="url",
            steps=steps,
            errors=["Malformed URL missing scheme."],
        )
    raw_scheme = scheme_match.group(1).lower()
    if raw_scheme not in _ALLOWED_URL_SCHEMES:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=refanged,
            type="url",
            steps=steps,
            errors=[f"Disallowed URL scheme '{raw_scheme}:' (SSRF/XSS guard allows http/https only)."],
        )

    try:
        split = urlsplit(refanged)
    except ValueError as exc:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=refanged,
            type="url",
            steps=steps,
            errors=[f"Malformed URL: {exc}"],
        )

    if not split.netloc or not split.hostname:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=refanged,
            type="url",
            steps=steps,
            errors=["URL is missing a hostname."],
        )

    try:
        explicit_port = split.port
    except ValueError as exc:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=refanged,
            type="url",
            steps=steps,
            errors=[f"Invalid URL port: {exc}"],
        )

    hostname = split.hostname.strip().rstrip(".").lower()
    is_private = False
    child_iocs: list[dict[str, str]] = []

    if hostname == "localhost":
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=refanged,
            type="url",
            steps=steps,
            errors=["Loopback hostname 'localhost' rejected by SSRF guard."],
        )

    # Host may be IPv4, IPv6, or domain
    host_is_ip = False
    try:
        ip_obj = ipaddress.ip_address(hostname)
        host_is_ip = True
        valid_ip, is_private, ip_errors = _validate_ip_object(ip_obj)
        if not valid_ip:
            return NormalizationResult(
                valid=False,
                raw=refanged,
                normalized_value=refanged,
                type="url",
                steps=steps,
                errors=ip_errors,
            )
        norm_host = ip_obj.compressed.lower()
        host_ioc_type = "ipv6" if ip_obj.version == 6 else "ipv4"
        child_iocs.append({"value": norm_host, "type": host_ioc_type})
        netloc_host = f"[{norm_host}]" if ip_obj.version == 6 else norm_host
    except ValueError:
        dom_res = _normalize_domain(hostname, [])
        if not dom_res.valid:
            return NormalizationResult(
                valid=False,
                raw=refanged,
                normalized_value=refanged,
                type="url",
                steps=steps,
                errors=dom_res.errors,
            )
        norm_host = dom_res.normalized_value
        child_iocs.append({"value": norm_host, "type": "domain"})
        netloc_host = norm_host

    if explicit_port is not None and (
        (raw_scheme == "http" and explicit_port == 80)
        or (raw_scheme == "https" and explicit_port == 443)
    ):
        netloc = netloc_host
        steps.append(f"Stripped default scheme port :{explicit_port}")
    elif explicit_port is not None:
        netloc = f"{netloc_host}:{explicit_port}"
    else:
        netloc = netloc_host

    if split.username:
        auth = split.username if split.password is None else f"{split.username}:{split.password}"
        netloc = f"{auth}@{netloc}"

    norm_path = quote(unquote(split.path or "/"), safe="/:@!$&'()*+,;=-._~")
    norm_query = quote(unquote(split.query), safe="=&/:@!$'()*+,;?-._~")
    canonical_url = urlunsplit((raw_scheme, netloc, norm_path, norm_query, ""))

    steps.append("Lowercased URL scheme and host, percent-normalized path/query")
    if not host_is_ip:
        steps.append(f"Extracted child domain IOC '{norm_host}'")
    else:
        steps.append(f"Extracted child IP IOC '{norm_host}'")

    return NormalizationResult(
        valid=True,
        raw=refanged,
        normalized_value=canonical_url,
        type="url",
        is_private=is_private,
        steps=steps,
        child_iocs=child_iocs,
    )


def _normalize_email(refanged: str, steps: list[str]) -> NormalizationResult:
    display_name, addr = parseaddr(refanged)
    candidate = addr.strip() if addr else refanged.strip()
    if display_name and candidate != refanged.strip():
        steps.append("Trimmed email display name per RFC 5322")

    if candidate.count("@") != 1:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=candidate,
            type="email",
            steps=steps,
            errors=["Invalid email address structure (must contain single '@')."],
        )

    local_part, domain_part = candidate.split("@", 1)
    if not local_part or len(local_part) > 64 or not _EMAIL_LOCAL_RE.match(local_part):
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=candidate,
            type="email",
            steps=steps,
            errors=["Invalid RFC 5322 email local-part."],
        )

    dom_res = _normalize_domain(domain_part, [])
    if not dom_res.valid:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=candidate,
            type="email",
            steps=steps,
            errors=dom_res.errors,
        )

    normalized_email = f"{local_part}@{dom_res.normalized_value}"
    if len(normalized_email) > 254:
        return NormalizationResult(
            valid=False,
            raw=refanged,
            normalized_value=normalized_email,
            type="email",
            steps=steps,
            errors=["Email address exceeds RFC 5321 maximum length of 254 characters."],
        )

    steps.append("Lowercased and IDNA-normalized email domain part")
    steps.append(f"Extracted child domain IOC '{dom_res.normalized_value}'")
    return NormalizationResult(
        valid=True,
        raw=refanged,
        normalized_value=normalized_email,
        type="email",
        steps=steps,
        child_iocs=[{"value": dom_res.normalized_value, "type": "domain"}],
    )


def detect_ioc_type(refanged: str) -> str | None:
    """Detect IOC type from a refanged candidate string."""
    s = (refanged or "").strip()
    if not s:
        return None

    stripped_hash = _HASH_PREFIX_RE.sub("", s).strip()
    if SHA256_REGEX.match(stripped_hash):
        return "sha256"
    if SHA1_REGEX.match(stripped_hash):
        return "sha1"
    if MD5_REGEX.match(stripped_hash):
        return "md5"

    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s) or re.match(r"^(?:javascript|data|vbscript|file):", s, re.IGNORECASE):
        return "url"

    if "@" in s:
        return "email"

    if _IPV4_TEXT_RE.match(s):
        return "ipv4"

    # Bracketed or unbracketed IPv6
    ipv6_probe = re.sub(r"^\[([^\]]+)\](?::\d{1,5})?$", r"\1", s)
    if ":" in ipv6_probe:
        try:
            ipaddress.IPv6Address(ipv6_probe)
            return "ipv6"
        except ValueError:
            pass

    if "." in s and not s.startswith("."):
        return "domain"

    return None


def normalize_and_validate_ioc(
    raw: str, expected_type: str | None = None
) -> NormalizationResult:
    """Detect, refang, normalize, and validate any candidate IOC string."""
    raw_str = (raw or "").strip()
    if not raw_str:
        return NormalizationResult(
            valid=False,
            raw=raw_str,
            normalized_value="",
            type=None,
            errors=["IOC value is required."],
        )

    refanged, steps = refang_ioc(raw_str)
    detected_type = detect_ioc_type(refanged)

    if expected_type:
        expected_norm = expected_type.strip().lower()
        if expected_norm not in SUPPORTED_IOC_TYPES:
            return NormalizationResult(
                valid=False,
                raw=raw_str,
                normalized_value=refanged,
                type=detected_type,
                steps=steps,
                errors=[f"Unsupported IOC type '{expected_type}'."],
            )
    else:
        expected_norm = None

    target_type = expected_norm or detected_type
    if not target_type:
        return NormalizationResult(
            valid=False,
            raw=raw_str,
            normalized_value=refanged,
            type=None,
            steps=steps,
            errors=[
                "Unrecognized or malformed IOC format (supported: ipv4, ipv6, domain, url, md5, sha1, sha256, email)."
            ],
        )

    if expected_norm and detected_type and expected_norm != detected_type:
        return NormalizationResult(
            valid=False,
            raw=raw_str,
            normalized_value=refanged,
            type=detected_type,
            steps=steps,
            errors=[f"Expected IOC type '{expected_norm}' but detected '{detected_type}'."],
        )

    if target_type == "ipv4":
        res = _normalize_ipv4(refanged, steps)
        if res is None:
            return NormalizationResult(
                valid=False,
                raw=raw_str,
                normalized_value=refanged,
                type="ipv4",
                steps=steps,
                errors=["Malformed IPv4 address."],
            )
        res.raw = raw_str
        return res

    if target_type == "ipv6":
        res = _normalize_ipv6(refanged, steps)
        if res is None:
            return NormalizationResult(
                valid=False,
                raw=raw_str,
                normalized_value=refanged,
                type="ipv6",
                steps=steps,
                errors=["Malformed IPv6 address."],
            )
        res.raw = raw_str
        return res

    if target_type in {"md5", "sha1", "sha256"}:
        res = _normalize_hash(refanged, steps)
        if res is None:
            return NormalizationResult(
                valid=False,
                raw=raw_str,
                normalized_value=refanged,
                type=target_type,
                steps=steps,
                errors=[f"Malformed {target_type.upper()} hexadecimal digest."],
            )
        res.raw = raw_str
        return res

    if target_type == "url":
        res = _normalize_url(refanged, steps)
        res.raw = raw_str
        return res

    if target_type == "email":
        res = _normalize_email(refanged, steps)
        res.raw = raw_str
        return res

    res = _normalize_domain(refanged, steps)
    res.raw = raw_str
    return res


def detect_iocs_in_text(text: str) -> list[NormalizationResult]:
    """Extract, normalize, and deduplicate valid IOCs from unstructured log/report text."""
    if not text:
        return []

    seen: set[tuple[str, str]] = set()
    results: list[NormalizationResult] = []
    consumed_spans: list[tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e in consumed_spans)

    patterns = [
        ("url", _URL_CANDIDATE_RE),
        ("email", _EMAIL_CANDIDATE_RE),
        ("sha256", _SHA256_CANDIDATE_RE),
        ("sha1", _SHA1_CANDIDATE_RE),
        ("md5", _MD5_CANDIDATE_RE),
        ("ipv6", _IPV6_CANDIDATE_RE),
        ("ipv4", _IPV4_CANDIDATE_RE),
        ("domain", _DOMAIN_CANDIDATE_RE),
    ]

    for expected, pattern in patterns:
        for match in pattern.finditer(text):
            start, end = match.span()
            if _overlaps(start, end):
                continue
            token = match.group(0).strip(".,;)\"'")
            norm = normalize_and_validate_ioc(token, expected_type=expected)
            if norm.valid and norm.type:
                consumed_spans.append((start, end))
                key = (norm.normalized_value, norm.type)
                if key not in seen:
                    seen.add(key)
                    results.append(norm)

    return results


def _compute_severity(risk_score: int) -> str:
    if risk_score >= 75:
        return "CRITICAL"
    if risk_score >= 50:
        return "HIGH"
    if risk_score >= 25:
        return "MEDIUM"
    return "LOW"


def upsert_ioc(
    db: Session,
    *,
    raw_value: str,
    expected_type: str | None = None,
    confidence: float = 0.75,
    risk_score: int = 50,
    threat_category: str | None = None,
    tags: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
    actor: User | None = None,
    source_action: str = "IOC_UPSERTED",
    commit: bool = True,
) -> tuple[IOC, NormalizationResult, bool]:
    """Normalize and atomically upsert an IOC using ON CONFLICT DO UPDATE.

    Returns (ioc_row, normalization_result, created_bool).
    """
    norm = normalize_and_validate_ioc(raw_value, expected_type=expected_type)
    if not norm.valid or not norm.type:
        raise ValueError("; ".join(norm.errors) or "Invalid IOC")

    existing = db.scalar(
        select(IOC).where(
            IOC.normalized_value == norm.normalized_value,
            IOC.type == norm.type,
        )
    )
    created = existing is None

    now = utc_now()
    bounded_score = max(0, min(100, int(risk_score)))
    risk_level = _compute_severity(bounded_score)
    merged_tags = sorted(set((existing.tags if existing else []) + (tags or [])))
    merged_meta = {
        **(existing.extra_metadata if existing else {}),
        **(metadata or {}),
        "normalization_steps": norm.steps,
        "child_iocs": norm.child_iocs,
    }

    dialect = db.bind.dialect.name if db.bind is not None else "postgresql"
    insert_fn = pg_insert if dialect == "postgresql" else sqlite_insert

    stmt = insert_fn(IOC).values(
        value=raw_value.strip(),
        normalized_value=norm.normalized_value,
        type=norm.type,
        confidence=max(0.0, min(1.0, float(confidence))),
        risk_score=bounded_score,
        risk_level=risk_level,
        sighting_count=1,
        first_seen=now,
        last_seen=now,
        threat_category=threat_category,
        tags=merged_tags,
        is_private=norm.is_private,
        extra_metadata=merged_meta,
    )

    stmt = stmt.on_conflict_do_update(
        index_elements=["normalized_value", "type"],
        set_={
            "sighting_count": IOC.sighting_count + 1,
            "last_seen": now,
            "confidence": max(float(existing.confidence) if existing else 0.0, float(confidence)),
            "risk_score": max(int(existing.risk_score) if existing else 0, bounded_score),
            "risk_level": _compute_severity(max(int(existing.risk_score) if existing else 0, bounded_score)),
            "tags": merged_tags,
            "metadata": merged_meta,
        },
    )

    db.execute(stmt)
    row = db.scalar(
        select(IOC).where(
            IOC.normalized_value == norm.normalized_value,
            IOC.type == norm.type,
        )
    )
    if row is None:
        raise RuntimeError(f"IOC upsert did not yield persisted row for {norm.normalized_value}")

    record_audit_log(
        db,
        action="IOC_CREATED" if created else source_action,
        resource_type="ioc",
        resource_id=str(row.id),
        actor=actor,
        detail=f"{'Created' if created else 'Incremented sighting for'} {row.normalized_value} ({row.type})",
        metadata={"normalized_value": row.normalized_value, "type": row.type, "sighting_count": row.sighting_count},
        commit=False,
    )

    if commit:
        db.commit()
        db.refresh(row)

    return row, norm, created
