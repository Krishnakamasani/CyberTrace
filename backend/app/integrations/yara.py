"""Safe YARA rule scanner with pure-Python regex fallback and strict timeout."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_RULES_DIR = _REPO_ROOT / "detection" / "rules" / "yara_rules"
DEFAULT_SCAN_TIMEOUT_SEC = 5.0
MAX_SCAN_BYTES = 20 * 1024 * 1024

_YARA_RULE_BLOCK_RE = re.compile(
    r"rule\s+(?P<name>[A-Za-z0-9_]+)\s*(?:\:\s*[^\n{]+)?\{(?P<body>.*?)\}",
    re.DOTALL,
)
_YARA_STRING_RE = re.compile(r"\$[A-Za-z0-9_]+\s*=\s*\"([^\"]+)\"(?:\s+(nocase))?")


def _parse_regex_fallback_rules(rules_dir: Path) -> list[dict[str, Any]]:
    compiled_rules: list[dict[str, Any]] = []
    if not rules_dir.exists():
        return compiled_rules

    for rule_file in sorted(rules_dir.glob("*.yar")) + sorted(rules_dir.glob("*.yara")):
        try:
            content = rule_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for match in _YARA_RULE_BLOCK_RE.finditer(content):
            rule_name = match.group("name")
            body = match.group("body")
            patterns: list[re.Pattern[str]] = []
            for sm in _YARA_STRING_RE.finditer(body):
                literal = sm.group(1)
                flags = re.IGNORECASE if sm.group(2) else 0
                patterns.append(re.compile(re.escape(literal), flags))
            if patterns:
                compiled_rules.append(
                    {
                        "rule": rule_name,
                        "source": rule_file.name,
                        "patterns": patterns,
                        "require_all": "all of them" in body.lower(),
                    }
                )
    return compiled_rules


def scan_bytes_with_yara(
    data: bytes,
    *,
    rules_dir: Path | None = None,
    timeout_sec: float = DEFAULT_SCAN_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Scan artifact bytes with yara-python if installed, else deterministic regex fallback."""
    if len(data) > MAX_SCAN_BYTES:
        return {"ok": False, "error": "Artifact exceeds 20 MiB scan cap.", "matches": []}

    target_dir = rules_dir or DEFAULT_RULES_DIR

    # Prefer native yara-python when installed
    try:
        import yara  # type: ignore

        yar_files = {
            f.stem: str(f)
            for f in (list(target_dir.glob("*.yar")) + list(target_dir.glob("*.yara")))
        }
        if yar_files:
            compiled = yara.compile(filepaths=yar_files)
            raw_matches = compiled.match(data=data, timeout=max(1, int(timeout_sec)))
            return {
                "ok": True,
                "engine": "yara-python",
                "matches": [
                    {
                        "rule": m.rule,
                        "tags": list(m.tags),
                        "meta": dict(m.meta),
                    }
                    for m in raw_matches
                ],
            }
    except ImportError:
        pass
    except Exception as exc:
        return {"ok": False, "engine": "yara-python", "error": str(exc), "matches": []}

    # Pure-Python safe regex fallback with per-file timeout
    started = time.monotonic()
    text = data.decode("utf-8", errors="ignore")
    fallback_rules = _parse_regex_fallback_rules(target_dir)
    matches: list[dict[str, Any]] = []

    for rule in fallback_rules:
        if time.monotonic() - started > timeout_sec:
            return {
                "ok": False,
                "engine": "regex-fallback",
                "error": f"YARA fallback scan exceeded {timeout_sec}s timeout.",
                "matches": matches,
            }
        hits = [bool(p.search(text)) for p in rule["patterns"]]
        matched = all(hits) if rule["require_all"] else any(hits)
        if matched:
            matches.append(
                {
                    "rule": rule["rule"],
                    "source": rule["source"],
                    "tags": ["synthetic-yara-fallback"],
                }
            )

    return {"ok": True, "engine": "regex-fallback", "matches": matches}


def scan_file_with_yara(
    path: Path,
    *,
    rules_dir: Path | None = None,
    timeout_sec: float = DEFAULT_SCAN_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Read file safely within MAX_SCAN_BYTES and run scan_bytes_with_yara."""
    if not path.exists() or not path.is_file():
        return {"ok": False, "error": f"File not found: {path.name}", "matches": []}
    if path.stat().st_size > MAX_SCAN_BYTES:
        return {"ok": False, "error": "Artifact exceeds 20 MiB scan cap.", "matches": []}
    return scan_bytes_with_yara(
        path.read_bytes(), rules_dir=rules_dir, timeout_sec=timeout_sec
    )
