"""Verify Markdown relative links and .env.example <-> code env-var consistency."""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
ENV_LINE_RE = re.compile(r"^([A-Z][A-Z0-9_]+)=")


def check_links() -> list[str]:
    errors: list[str] = []
    md_files = [REPO_ROOT / "README.md", REPO_ROOT / "CONTRIBUTING.md", *sorted((REPO_ROOT / "docs").rglob("*.md"))]
    for md in md_files:
        if not md.exists():
            continue
        text = md.read_text(encoding="utf-8", errors="ignore")
        for match in LINK_RE.finditer(text):
            target = match.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "file://")):
                continue
            resolved = (md.parent / target).resolve()
            if not resolved.exists():
                errors.append(f"Broken relative link in {md.relative_to(REPO_ROOT)}: {target}")
    return errors


def check_env_vars() -> list[str]:
    errors: list[str] = []
    env_example = REPO_ROOT / ".env.example"
    documented: set[str] = set()
    for line in env_example.read_text(encoding="utf-8").splitlines():
        m = ENV_LINE_RE.match(line.strip())
        if m:
            documented.add(m.group(1))

    # Collect backend Settings fields (upper-cased) and frontend VITE_* reads
    code_vars: set[str] = set()
    settings_src = (REPO_ROOT / "backend" / "app" / "config.py").read_text(encoding="utf-8")
    for m in re.finditer(r"^\s{4}([a-z][a-z0-9_]+)\s*:", settings_src, re.MULTILINE):
        field = m.group(1).upper()
        if field not in {"MODEL_CONFIG", "APP_NAME", "APP_VERSION"}:
            code_vars.add(field)

    for js_file in (REPO_ROOT / "frontend" / "src").rglob("*.js*"):
        src = js_file.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r"import\.meta\.env\.(VITE_[A-Z0-9_]+)", src):
            code_vars.add(m.group(1))

    # Compose / entrypoint / docker env vars
    compose_vars = {
        "VERSION",
        "GIT_SHA",
        "GIT_SHA_SHORT",
        "BUILD_DATE",
        "HTTP_PORT",
        "POSTGRES_DB",
        "POSTGRES_USER",
        "POSTGRES_PASSWORD",
        "SEED_ON_STARTUP",
    }

    missing_in_example = sorted(code_vars - documented)
    for var in missing_in_example:
        errors.append(f"Env var used in code but undocumented in .env.example: {var}")

    unused_in_code = sorted(documented - code_vars - compose_vars)
    for var in unused_in_code:
        errors.append(f"Env var in .env.example not found in code/compose: {var}")

    return errors


def main() -> int:
    errs = [*check_links(), *check_env_vars()]
    if errs:
        for e in errs:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1
    print("[PASS] All markdown relative links and .env.example variables are consistent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
