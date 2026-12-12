"""Generate docs/API_REFERENCE.md directly from docs/api/openapi.snapshot.json (or live FastAPI app)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT_PATH = REPO_ROOT / "docs" / "api" / "openapi.snapshot.json"
OUT_PATH = REPO_ROOT / "docs" / "API_REFERENCE.md"


def main() -> None:
    if SNAPSHOT_PATH.exists():
        spec = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
    else:
        sys.path.insert(0, str(REPO_ROOT / "backend"))
        from app.main import app  # noqa: E402

        spec = app.openapi()
        SNAPSHOT_PATH.parent.mkdir(parents=True, exist_ok=True)
        SNAPSHOT_PATH.write_text(json.dumps(spec, indent=2), encoding="utf-8")

    lines = [
        "# ThreatNexus API Reference",
        "",
        f"Generated directly from OpenAPI {spec.get('openapi', '3.1.0')} (`{spec.get('info', {}).get('title', 'ThreatNexus API')}` v{spec.get('info', {}).get('version', '2.0.0')}).",
        "",
        "| Method | Path | Tag | Auth | Summary |",
        "|---|---|---|---|---|",
    ]
    for path, methods in sorted(spec.get("paths", {}).items()):
        for method, meta in sorted(methods.items()):
            if method.lower() not in {"get", "post", "put", "patch", "delete"}:
                continue
            tag = (meta.get("tags") or ["General"])[0]
            auth = "Bearer JWT" if meta.get("security") else "Public"
            summary = (meta.get("summary") or meta.get("description") or "").replace("\n", " ").strip()
            lines.append(f"| `{method.upper()}` | `{path}` | {tag} | {auth} | {summary} |")

    lines.extend(["", f"Total documented endpoints: **{len(lines) - 6}**", ""])
    OUT_PATH.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUT_PATH} ({len(lines) - 6} endpoints)")


if __name__ == "__main__":
    main()
