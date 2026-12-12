"""CLI script to run MISP, STIX/TAXII, and Threat Feed collectors (with synthetic fallback)."""

import asyncio
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_DIR = _REPO_ROOT / "backend"
for _p in (str(_BACKEND_DIR), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from app.database.connection import SessionLocal  # noqa: E402
from app.services.enrichment import sync_threat_intelligence  # noqa: E402


def main() -> None:
    with SessionLocal() as db:
        result = asyncio.run(sync_threat_intelligence(db))
        print(f"Threat intelligence sync completed: {result}")


if __name__ == "__main__":
    main()
