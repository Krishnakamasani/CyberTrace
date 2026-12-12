"""CLI script to generate a ReportLab PDF dossier for an incident."""

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_DIR = _REPO_ROOT / "backend"
for _p in (str(_BACKEND_DIR), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from sqlalchemy import select  # noqa: E402

from app.database.connection import SessionLocal  # noqa: E402
from app.models.user import User  # noqa: E402
from app.services.incident_engine import resolve_incident  # noqa: E402
from app.services.report_engine import generate_incident_pdf_dossier  # noqa: E402


def main(incident_id: str = "INC-2026-0042") -> None:
    with SessionLocal() as db:
        inc = resolve_incident(db, incident_id)
        actor = db.scalar(select(User).where(User.username == "admin"))
        if inc is None or actor is None:
            raise SystemExit(f"Incident '{incident_id}' or admin user not found. Run seed_database.py first.")
        pdf_bytes, filename = generate_incident_pdf_dossier(
            db, incident=inc, actor=actor, persist_to_disk=True
        )
        print(f"Generated {filename} ({len(pdf_bytes)} bytes) in reports/generated/")


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else "INC-2026-0042"
    main(arg)
