# ThreatNexus Audit & Packaging Worklog

| Phase / Checkpoint | Command / Action | Result |
|---|---|---|
| Repo Sync | Cloned `Bhanu9160/ThreatNexus` (52 empty 0-byte files); synced `Krishnakamasani/ThreatNexus` (`87e5728`) onto branch `audit/tests-security-ci` (`origin` preserved at `Bhanu9160/ThreatNexus`, no push) | PASS |
| Env & DB | Started local Docker `postgres:16-alpine` (`threatnexus-pg` on `127.0.0.1:5432`), installed `backend/.venv` and `frontend/node_modules` (`npm ci`, 317 packages) | PASS |
| Baseline Frontend | `npm run lint` (eslint), `npm test` (vitest: 5 files, 18 tests), `npm run build` (vite build 13.48s) | PASS |
| Baseline Backend | `pytest -v` (31 passed on SQLite in `conftest.py`), `ruff check app tests` (143 errors — missing `B008` FastAPI config & import sorting) | PASS (tests) / FAIL (ruff) |
| Baseline Migrations & Seed | `alembic upgrade head` against PostgreSQL 16 (`0001_initial_schema`), `python scripts/seed_database.py` (4 users, 7 assets, 5 scenarios) | PASS |
| Baseline Startup Check | Importing `app.main` from `backend/` without repo root on `PYTHONPATH` raised `ModuleNotFoundError: No module named 'detection'` | FAIL (documented TN-BUG-001) |
| OpenAPI Snapshot | Generated `docs/api/openapi.snapshot.json` (34 paths) with `PYTHONPATH` set | PASS |
| Baseline Security Scans | `npm audit --omit=dev` (0 vulns), `pip-audit` (0 vulns), `bandit -r app -q` (0 High, 0 Medium, 3 Low) | PASS (deps) / 3 Low (bandit) |
