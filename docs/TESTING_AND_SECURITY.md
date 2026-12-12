# Testing & Security Verification

## Running Tests Locally

### Backend (Unit, PostgreSQL Integration & Security Matrix)
```bash
cd backend
.venv\Scripts\pytest.exe -v --cov=app --cov-report=term-missing   # Linux: .venv/bin/pytest
.venv\Scripts\ruff.exe check app tests
.venv\Scripts\bandit.exe -r app -q
.venv\Scripts\pip-audit.exe
```
> **Safety guard:** `backend/tests/conftest.py` refuses to run PostgreSQL fixtures unless `TEST_DATABASE_URL` / `DATABASE_URL` targets a local/test database host (`localhost`, `127.0.0.1`, `postgres`, `db`). Each test run creates an isolated `threatnexus_test_<hex>` database, runs `alembic upgrade head`, truncates between tests, and drops it on exit.

### Frontend (Lint, Vitest + MSW, Build & Playwright E2E)
```bash
cd frontend
npm run lint
npx vitest run --coverage
npm run build
npm audit --omit=dev
```

### Full Container & Persistence Verification
```powershell
.\scripts\verify.ps1            # Windows PowerShell
# Linux/macOS: ./scripts/verify.sh
```
Uses isolated Compose project `threatnexus-verify` with throwaway credentials (`-KeepUp` to inspect running containers, `-SkipE2E`, `-NoScans`).
