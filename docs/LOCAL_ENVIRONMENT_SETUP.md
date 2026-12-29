# Local Environment Setup (`audit/complete-repair`)

**Verified Host:** Windows 11 Home (`Build 26300`, x64, 8 cores, 15.73 GB RAM)  
**Supported Python Runtime:** **Python 3.12** (`py -3.12`, verified `3.12.6`) — pinned in `.python-version`.  
*(Note: System default `C:\Python314\python.exe` was preserved untouched; `backend\.venv` uses Python 3.12 for clean binary wheel compatibility across `psycopg[binary]`, `pydantic-core`, `scikit-learn`, `numpy`, `cryptography`, and `bcrypt`.)*

---

## 1. Setup Commands Used

### Backend Virtual Environment & Toolchain
```powershell
py -3.12 -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install --upgrade pip setuptools wheel
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\backend\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\backend\.venv\Scripts\python.exe -m pip check
```

### Frontend Dependencies
```powershell
cd frontend
npm ci
npm run build
```

---

## 2. Verified Installed Versions (`reports/env/tool_versions.json`)

- **Backend Runtime:** Python `3.12.6`, FastAPI `0.168.0`, Uvicorn `0.57.0`, SQLAlchemy `2.1.10`, Alembic `1.20.1`, `psycopg[binary]` `3.3.10`, Pydantic `2.14.4`, PyJWT `2.15.1`, bcrypt `5.1.0`, ReportLab `5.1.3`, NumPy `2.5.5`, scikit-learn `1.10.0`, Scapy `2.8.0`.
- **Backend Dev/Security:** `pytest` `9.2.0`, `pytest-cov` `7.1.0`, `pytest-asyncio` `1.5.0`, `ruff` `0.17.7`, `mypy` `2.4.1`, `bandit` `1.9.4`, `pip-audit` `2.10.1`.
- **Frontend:** Node `v24.4.1`, npm `11.4.2`, ESLint `10.16.0`, Vitest `5.1.2`, Playwright `1.66.0`, React `19.3.1`, Vite `8.4.2`, Tailwind CSS `4.3.5`.
- **Database Service:** PostgreSQL 18 (`postgresql-x64-18`) running on `127.0.0.1:5432`.

---

## 3. Compatibility Findings & Unresolved Manual Steps

1. **`yara-python`:** Not included in `backend/requirements.txt`; `backend/app/integrations/yara.py` runs `yara-python` when installed and falls back safely to its pure-Python timeout-guarded regex scanner.
2. **`checkov`:** Backtracked across 400+ versions when resolved in the same venv as `fastapi 0.168` / `pydantic 2.14`; excluded from `requirements-dev.txt` to prevent incompatible package downgrades. Run via isolated venv or CI container (`BLOCKED` in shared local venv).
3. **PostgreSQL Dedicated Dev/Test DBs (`BLOCKED` awaiting user DB password):** Local `postgresql-x64-18` is listening on `127.0.0.1:5432` and requires the `postgres` superuser password to create `threatnexus_dev`, `threatnexus_test`, and the least-privilege role:
   ```powershell
   & "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h 127.0.0.1 -U postgres -c "CREATE USER threatnexus WITH PASSWORD '<strong-password>';"
   & "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h 127.0.0.1 -U postgres -c "CREATE DATABASE threatnexus_dev OWNER threatnexus;"
   & "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h 127.0.0.1 -U postgres -c "CREATE DATABASE threatnexus_test OWNER threatnexus;"
   ```
4. **Docker Desktop (`BLOCKED` requiring Administrator Approval):** `C:\Program Files\Docker\Docker` is not installed on this host (WSL2 `Ubuntu` and `HypervisorPresent: True` are already ready). Installing Docker Desktop requires administrator elevation.
5. **Security CLI Binaries (`hadolint`, `actionlint`, `gitleaks`, `trivy`, `semgrep`):** Not installed locally; executed in `.github/workflows/{ci,docker,security}.yml` or marked `BLOCKED` in `verify_all.ps1`.
