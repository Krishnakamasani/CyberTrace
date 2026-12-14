# ThreatNexus Installation Guide

## Prerequisites
- **Git** (`2.40+`)
- **Docker** (`24+`) & **Docker Compose v2** (`docker compose version`)
- *(Optional for local non-Docker dev)*: **Python 3.12+** and **Node.js 22+**

## 1. Docker Quick Install (Recommended)

> **Verification Note:** Local Python (`3.11.9`) and Node (`24.4.1`) setup, lint, unit/security tests, and Vite build were executed and verified on this host. Container build/runtime commands marked `(unverified locally)` require a running Docker Engine daemon (validated in CI [`.github/workflows/docker.yml`](../.github/workflows/docker.yml)).

```bash
git clone https://github.com/Krishnakamasani/ThreatNexus.git
cd ThreatNexus
cp .env.example .env
```

Edit `.env` and set strong non-default values for `POSTGRES_PASSWORD` and `JWT_SECRET` (at least 32 characters; generate with `openssl rand -hex 32`).

```bash
# Build images tagged with current Git commit SHA (unverified locally without Docker daemon)
./scripts/build-images.sh        # Linux/macOS
# PowerShell on Windows: .\scripts\build-images.ps1

# Start stack (db -> alembic upgrade head -> backend -> nginx) (unverified locally)
docker compose up -d --wait
```

Verify running stack and seed demo data `(unverified locally)`:

```bash
curl -s http://localhost:8080/api/health
docker compose exec backend python /app/scripts/seed_database.py
```

## 2. Local Non-Docker Development

1. Start PostgreSQL 16 locally (e.g. Docker `postgres:16-alpine` on port `5432`).
2. Configure `.env` with `DATABASE_URL=postgresql+psycopg://threatnexus:<password>@localhost:5432/threatnexus`.
3. Backend setup:
   ```bash
   cd backend
   python -m venv .venv
   # Activate venv (.venv/Scripts/Activate.ps1 on Windows, source .venv/bin/activate on Linux/macOS)
   pip install -r requirements.txt
   alembic upgrade head
   python ../scripts/seed_database.py
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
4. Frontend setup:
   ```bash
   cd frontend
   npm ci
   npm run dev
   ```
   Vite proxies `/api/*` to `http://127.0.0.1:8000`. Open `http://localhost:5173`.

## 3. Troubleshooting
- **Port 8080 already in use:** Set `HTTP_PORT=18080` in `.env` and update `CORS_ORIGINS` to include `http://localhost:18080`.
- **CRLF shell script errors on Windows Docker builds:** `.gitattributes` forces LF on `*.sh`; if copied manually, convert `backend/docker-entrypoint.sh` to LF.
- **Database not ready during manual commands:** Wait for `docker compose ps` to show `healthy` on `db` before running `alembic` or `seed_database.py`.
- **`ENVIRONMENT=production` startup error:** `JWT_SECRET` must be at least 32 characters and not the dev default.
