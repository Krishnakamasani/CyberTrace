#!/usr/bin/env sh
set -eu

cd /app/backend
echo "[entrypoint] Running Alembic database migrations..."
alembic upgrade head

if [ "${SEED_ON_STARTUP:-false}" = "true" ]; then
  echo "[entrypoint] Seeding initial ThreatNexus scenarios..."
  python /app/scripts/seed_database.py
fi

echo "[entrypoint] Starting ThreatNexus FastAPI server..."
exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-access-log
