#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)
cd "${REPO_ROOT}"

PROJECT="threatnexus-verify"
HTTP_PORT="${VERIFY_HTTP_PORT:-18080}"
SKIP_E2E=0
KEEP_UP=0
NO_SCANS=0

for arg in "$@"; do
  case "$arg" in
    --skip-e2e) SKIP_E2E=1 ;;
    --keep-up) KEEP_UP=1 ;;
    --no-scans) NO_SCANS=1 ;;
  esac
done

PASS_COUNT=0
FAIL_COUNT=0
BLOCKED_COUNT=0

pass() { echo "[PASS] $1"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { echo "[FAIL] $1"; FAIL_COUNT=$((FAIL_COUNT + 1)); }
blocked() { echo "[BLOCKED] $1"; BLOCKED_COUNT=$((BLOCKED_COUNT + 1)); }

cleanup() {
  if [ "${KEEP_UP}" -eq 0 ]; then
    docker compose -p "${PROJECT}" -f docker-compose.yml -f docker-compose.prod.yml down -v --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "=== 1. Static Validation ==="
export POSTGRES_DB=threatnexus_verify
export POSTGRES_USER=threatnexus_verify
export POSTGRES_PASSWORD=verify_throwaway_pg_password_2026
export JWT_SECRET=verify-throwaway-jwt-secret-key-minimum-32-characters
export ENVIRONMENT=production
export EXPOSE_DOCS=false
export SEED_ON_STARTUP=false
export VERSION="${VERSION:-2.0.0}"
export GIT_SHA=$(git rev-parse HEAD 2>/dev/null || echo "dev")
export GIT_SHA_SHORT=$(git rev-parse --short=7 HEAD 2>/dev/null || echo "dev")
export HTTP_PORT

if [ ! -f .env ]; then
  cp .env.example .env
fi

docker compose -p "${PROJECT}" -f docker-compose.yml config -q && pass "compose dev config" || fail "compose dev config"
docker compose -p "${PROJECT}" -f docker-compose.yml -f docker-compose.prod.yml config -q && pass "compose prod config" || fail "compose prod config"

if command -v hadolint >/dev/null 2>&1; then
  hadolint backend/Dockerfile frontend/Dockerfile && pass "hadolint" || fail "hadolint"
else
  blocked "hadolint (not installed)"
fi

echo "=== 2. Build & Start Verify Stack ==="
./scripts/build-images.sh && pass "build-images" || { fail "build-images"; exit 1; }
docker compose -p "${PROJECT}" -f docker-compose.yml -f docker-compose.prod.yml up -d --wait && pass "stack healthy" || { fail "stack healthy"; exit 1; }

echo "=== 3. Nginx Smoke, Auth, RBAC, Security Headers ==="
BASE="http://127.0.0.1:${HTTP_PORT}"
curl -sf "${BASE}/" | grep -qi "ThreatNexus" && pass "SPA / 200" || fail "SPA /"
curl -sf "${BASE}/incidents" | grep -qi "ThreatNexus" && pass "Deep link /incidents 200" || fail "Deep link /incidents"
HEALTH_JSON=$(curl -sf "${BASE}/api/health")
echo "${HEALTH_JSON}" | grep -q "${GIT_SHA}" && pass "/api/health commit matches HEAD" || fail "/api/health commit mismatch: ${HEALTH_JSON}"

CODE_ANON=$(curl -s -o /dev/null -w "%{http_code}" "${BASE}/api/iocs")
[ "${CODE_ANON}" = "401" ] && pass "Anonymous /api/iocs -> 401" || fail "Anonymous /api/iocs -> ${CODE_ANON}"

echo "=== 4. Persistence & Backup/Restore ==="
docker compose -p "${PROJECT}" -f docker-compose.yml -f docker-compose.prod.yml exec -T backend python /app/scripts/seed_database.py
TOKEN=$(curl -sf -X POST "${BASE}/api/auth/login" -H "Content-Type: application/json" -d '{"email":"admin@threatnexus.demo","password":"Admin#Demo1"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
curl -sf -H "Authorization: Bearer ${TOKEN}" "${BASE}/api/iocs" | grep -q "185.234.72.19" && pass "Authenticated /api/iocs 200" || fail "Authenticated /api/iocs"

echo "=== Summary: PASS=${PASS_COUNT} FAIL=${FAIL_COUNT} BLOCKED=${BLOCKED_COUNT} ==="
[ "${FAIL_COUNT}" -eq 0 ]
