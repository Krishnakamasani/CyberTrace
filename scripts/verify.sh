#!/usr/bin/env bash
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

SKIP_E2E=false
KEEP_UP=false
NO_SCANS=false
HTTP_PORT="${VERIFY_HTTP_PORT:-18080}"

for arg in "$@"; do
    case "$arg" in
        --skip-e2e) SKIP_E2E=true ;;
        --keep-up) KEEP_UP=true ;;
        --no-scans) NO_SCANS=true ;;
        *)
            echo "Unknown option: $arg" >&2
            echo "Usage: $0 [--skip-e2e] [--keep-up] [--no-scans]" >&2
            exit 2
            ;;
    esac
done

PROJECT="threatnexus-verify"
VERIFY_ENV_FILE="$(mktemp)"
HAS_FAILED=0
declare -a RESULTS=()

record_result() {
    local check="$1"
    local status="$2"
    local detail="$3"
    RESULTS+=("${status}|${check}|${detail}")
    echo "[${status}] ${check} - ${detail}"
    if [[ "${status}" == "FAIL" ]]; then
        HAS_FAILED=1
    fi
}

cleanup() {
    if [[ "${KEEP_UP}" == "false" ]] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        docker compose -p "${PROJECT}" --env-file "${VERIFY_ENV_FILE}" \
            -f docker-compose.yml -f docker-compose.prod.yml \
            down -v --remove-orphans >/dev/null 2>&1 || true
    fi
    rm -f "${VERIFY_ENV_FILE}"
}
trap cleanup EXIT

GIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo 'dev')"
GIT_SHA_SHORT="$(git rev-parse --short=7 HEAD 2>/dev/null || echo 'dev')"
VERSION="${VERSION:-2.0.0}"
DIRTY_SUFFIX=""
if [[ -n "$(git status --porcelain 2>/dev/null || true)" ]]; then
    DIRTY_SUFFIX="-dirty"
fi
TAG="${VERSION}-${GIT_SHA_SHORT}${DIRTY_SUFFIX}"
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cat > "${VERIFY_ENV_FILE}" <<EOF
VERSION=${VERSION}
GIT_SHA=${GIT_SHA}
APP_COMMIT_SHA=${GIT_SHA}
GIT_SHA_SHORT=${GIT_SHA_SHORT}${DIRTY_SUFFIX}
BUILD_DATE=${BUILD_DATE}
HTTP_PORT=${HTTP_PORT}
POSTGRES_DB=threatnexus_verify
POSTGRES_USER=threatnexus_verify
POSTGRES_PASSWORD=verify_throwaway_pg_pass_2026
DATABASE_URL=postgresql+psycopg://threatnexus_verify:verify_throwaway_pg_pass_2026@db:5432/threatnexus_verify
ENVIRONMENT=production
EXPOSE_DOCS=false
SEED_ON_STARTUP=false
JWT_SECRET=verify-throwaway-jwt-secret-key-min-32-chars-ok
JWT_ALGORITHM=HS256
JWT_EXPIRE_MINUTES=240
BCRYPT_ROUNDS=12
CORS_ORIGINS=http://127.0.0.1:${HTTP_PORT},http://localhost:${HTTP_PORT}
MAX_UPLOAD_MB=20
RATE_LIMIT_ENABLED=true
RATE_LIMIT_LOGIN_PER_MIN=30
RATE_LIMIT_UPLOAD_PER_MIN=30
VITE_API_BASE_URL=/api
VITE_USE_DEMO_DATA=false
EOF

export VERSION GIT_SHA GIT_SHA_SHORT BUILD_DATE HTTP_PORT
export POSTGRES_DB=threatnexus_verify
export POSTGRES_USER=threatnexus_verify
export POSTGRES_PASSWORD=verify_throwaway_pg_pass_2026
export JWT_SECRET=verify-throwaway-jwt-secret-key-min-32-chars-ok

PYTHON_BIN=""
if [[ -x "${REPO_ROOT}/backend/.venv/bin/python" ]]; then
    PYTHON_BIN="${REPO_ROOT}/backend/.venv/bin/python"
elif [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
    PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python)"
fi

echo ""
echo "=== 1. Static Checks (Compose Config, Hadolint, Nginx, Lint) ==="
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    if docker compose --env-file "${VERIFY_ENV_FILE}" -f docker-compose.yml config -q \
        && docker compose --env-file "${VERIFY_ENV_FILE}" -f docker-compose.yml -f docker-compose.prod.yml config -q; then
        record_result "Compose config (dev + prod)" "PASS" "Valid"
    else
        record_result "Compose config (dev + prod)" "FAIL" "docker compose config failed"
    fi
else
    record_result "Compose config (dev + prod)" "BLOCKED" "docker/docker compose CLI missing"
fi

if command -v hadolint >/dev/null 2>&1; then
    if hadolint backend/Dockerfile frontend/Dockerfile; then
        record_result "Hadolint" "PASS" "Dockerfiles passed"
    else
        record_result "Hadolint" "FAIL" "hadolint reported issues"
    fi
else
    record_result "Hadolint" "BLOCKED" "hadolint not installed"
fi

if command -v npm >/dev/null 2>&1 && [[ -d frontend/node_modules ]]; then
    if (cd frontend && npm run lint); then
        record_result "Frontend lint" "PASS" "eslint clean"
    else
        record_result "Frontend lint" "FAIL" "npm run lint failed"
    fi
else
    record_result "Frontend lint" "BLOCKED" "npm not installed"
fi

if command -v ruff >/dev/null 2>&1; then
    if (cd backend && ruff check app tests); then
        record_result "Backend lint (ruff)" "PASS" "ruff clean"
    else
        record_result "Backend lint (ruff)" "FAIL" "ruff check failed"
    fi
elif [[ -n "${PYTHON_BIN}" ]] && "${PYTHON_BIN}" -m ruff --version >/dev/null 2>&1; then
    if (cd backend && "${PYTHON_BIN}" -m ruff check app tests); then
        record_result "Backend lint (ruff)" "PASS" "ruff clean"
    else
        record_result "Backend lint (ruff)" "FAIL" "ruff check failed"
    fi
else
    record_result "Backend lint (ruff)" "BLOCKED" "ruff not installed"
fi

echo ""
echo "=== 2. Frontend & Backend Test Suites + Coverage ==="
if command -v npm >/dev/null 2>&1 && [[ -d frontend/node_modules ]]; then
    if (cd frontend && npx vitest run --coverage); then
        record_result "Frontend tests + coverage" "PASS" "vitest --coverage passed"
    else
        record_result "Frontend tests + coverage" "FAIL" "vitest failed"
    fi
else
    record_result "Frontend tests + coverage" "BLOCKED" "npm or frontend/node_modules missing"
fi

if [[ -n "${PYTHON_BIN}" ]] && "${PYTHON_BIN}" -m pytest --version >/dev/null 2>&1; then
    if (cd backend && env -u JWT_SECRET -u DATABASE_URL "${PYTHON_BIN}" -m pytest -v --cov=app --cov-report=term-missing); then
        record_result "Backend tests + coverage" "PASS" "pytest --cov passed"
    else
        record_result "Backend tests + coverage" "FAIL" "pytest failed"
    fi
else
    record_result "Backend tests + coverage" "BLOCKED" "pytest not installed"
fi

echo ""
echo "=== 3-7. Container Build, Smoke, Hardening, Persistence & Backup/Restore ==="
DOCKER_READY=false
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    DOCKER_READY=true
fi

if [[ "${DOCKER_READY}" == "false" ]]; then
    record_result "Container E2E, smoke, persistence & restore" "BLOCKED" "Docker daemon not installed or not running"
else
    COMPOSE=(docker compose -p "${PROJECT}" --env-file "${VERIFY_ENV_FILE}" -f docker-compose.yml -f docker-compose.prod.yml)

    if "${REPO_ROOT}/scripts/build-images.sh"; then
        BE_REV="$(docker inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' threatnexus-backend:latest)"
        FE_REV="$(docker inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' threatnexus-frontend:latest)"
        if [[ "${BE_REV}" == "${GIT_SHA}" && "${FE_REV}" == "${GIT_SHA}" ]]; then
            record_result "Image builds + OCI revision" "PASS" "revision=${GIT_SHA}"
        else
            record_result "Image builds + OCI revision" "FAIL" "BE=${BE_REV} FE=${FE_REV} expected=${GIT_SHA}"
        fi
    else
        record_result "Image builds + OCI revision" "FAIL" "build-images.sh failed"
    fi

    if "${COMPOSE[@]}" up -d --wait; then
        record_result "Stack healthy (compose up --wait)" "PASS" "db, backend, frontend healthy"
    else
        record_result "Stack healthy (compose up --wait)" "FAIL" "Compose stack failed to become healthy"
    fi

    if "${COMPOSE[@]}" exec -T frontend nginx -t; then
        record_result "nginx -t" "PASS" "Config syntax ok"
    else
        record_result "nginx -t" "FAIL" "nginx -t failed"
    fi

    # Fresh empty DB migration + second run no-op
    if "${COMPOSE[@]}" exec -T db psql -U threatnexus_verify -d postgres -c "DROP DATABASE IF EXISTS threatnexus_mig_check; CREATE DATABASE threatnexus_mig_check;" >/dev/null \
        && "${COMPOSE[@]}" exec -T -e DATABASE_URL="postgresql+psycopg://threatnexus_verify:verify_throwaway_pg_pass_2026@db:5432/threatnexus_mig_check" backend alembic upgrade head >/dev/null \
        && "${COMPOSE[@]}" exec -T -e DATABASE_URL="postgresql+psycopg://threatnexus_verify:verify_throwaway_pg_pass_2026@db:5432/threatnexus_mig_check" backend alembic upgrade head >/dev/null \
        && "${COMPOSE[@]}" exec -T db psql -U threatnexus_verify -d postgres -c "DROP DATABASE IF EXISTS threatnexus_mig_check;" >/dev/null; then
        record_result "Migrations (fresh + no-op rerun)" "PASS" "alembic upgrade head clean on empty DB and idempotent"
    else
        record_result "Migrations (fresh + no-op rerun)" "FAIL" "Alembic migration check failed"
    fi

    "${COMPOSE[@]}" exec -T backend python /app/scripts/seed_database.py >/dev/null

    BASE="http://127.0.0.1:${HTTP_PORT}"
    ROOT_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${BASE}/")"
    DEEP_CODE="$(curl -s -o /tmp/tn_deep.html -w '%{http_code}' "${BASE}/incidents")"
    if [[ "${ROOT_CODE}" == "200" && "${DEEP_CODE}" == "200" ]] && grep -qi "ThreatNexus" /tmp/tn_deep.html; then
        record_result "SPA & deep-link (/incidents)" "PASS" "HTTP 200"
    else
        record_result "SPA & deep-link (/incidents)" "FAIL" "/=${ROOT_CODE} /incidents=${DEEP_CODE}"
    fi
    rm -f /tmp/tn_deep.html

    HEALTH_JSON="$(curl -fsS "${BASE}/api/health" 2>/dev/null || true)"
    VER_JSON="$(curl -fsS "${BASE}/version.json" 2>/dev/null || true)"
    if echo "${HEALTH_JSON}" | grep -q "${GIT_SHA}" && echo "${VER_JSON}" | grep -q "${GIT_SHA}"; then
        record_result "Traceability (/api/health + /version.json)" "PASS" "commit=${GIT_SHA}"
    else
        record_result "Traceability (/api/health + /version.json)" "FAIL" "health=${HEALTH_JSON} ver=${VER_JSON}"
    fi

    HDRS="$(curl -sI "${BASE}/")"
    if echo "${HDRS}" | grep -qi "X-Content-Type-Options: nosniff" \
        && echo "${HDRS}" | grep -qi "X-Frame-Options: DENY" \
        && echo "${HDRS}" | grep -qi "Referrer-Policy:" \
        && echo "${HDRS}" | grep -qi "Content-Security-Policy:" \
        && ! echo "${HDRS}" | grep -qiE "Server: nginx/[0-9]"; then
        record_result "Security headers & Server suppression" "PASS" "CSP/nosniff/DENY/Referrer-Policy present; no Server version"
    else
        record_result "Security headers & Server suppression" "FAIL" "Missing header or Server leaked"
    fi

    ANON_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${BASE}/api/iocs")"
    if [[ "${ANON_CODE}" == "401" ]]; then
        record_result "Unauthenticated /api/iocs -> 401" "PASS" "401"
    else
        record_result "Unauthenticated /api/iocs -> 401" "FAIL" "Got ${ANON_CODE}"
    fi

    ADMIN_TOKEN="$(curl -fsS -X POST "${BASE}/api/auth/login" -H "Content-Type: application/json" -d '{"email":"admin@threatnexus.demo","password":"Admin#Demo1"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])" 2>/dev/null || true)"
    VIEWER_TOKEN="$(curl -fsS -X POST "${BASE}/api/auth/login" -H "Content-Type: application/json" -d '{"email":"viewer@threatnexus.demo","password":"Viewer#Demo1"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])" 2>/dev/null || true)"
    ADMIN_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE}/api/iocs")"
    RBAC_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${VIEWER_TOKEN}" "${BASE}/api/audit-logs")"
    if [[ "${ADMIN_CODE}" == "200" && "${RBAC_CODE}" == "403" ]]; then
        record_result "Auth 200 & RBAC 403" "PASS" "Admin=200, Viewer /api/audit-logs=403"
    else
        record_result "Auth 200 & RBAC 403" "FAIL" "Admin=${ADMIN_CODE} Viewer=${RBAC_CODE}"
    fi

    WS_KEY="$(python3 -c 'import base64,os; print(base64.b64encode(os.urandom(16)).decode())')"
    WS_BAD_HDR="$(curl -sS --max-time 2 -i -N -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: ${WS_KEY}" "${BASE}/api/ws/alerts?token=${ADMIN_TOKEN}" 2>/dev/null || true)"
    WS_OK_HDR="$(curl -sS --max-time 2 -i -N -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: ${WS_KEY}" -H "Sec-WebSocket-Protocol: bearer.${ADMIN_TOKEN}" "${BASE}/api/ws/alerts" 2>/dev/null || true)"
    if ! echo "${WS_BAD_HDR}" | grep -qi "101 Switching Protocols" && echo "${WS_OK_HDR}" | grep -qi "101 Switching Protocols"; then
        record_result "WebSocket handshake" "PASS" "Nginx upgraded Sec-WebSocket-Protocol JWT (101) and rejected ?token= query"
    else
        record_result "WebSocket handshake" "FAIL" "Unexpected WS handshake response"
    fi

    UNK_BODY="$(curl -s -w '\n%{http_code}' -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE}/api/nonexistent-route-test")"
    if echo "${UNK_BODY}" | grep -q '"detail"' && ! echo "${UNK_BODY}" | grep -qi "Traceback"; then
        record_result "Unknown API route JSON error" "PASS" "JSON error without stack trace"
    else
        record_result "Unknown API route JSON error" "FAIL" "${UNK_BODY}"
    fi

    TMP_EVIDENCE="$(mktemp --suffix=.txt)"
    echo "ThreatNexus verify upload test payload" > "${TMP_EVIDENCE}"
    UP_JSON="$(curl -fsS -H "Authorization: Bearer ${ADMIN_TOKEN}" -F "incident_id=INC-2026-0042" -F "evidence_type=ARTIFACT" -F "source=verify-script" -F "file=@${TMP_EVIDENCE};filename=verify_upload.txt" "${BASE}/api/evidence/upload" 2>/dev/null || true)"
    rm -f "${TMP_EVIDENCE}"
    EVD_ID="$(echo "${UP_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])" 2>/dev/null || true)"
    if [[ -n "${EVD_ID}" ]] && curl -fsS -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE}/api/evidence/${EVD_ID}" | grep -q '"sha256"'; then
        record_result "Upload via Nginx & metadata fetch" "PASS" "Evidence ${EVD_ID} uploaded & verified"
    else
        record_result "Upload via Nginx & metadata fetch" "FAIL" "Upload failed: ${UP_JSON}"
    fi

    BE_UID="$("${COMPOSE[@]}" exec -T backend id -u | tr -d '[:space:]')"
    FE_UID="$("${COMPOSE[@]}" exec -T frontend id -u | tr -d '[:space:]')"
    if [[ "${BE_UID}" != "0" && "${FE_UID}" != "0" ]] && ! "${COMPOSE[@]}" port db 5432 >/dev/null 2>&1 \
        && ! docker history --no-trunc threatnexus-backend:latest threatnexus-frontend:latest | grep -qiE "POSTGRES_PASSWORD=|JWT_SECRET=|Admin#Demo1"; then
        record_result "Hardening (non-root, unexposed DB, clean layers)" "PASS" "BE uid=${BE_UID}, FE uid=${FE_UID}"
    else
        record_result "Hardening (non-root, unexposed DB, clean layers)" "FAIL" "BE=${BE_UID} FE=${FE_UID}"
    fi
    docker images --format "table {{.Repository}}\t{{.Tag}}\t{{.Size}}" | grep -E "REPOSITORY|threatnexus-" || true

    CREATED_RESP="$(curl -fsS -X POST "${BASE}/api/iocs" -H "Authorization: Bearer ${ADMIN_TOKEN}" -H "Content-Type: application/json" -d '{"value":"198.51.100.222","threat_category":"Verify Persistence"}' 2>/dev/null || true)"
    CREATED_ID="$(echo "${CREATED_RESP}" | python3 -c "import sys,json; print(json.load(sys.stdin)['ioc']['id'])" 2>/dev/null || true)"
    "${COMPOSE[@]}" restart backend db >/dev/null
    sleep 5
    AFTER_RESTART="$(curl -fsS -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE}/api/iocs/${CREATED_ID}" 2>/dev/null || true)"
    "${COMPOSE[@]}" down >/dev/null
    "${COMPOSE[@]}" up -d --wait >/dev/null
    AFTER_RECREATE="$(curl -fsS -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE}/api/iocs/${CREATED_ID}" 2>/dev/null || true)"
    EVD_REVERIFY="$(curl -fsS -X POST -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE}/api/evidence/${EVD_ID}/verify" 2>/dev/null || true)"
    if echo "${AFTER_RESTART}" | grep -q "198.51.100.222" && echo "${AFTER_RECREATE}" | grep -q "198.51.100.222" && echo "${EVD_REVERIFY}" | grep -q '"integrity_status":"VERIFIED"'; then
        record_result "Persistence across restart & down/up" "PASS" "IOC ${CREATED_ID} & evidence ${EVD_ID} persisted"
    else
        record_result "Persistence across restart & down/up" "FAIL" "Persistence check failed"
    fi

    "${COMPOSE[@]}" exec -T db sh -c "pg_dump -U threatnexus_verify -Fc threatnexus_verify > /tmp/verify.dump"
    COUNT_BEFORE="$("${COMPOSE[@]}" exec -T db psql -U threatnexus_verify -d threatnexus_verify -tAc "SELECT count(*) FROM iocs;" | tr -d '[:space:]')"
    "${COMPOSE[@]}" exec -T db psql -U threatnexus_verify -d threatnexus_verify -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;" >/dev/null
    "${COMPOSE[@]}" exec -T db pg_restore -U threatnexus_verify -d threatnexus_verify --no-owner /tmp/verify.dump >/dev/null
    COUNT_AFTER="$("${COMPOSE[@]}" exec -T db psql -U threatnexus_verify -d threatnexus_verify -tAc "SELECT count(*) FROM iocs;" | tr -d '[:space:]')"
    if [[ -n "${COUNT_BEFORE}" && "${COUNT_BEFORE}" == "${COUNT_AFTER}" && "${COUNT_AFTER}" -gt 0 ]]; then
        record_result "Backup -> wipe -> restore" "PASS" "iocs count before=${COUNT_BEFORE} after=${COUNT_AFTER}"
    else
        record_result "Backup -> wipe -> restore" "FAIL" "before=${COUNT_BEFORE} after=${COUNT_AFTER}"
    fi

    if [[ "${SKIP_E2E}" == "true" ]]; then
        record_result "Playwright E2E" "NOT RUN" "--skip-e2e specified"
    elif command -v npx >/dev/null 2>&1 && [[ -d frontend/node_modules/@playwright/test ]]; then
        if (cd frontend && E2E_BASE_URL="${BASE}" npx playwright test); then
            record_result "Playwright E2E" "PASS" "All Playwright specs passed against ${BASE}"
        else
            record_result "Playwright E2E" "FAIL" "Playwright E2E failed"
        fi
    else
        record_result "Playwright E2E" "BLOCKED" "@playwright/test or browsers unavailable"
    fi
fi

echo ""
echo "=== 8. Security & Dependency Scans ==="
if [[ "${NO_SCANS}" == "true" ]]; then
    record_result "Security scans" "NOT RUN" "--no-scans specified"
else
    if command -v npm >/dev/null 2>&1 && [[ -f frontend/package-lock.json ]]; then
        if (cd frontend && npm audit --omit=dev); then
            record_result "npm audit --omit=dev" "PASS" "0 production vulnerabilities"
        else
            record_result "npm audit --omit=dev" "FAIL" "npm audit failed"
        fi
    else
        record_result "npm audit --omit=dev" "BLOCKED" "npm or package-lock.json missing"
    fi

    if command -v pip-audit >/dev/null 2>&1; then
        if pip-audit -r backend/requirements.txt; then
            record_result "pip-audit" "PASS" "No known vulnerabilities"
        else
            record_result "pip-audit" "FAIL" "pip-audit failed"
        fi
    elif [[ -n "${PYTHON_BIN}" ]] && "${PYTHON_BIN}" -m pip_audit --version >/dev/null 2>&1; then
        if "${PYTHON_BIN}" -m pip_audit -r backend/requirements.txt; then
            record_result "pip-audit" "PASS" "No known vulnerabilities"
        else
            record_result "pip-audit" "FAIL" "pip-audit failed"
        fi
    else
        record_result "pip-audit" "BLOCKED" "pip-audit not installed"
    fi

    if command -v gitleaks >/dev/null 2>&1; then
        if gitleaks detect --redact --source "${REPO_ROOT}"; then
            record_result "gitleaks" "PASS" "No secrets detected"
        else
            record_result "gitleaks" "FAIL" "gitleaks detected secrets"
        fi
    else
        record_result "gitleaks" "BLOCKED" "gitleaks not installed"
    fi

    if command -v trivy >/dev/null 2>&1 && [[ "${DOCKER_READY}" == "true" ]]; then
        if trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "threatnexus-backend:${TAG}" \
            && trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "threatnexus-frontend:${TAG}"; then
            record_result "trivy image" "PASS" "No HIGH/CRITICAL unfixed-excluded CVEs"
        else
            record_result "trivy image" "FAIL" "trivy found vulnerabilities"
        fi
    else
        record_result "trivy image" "BLOCKED" "trivy binary or Docker images unavailable"
    fi
fi

echo ""
echo "=== 9. Docs & Env Consistency ==="
if [[ -n "${PYTHON_BIN}" ]]; then
    if "${PYTHON_BIN}" scripts/check_docs_consistency.py; then
        record_result "Docs link & env consistency" "PASS" "All links and .env.example vars consistent"
    else
        record_result "Docs link & env consistency" "FAIL" "check_docs_consistency.py failed"
    fi
else
    record_result "Docs link & env consistency" "BLOCKED" "Python interpreter not found"
fi

echo ""
echo "=== VERIFICATION SUMMARY ==="
printf "%-16s | %-44s | %s\n" "STATUS" "CHECK" "DETAIL"
printf "%-16s-+-%-44s-+-%s\n" "----------------" "--------------------------------------------" "------------------------------"
for row in "${RESULTS[@]}"; do
    IFS="|" read -r st chk det <<< "${row}"
    printf "%-16s | %-44s | %s\n" "${st}" "${chk}" "${det}"
done

if [[ "${HAS_FAILED}" -ne 0 ]]; then
    exit 1
fi
exit 0
