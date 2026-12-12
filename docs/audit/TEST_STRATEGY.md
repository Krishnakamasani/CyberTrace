# ThreatNexus Test Strategy

## Scope & Layers
1. **Backend Unit Tests (`backend/tests/unit/` + existing math/IOC tests):**
   - Pure logic with zero DB/network I/O: IOC normalization/refang/IDNA/SSRF checks, 6-component risk engine caps and decay/cold-start edge cases, Noisy-OR plane capping, MITRE kill-chain ordering and confidence math, password strength/bcrypt, JWT creation/tampering/alg=none/expiry, filename sanitization.
2. **Backend Integration Tests (`backend/tests/integration/`):**
   - Executed against **real PostgreSQL 16** (Docker container locally, `services: postgres:16` in GitHub Actions) with schema created via `alembic upgrade head`.
   - Covers: Alembic upgrade/re-run idempotency, PostgreSQL `ON CONFLICT DO UPDATE` concurrent IOC deduplication, 7-stage incident lifecycle + `AuditLog` persistence, evidence upload + chunked SHA-256 + tamper detection (`INTEGRITY CHECK FAILED`), PCAP/YARA error resilience, ReportLab `%PDF` generation, external collector timeout/5xx/malformed-JSON graceful fallback, analytics overview counts matching seeded DB rows.
3. **Backend Security Tests (`backend/tests/security/`):**
   - Auto-generated RBAC & authz matrix across every OpenAPI route (anonymous -> 401, wrong role -> 403, authorized role -> non-401/403).
   - JWT attack cases (expired, wrong secret, `alg=none`, missing `sub`, wrong `type`, wrong `iss`).
   - SQLi payloads across search/filter/sort parameters and JSON bodies.
   - SSRF private/loopback/link-local/metadata/non-http(s)/redirect checks against a local stub HTTP server.
   - File upload security (path traversal, null-byte, double extension, magic-byte mismatch, size cap, non-executable storage).
   - Security headers, CORS policy, rate limiting, and PDF XML/HTML escaping.
4. **Frontend Unit & Component Tests (`frontend/src/**/__tests__/`):**
   - Vitest + React Testing Library + MSW v2 (`openapi.snapshot.json`-aligned handlers).
   - Covers: Axios interceptors (Bearer attachment, 401 single-flight logout, 403 forbidden normalization, 422 array mapping), adapters, `useApiQuery`, `ProtectedRoute`, `DataTable` sort/filter/pagination, forms/validation, XSS escaping (`<script>`/`<img onerror>`), theme switching, 7 UI states (loading/success/empty/API error/network error/401-403/invalid input).
5. **End-to-End Tests (`frontend/e2e/`):**
   - Playwright Chromium against live FastAPI + PostgreSQL + built React app: login -> dashboard -> IOC search -> IOC details -> incident lifecycle transition -> PDF dossier download. Traces/screenshots captured on failure only.

## Coverage Targets
- Target: **>= 80%** on scoring, normalization, auth/security, and incident lifecycle modules.
- Excluded from coverage: `backend/alembic/**`, `backend/tests/**`, `frontend/src/data/**`, generated artifacts.
