# ThreatNexus Security Audit Report (OWASP Top 10 & ASVS)

**Date:** 2026-12-25  
**Branch:** `audit/complete-repair`  
**Scope:** Backend (`backend/app`), Frontend (`frontend/src`), Infrastructure (`docker-compose.yml`, `nginx/nginx.conf`, `.github/workflows/*`)

---

## 1. Security Findings & Regression Matrix

| ID | Severity | Location | Description | How Verified | Remediation | Fixed? | Regression Test |
|---|---|---|---|---|---|---|---|
| `SEC-F01` | `HIGH` | `backend/app/models/{user,incident,evidence}.py`, `security/authorization.py`, `api/*` | Missing organization/tenant isolation (`org_id`) enabled cross-org BOLA/IDOR on incidents, evidence, forensics, investigation, and reports. | Code review of all routers & models | Added `org_id` columns (`0002_gaps_org_reports_settings.py`) and `assert_same_org()` enforcement across routers + `AuditLog` `TENANT_ISOLATION_DENIED`. | **Fixed** | `test_gap004_and_gap006_incident_patch_notes_idor_and_playbooks`, `test_gap007_persisted_reports_and_integrity_check` |
| `SEC-F02` | `HIGH` | `backend/app/api/incidents.py`, `services/incident_engine.py` | Note edit/delete (`GAP-006`) needed strict author-or-ADMIN ownership and incident-scoping checks. | Code inspection + API test | Implemented `update_incident_note` & `delete_incident_note` verifying `note_id` belongs to target `incident` and `actor == author_id or ADMIN`. | **Fixed** | `test_gap004_and_gap006_incident_patch_notes_idor_and_playbooks` |
| `SEC-F03` | `HIGH` | `backend/app/api/settings.py`, `models/settings.py` | API key management (`GAP-009`) requires CSPRNG generation, hash-only persistence, single-display on rotation, and ADMIN-only org/key access. | API & DB inspection | Used `secrets.token_urlsafe(32)`, stored `sha256(token)` + prefix/last4 only, enforced `Role.ADMIN`, logged rotation/revocation. | **Fixed** | `test_gap008_and_gap009_intel_catalog_settings_and_hashed_api_keys` |
| `SEC-F04` | `MEDIUM` | `backend/app/api/ws.py`, `frontend/src/services/realtime.js` | WebSocket authentication must never accept JWT in URL query strings (prevents proxy/browser log token leakage). | WebSocket handshake test | Explicitly close `?token=...` connections with code `4401`; require first-message JSON auth or `Sec-WebSocket-Protocol`. | **Fixed** | `test_gap001_websocket_auth_rejects_url_token_and_allows_first_message` |
| `SEC-F05` | `MEDIUM` | `backend/app/security/ssrf.py:56` | `socket.getaddrinfo` union typing (`str | int`) caused `mypy` failure. | `mypy app --ignore-missing-imports` | Normalized address element safely before `.split("%")`. | **Fixed** | Verified `mypy` (`0` errors, 70 files) |
| `SEC-F06` | `MEDIUM` | `backend/.venv` (`pillow 13.0.0`) | `pip-audit` detected `CVE-2026-137940` in `pillow 13.0.0` (transitive dependency of `reportlab 5.1.3`; no fix version listed yet). | `pip-audit` run (`verify_all.ps1`) | Track upstream `pillow` / `reportlab` release and ensure uploaded evidence rejects image/executable tampering. | **Open** | `backend_pip_audit` in `scripts/verify_all.ps1` |
| `SEC-F07` | `INFO` | Windows host (`hadolint`, `actionlint`, `gitleaks`, `trivy`, `semgrep`) | External static/container security CLI binaries not installed on local Windows host. | `Get-Command` / `verify_all.ps1` | Run in GitHub Actions CI (`.github/workflows/{ci,docker,security}.yml`) or install locally. | **Blocked locally** | `verify_all.ps1` reports `BLOCKED` |

---

## 2. Verified Baseline Controls

- **Authentication & JWT:** `bcrypt` password hashing (`BCRYPT_ROUNDS=12`), `PyJWT` HS256 pinned (`ALLOWED_JWT_ALGORITHMS = ["HS256"]`), `sub`/`role`/`exp`/`iat`/`iss` enforced, strong non-default `JWT_SECRET >= 32` chars enforced in `production`, `Cache-Control: no-store` on `/api/auth/*`.
- **SQL Injection & Input Validation:** Parameterized SQLAlchemy queries everywhere; `sort_by` on `GET /api/iocs` and `GET /api/incidents` strictly whitelisted against column dictionaries (`422` on invalid columns/enums).
- **SSRF:** `validate_safe_external_url` blocks `localhost`, `.local`, `.internal`, metadata hosts, non-HTTP(S) schemes, private/loopback/link-local IPs, and DNS resolutions into non-public ranges; `httpx` disables redirects (`follow_redirects=False`).
- **Uploads & Evidence Integrity:** UUID filenames under `evidence/storage/` and `reports/generated/`, `Path(name).name` + null-byte rejection, dangerous extension blocklist, executable/PDF/PCAP magic-byte verification, 20 MiB cap, 64 KiB streaming SHA-256 + `hmac.compare_digest`.
- **Frontend XSS & Headers:** React JSX auto-escaping verified by `DataTable` `<script>`/`<img onerror>` test; Nginx & FastAPI attach `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`.
