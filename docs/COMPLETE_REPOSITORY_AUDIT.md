# Complete Repository Audit (`audit/complete-repair`)

**Baseline Commit:** `84b7f69` (`origin/main`)  
**Audit Date:** 2026-12-14  
**Scan Script:** `scripts/audit_scan.ps1`

## 1. Baseline Verification Summary

| Component / Check | Baseline Status | Observed Result |
|---|---|---|
| Python Compile (`py -3 -m compileall`) | `PASS` | `compileall` exited `0` across `backend/`, `detection/`, `correlation/`, `evidence/`, `forensics/`, `incident_response/`, `threat_intelligence/`, `scripts/` |
| Docs Consistency (`scripts/check_docs_consistency.py`) | `PASS` | All markdown relative links and `.env.example` variables consistent |
| Frontend `npm ci` / `npm test` / `npm run lint` / `npm run build` | `PASS` | `407` packages, `33/33` Vitest tests, `0` ESLint errors, Vite build `3.16s` (`vendor-recharts` chunk `516.60 kB` minified advisory) |
| Backend `pytest` / `ruff` / `mypy` / `bandit` | `BLOCKED` | `C:\Python314` has no project deps and `backend\.venv` does not exist yet; `py -3.12` is installed side-by-side |
| PostgreSQL 18 Local Service | `PASS` (Service Running) | `postgresql-x64-18` running on Windows host; `threatnexus_dev` / `threatnexus_test` DBs not yet initialized |
| Docker Desktop / Compose Runtime | `BLOCKED` | Docker Desktop is not installed on host (`C:\Program Files\Docker\Docker` absent); requires user approval for admin installer |
| Security CLI Scanners (`hadolint`, `actionlint`, `gitleaks`, `trivy`) | `BLOCKED` | Not installed locally on Windows host |

---

## 2. Issue Inventory Table

| ID | Location | Severity | Category | Dependencies | Proposed Fix | Phase |
|---|---|---|---|---|---|---|
| `ENV-001` | `backend\.venv` | `CRITICAL` | Environment | `py -3.12` | Create `backend\.venv` with Python 3.12, upgrade pip/wheel/setuptools, install `backend/requirements.txt`, run `pip check` | Phase 2 |
| `ENV-002` | `requirements-dev.txt` / `backend\.venv` | `HIGH` | Toolchain | `ENV-001` | Pin and install `pytest`, `pytest-cov`, `pytest-asyncio`, `httpx`, `ruff`, `mypy`, `bandit`, `pip-audit`, `checkov` (and `semgrep` if Windows compatible) | Phase 3 |
| `ENV-003` | Local PostgreSQL 18 (`threatnexus_dev`, `threatnexus_test`) | `CRITICAL` | Database | `ENV-001` | Create dedicated dev/test databases & least-privilege role, run `alembic upgrade head` on fresh DB + verify re-run no-op | Phase 2 / 4 |
| `ENV-004` | Host Docker Desktop | `HIGH` | Container Runtime | Admin Approval | Docker Desktop not installed locally; document exact `BLOCKED` status & unblock steps, validate compose configs offline | Phase 2 / 10 |
| `GAP-001` | `backend/app/api/`, `frontend/src/services/realtime.js` | `HIGH` | API Gap | `ENV-001`, `ENV-003` | Implement authenticated `WS /api/ws/alerts` (first-message / subprotocol JWT auth, multi-client broadcast on DB alert creation, heartbeat) + client reconnect | Phase 5 / 7 |
| `GAP-002` | `backend/app/api/analytics.py`, `Dashboard.jsx`, `Analytics.jsx` | `HIGH` | API Gap | `ENV-003` | Implement `GET /api/analytics/trends` with `from`/`to`/`bucket` UTC validation, zero-fill buckets, and documented MTTD/MTTR/risk formulas | Phase 5 / 7 |
| `GAP-003` | `backend/app/api/iocs.py`, `ThreatGraph.jsx`, `IOCDetails.jsx` | `HIGH` | API Gap | `ENV-003` | Implement `GET /api/graph/ioc/{ioc_id}` (depth/size-bounded DB relations) and paginated `GET /api/iocs/{ioc_id}/events` | Phase 5 / 7 |
| `GAP-004` | `backend/app/api/incidents.py`, `Incidents.jsx`, `IncidentDetails.jsx` | `HIGH` | API Gap | `ENV-003` | Add server-side search/sort/filter/pagination on `GET /api/incidents` + `PATCH /api/incidents/{id}` (whitelisted fields + before/after audit log) | Phase 5 / 7 |
| `GAP-005` | `backend/app/api/iocs.py`, `IOCExplorer.jsx` | `MEDIUM` | API Gap | `ENV-003` | Support multi-value `type`, multi-value `risk_level`, `category`, whitelisted `sort_by`/`sort_dir`, strict 422 validation on `GET /api/iocs` | Phase 5 / 7 |
| `GAP-006` | `backend/app/api/incidents.py`, `Investigation.jsx`, `IncidentDetails.jsx` | `HIGH` | API Gap | `ENV-003` | Implement `PATCH/DELETE /api/incidents/{id}/notes/{note_id}` (author or admin + incident ownership check) and `PATCH /api/incidents/{id}/playbooks/{step_id}` | Phase 5 / 7 |
| `GAP-007` | `backend/app/api/reports.py`, `models/`, `Reports.jsx` | `HIGH` | API Gap | `ENV-003` | Add `ReportRecord` DB model + Alembic migration, `GET /api/reports` (paginated), `GET /api/reports/{id}/download` with SHA-256 verification | Phase 5 / 7 |
| `GAP-008` | `backend/app/api/intelligence.py`, `ThreatIntelligence.jsx` | `MEDIUM` | API Gap | `ENV-003` | Implement `GET /api/intelligence/{feeds,actors,malware,campaigns}` with real timeout-guarded connectivity status (`NOT CONFIGURED`/`UNVERIFIED` vs healthy) | Phase 5 / 7 |
| `GAP-009` | `backend/app/api/`, `models/`, `Settings.jsx` | `HIGH` | API Gap / Security | `ENV-003` | Implement `GET/PUT /api/settings` & `POST /api/settings/api-keys/rotate` + revoke (CSPRNG `secrets`, SHA-256 hash stored, show once, org/user isolation) | Phase 5 / 7 |
| `SEC-001` | `backend/app/models/`, `backend/app/api/*` | `HIGH` | BOLA / Tenant Isolation | `ENV-003` | Audit and enforce organization/ownership isolation across incidents, notes, reports, settings, and evidence | Phase 4 / 9 |
| `SEC-002` | `backend/app/config.py`, `auth.py`, `ssrf.py`, `nginx/nginx.conf` | `MEDIUM` | Security Audit | `ENV-001` | Run consolidated OWASP Top 10 / ASVS audit + regression tests for JWT, RBAC, SQLi, XSS, SSRF, uploads, headers, rate limits | Phase 9 |
| `FE-001` | `frontend/vite.config.js`, `frontend/src/routes/AppRoutes.jsx` | `LOW` | Bundle Size | None | Keep `recharts` / `@xyflow/react` / `jspdf` route-lazy and tighten manualChunks so initial route stays well under 250 kB gzip | Phase 7 |
| `STUB-001` | `evidence/{evidence_manager,integrity_checker}.py`, `forensics/{analyzers,collectors}/*`, `incident_response/{triage,incident_timeline}.py`, `threat_intelligence/enrichment/*.py` | `MEDIUM` | Public Module Wiring | `ENV-001` | Wire public module interfaces cleanly to `backend/app/services/*` without duplicating logic | Phase 8 |
| `STUB-002` | `reports/templates/{incident_report,forensic_report}.html` | `LOW` | Templates | `GAP-007` | Replace 71B placeholder HTML templates with structured, safe report templates matching `report_engine.py` | Phase 8 |
| `HYG-001` | `LICENSE`, `frontend/public/favicon.ico` | `LOW` | Repo Hygiene | None | Populate MIT `LICENSE` (referenced by repo metadata) and generate valid `favicon.ico` (or remove dead 0-byte file if unused) | Phase 11 |
| `ML-001` | `docs/decisions/ML_VECTOR_DECISION.md` | `MEDIUM` | Architecture Decision | Phase 1 | Document formal decision on deterministic math + 4D cosine mapping vs trained ML/pgvector/FAISS | Phase 6 |
| `VER-001` | `scripts/verify_all.ps1`, `reports/verification/` | `HIGH` | Verification | Phases 1–10 | Implement unified PowerShell verification runner producing `verification_results.json` and logs | Phase 12 |
