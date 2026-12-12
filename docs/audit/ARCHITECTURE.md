# ThreatNexus Verified Architecture

## 1. Verified Technology Stack
- **Frontend:** React `19.3.1`, React Router `7.18.7`, Vite `8.4.2`, Tailwind CSS `4.3.5`, Axios `1.22.0`, Recharts `3.11.3`, `@xyflow/react` `13.1.0`, Lucide React `1.90.0`, jsPDF `4.2.1` (`frontend/package.json`). Test runner: Vitest `5.1.2` + Testing Library + jsdom `31.2.0`.
- **Backend:** FastAPI (`>=0.115.6`, installed `0.168.0`), Uvicorn (`0.56.0`), SQLAlchemy (`2.1.10`), Alembic (`1.20.1`), `psycopg[binary]` (`3.3.10`), Pydantic v2 + `pydantic-settings`, `PyJWT[crypto]` (`2.15.1`), `bcrypt` (`5.1.0`), `httpx` (`0.29.0`), `scapy` (`2.8.0`), `stix2` (`3.0.2`), `taxii2-client` (`2.3.0`), `pypdf` (`7.3.1`), `numpy` (`2.5.5`), `scikit-learn` (`1.10.0`), `reportlab` (`5.1.3`).
- **Database:** PostgreSQL 16 with JSONB columns + GIN indexes (`backend/alembic/versions/0001_initial_schema.py`).

## 2. Module Map
- `backend/app/main.py`: FastAPI app, CORS middleware, `/api/health`, mounts 10 API routers.
- `backend/app/api/`: `auth.py`, `iocs.py`, `intelligence.py`, `incidents.py`, `evidence.py`, `forensics.py`, `investigation.py`, `mitre.py`, `reports.py`, `analytics.py`.
- `backend/app/models/`: 10 SQLAlchemy ORM models across 9+ tables (`users`, `assets`, `iocs`, `threat_intelligence`, `events`, `mitre_techniques`, `incidents`, `response_actions`, `evidence`, `audit_logs`).
- `backend/app/security/`: `jwt.py` (HS256, `iss="threatnexus"`, `sub`/`role`/`exp`/`iat` required), `password.py` (bcrypt, 8-72 bytes), `authentication.py` (HTTPBearer), `authorization.py` (4 roles: `ADMIN`, `ANALYST`, `RESPONDER`, `VIEWER`), `hashing.py` (64 KiB chunked SHA-256 + `hmac.compare_digest`).
- `backend/app/services/`: `ioc_engine.py`, `risk_engine.py`, `correlation_engine.py`, `incident_engine.py`, `evidence_engine.py`, `forensic_engine.py`, `mitre_engine.py`, `report_engine.py`, `enrichment.py`, `ai_orchestrator.py`, `audit_service.py`.
- `detection/`, `forensics/`, `incident_response/`, `threat_intelligence/`: Shared root-level detectors, log parsers, YARA rules, playbooks, and sample corpora imported by `backend/app/services/`.
- `frontend/src/`: 16 routed SOC pages + NotFound, `services/`, `context/`, `hooks/`, `components/`, `utils/`.

## 3. API Route Inventory (34 OpenAPI Paths + `/api/health`)
| Method | Path | Auth Required | Permission / Role |
|---|---|---|---|
| GET | `/api/health` | No | Public |
| POST | `/api/auth/login` | No | Public |
| POST | `/api/auth/logout` | Yes | Any authenticated user |
| GET | `/api/auth/me` | Yes | Any authenticated user |
| GET | `/api/auth/users` | Yes | `ADMIN` |
| POST | `/api/auth/users` | Yes | `ADMIN` |
| PATCH | `/api/auth/users/{user_id}/role` | Yes | `ADMIN` |
| GET | `/api/audit-logs` | Yes | `ADMIN` |
| GET | `/api/iocs` | Yes | `iocs:read` |
| POST | `/api/iocs` | Yes | `iocs:write` (ADMIN, ANALYST) |
| GET | `/api/iocs/{ioc_id}` | Yes | `iocs:read` |
| POST | `/api/iocs/normalize` | Yes | `iocs:read` |
| POST | `/api/iocs/detect` | Yes | `iocs:read` |
| GET | `/api/intelligence` | Yes | `intel:read` |
| POST | `/api/intelligence/sync` | Yes | `intel:sync` (ADMIN, ANALYST) |
| GET | `/api/incidents` | Yes | `incidents:read` |
| GET | `/api/incidents/playbooks/{name}` | Yes | `incidents:read` |
| GET | `/api/incidents/{identifier}` | Yes | `incidents:read` |
| POST | `/api/incidents/correlate/{ioc_id}` | Yes | `incidents:write` (ADMIN, ANALYST, RESPONDER) |
| POST | `/api/incidents/{identifier}/transition` | Yes | `incidents:write` |
| POST | `/api/incidents/{identifier}/actions/{action_id}` | Yes | `incidents:respond` (ADMIN, RESPONDER) |
| POST | `/api/incidents/{identifier}/notes` | Yes | `incidents:write` |
| GET | `/api/evidence` | Yes | `evidence:read` |
| GET | `/api/evidence/{identifier}` | Yes | `evidence:read` |
| POST | `/api/evidence/upload` | Yes | `evidence:write` (ADMIN, RESPONDER) |
| POST | `/api/evidence/{identifier}/verify` | Yes | `evidence:write` (ADMIN, RESPONDER) |
| POST | `/api/forensics/parse` | Yes | `evidence:read` |
| POST | `/api/forensics/inspect/{identifier}` | Yes | `evidence:read` |
| GET | `/api/forensics/timeline/{incident_identifier}` | Yes | `incidents:read` |
| GET | `/api/investigation/{identifier}` | Yes | `incidents:read` |
| POST | `/api/investigation/{identifier}/orchestrate` | Yes | `incidents:write` |
| GET | `/api/mitre/matrix` | Yes | `iocs:read` |
| POST | `/api/mitre/map` | Yes | `iocs:read` |
| POST | `/api/reports/incident/{identifier}` | Yes | `incidents:read` |
| GET | `/api/analytics/overview` | Yes | `iocs:read` |
| POST | `/api/analytics/risk-evaluate` | Yes | `iocs:read` |

## 4. Auth Flow & File Storage
- **Auth:** `POST /api/auth/login` verifies bcrypt hash (`rounds=12`), issues HS256 JWT (`sub=user.id`, `username`, `email`, `role`, `iss="threatnexus"`, `type="access"`, `jti`, `iat`, `exp` defaulting to 240 min).
- **Uploads:** `POST /api/evidence/upload` stores sanitized files under `evidence/storage/<uuid><ext>` (20 MiB cap, 64 KiB streaming SHA-256).
- **External Integrations:** MISP, STIX/TAXII, HTTP feeds (with SSRF guard + synthetic fallback), and optional Gemini/OpenAI in `ai_orchestrator.py` (with deterministic offline fallback).
- **Background Jobs / WebSockets:** `NOT IMPLEMENTED`.
