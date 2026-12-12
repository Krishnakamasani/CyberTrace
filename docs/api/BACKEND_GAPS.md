# Backend Gaps Discovered During Contract Discovery

All gaps below were verified directly against `docs/api/openapi.snapshot.json` and `backend/app/api/*.py`. The frontend renders explicit `BackendGapState` notices rather than inventing endpoints or hiding synthetic placeholders.

| Gap ID | Affected Page(s) | Missing Capability | Proposed Endpoint & Schema | Required Auth |
|---|---|---|---|---|
| `GAP-001` | Global Navbar, Dashboard, Incidents | Real-time WebSocket/SSE alert stream (no WS/SSE routes exist in backend) | `WS /api/ws/alerts` (subprotocol/first-message JWT auth; emits `{ event_type: "alert"\|"incident_updated"\|"ioc_created", payload, timestamp }`) | Valid JWT (stop reconnect on 401/403) |
| `GAP-002` | Dashboard, Analytics | Historical time-series metrics (Threat Activity, Risk Trend, Incident Resolution, MTTD, MTTR) | `GET /api/analytics/trends?range=24h\|7d\|30d\|90d` → `{ series: [{ date, total_events, critical, high, incidents_opened, incidents_closed, avg_risk, mttd_minutes, mttr_hours }] }` | `iocs:read` |
| `GAP-003` | Threat Graph, IOC Details | Dedicated entity-relationship graph & per-IOC raw events query | `GET /api/graph/ioc/{ioc_id}` → `{ nodes, edges }` and `GET /api/iocs/{ioc_id}/events` → `EventOut[]` | `iocs:read` |
| `GAP-004` | Incidents | Server-side search, sorting, pagination, priority/assignment updates | `GET /api/incidents?q=&status=&severity=&priority=&assigned_to=&sort_by=&sort_dir=&page=&page_size=` + `PATCH /api/incidents/{id}` | `incidents:read` / `incidents:write` |
| `GAP-005` | IOC Explorer | Multi-value type/severity filters, category filter, and server-side sort on `/api/iocs` | `GET /api/iocs?types=&risk_levels=&category=&sort_by=&sort_dir=` | `iocs:read` |
| `GAP-006` | Investigation, Incident Details | Edit/delete investigation notes and persist playbook step toggles | `PATCH /api/incidents/{id}/notes/{note_id}`, `DELETE /api/incidents/{id}/notes/{note_id}`, `PATCH /api/incidents/{id}/playbooks/{step_id}` | `incidents:write` |
| `GAP-007` | Reports | Server-side report history listing & re-download | `GET /api/reports` → `ReportRecordOut[]` and `GET /api/reports/{report_id}/download` | `incidents:read` |
| `GAP-008` | Threat Intelligence | Structured threat-feed connector health & actor/malware/campaign catalog endpoints | `GET /api/intelligence/feeds`, `GET /api/intelligence/actors`, `GET /api/intelligence/malware`, `GET /api/intelligence/campaigns` | `intel:read` |
| `GAP-009` | Settings | User preference persistence & server-managed masked API keys | `GET /api/settings`, `PUT /api/settings`, `POST /api/settings/api-keys/rotate` | Authenticated (`ADMIN` for org/keys) |
