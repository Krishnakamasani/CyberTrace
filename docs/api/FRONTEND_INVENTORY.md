# Frontend Route & Component Inventory

Reconciliation: **16 primary functional routes** (plus `/` redirect, `/investigation/:incidentId` alias, and `*` NotFound — 19 `<Route>` declarations total). The plan's "14 pages" figure counts the 14 core SOC operational views (excluding `/login` and `/settings`).

| Route | Component | Pre-Integration State | Integration Action |
|---|---|---|---|
| `/login` | `src/pages/Login.jsx` | Hardcoded `mockServices.auth.login` + pre-filled demo password | Extend to call `POST /api/auth/login`; gate demo quick-fill behind `VITE_USE_DEMO_DATA=true` |
| `/dashboard` | `src/pages/Dashboard.jsx` | Hardcoded `mockServices.dashboard.getSummary` | Connect KPIs/tables/severity to real APIs; mark time-series `BACKEND GAP` |
| `/iocs` | `src/pages/IOCExplorer.jsx` | Hardcoded `mockServices.iocs` | Connect list/search/filter/pagination & `POST /api/iocs` |
| `/iocs/:id` | `src/pages/IOCDetails.jsx` | Hardcoded `mockServices.iocs.get` | Connect `GET /api/iocs/{id}`, intel, incidents, `/api/analytics/risk-evaluate`; mark events `BACKEND GAP` |
| `/threat-intelligence` | `src/pages/ThreatIntelligence.jsx` | Hardcoded `mockServices.threats` | Connect `GET /api/intelligence`, `POST /api/intelligence/sync`, preserve `is_synthetic` badge |
| `/threat-graph` | `src/pages/ThreatGraph.jsx` | Hardcoded `mockServices.graph` | Build `@xyflow/react` graph from real IOC/Intel/Incident/Asset/Evidence responses |
| `/attack-path` | `src/pages/AttackPath.jsx` | Hardcoded `mockServices.attackPath` | Build kill-chain DAG from DB-evidenced incident techniques + `/api/mitre/matrix` |
| `/investigation` (+ `/:incidentId`) | `src/pages/Investigation.jsx` | Hardcoded `mockServices.investigation` | Connect `/api/investigation/{id}`, `/orchestrate`, `/notes`; disable edit/delete notes (`BACKEND GAP`) |
| `/incidents` | `src/pages/Incidents.jsx` | Hardcoded `mockServices.incidents.list` | Connect `GET /api/incidents` with `status`/`severity` filters |
| `/incidents/:id` | `src/pages/IncidentDetails.jsx` | Hardcoded `mockServices.incidents` | Connect detail, 7-stage `/transition` (strict server verdict), `/actions/{id}`, `/notes`, PDF report |
| `/forensics` | `src/pages/Forensics.jsx` | Hardcoded `mockServices.forensics` | Connect `GET /api/evidence`, `POST /api/forensics/inspect/{id}`, `/parse`, `/timeline/{id}` |
| `/evidence` | `src/pages/Evidence.jsx` | Hardcoded `mockServices.evidence` | Connect list, multipart `/upload`, constant-time `/verify` + optional browser SHA-256 pre-check |
| `/mitre` | `src/pages/MITREAttack.jsx` | Hardcoded `mockServices.mitre` | Connect `GET /api/mitre/matrix`, `POST /api/mitre/map`, real observed counts from incidents |
| `/reports` | `src/pages/Reports.jsx` | Client-side jsPDF only | Connect `POST /api/reports/incident/{id}` (`%PDF` verified blob download); mark history `BACKEND GAP` |
| `/analytics` | `src/pages/Analytics.jsx` | Hardcoded `mockServices.analytics` | Connect `/api/analytics/overview`, real workload/intel charts; mark historical time-series `BACKEND GAP` |
| `/settings` | `src/pages/Settings.jsx` | `localStorage` + fake key rotation | Connect `/api/auth/me`, `/api/health`, `/api/audit-logs`, `/api/auth/users`; mark `/api/settings` `BACKEND GAP` |
| `*` | `src/pages/NotFound.jsx` | Kept | Kept |
