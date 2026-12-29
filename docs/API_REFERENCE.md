# ThreatNexus API Reference

Generated directly from OpenAPI 3.1.0 (`ThreatNexus API` v2.0.0).

| Method | Path | Tag | Auth | Summary |
|---|---|---|---|---|
| `GET` | `/api/analytics/overview` | Analytics & Risk Math | Bearer JWT | Get Analytics Overview |
| `POST` | `/api/analytics/risk-evaluate` | Analytics & Risk Math | Bearer JWT | Evaluate Risk Endpoint |
| `GET` | `/api/analytics/trends` | Analytics & Risk Math | Bearer JWT | Get Analytics Trends |
| `GET` | `/api/audit-logs` | Authentication & RBAC | Bearer JWT | List Audit Logs |
| `POST` | `/api/auth/login` | Authentication & RBAC | Public | Login |
| `POST` | `/api/auth/logout` | Authentication & RBAC | Bearer JWT | Logout |
| `GET` | `/api/auth/me` | Authentication & RBAC | Bearer JWT | Get Me |
| `GET` | `/api/auth/users` | Authentication & RBAC | Bearer JWT | List Users |
| `POST` | `/api/auth/users` | Authentication & RBAC | Bearer JWT | Create User |
| `PATCH` | `/api/auth/users/{user_id}/role` | Authentication & RBAC | Bearer JWT | Update User Role |
| `GET` | `/api/evidence` | Evidence & Chain of Custody | Bearer JWT | List Evidence |
| `POST` | `/api/evidence/upload` | Evidence & Chain of Custody | Bearer JWT | Upload Evidence |
| `GET` | `/api/evidence/{identifier}` | Evidence & Chain of Custody | Bearer JWT | Get Evidence |
| `POST` | `/api/evidence/{identifier}/verify` | Evidence & Chain of Custody | Bearer JWT | Verify Evidence |
| `POST` | `/api/forensics/inspect/{identifier}` | Digital Forensics | Bearer JWT | Inspect Artifact Endpoint |
| `POST` | `/api/forensics/parse` | Digital Forensics | Bearer JWT | Parse Logs Endpoint |
| `GET` | `/api/forensics/timeline/{incident_identifier}` | Digital Forensics | Bearer JWT | Get Incident Timeline |
| `GET` | `/api/graph/ioc/{ioc_id}` | Correlation Graph | Bearer JWT | Get Ioc Relationship Graph |
| `GET` | `/api/health` | Health | Public | Health Check |
| `GET` | `/api/incidents` | Incidents & Response | Bearer JWT | List Incidents |
| `POST` | `/api/incidents/correlate/{ioc_id}` | Incidents & Response | Bearer JWT | Correlate Ioc Endpoint |
| `GET` | `/api/incidents/playbooks/{name}` | Incidents & Response | Bearer JWT | Get Playbook |
| `GET` | `/api/incidents/{identifier}` | Incidents & Response | Bearer JWT | Get Incident |
| `PATCH` | `/api/incidents/{identifier}` | Incidents & Response | Bearer JWT | Patch Incident Endpoint |
| `POST` | `/api/incidents/{identifier}/actions/{action_id}` | Incidents & Response | Bearer JWT | Update Response Action Endpoint |
| `POST` | `/api/incidents/{identifier}/notes` | Incidents & Response | Bearer JWT | Add Note Endpoint |
| `DELETE` | `/api/incidents/{identifier}/notes/{note_id}` | Incidents & Response | Bearer JWT | Delete Note Endpoint |
| `PATCH` | `/api/incidents/{identifier}/notes/{note_id}` | Incidents & Response | Bearer JWT | Update Note Endpoint |
| `PATCH` | `/api/incidents/{identifier}/playbooks/{step_id}` | Incidents & Response | Bearer JWT | Toggle Playbook Step Endpoint |
| `POST` | `/api/incidents/{identifier}/transition` | Incidents & Response | Bearer JWT | Transition Incident Endpoint |
| `GET` | `/api/intelligence` | Threat Intelligence | Bearer JWT | List Threat Intelligence |
| `GET` | `/api/intelligence/actors` | Threat Intelligence | Bearer JWT | List Threat Actors |
| `GET` | `/api/intelligence/campaigns` | Threat Intelligence | Bearer JWT | List Campaigns |
| `GET` | `/api/intelligence/feeds` | Threat Intelligence | Bearer JWT | Get Feed Connectors Status |
| `GET` | `/api/intelligence/malware` | Threat Intelligence | Bearer JWT | List Malware Families |
| `POST` | `/api/intelligence/sync` | Threat Intelligence | Bearer JWT | Trigger Feed Sync |
| `GET` | `/api/investigation/{identifier}` | Investigation & Multi-Agent AI | Bearer JWT | Get Investigation Context |
| `POST` | `/api/investigation/{identifier}/orchestrate` | Investigation & Multi-Agent AI | Bearer JWT | Orchestrate Investigation Endpoint |
| `GET` | `/api/iocs` | IOC Engine | Bearer JWT | List Iocs |
| `POST` | `/api/iocs` | IOC Engine | Bearer JWT | Create Or Upsert Ioc |
| `POST` | `/api/iocs/detect` | IOC Engine | Bearer JWT | Detect Iocs Endpoint |
| `POST` | `/api/iocs/normalize` | IOC Engine | Bearer JWT | Normalize Ioc Endpoint |
| `GET` | `/api/iocs/{ioc_id}` | IOC Engine | Bearer JWT | Get Ioc |
| `GET` | `/api/iocs/{ioc_id}/events` | IOC Engine | Bearer JWT | Get Ioc Events |
| `POST` | `/api/mitre/map` | MITRE ATT&CK | Bearer JWT | Map Mitre Endpoint |
| `GET` | `/api/mitre/matrix` | MITRE ATT&CK | Bearer JWT | Get Mitre Matrix |
| `GET` | `/api/reports` | PDF Reporting | Bearer JWT | List Reports |
| `POST` | `/api/reports/incident/{identifier}` | PDF Reporting | Bearer JWT | Generate Incident Report Pdf |
| `GET` | `/api/reports/{identifier}/download` | PDF Reporting | Bearer JWT | Download Persisted Report |
| `GET` | `/api/settings` | Settings & API Keys | Bearer JWT | Get Settings |
| `PUT` | `/api/settings` | Settings & API Keys | Bearer JWT | Update Settings |
| `POST` | `/api/settings/api-keys/rotate` | Settings & API Keys | Bearer JWT | Rotate Api Key |
| `DELETE` | `/api/settings/api-keys/{key_id}` | Settings & API Keys | Bearer JWT | Revoke Api Key |

Total documented endpoints: **53**
