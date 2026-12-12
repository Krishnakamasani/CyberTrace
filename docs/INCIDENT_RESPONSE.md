# Incident Response & 7-Stage Lifecycle

## Lifecycle Stages (`backend/app/services/incident_engine.py`)
`NEW` -> `TRIAGED` -> `INVESTIGATING` -> `CONTAINED` -> `ERADICATED` -> `RECOVERED` -> `CLOSED`

### Enforced Backend Rules
1. Forward transitions advance strictly one stage at a time (`next_idx == curr_idx + 1`); skipping stages or stepping backward returns `400 Bad Request`.
2. Reopening a `CLOSED` incident (`CLOSED` -> `INVESTIGATING`) requires a non-empty written `reason`; otherwise `400 Bad Request`.
3. Every legal transition appends to `incident.metadata.timeline` and writes an immutable `AuditLog` entry (`INCIDENT_<STAGE>`).
4. Requires `incidents:write` (`ADMIN`, `ANALYST`, `RESPONDER`). `VIEWER` receives `403 Forbidden`.

## Evidence & Forensics
- `POST /api/evidence/upload` (`ADMIN`, `RESPONDER`): strips directory paths, rejects null bytes, control chars, dangerous double extensions, executable headers, and magic-byte mismatches (`.pdf`, `.pcap`, `.pcapng`), caps size at `MAX_UPLOAD_MB` (20 MiB), writes under UUID filename, computes 64 KiB chunked SHA-256.
- `POST /api/evidence/{id}/verify`: constant-time `hmac.compare_digest` check returning `VERIFIED` or `INTEGRITY CHECK FAILED` and writing custody + `AuditLog` entries.
- `POST /api/reports/incident/{id}`: streams ReportLab PDF dossier with HTML/XML-escaped dynamic fields.
