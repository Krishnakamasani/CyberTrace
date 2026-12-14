# ThreatNexus Architecture

## Delivery, Container & Runtime Topology

```mermaid
flowchart LR
  Git["Git Repo (release/packaging / main)"] --> Build["build-images.(sh|ps1)<br/>GIT_SHA + VERSION OCI Labels"]
  Git --> CI["GitHub Actions<br/>ci.yml / docker.yml / security.yml"]
  Build --> FE["threatnexus-frontend<br/>Nginx Unprivileged (:8080)"]
  Build --> BE["threatnexus-backend<br/>FastAPI + Uvicorn (:8000)"]
  FE -->|"/api/* proxy"| BE
  BE -->|"alembic upgrade head + SQLAlchemy"| DB[("PostgreSQL 16<br/>db_data volume")]
  BE -->|"64 KiB SHA-256 storage"| UPLOADS[("uploads volume<br/>/app/evidence/storage")]
```

## SOC Data Flow (IOC -> Incident -> Evidence -> Report)

```mermaid
flowchart TD
  IOC["IOC Ingestion /api/iocs<br/>Normalize + Refang + ON CONFLICT Dedup"] --> Risk["6-Contributor Risk Engine<br/>C_rep + C_asset + C_corr + C_mal + C_rec + C_mitre"]
  Risk --> Corr["Noisy-OR Plane Correlation<br/>/api/incidents/correlate/{ioc_id}"]
  Corr -->|"P >= 75"| Inc["Incident (7-Stage Lifecycle)<br/>NEW -> ... -> CLOSED + AuditLog"]
  Inc --> Evd["Evidence Upload & Custody<br/>UUID path + SHA-256 + hmac.compare_digest"]
  Evd --> For["Forensics Inspection<br/>Scapy PCAP + YARA + Timeline"]
  For --> Pdf["ReportLab PDF Dossier<br/>POST /api/reports/incident/{id}"]
```

## Storage, Volumes & Ports
- **Exposed Port:** Only Nginx (`frontend`) publishes `${HTTP_PORT:-8080}:8080` on the host. PostgreSQL (`db:5432`) and FastAPI (`backend:8000`) are isolated on the private `threatnexus_net` bridge network.
- **Persistent Named Volumes:** `db_data` (`/var/lib/postgresql/data`), `uploads` (`/app/evidence/storage`), `reports_data` (`/app/reports/generated`).
- **Commit Traceability:** Running containers expose `commit` via `GET /api/health` (backend) and `GET /version.json` (frontend), matching OCI label `org.opencontainers.image.revision`.
