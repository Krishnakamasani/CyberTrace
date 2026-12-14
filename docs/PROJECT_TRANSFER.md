# ThreatNexus Project Transfer, Backup & Restore

## Method A: Git Transfer (Source + Build on Destination)

1. On destination machine, clone the repository and checkout the target branch:
   ```bash
   git clone https://github.com/Krishnakamasani/ThreatNexus.git
   cd ThreatNexus
   ```
2. Create `.env` from `.env.example` and populate fresh destination secrets (`POSTGRES_PASSWORD`, `JWT_SECRET`, `CORS_ORIGINS`, `HTTP_PORT`).
3. Build tagged images and start `(unverified locally without Docker daemon)`:
   ```bash
   ./scripts/build-images.sh
   docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --wait
   ```
4. Verify with `./scripts/verify.sh --no-scans --skip-e2e` (or `.\scripts\verify.ps1 -NoScans -SkipE2E`).

## Method B: Offline Image Archive Transfer (Air-Gapped / No Source Build)

> **Important:** Container images do **not** carry Git history, editable host source, `.env` secrets, or PostgreSQL database records. Transfer `.env` / secrets over a separate secure channel and migrate data using Section C below.

1. On build host, build tagged images and save compressed archives with SHA-256 checksums:
   ```bash
   ./scripts/build-images.sh
   TAG="2.0.0-$(git rev-parse --short=7 HEAD)"
   docker save "threatnexus-backend:${TAG}" "threatnexus-frontend:${TAG}" | gzip > "threatnexus-images-${TAG}.tar.gz"
   sha256sum "threatnexus-images-${TAG}.tar.gz" > "threatnexus-images-${TAG}.tar.gz.sha256"
   ```
2. Copy `threatnexus-images-${TAG}.tar.gz`, `.sha256`, `docker-compose.yml`, `docker-compose.prod.yml`, and `.env.example` to destination.
3. On destination host:
   ```bash
   sha256sum -c "threatnexus-images-${TAG}.tar.gz.sha256"
   docker load < "threatnexus-images-${TAG}.tar.gz"
   cp .env.example .env   # Populate destination POSTGRES_PASSWORD & JWT_SECRET
   VERSION=2.0.0 GIT_SHA_SHORT="<7-char-sha>" docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --wait
   ```

## C. Database & Evidence Volume Backup / Restore

### Backup PostgreSQL (`pg_dump -Fc`)
```bash
docker compose exec -T db pg_dump -U threatnexus -Fc threatnexus > threatnexus_$(date +%F).dump
```

### Backup Evidence & Reports Volumes
```bash
docker run --rm -v threatnexus_uploads:/data:ro -v "$(pwd)":/backup alpine tar czf /backup/uploads_$(date +%F).tar.gz -C /data .
```

### Restore PostgreSQL (`pg_restore`)
```bash
docker compose exec -T db psql -U threatnexus -d threatnexus -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
docker compose exec -T db pg_restore -U threatnexus -d threatnexus --no-owner < threatnexus_YYYY-MM-DD.dump
```

### Restore Evidence Volume
```bash
docker run --rm -v threatnexus_uploads:/data -v "$(pwd)":/backup alpine tar xzf /backup/uploads_YYYY-MM-DD.tar.gz -C /data
```

Never commit `.dump`, `.tar.gz`, or `.env` files to Git or copy them into Docker image contexts.
