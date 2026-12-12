# Deployment & Production Hardening Guide

## Environment & Secrets
- Never run `ENVIRONMENT=production` with default `JWT_SECRET` — `Settings.validate_production_security` enforces non-default `>= 32` char secrets.
- Set `EXPOSE_DOCS=false` in production (`docker-compose.prod.yml` sets this by default) to disable `/api/docs` and `/api/openapi.json`.
- Set `CORS_ORIGINS` strictly to your deployed HTTPS origin(s); wildcard `*` is never used with credentials.

## TLS & Nginx Hardening
- `nginx/nginx.conf` sets `server_tokens off`, `client_max_body_size 20m`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and a strict CSP.
- For production TLS termination, mount certificates into the frontend container and uncomment the `listen 8443 ssl http2` + `Strict-Transport-Security` block in `nginx/nginx.conf`.

## Upgrades & Rollback
- **Upgrade:** Pull updated tag/commit, run `./scripts/build-images.sh`, back up PostgreSQL (`pg_dump -Fc`), then `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --wait` (entrypoint runs `alembic upgrade head`).
- **Rollback:** Check out previous `GIT_SHA_SHORT`, restore DB dump if a migration altered schema, and re-run `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --wait`.

## Not Production-Ready Without Further Infrastructure
- TLS termination (requires external LB or mounted certs in Nginx)
- Automated off-host scheduled PostgreSQL backups
- Real-time WebSocket alert streaming (`NOT IMPLEMENTED`, see [BACKEND_GAPS.md](api/BACKEND_GAPS.md))
- Distributed Redis-backed rate limiting (current limiter is per-worker in-memory)
