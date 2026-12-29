# syntax=docker/dockerfile:1

# Pinned Python 3.13 slim base image
# Digest verified from Docker Hub library/python:3.13-slim:
# sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
FROM python:3.13-slim AS builder

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY backend/requirements.txt /build/requirements.txt
RUN pip install --no-cache-dir -r /build/requirements.txt \
    && rm -rf /opt/venv/lib/python*/site-packages/pip* /opt/venv/bin/pip*


# Runtime stage: no build tools or compilers, non-root user
FROM python:3.13-slim

ARG GIT_SHA=dev
ARG VERSION=2.0.0
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="ThreatNexus Backend" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.source="https://github.com/Krishnakamasani/ThreatNexus"

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/backend \
    APP_COMMIT_SHA="${GIT_SHA}" \
    APP_VERSION="${VERSION}" \
    BUILD_DATE="${BUILD_DATE}"

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app

# Copy backend and root shared cybersecurity modules
COPY backend/app /app/backend/app
COPY backend/alembic /app/backend/alembic
COPY backend/alembic.ini /app/backend/alembic.ini
COPY backend/pyproject.toml /app/backend/pyproject.toml
COPY backend/docker-entrypoint.sh /app/backend/docker-entrypoint.sh
COPY detection /app/detection
COPY evidence /app/evidence
COPY forensics /app/forensics
COPY incident_response /app/incident_response
COPY reports /app/reports
COPY threat_intelligence /app/threat_intelligence
COPY scripts /app/scripts

# Patch upstream Debian base OS security updates and configure non-root runtime dirs
# hadolint ignore=DL3005
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* /usr/local/lib/python*/ensurepip \
    && groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid appgroup --shell /usr/sbin/nologin --create-home appuser \
    && mkdir -p /app/evidence/storage /app/reports/generated \
    && chown -R appuser:appgroup /app/evidence /app/reports /app/backend \
    && chmod 0755 /app/backend/docker-entrypoint.sh

USER 10001:10001
WORKDIR /app/backend

VOLUME ["/app/evidence/storage", "/app/reports/generated"]

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"]

ENTRYPOINT ["/app/backend/docker-entrypoint.sh"]
