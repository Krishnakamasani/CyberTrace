# Pinned Python 3.12 slim base image (verify digest via docker buildx imagetools inspect python:3.12-slim)
FROM python:3.13-slim

ARG GIT_SHA=dev
ARG VERSION=2.0.0
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="ThreatNexus Backend" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.source="https://github.com/Krishnakamasani/ThreatNexus"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/backend \
    APP_COMMIT_SHA="${GIT_SHA}" \
    APP_VERSION="${VERSION}"

WORKDIR /app

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

# Copy backend and root shared cybersecurity modules
COPY backend/app /app/backend/app
COPY backend/alembic /app/backend/alembic
COPY backend/alembic.ini /app/backend/alembic.ini
COPY backend/pyproject.toml /app/backend/pyproject.toml
COPY backend/docker-entrypoint.sh /app/backend/docker-entrypoint.sh
COPY detection /app/detection
COPY forensics /app/forensics
COPY incident_response /app/incident_response
COPY threat_intelligence /app/threat_intelligence
COPY scripts /app/scripts

RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid appgroup --shell /usr/sbin/nologin --create-home appuser \
    && mkdir -p /app/evidence/storage /app/reports/generated \
    && chown -R appuser:appgroup /app/evidence /app/reports /app/backend \
    && chmod 0755 /app/backend/docker-entrypoint.sh

USER 10001:10001
WORKDIR /app/backend

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"]

ENTRYPOINT ["/app/backend/docker-entrypoint.sh"]
