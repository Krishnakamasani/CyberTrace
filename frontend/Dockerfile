# Stage 1: Build Vite React SPA
# Digest verified from Docker Hub library/node:25-alpine:
# sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4
FROM node:26-alpine AS builder

ARG GIT_SHA=dev
ARG VERSION=2.0.0
ARG BUILD_DATE=unknown
ARG VITE_API_BASE_URL=/api

WORKDIR /build

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL} \
    VITE_USE_DEMO_DATA=false

RUN npm run build \
    && printf '{"version":"%s","commit":"%s","buildDate":"%s"}\n' "${VERSION}" "${GIT_SHA}" "${BUILD_DATE}" > dist/version.json

# Stage 2: Unprivileged Nginx static host & API reverse proxy
# Digest verified from Docker Hub nginxinc/nginx-unprivileged:1.31-alpine:
# sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
FROM nginxinc/nginx-unprivileged:1.31-alpine

ARG GIT_SHA=dev
ARG VERSION=2.0.0
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="ThreatNexus Frontend" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.source="https://github.com/Krishnakamasani/ThreatNexus"

COPY nginx/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /build/dist /usr/share/nginx/html

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/nginx-health"]
