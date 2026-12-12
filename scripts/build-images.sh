#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)
cd "${REPO_ROOT}"

VERSION=${VERSION:-2.0.0}
GIT_SHA=$(git rev-parse HEAD 2>/dev/null || echo "dev")
GIT_SHA_SHORT=$(git rev-parse --short=7 HEAD 2>/dev/null || echo "dev")
BUILD_DATE=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "unknown")

DIRTY_SUFFIX=""
if [ -n "$(git status --porcelain 2>/dev/null || true)" ]; then
  echo "[warn] Working tree is dirty; tagging images with -dirty suffix." >&2
  DIRTY_SUFFIX="-dirty"
fi

IMAGE_TAG="${VERSION}-${GIT_SHA_SHORT}${DIRTY_SUFFIX}"
NO_CACHE_FLAG=""
if [ "${1:-}" = "--no-cache" ]; then
  NO_CACHE_FLAG="--no-cache"
fi

echo "[build] Building threatnexus-backend:${IMAGE_TAG} (GIT_SHA=${GIT_SHA})"
docker build ${NO_CACHE_FLAG} \
  -f backend/Dockerfile \
  --build-arg GIT_SHA="${GIT_SHA}" \
  --build-arg VERSION="${VERSION}" \
  --build-arg BUILD_DATE="${BUILD_DATE}" \
  -t "threatnexus-backend:${IMAGE_TAG}" \
  -t "threatnexus-backend:latest" \
  .

echo "[build] Building threatnexus-frontend:${IMAGE_TAG} (GIT_SHA=${GIT_SHA})"
docker build ${NO_CACHE_FLAG} \
  -f frontend/Dockerfile \
  --build-arg GIT_SHA="${GIT_SHA}" \
  --build-arg VERSION="${VERSION}" \
  --build-arg BUILD_DATE="${BUILD_DATE}" \
  --build-arg VITE_API_BASE_URL=/api \
  -t "threatnexus-frontend:${IMAGE_TAG}" \
  -t "threatnexus-frontend:latest" \
  .

echo "[build] Built images:"
docker images --format "table {{.Repository}}\t{{.Tag}}\t{{.Size}}" | grep -E "REPOSITORY|threatnexus-" || true
