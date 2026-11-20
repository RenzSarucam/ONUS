# Reviewed 2026-11-19: python:3.11-slim-trixie manifest index.
ARG PYTHON_BASE=python:3.11-slim-trixie@sha256:07d4824036af339fa1b6ef769cc99d9c10a141769538b52b3b597c84f7a7b535
FROM scratch AS dependency_archives
FROM ${PYTHON_BASE} AS base
ARG REQUIRE_ACCEPTANCE_ARCHIVES=0
LABEL io.onus.acceptance.component="api"
COPY backend/acceptance.sources /tmp/acceptance.sources
RUN . /etc/os-release && test "$VERSION_CODENAME" = trixie && \
      rm -f /etc/apt/sources.list.d/debian.sources && \
      test ! -s /etc/apt/sources.list && \
      cp /tmp/acceptance.sources /etc/apt/sources.list.d/debian.sources && \
    apt-get update && apt-get install -y --no-install-recommends openssl libpango-1.0-0 libpangoft2-1.0-0 fonts-dejavu-core && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY backend/requirements*.txt backend/requirements*.lock /app/backend/
FROM base AS runtime-dependencies
RUN --mount=type=bind,from=dependency_archives,target=/archives \
    if [ "$REQUIRE_ACCEPTANCE_ARCHIVES" = 1 ]; then \
      pip install --no-cache-dir --no-index --only-binary=:all: --require-hashes --find-links=/archives -r backend/requirements-runtime.lock; \
    else pip install --no-cache-dir --only-binary=:all: --require-hashes -r backend/requirements-runtime.lock; fi
FROM runtime-dependencies AS source
COPY backend /app/backend
COPY migrations /app/migrations
COPY alembic.ini /app/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/backend HOME=/tmp
USER 1000:1000
WORKDIR /app/backend
FROM source AS qa
COPY scripts /app/scripts
USER root
RUN --mount=type=bind,from=dependency_archives,target=/archives \
    if [ "$REQUIRE_ACCEPTANCE_ARCHIVES" = 1 ]; then \
      pip install --no-cache-dir --no-index --only-binary=:all: --require-hashes --find-links=/archives -r /app/backend/requirements-acceptance.lock; \
    else pip install --no-cache-dir --only-binary=:all: --require-hashes -r /app/backend/requirements-acceptance.lock; fi
USER 1000:1000
CMD ["python", "/app/scripts/test_backend_offline.py", "--without-node-fixture"]

FROM source AS runtime
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health/ready', timeout=3).close()"]
CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
