ARG PYTHON_BASE=python:3.11-slim
FROM scratch AS dependency_archives
FROM ${PYTHON_BASE}
ARG REQUIRE_ACCEPTANCE_ARCHIVES=0
LABEL io.onus.acceptance.component="api"
COPY backend/acceptance.sources /tmp/acceptance.sources
RUN if [ "$REQUIRE_ACCEPTANCE_ARCHIVES" = 1 ]; then \
      . /etc/os-release && test "$VERSION_CODENAME" = trixie && \
      rm -f /etc/apt/sources.list.d/debian.sources && \
      test ! -s /etc/apt/sources.list && \
      cp /tmp/acceptance.sources /etc/apt/sources.list.d/debian.sources; \
    fi && apt-get update && apt-get install -y --no-install-recommends openssl libpango-1.0-0 libpangoft2-1.0-0 fonts-dejavu-core && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY backend/requirements*.txt backend/requirements-acceptance.lock /app/backend/
RUN --mount=type=bind,from=dependency_archives,target=/archives \
    if [ "$REQUIRE_ACCEPTANCE_ARCHIVES" = 1 ]; then \
      pip install --no-cache-dir --no-index --only-binary=:all: --require-hashes --find-links=/archives -r backend/requirements-acceptance.lock; \
    else pip install --no-cache-dir -c backend/requirements-sqlalchemy.txt -r backend/requirements-dev.txt; fi
COPY backend /app/backend
COPY migrations /app/migrations
COPY alembic.ini /app/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/backend
USER 1000:1000
WORKDIR /app/backend
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"]
