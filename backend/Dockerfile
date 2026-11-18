ARG PYTHON_BASE=python:3.11-slim
FROM ${PYTHON_BASE}
RUN apt-get update && apt-get install -y --no-install-recommends openssl libpango-1.0-0 libpangoft2-1.0-0 fonts-dejavu-core && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY backend/requirements*.txt /app/backend/
RUN pip install --no-cache-dir -r backend/requirements-dev.txt
COPY backend /app/backend
COPY migrations /app/migrations
COPY alembic.ini /app/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/backend
USER 1000:1000
WORKDIR /app/backend
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"]
