"""Bounded dependency readiness, separate from process liveness."""
from fastapi import APIRouter
from fastapi.responses import JSONResponse
from config import settings

router = APIRouter(prefix="/api/health", tags=["health"])


def database_ready():
    import psycopg2
    from sqlalchemy.engine import make_url
    # A separate short-lived connection avoids waiting on the application pool.
    url = make_url(settings.DATABASE_URL).set(drivername="postgresql")
    with psycopg2.connect(url.render_as_string(hide_password=False), connect_timeout=2,
                         options="-c statement_timeout=1000", application_name="onus-readiness") as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            return cursor.fetchone() == (1,)


def broker_ready():
    import redis
    client = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1,
                                 socket_timeout=1, retry_on_timeout=False)
    try:
        return client.ping() is True
    finally:
        client.close()
        client.connection_pool.disconnect()


@router.get("/live")
def liveness():
    return {"status": "alive"}


@router.get("/ready")
def readiness():
    checks = {}
    for name, check in (("database", database_ready), ("broker", broker_ready)):
        try:
            checks[name] = check() is True
        except Exception:
            checks[name] = False
    ready = all(checks.values())
    return JSONResponse({"status": "ready" if ready else "unavailable", "checks": checks},
                        status_code=200 if ready else 503)
