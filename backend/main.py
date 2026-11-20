from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import JSONResponse

from config import settings, validate_startup_security, ensure_secret_key, is_production
from routers.evidence import router as evidence_router
from routers.scan import router as scan_router
from routers.report import router as report_router
from routers.verify import router as verify_router
from routers.auth import router as auth_router

# Refuse to boot with default secrets in a production posture (no-op warning for
# local self-hosted). Runs at import so uvicorn/gunicorn can't skip it.
ensure_secret_key()
validate_startup_security()

app = FastAPI(
    title="ONUS VAPT API",
    description="ONUS - Automated Vulnerability Assessment and Penetration Testing",
    version="1.0.0",
    # L1: no interactive docs / schema disclosure in a production posture.
    **({"docs_url": None, "redoc_url": None, "openapi_url": None} if is_production() else {}),
)

origins = [o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()]
hosts = [h.strip() for h in settings.ALLOWED_HOSTS.split(",") if h.strip()]
if any("*" in value for value in origins + hosts):
    raise RuntimeError("Configure exact API hosts and browser origins")


@app.middleware("http")
async def check_browser_origin(request, call_next):
    origin = request.headers.get("origin")
    if request.method not in ("GET", "HEAD", "OPTIONS") and origin is not None and origin not in origins:
        return JSONResponse({"detail": "Browser origin refused"}, status_code=403)
    return await call_next(request)


app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts, www_redirect=False)

app.include_router(scan_router)
app.include_router(report_router)
app.include_router(verify_router)
app.include_router(auth_router)

app.include_router(evidence_router)
from routers.engagements import router as engagements_router
app.include_router(engagements_router)
from routers.health import router as health_router
app.include_router(health_router)
from routers.contained import router as contained_router
app.include_router(contained_router)
