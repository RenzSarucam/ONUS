"""Hosted-tier authentication (only mounted logic-wise when REQUIRE_AUTH is on;
the routes always exist but a local deployment simply never calls them).

Flow: signup -> email OTP verify (establishes session) -> domain ownership
(routers/verify.py) -> scan. Sessions are opaque Redis-backed HttpOnly cookies
(security.py). All error text is generic — no stack traces, no internals.
"""
import logging
import hmac
import json
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError, SQLAlchemyError


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"

from config import settings
from database import get_db
from email_service import EmailConfigError, send_otp_email
from models import User
from schemas import (
    AuthUserResponse, LoginRequest, OTPChallengeResponse, OTPVerifyRequest,
    ResendOTPRequest, SignupRequest,
)
import security
import oauth
from routers.verify import user_has_verified_domain

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/auth", tags=["auth"])


# ── cookie / state helpers ───────────────────────────────────────────────────
def _samesite() -> str:
    ss = (settings.SESSION_COOKIE_SAMESITE or "lax").lower()
    if ss not in ("lax", "strict", "none"):
        ss = "lax"
    # SameSite=None is only valid on a Secure cookie; refuse to emit an invalid
    # combination that browsers would silently drop.
    if ss == "none" and not settings.SESSION_COOKIE_SECURE:
        logger.warning("SESSION_COOKIE_SAMESITE=none requires Secure; falling back to 'lax'.")
        return "lax"
    return ss


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=security.session_cookie_name(), value=token, httponly=True,
        secure=settings.SESSION_COOKIE_SECURE, samesite=_samesite(),
        max_age=settings.SESSION_TTL_HOURS * 3600, path="/",
        domain=None if settings.SESSION_COOKIE_SECURE else settings.SESSION_COOKIE_DOMAIN or None,
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        key=security.session_cookie_name(), path="/", secure=settings.SESSION_COOKIE_SECURE,
        httponly=True, samesite=_samesite(),
        domain=None if settings.SESSION_COOKIE_SECURE else settings.SESSION_COOKIE_DOMAIN or None,
    )


def _auth_state(user: User, db: Session) -> AuthUserResponse:
    # Product decision: domain ownership is NOT part of onboarding. A verified
    # user goes straight to the dashboard regardless of whether they own any
    # verified domain - target authorization happens later, only when they
    # request a FULL VAPT scan. So next_step is only 'verify_email' or 'ready';
    # has_verified_domain is informational (dashboard display), never routing.
    has_domain = user_has_verified_domain(db, user.id)
    step = "ready" if user.email_verified else "verify_email"
    from datetime import datetime
    from models import Scan
    month_start = datetime.utcnow().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    used = db.query(Scan).filter(Scan.user_id == user.id, Scan.created_at >= month_start).count()
    return AuthUserResponse(
        id=user.id, email=user.email, email_verified=user.email_verified,
        has_verified_domain=has_domain, next_step=step,
        scans_this_month=used, scan_limit=settings.MAX_SCANS_PER_MONTH,
    )


def _send_otp_or_503(email: str) -> str:
    code = security.issue_otp(email)
    try:
        send_otp_email(email, code)
    except EmailConfigError:
        # Generic to the client; the real reason is logged inside email_service.
        raise HTTPException(status_code=503, detail="Email delivery is currently unavailable.")
    return code


_SIGNUP_COOKIE = "onus_signup"
_SIGNUP_PATH = "/api/auth"


def _binding_cookie_path(path: str) -> str:
    # __Host- requires Path=/ and forbids Domain. Cookies retain scoped paths
    # in HTTP-only development, where the prefix cannot be used.
    return "/" if settings.SESSION_COOKIE_SECURE else path


def _clear_binding_cookie(response: Response, name: str, path: str) -> None:
    response.delete_cookie(security.browser_cookie_name(name), path=_binding_cookie_path(path),
                           secure=settings.SESSION_COOKIE_SECURE, httponly=True, samesite="lax")


def _pending_signup_key(token: str) -> str:
    return f"signup_pending:{token}"


def _stage_signup(response: Response, email: str, password_hash: str, code: str) -> None:
    token = secrets.token_urlsafe(32)
    security.get_redis().setex(_pending_signup_key(token), settings.OTP_TTL_SECONDS, json.dumps({
        "email": email, "password_hash": password_hash, "code_hash": security._hash_code(code),
    }))
    response.set_cookie(security.browser_cookie_name(_SIGNUP_COOKIE), token, httponly=True,
                        secure=settings.SESSION_COOKIE_SECURE, samesite="lax",
                        max_age=settings.OTP_TTL_SECONDS, path=_binding_cookie_path(_SIGNUP_PATH))


def _challenge_response(email: str) -> OTPChallengeResponse:
    return OTPChallengeResponse(
        email=email,
        expires_in=security.otp_ttl_seconds(email),
        resend_in=security.otp_resend_wait_seconds(email),
    )


# ── endpoints ────────────────────────────────────────────────────────────────
@router.post("/signup", response_model=OTPChallengeResponse, status_code=201)
def signup(request: SignupRequest, http_request: Request, response: Response, db: Session = Depends(get_db)):
    security.require_operator(request.email)
    security.enforce_rate_limit(f"signup:{_client_ip(http_request)}",
                                settings.RATE_LIMIT_SIGNUP, settings.RATE_LIMIT_SIGNUP_WINDOW)
    policy_error = security.password_policy_error(request.password)
    if policy_error:
        raise HTTPException(status_code=400, detail=policy_error)

    existing = db.query(User).filter(User.email == request.email).populate_existing().with_for_update().first()
    if existing and existing.email_verified:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    # Stage the credential in expiring browser-bound storage. A concurrent
    # signup must never replace a credential while mailbox proof is in flight.
    if not existing:
        db.add(User(email=request.email, password_hash=None))
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Account creation changed. Please retry.") from exc

    password_hash = security.hash_password(request.password)
    code = _send_otp_or_503(request.email)
    _stage_signup(response, request.email, password_hash, code)
    return _challenge_response(request.email)


@router.post("/verify-otp", response_model=AuthUserResponse)
def verify_otp(request: OTPVerifyRequest, response: Response, http_request: Request,
               db: Session = Depends(get_db)):
    security.require_operator(request.email)
    # Serialize promotion with OAuth linking and other OTP submissions. Reload
    # already-loaded ORM state after acquiring the lock.
    user = db.query(User).filter(User.email == request.email).populate_existing().with_for_update().first()
    if user is None:
        # Don't confirm whether the email exists.
        raise HTTPException(status_code=400, detail="Incorrect or expired code.")

    result = security.verify_otp(request.email, request.code)
    if result == security.OTP_INCORRECT:
        raise HTTPException(status_code=400, detail="Incorrect code.")
    if result == security.OTP_EXPIRED:
        raise HTTPException(status_code=400, detail="Code expired. Request a new one.")
    if result == security.OTP_TOO_MANY:
        raise HTTPException(status_code=429, detail="Too many attempts. Request a new code.")

    if not user.email_verified:
        token = http_request.cookies.get(security.browser_cookie_name(_SIGNUP_COOKIE))
        raw = security.get_redis().getdel(_pending_signup_key(token)) if token else None
        pending = json.loads(raw) if raw else {}
        candidate = None
        if (pending.get("email") == request.email and
                hmac.compare_digest(pending.get("code_hash", ""), security._hash_code(request.code))):
            candidate = pending.get("password_hash")
        # Legacy unverified hashes have no browser/mailbox proof either.
        user.password_hash = candidate
        user.email_verified = True
    try:
        # Also release the row lock on already-verified accounts without
        # changing established credentials.
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        raise
    _clear_binding_cookie(response, _SIGNUP_COOKIE, _SIGNUP_PATH)
    token = security.create_session(user.id)
    _set_session_cookie(response, token)
    return _auth_state(user, db)


@router.post("/resend-otp", response_model=OTPChallengeResponse)
def resend_otp(request: ResendOTPRequest, http_request: Request, response: Response,
               db: Session = Depends(get_db)):
    security.require_operator(request.email)
    security.enforce_rate_limit(f"otp_resend:{request.email}",
                                settings.RATE_LIMIT_OTP_RESEND, settings.RATE_LIMIT_OTP_RESEND_WINDOW)
    user = db.query(User).filter(User.email == request.email).first()
    if user is None:
        raise HTTPException(status_code=400, detail="Incorrect or expired code.")
    if user.email_verified:
        raise HTTPException(status_code=400, detail="Email already verified.")

    wait = security.otp_resend_wait_seconds(request.email)
    if wait > 0:
        raise HTTPException(status_code=429, detail=f"Please wait {wait}s before requesting another code.")

    code = _send_otp_or_503(request.email)
    token = http_request.cookies.get(security.browser_cookie_name(_SIGNUP_COOKIE))
    raw = security.get_redis().getdel(_pending_signup_key(token)) if token else None
    pending = json.loads(raw) if raw else {}
    if pending.get("email") == request.email:
        _stage_signup(response, request.email, pending["password_hash"], code)
    return _challenge_response(request.email)


@router.post("/login", response_model=AuthUserResponse)
def login(request: LoginRequest, response: Response, http_request: Request,
          db: Session = Depends(get_db)):
    security.require_operator(request.email)
    security.enforce_rate_limit(f"login:{_client_ip(http_request)}",
                                settings.RATE_LIMIT_LOGIN, settings.RATE_LIMIT_LOGIN_WINDOW)
    user = db.query(User).filter(User.email == request.email).first()
    if user is None or not security.verify_password(request.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    if not user.email_verified:
        # Route into the OTP flow; send a fresh code if the cooldown allows
        # (don't fail login just because a recent code is still live).
        if security.otp_resend_wait_seconds(request.email) == 0:
            _send_otp_or_503(request.email)
        return _auth_state(user, db)

    token = security.create_session(user.id)
    _set_session_cookie(response, token)
    return _auth_state(user, db)


@router.post("/logout")
def logout(request: Request, response: Response):
    security.destroy_session(request.cookies.get(security.session_cookie_name()))
    _clear_session_cookie(response)
    return {"ok": True}


@router.get("/me", response_model=AuthUserResponse)
def me(request: Request, db: Session = Depends(get_db)):
    user = security.get_current_user(request, db)
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return _auth_state(user, db)


# ── OAuth (Google / GitHub) ──────────────────────────────────────────────────
@router.get("/providers")
def auth_providers():
    """Which login methods the frontend should render, and whether this instance
    is hosted at all.

    `require_auth` is the frontend's only reliable hosted/self-hosted signal:
    google/github being false is ambiguous, since a hosted instance with no
    OAuth app configured reports exactly the same thing. The frontend uses it to
    decide whether to guard routes and whether to offer the scan-mode toggle."""
    if not settings.REQUIRE_AUTH:
        return {"password": True, "google": False, "github": False, "require_auth": False}
    return {"password": True, **oauth.enabled_providers(), "require_auth": True}


def _callback_uri(provider: str) -> str:
    # Callback routes back through the frontend origin's same-origin /api proxy,
    # so the session cookie is set first-party. Register this exact URL with the
    # provider: {APP_URL}/api/auth/{provider}/callback.
    return f"{settings.APP_URL.rstrip('/')}/api/auth/{provider}/callback"


@router.get("/{provider}/login")
def oauth_login(provider: str):
    if not settings.REQUIRE_AUTH:
        raise HTTPException(status_code=404, detail="Not found")
    if provider not in oauth.SUPPORTED or not oauth.provider_enabled(provider):
        raise HTTPException(status_code=404, detail=f"{provider} sign-in is not configured.")
    url = oauth.build_authorize_url(provider, _callback_uri(provider))
    from urllib.parse import parse_qs, urlparse
    state = parse_qs(urlparse(url).query)["state"][0]
    redirect = RedirectResponse(url, status_code=307)
    redirect.set_cookie(security.browser_cookie_name(f"onus_oauth_{provider}"), state, httponly=True,
                        secure=settings.SESSION_COOKIE_SECURE, samesite="lax",
                        max_age=settings.OAUTH_STATE_TTL_SECONDS, path=_binding_cookie_path(f"/api/auth/{provider}"))
    return redirect


@router.get("/{provider}/callback")
def oauth_callback(provider: str, request: Request, db: Session = Depends(get_db),
                   code: str | None = None, state: str | None = None,
                   error: str | None = None):
    front = settings.APP_URL.rstrip("/")
    def failed():
        redirect = RedirectResponse(f"{front}/sign-in?error=oauth", status_code=303)
        if provider in oauth.SUPPORTED:
            _clear_binding_cookie(redirect, f"onus_oauth_{provider}", f"/api/auth/{provider}")
        return redirect
    if not settings.REQUIRE_AUTH:
        raise HTTPException(status_code=404, detail="Not found")
    if error or not code or not state or provider not in oauth.SUPPORTED:
        return failed()
    browser_state = request.cookies.get(security.browser_cookie_name(f"onus_oauth_{provider}"), "")
    if not browser_state or not hmac.compare_digest(browser_state.encode(), state.encode()):
        return failed()
    try:
        identity = oauth.exchange_and_fetch(provider, code, state)
        security.require_operator(identity["email"])
        user = oauth.upsert_oauth_user(db, identity)
        security.require_operator(user.email)
    except oauth.OAuthError as e:
        logger.warning("oauth %s callback failed: %s", provider, e)
        return failed()

    token = security.create_session(user.id)
    # '/' used to be the scan form; it is now the public marketing landing, so
    # sending OAuth users there dropped them on marketing instead of the app.
    # Matches the password path, which resolves to /scan/new via nextTarget().
    redirect = RedirectResponse(f"{front}/scan/new", status_code=303)
    _set_session_cookie(redirect, token)
    _clear_binding_cookie(redirect, f"onus_oauth_{provider}", f"/api/auth/{provider}")
    return redirect
