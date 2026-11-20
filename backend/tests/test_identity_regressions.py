"""Synthetic identity fixtures: no provider, mailbox or operational DB access."""
import ssl
from urllib.parse import parse_qs, urlparse

import fakeredis
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

import oauth
import security
from config import settings
from database import get_db
from models import AuthProvider, User
from routers import auth


@compiles(JSONB, "sqlite")
def _sqlite_jsonb(element, compiler, **kw):
    return "JSON"


@pytest.fixture
def identity_env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    User.__table__.create(engine)
    AuthProvider.__table__.create(engine)
    redis = fakeredis.FakeRedis(decode_responses=True)
    mailbox = {}
    monkeypatch.setattr(security, "get_redis", lambda: redis)
    monkeypatch.setattr(oauth, "get_redis", lambda: redis)
    monkeypatch.setattr(settings, "REQUIRE_AUTH", True)
    monkeypatch.setattr(settings, "OPERATOR_EMAILS", "operator@fixture.invalid")
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "fixture")
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", "fixture")
    monkeypatch.setattr(auth, "send_otp_email", lambda email, code: mailbox.update({email: code}))
    monkeypatch.setattr(auth, "_auth_state", lambda user, db: {
        "id": str(user.id), "email": user.email, "email_verified": user.email_verified,
        "has_verified_domain": False, "next_step": "ready", "scans_this_month": 0,
        "scan_limit": 3,
    })
    app = FastAPI()
    app.include_router(auth.router)
    with Session(engine, expire_on_commit=False) as db:
        app.dependency_overrides[get_db] = lambda: db
        with TestClient(app, base_url="https://localhost") as client:
            yield db, redis, mailbox, client
    engine.dispose()


def _identity(**changes):
    return {"provider": "google", "provider_user_id": "stable-subject",
            "email": "operator@fixture.invalid", "email_verified": True, **changes}


@pytest.mark.parametrize("verified", [False, True])
def test_oauth_promotes_only_unverified_account_without_retaining_planted_password(identity_env, verified):
    db, _, _, _ = identity_env
    password = security.hash_password("SyntheticPassword19")
    user = User(email="operator@fixture.invalid", password_hash=password, email_verified=verified)
    db.add(user)
    db.commit()
    result = oauth.upsert_oauth_user(db, _identity())
    assert result.id == user.id
    assert result.email_verified
    assert result.password_hash == (password if verified else None)


@pytest.mark.parametrize("claim", [None, False, "true", 1, True])
def test_google_requires_boolean_verified_claim(monkeypatch, claim):
    class Reply:
        def raise_for_status(self):
            pass
        def json(self):
            return {"sub": "fixture", "email": "operator@fixture.invalid", "email_verified": claim}
    monkeypatch.setattr(oauth.requests, "get", lambda *args, **kwargs: Reply())
    identity = oauth._fetch_identity("google", "synthetic-token")
    assert identity["email_verified"] is (claim is True)


def test_known_subject_does_not_link_a_changed_unverified_email(identity_env):
    db, _, _, _ = identity_env
    user = oauth.upsert_oauth_user(db, _identity())
    result = oauth.upsert_oauth_user(db, _identity(email="changed@fixture.invalid", email_verified=False))
    assert result.id == user.id
    assert result.email == "operator@fixture.invalid"
    assert db.query(User).count() == 1


def test_oauth_callback_from_wrong_browser_is_refused_before_exchange(identity_env, monkeypatch):
    _, _, _, client = identity_env
    location = client.get("/api/auth/google/login", follow_redirects=False).headers["location"]
    state = parse_qs(urlparse(location).query)["state"][0]
    calls = []
    monkeypatch.setattr(oauth, "exchange_and_fetch", lambda *args, **kw: calls.append(kw) or _identity())
    client.cookies.clear()
    result = client.get(f"/api/auth/google/callback?code=fixture&state={state}", follow_redirects=False)
    assert "error=oauth" in result.headers["location"]
    assert calls == []


def test_oauth_state_is_consumed_with_one_atomic_redis_operation(identity_env):
    _, redis, _, _ = identity_env
    url = oauth.build_authorize_url("google", "https://localhost/callback")
    state = parse_qs(urlparse(url).query)["state"][0]
    # A GET followed by DELETE allows two consumers to read the same state.
    original_get = redis.get
    redis.get = lambda *args: pytest.fail("state consumption must not use non-atomic GET/DELETE")
    try:
        assert oauth._pop_state(state, "google", redis)["provider"] == "google"
        with pytest.raises(oauth.OAuthError):
            oauth._pop_state(state, "google", redis)
    finally:
        redis.get = original_get


def test_signup_does_not_store_password_before_mailbox_and_browser_proof(identity_env):
    db, _, mailbox, client = identity_env
    password = "SyntheticPassword19"
    response = client.post("/api/auth/signup", json={"email": "operator@fixture.invalid", "password": password})
    assert response.status_code == 201
    user = db.query(User).one()
    assert user.password_hash is None
    assert "password" not in response.text
    assert client.post("/api/auth/verify-otp", json={"email": user.email, "code": mailbox[user.email]}).status_code == 200
    db.refresh(user)
    assert security.verify_password(password, user.password_hash)


def test_wrong_browser_otp_never_activates_someone_elses_password(identity_env):
    db, _, mailbox, client = identity_env
    email = "operator@fixture.invalid"
    client.post("/api/auth/signup", json={"email": email, "password": "AttackerPassword19"})
    client.cookies.clear()
    assert client.post("/api/auth/verify-otp", json={"email": email, "code": mailbox[email]}).status_code == 200
    user = db.query(User).one()
    assert user.email_verified
    assert user.password_hash is None


def test_signup_cannot_overwrite_password_after_oauth_promotion(identity_env):
    db, _, mailbox, client = identity_env
    email = "operator@fixture.invalid"
    client.post("/api/auth/signup", json={"email": email, "password": "AttackerPassword19"})
    oauth.upsert_oauth_user(db, _identity())
    assert client.post("/api/auth/verify-otp", json={"email": email, "code": mailbox[email]}).status_code == 200
    assert db.query(User).one().password_hash is None


@pytest.mark.parametrize("invalidate", ["expiry", "mismatch"])
def test_expired_or_mismatched_staged_credential_is_never_activated(identity_env, invalidate):
    db, redis, mailbox, client = identity_env
    email = "operator@fixture.invalid"
    client.post("/api/auth/signup", json={"email": email, "password": "SyntheticPassword19"})
    if invalidate == "expiry":
        redis.delete(*redis.keys("signup_pending:*"))
    else:
        client.cookies.set("onus_signup", "unrelated-browser-token", domain="localhost.local", path="/api/auth")
    result = client.post("/api/auth/verify-otp", json={"email": email, "code": mailbox[email]})
    assert result.status_code == 200
    assert db.query(User).one().password_hash is None


def test_old_browser_stage_cannot_activate_with_a_replacement_signup_code(identity_env):
    db, _, mailbox, client = identity_env
    email = "operator@fixture.invalid"
    client.post("/api/auth/signup", json={"email": email, "password": "OldPassword19"})
    old_token = client.cookies.get("onus_signup")
    client.post("/api/auth/signup", json={"email": email, "password": "NewPassword29"})
    client.cookies.clear()
    client.cookies.set("onus_signup", old_token, domain="localhost.local", path="/api/auth")
    assert client.post("/api/auth/verify-otp", json={"email": email, "code": mailbox[email]}).status_code == 200
    assert db.query(User).one().password_hash is None


def test_same_browser_resend_preserves_pending_password(identity_env):
    db, redis, mailbox, client = identity_env
    email, password = "operator@fixture.invalid", "SyntheticPassword19"
    client.post("/api/auth/signup", json={"email": email, "password": password})
    old_code = mailbox[email]
    redis.delete(f"otp_cooldown:{email}")
    assert client.post("/api/auth/resend-otp", json={"email": email}).status_code == 200
    if mailbox[email] != old_code:
        assert client.post("/api/auth/verify-otp", json={"email": email, "code": old_code}).status_code == 400
    assert client.post("/api/auth/verify-otp", json={"email": email, "code": mailbox[email]}).status_code == 200
    assert security.verify_password(password, db.query(User).one().password_hash)


@pytest.mark.parametrize("secure", [False, True])
def test_oauth_roundtrip_is_browser_bound_single_use_and_cookie_cleared(identity_env, monkeypatch, secure):
    _, redis, _, client = identity_env
    monkeypatch.setattr(settings, "SESSION_COOKIE_SECURE", secure)
    binding_name = "__Host-onus_oauth_google" if secure else "onus_oauth_google"
    binding_path = "/" if secure else "/api/auth/google"
    class TokenReply:
        def raise_for_status(self):
            pass
        def json(self):
            return {"access_token": "synthetic-token"}
    calls = []
    monkeypatch.setattr(oauth.requests, "post", lambda *args, **kw: calls.append(kw) or TokenReply())
    monkeypatch.setattr(oauth, "_fetch_identity", lambda *args: _identity())
    started = client.get("/api/auth/google/login", follow_redirects=False)
    assert "HttpOnly" in started.headers["set-cookie"]
    assert "SameSite=lax" in started.headers["set-cookie"]
    state = parse_qs(urlparse(started.headers["location"]).query)["state"][0]
    callback = f"/api/auth/google/callback?code=fixture&state={state}"
    result = client.get(callback, follow_redirects=False)
    assert result.headers["location"].endswith("/scan/new")
    assert len(calls) == 1
    assert not redis.exists(f"oauth_state:{state}")
    assert client.cookies.get(binding_name) is None
    assert client.get("/api/auth/me").status_code == 200
    client.cookies.set(binding_name, state, domain="localhost.local", path=binding_path)
    assert "error=oauth" in client.get(callback, follow_redirects=False).headers["location"]
    assert len(calls) == 1


def test_malformed_callback_state_is_generic_refusal(identity_env):
    _, _, _, client = identity_env
    client.get("/api/auth/google/login", follow_redirects=False)
    result = client.get("/api/auth/google/callback", params={"code": "fixture", "state": "\u2603"},
                        follow_redirects=False)
    assert result.status_code == 303
    assert "error=oauth" in result.headers["location"]


def test_failed_password_promotion_rolls_back_before_next_request(identity_env, monkeypatch):
    from sqlalchemy.exc import OperationalError
    db, _, mailbox, client = identity_env
    email = "operator@fixture.invalid"
    client.post("/api/auth/signup", json={"email": email, "password": "SyntheticPassword19"})
    original_commit = db.commit
    def unavailable():
        raise OperationalError("fixture commit", {}, RuntimeError("fixture"))
    monkeypatch.setattr(db, "commit", unavailable)
    with pytest.raises(OperationalError):
        client.post("/api/auth/verify-otp", json={"email": email, "code": mailbox[email]})
    assert client.cookies.get(settings.SESSION_COOKIE_NAME) is None
    monkeypatch.setattr(db, "commit", original_commit)
    # A dirty, unrolled-back promotion must not get flushed by this request.
    result = client.post("/api/auth/signup", json={"email": email, "password": "ReplacementPassword29"})
    assert result.status_code == 201


def test_secure_enrollment_cannot_use_parent_domain_injected_legacy_cookie(identity_env, monkeypatch):
    db, _, mailbox, client = identity_env
    monkeypatch.setattr(settings, "SESSION_COOKIE_SECURE", True)
    response = client.post("/api/auth/signup", json={"email": "operator@fixture.invalid",
                                                   "password": "SyntheticPassword19"})
    cookie = response.headers["set-cookie"]
    assert cookie.startswith("__Host-onus_signup=")
    assert "Secure" in cookie and "HttpOnly" in cookie and "Path=/;" in cookie
    assert "Domain=" not in cookie
    token = client.cookies.get("__Host-onus_signup")
    client.cookies.clear()
    client.cookies.set("onus_signup", token, domain="localhost.local", path="/api/auth")
    assert client.post("/api/auth/verify-otp", json={"email": "operator@fixture.invalid",
        "code": mailbox["operator@fixture.invalid"]}).status_code == 200
    assert db.query(User).one().password_hash is None


def test_secure_oauth_cookie_cannot_be_replaced_by_parent_domain_legacy_cookie(identity_env, monkeypatch):
    _, _, _, client = identity_env
    monkeypatch.setattr(settings, "SESSION_COOKIE_SECURE", True)
    started = client.get("/api/auth/google/login", follow_redirects=False)
    cookie = started.headers["set-cookie"]
    assert cookie.startswith("__Host-onus_oauth_google=")
    assert "Secure" in cookie and "HttpOnly" in cookie and "Path=/;" in cookie
    assert "Domain=" not in cookie
    state = parse_qs(urlparse(started.headers["location"]).query)["state"][0]
    client.cookies.clear()
    client.cookies.set("onus_oauth_google", state, domain="localhost.local", path="/api/auth/google")
    monkeypatch.setattr(oauth, "exchange_and_fetch", lambda *a, **kw: pytest.fail("legacy cookie bypassed binding"))
    result = client.get(f"/api/auth/google/callback?code=fixture&state={state}", follow_redirects=False)
    assert "error=oauth" in result.headers["location"]


def test_secure_session_uses_host_cookie_for_set_read_and_logout(identity_env, monkeypatch):
    _, redis, mailbox, client = identity_env
    monkeypatch.setattr(settings, "SESSION_COOKIE_SECURE", True)
    monkeypatch.setattr(settings, "SESSION_COOKIE_DOMAIN", ".localhost")
    client.post("/api/auth/signup", json={"email": "operator@fixture.invalid", "password": "SyntheticPassword19"})
    verified = client.post("/api/auth/verify-otp", json={"email": "operator@fixture.invalid", "code": mailbox["operator@fixture.invalid"]})
    cookies = verified.headers.get_list("set-cookie")
    session_cookie = next(cookie for cookie in cookies if "onus_session=" in cookie)
    assert session_cookie.startswith("__Host-onus_session=")
    assert "Secure" in session_cookie and "HttpOnly" in session_cookie and "Path=/;" in session_cookie
    assert "Domain=" not in session_cookie
    token = client.cookies.get("__Host-onus_session")
    assert client.get("/api/auth/me").status_code == 200
    logout = client.post("/api/auth/logout")
    assert logout.status_code == 200
    assert security.resolve_session(token, redis) is None
    assert client.cookies.get("__Host-onus_session") is None
    cleared = next(cookie for cookie in logout.headers.get_list("set-cookie") if "onus_session=" in cookie)
    assert cleared.startswith("__Host-onus_session=") and "Secure" in cleared and "Domain=" not in cleared
    client.cookies.set("onus_session", token, domain="localhost.local", path="/")
    assert client.get("/api/auth/me").status_code == 401


def test_secure_session_rejects_a_valid_legacy_domain_cookie(identity_env, monkeypatch):
    db, _, _, client = identity_env
    user = oauth.upsert_oauth_user(db, _identity())
    token = security.create_session(user.id)
    monkeypatch.setattr(settings, "SESSION_COOKIE_SECURE", True)
    client.cookies.set("onus_session", token, domain="localhost.local", path="/")
    assert client.get("/api/auth/me").status_code == 401


def test_smtp_starttls_checks_certificate_and_hostname(monkeypatch):
    import email_service
    monkeypatch.setattr(settings, "SMTP_HOST", "mail.fixture.invalid")
    monkeypatch.setattr(settings, "SMTP_STARTTLS", True)
    contexts = []
    class SMTP:
        def __init__(self, *args, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def starttls(self, *, context=None):
            contexts.append(context)
        def login(self, *args):
            pass
        def send_message(self, message):
            pass
    monkeypatch.setattr(email_service.smtplib, "SMTP", SMTP)
    email_service._send_smtp("operator@fixture.invalid", "123456")
    assert contexts and isinstance(contexts[0], ssl.SSLContext)
    assert contexts[0].check_hostname
    assert contexts[0].verify_mode == ssl.CERT_REQUIRED
