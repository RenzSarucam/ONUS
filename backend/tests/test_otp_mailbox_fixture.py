from unittest.mock import MagicMock
from uuid import uuid4
import fakeredis
from fastapi.testclient import TestClient
from config import settings
from database import get_db
from main import app
from models import User


def test_session_from_in_memory_mailbox_and_revocation(monkeypatch):
    email = "operator@fixture.invalid"
    monkeypatch.setattr(settings, "OPERATOR_EMAILS", email)
    redis = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr("security.get_redis", lambda: redis)
    mailbox = {}
    monkeypatch.setattr("routers.auth.send_otp_email", lambda to, code: mailbox.update({to: code}))
    db = MagicMock()
    user_query = MagicMock()
    user_query.filter.return_value.populate_existing.return_value.with_for_update.return_value = user_query.filter.return_value
    user_query.filter.return_value.first.return_value = None
    empty = MagicMock()
    empty.filter.return_value.first.return_value = None
    empty.filter.return_value.count.return_value = 0
    db.query.side_effect = lambda table: user_query if table is User else empty
    def add(user):
        user.id, user.email_verified = uuid4(), False
        user_query.filter.return_value.first.return_value = user
    db.add.side_effect = add
    monkeypatch.setitem(app.dependency_overrides, get_db, lambda: db)
    with TestClient(app, base_url="https://localhost") as client:
        credentials = {"email": email, "password": uuid4().hex + "A9!"}
        assert client.post("/api/auth/signup", json=credentials).status_code == 201
        code = mailbox[email]
        wrong = str((int(code) + 1) % 1000000).zfill(6)
        assert client.post("/api/auth/verify-otp", json={"email":email, "code":wrong}).status_code == 400
        proof = {"email":email, "code":code}
        assert client.post("/api/auth/verify-otp", json=proof).status_code == 200
        assert client.post("/api/auth/verify-otp", json=proof).status_code == 400
        token = client.cookies[settings.SESSION_COOKIE_NAME]
        assert client.get("/api/auth/me").json()["email"] == email
        assert client.post("/api/auth/logout").status_code == 200
        client.cookies.set(settings.SESSION_COOKIE_NAME, token)
        assert client.get("/api/auth/me").status_code == 401
