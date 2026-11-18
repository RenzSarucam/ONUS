from fastapi.testclient import TestClient

from main import app


def test_operator_membership_requires_exact_email(monkeypatch):
    from config import settings
    from security import operator_allowed
    monkeypatch.setattr(settings, "OPERATOR_EMAILS", "Example@fixture.invalid")
    assert operator_allowed("example@fixture.invalid")
    assert not operator_allowed("other@fixture.invalid")
    monkeypatch.setattr(settings, "OPERATOR_EMAILS", " ")
    assert not operator_allowed("example@fixture.invalid")


def test_api_refuses_unrecognized_host():
    with TestClient(app, base_url="http://outside.invalid") as client:
        assert client.get("/api/health").status_code == 400


def test_foreign_browser_origin_is_refused_before_scan_validation():
    with TestClient(app, base_url="http://localhost") as client:
        result = client.post("/api/scan", headers={"Origin": "https://outside.invalid"}, json={})
        assert result.status_code == 403
        assert result.json()["detail"] == "Browser origin refused"


def test_local_dashboard_can_reach_validation():
    with TestClient(app, base_url="http://localhost") as client:
        result = client.post("/api/scan", headers={"Origin": "http://localhost:3000"}, json={})
        assert result.status_code == 422


def test_domain_challenge_hides_resolver_details(monkeypatch):
    from routers import verify

    def refuse(*args):
        raise ValueError("disallowed internal address 192.0.2.19")

    monkeypatch.setattr(verify, "_safe_get", refuse)
    assert verify.verify_domain_control("example.invalid", "http_file", "test") == (
        False, "Ownership verification refused the destination"
    )


def test_startup_requires_operator_configuration(monkeypatch):
    import pytest
    from config import settings, validate_startup_security

    monkeypatch.setattr(settings, "OPERATOR_EMAILS", " ")
    with pytest.raises(RuntimeError, match="operator allowlist"):
        validate_startup_security()


def test_session_store_failure_is_redacted(monkeypatch):
    from types import SimpleNamespace
    import pytest
    from fastapi import HTTPException
    from redis.exceptions import ConnectionError
    import security

    def unavailable(token):
        raise ConnectionError("internal broker endpoint")

    monkeypatch.setattr(security, "resolve_session", unavailable)
    with pytest.raises(HTTPException) as raised:
        security.get_current_user(SimpleNamespace(cookies={}), None)
    assert raised.value.status_code == 503
    assert raised.value.detail == "Session service unavailable"


def test_catalog_reports_runtime_capability_without_granting_scope(monkeypatch):
    from config import settings
    from tasks.base_task import SCAN_MODULE_IDS
    with TestClient(app, base_url="http://localhost") as client:
        for backend, expected in [("local", ["headers"]), ("modal", [])]:
            monkeypatch.setattr(settings, "SCANNER_BACKEND", backend)
            response = client.get("/api/scan/modules")
            assert response.status_code == 200
            modules = response.json()["modules"]
            assert [m["id"] for m in modules] == SCAN_MODULE_IDS
            assert [m["id"] for m in modules if m["execution_available"]] == expected
