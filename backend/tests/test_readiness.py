from fastapi.testclient import TestClient
from main import app


def test_liveness_does_not_require_services_or_session():
    with TestClient(app, base_url="http://localhost") as client:
        response = client.get("/api/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


def test_readiness_fails_closed_and_redacts_service_errors(monkeypatch):
    from routers import health
    def unavailable():
        raise RuntimeError("synthetic-private-connection-string")
    monkeypatch.setattr(health, "database_ready", unavailable)
    monkeypatch.setattr(health, "broker_ready", lambda: True)
    with TestClient(app, base_url="http://localhost") as client:
        response = client.get("/api/health/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable", "checks": {"database": False, "broker": True}}
    assert "synthetic-private" not in response.text


def test_readiness_requires_both_dependencies(monkeypatch):
    from routers import health
    monkeypatch.setattr(health, "database_ready", lambda: True)
    monkeypatch.setattr(health, "broker_ready", lambda: True)
    with TestClient(app, base_url="http://localhost") as client:
        assert client.get("/api/health/ready").json() == {
            "status": "ready", "checks": {"database": True, "broker": True}}
