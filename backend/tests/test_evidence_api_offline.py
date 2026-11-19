from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from database import get_db
from main import app
from config import settings


@pytest.fixture
def evidence_api(monkeypatch, tmp_path):
    import target_policy
    operator = SimpleNamespace(id=uuid4(), email_verified=True)
    job = SimpleNamespace(id=uuid4(), domain="fixture.example", user_id=operator.id, authorized=True)
    db = MagicMock()
    db.query.return_value.filter.return_value.with_for_update.return_value.first.return_value = job
    db.query.return_value.filter.return_value.first.return_value = job
    stored = {}
    db.get.side_effect = lambda model, key: stored.get(key)
    db.add.side_effect = lambda row: stored.update({row.scan_id: row})
    registry = tmp_path / "registry.json"
    registry.write_text('{"targets":[{"host":"fixture.example","modes":["quick"],"allow_evidence_import":true}]}')
    monkeypatch.setattr(target_policy, "TARGET_FILE", registry)
    monkeypatch.setattr(settings, "REQUIRE_AUTH", True)
    monkeypatch.setattr("security.get_current_user", lambda request, session: operator)
    monkeypatch.setitem(app.dependency_overrides, get_db, lambda: db)
    with TestClient(app, base_url="http://localhost") as client:
        yield client, f"/api/scan/{job.id}/evidence", job, operator, db


def test_immutable_import_and_foreign_owner_denial(evidence_api):
    client, path, job, operator, db = evidence_api
    capture = {"host": job.domain, "headers": {"Server": "Caddy"}, "observed_at": "2026-01-01T00:00:00Z"}
    result = client.put(path, json=capture)
    assert result.status_code == 200
    assert result.json() == client.put(path, json=capture).json() == client.get(path).json()
    assert client.put(path, json={**capture, "headers": {}}).status_code == 409
    assert client.get(path + "?pdf=true").content.startswith(b"%PDF")
    db.commit.assert_called_once()
    operator.id = uuid4()
    for response in [client.get(path), client.get(path + "?pdf=true"), client.put(path, json=capture)]:
        assert response.status_code == 404
    db.commit.assert_called_once()


def test_denied_and_oversize_import_never_writes(evidence_api):
    client, path, job, _, db = evidence_api
    job.authorized = False
    assert client.put(path, json={}).status_code == 403
    assert client.put(path, content=b"x"*16385, headers={"Content-Type": "application/json"}).status_code == 413
    db.add.assert_not_called()
    db.commit.assert_not_called()
