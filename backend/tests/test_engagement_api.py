"""Approval API and worker contracts against a disposable SQLite database.

SQLite does not prove PostgreSQL row contention. Only the PostgreSQL advisory
queue lock and Celery publication are replaced; scope checks use real records.
"""
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import UUID, uuid4
from unittest.mock import Mock

import fakeredis
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

import engagements
import security
from config import settings
from database import Base, get_db
from models import Application, AssessmentApproval, DomainVerification, Scan, User
from routers import engagements as engagement_routes
from routers import scan as scan_routes
from tasks.base_task import SCAN_MODULE_IDS


@compiles(JSONB, "sqlite")
def _sqlite_json(element, compiler, **kw):
    return "JSON"


@pytest.fixture
def scope_env(tmp_path, monkeypatch):
    import target_policy
    from tasks import queue_scheduler, scan_orchestrator
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    registry = tmp_path / "targets.json"
    registry.write_text(json.dumps({"targets": [{"host": "fixture.example", "modes": ["quick", "full"]}]}))
    monkeypatch.setattr(target_policy, "TARGET_FILE", registry)
    monkeypatch.setattr(settings, "REQUIRE_AUTH", True)
    monkeypatch.setattr(settings, "REQUIRE_DOMAIN_VERIFICATION", False)
    monkeypatch.setattr(settings, "HOSTED_QUEUE_ENABLED", False)
    monkeypatch.setattr(settings, "MAX_CONCURRENT_SCANS", 100)
    monkeypatch.setattr(settings, "OPERATOR_EMAILS", "owner@fixture.invalid,other@fixture.invalid")
    redis = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(security, "get_redis", lambda: redis)
    monkeypatch.setattr(queue_scheduler, "lock_queue", lambda db: None)
    publish = Mock()
    monkeypatch.setattr(scan_orchestrator.scan_orchestrator, "delay", publish)
    app = FastAPI()
    app.include_router(engagement_routes.router)
    app.include_router(scan_routes.router)
    with Session(engine, expire_on_commit=False, autoflush=False) as db:
        owners = [User(email=email, email_verified=True) for email in ("owner@fixture.invalid", "other@fixture.invalid")]
        db.add_all(owners)
        db.commit()
        app.dependency_overrides[get_db] = lambda: db
        with TestClient(app, base_url="https://localhost") as client:
            def login(owner):
                client.cookies.set(settings.SESSION_COOKIE_NAME, security.create_session(owner.id))
            login(owners[0])
            yield SimpleNamespace(db=db, client=client, owners=owners, login=login, publish=publish)
    engine.dispose()


def _approval_body(**changes):
    now = datetime.now(timezone.utc)
    return {"approved_by": "Fixture developer", "evidence_reference": "fixture://signed-approval",
            "evidence_sha256": "A"*64, "operator_attested": True, "modules": list(SCAN_MODULE_IDS),
            "starts_at": (now-timedelta(minutes=1)).isoformat(),
            "expires_at": (now+timedelta(hours=1)).isoformat(), **changes}


def _record(scope_env):
    client = scope_env.client
    response = client.post("/api/applications", json={"name": "Fixture application",
        "domain": "https://fixture.example/", "developer_contact": "developer@fixture.invalid"})
    assert response.status_code == 201, response.text
    app_id = response.json()["id"]
    approval = client.post(f"/api/applications/{app_id}/approvals", json=_approval_body())
    assert approval.status_code == 201, approval.text
    return app_id, approval.json()["id"]


def _claim(env, **changes):
    row = DomainVerification(user_id=env.owners[0].id, domain="fixture.example", method="http_file",
        token=uuid4().hex, status="verified", expires_at=datetime.now(timezone.utc)+timedelta(hours=1), **changes)
    env.db.add(row)
    env.db.commit()
    return row


def test_application_and_approval_are_owner_scoped(scope_env):
    app_id, approval_id = _record(scope_env)
    listing = scope_env.client.get("/api/applications").json()["applications"]
    assert len(listing) == 1 and listing[0]["domain"] == "fixture.example"
    assert listing[0]["approvals"][0]["evidence_sha256"] == "a"*64
    scope_env.login(scope_env.owners[1])
    assert scope_env.client.get("/api/applications").json() == {"applications": []}
    assert scope_env.client.post(f"/api/applications/{app_id}/approvals", json=_approval_body()).status_code == 404
    assert scope_env.client.post(f"/api/approvals/{approval_id}/revoke").status_code == 404


@pytest.mark.parametrize("attestation", ["true", 1, "yes"])
def test_attestation_requires_explicit_json_boolean(scope_env, attestation):
    app_id, _ = _record(scope_env)
    result = scope_env.client.post(f"/api/applications/{app_id}/approvals",
                                  json=_approval_body(operator_attested=attestation))
    assert result.status_code == 422


def test_application_outside_registry_cannot_be_registered(scope_env):
    result = scope_env.client.post("/api/applications", json={"name": "Unapproved",
        "domain": "outside.example", "developer_contact": "fixture developer"})
    assert result.status_code == 403
    assert scope_env.db.query(Application).count() == 0


@pytest.mark.parametrize("change", [{"modules": ["unknown"]}, {"modules": ["headers", "headers"]},
                                  {"evidence_sha256": "z"*64}, {"operator_attested": False},
                                  {"starts_at": "2026-01-01T00:00:00"}])
def test_invalid_approval_records_are_refused(scope_env, change):
    app_id, _ = _record(scope_env)
    assert scope_env.client.post(f"/api/applications/{app_id}/approvals", json=_approval_body(**change)).status_code == 422
    assert scope_env.db.query(AssessmentApproval).count() == 1


def test_admission_persists_original_approval_and_revocation_refuses_worker(scope_env):
    _, approval_id = _record(scope_env)
    request = {"domain": "fixture.example", "authorized": True, "mode": "quick", "approval_id": approval_id}
    result = scope_env.client.post("/api/scan", json=request)
    assert result.status_code == 202, result.text
    scan = scope_env.db.get(Scan, UUID(result.json()["job_id"]))
    assert scan.approval_id == UUID(approval_id)
    assert scope_env.publish.call_count == 1
    from tasks.dispatch import require_scan_scope
    require_scan_scope(scope_env.db, scan, scan.domain, None)
    assert scope_env.client.post(f"/api/approvals/{approval_id}/revoke").status_code == 200
    assert scope_env.client.post(f"/api/approvals/{approval_id}/revoke").status_code == 200
    with pytest.raises(PermissionError):
        require_scan_scope(scope_env.db, scan, scan.domain, None)
    assert scope_env.client.post("/api/scan", json=request).status_code == 403
    assert scope_env.publish.call_count == 1


def test_missing_or_other_owner_approval_cannot_enqueue(scope_env):
    _, approval_id = _record(scope_env)
    request = {"domain": "fixture.example", "authorized": True, "mode": "quick"}
    assert scope_env.client.post("/api/scan", json=request).status_code == 403
    scope_env.login(scope_env.owners[1])
    assert scope_env.client.post("/api/scan", json={**request, "approval_id": approval_id}).status_code == 403
    assert not scope_env.publish.called


def test_full_scan_remains_bound_to_original_claim_after_reverification(scope_env):
    _, approval_id = _record(scope_env)
    original = _claim(scope_env)
    result = scope_env.client.post("/api/scan", json={"domain": "fixture.example", "authorized": True,
        "mode": "full", "approval_id": approval_id})
    assert result.status_code == 202, result.text
    scan = scope_env.db.get(Scan, UUID(result.json()["job_id"]))
    assert scan.domain_verification_id == original.id
    original.expires_at = datetime.now(timezone.utc)-timedelta(seconds=1)
    scope_env.db.commit()
    _claim(scope_env)
    from tasks.dispatch import require_scan_scope
    with pytest.raises(PermissionError, match="Original domain verification"):
        require_scan_scope(scope_env.db, scan, scan.domain, None)


def test_worker_refreshes_revoked_approval_in_an_existing_session(scope_env):
    _, approval_id = _record(scope_env)
    approval = scope_env.db.get(AssessmentApproval, UUID(approval_id))
    with Session(scope_env.db.bind) as separate:
        separate.query(AssessmentApproval).filter_by(id=approval.id).update({"revoked_at": datetime.now(timezone.utc)})
        separate.commit()
    scope = SimpleNamespace(user_id=scope_env.owners[0].id, domain="fixture.example", scan_type="quick", approval_id=approval.id)
    with pytest.raises(PermissionError):
        engagements.require_scan_approval(scope_env.db, scope)


def test_worker_rejects_nonhex_evidence_digest_even_for_existing_records(scope_env):
    app_id, approval_id = _record(scope_env)
    application = scope_env.db.get(Application, UUID(app_id))
    approval = scope_env.db.get(AssessmentApproval, UUID(approval_id))
    approval.evidence_sha256 = "z"*64
    scope = SimpleNamespace(user_id=scope_env.owners[0].id, domain="fixture.example", scan_type="quick", approval_id=approval.id)
    with pytest.raises(PermissionError):
        engagements.validate_approval(application, approval, scope)


def test_revocation_between_initial_validation_and_queue_lock_prevents_insert(scope_env, monkeypatch):
    from tasks import queue_scheduler
    _, approval_id = _record(scope_env)
    def revoke_before_admission_lock(db):
        with Session(db.bind) as other:
            other.query(AssessmentApproval).filter_by(id=UUID(approval_id)).update({
                "revoked_at": datetime.now(timezone.utc)})
            other.commit()
    monkeypatch.setattr(queue_scheduler, "lock_queue", revoke_before_admission_lock)
    result = scope_env.client.post("/api/scan", json={"domain": "fixture.example", "authorized": True,
        "mode": "quick", "approval_id": approval_id})
    assert result.status_code == 403
    assert scope_env.db.query(Scan).count() == 0
    assert not scope_env.publish.called


def test_worker_refreshes_owner_verification_in_existing_session(scope_env):
    _, approval_id = _record(scope_env)
    result = scope_env.client.post("/api/scan", json={"domain": "fixture.example", "authorized": True,
        "mode": "quick", "approval_id": approval_id})
    scan = scope_env.db.get(Scan, UUID(result.json()["job_id"]))
    owner = scope_env.db.get(User, scan.user_id)
    assert owner.email_verified
    with Session(scope_env.db.bind) as other:
        other.query(User).filter_by(id=owner.id).update({"email_verified": False})
        other.commit()
    from tasks.dispatch import require_scan_scope
    with pytest.raises(PermissionError, match="Verified owner required"):
        require_scan_scope(scope_env.db, scan, scan.domain, None)


def test_worker_refreshes_application_ownership_in_existing_session(scope_env):
    app_id, approval_id = _record(scope_env)
    application = scope_env.db.get(Application, UUID(app_id))
    assert application.owner_id == scope_env.owners[0].id
    with Session(scope_env.db.bind) as other:
        other.query(Application).filter_by(id=application.id).update({"owner_id": scope_env.owners[1].id})
        other.commit()
    scope = SimpleNamespace(user_id=scope_env.owners[0].id, domain="fixture.example", scan_type="quick", approval_id=UUID(approval_id))
    with pytest.raises(PermissionError):
        engagements.require_scan_approval(scope_env.db, scope)


def test_worker_refreshes_original_domain_claim_in_existing_session(scope_env):
    claim = _claim(scope_env)
    scope = SimpleNamespace(user_id=scope_env.owners[0].id, domain="fixture.example", domain_verification_id=claim.id)
    engagements.require_original_claim(scope_env.db, scope)
    with Session(scope_env.db.bind) as other:
        other.query(DomainVerification).filter_by(id=claim.id).update({"status": "pending"})
        other.commit()
    _claim(scope_env)
    with pytest.raises(PermissionError, match="Original domain verification"):
        engagements.require_original_claim(scope_env.db, scope)


def test_authenticated_owner_admission_uses_durable_claim_without_bearer_key(scope_env, monkeypatch):
    monkeypatch.setattr(settings, "REQUIRE_DOMAIN_VERIFICATION", True)
    _, approval_id = _record(scope_env)
    claim = _claim(scope_env)
    result = scope_env.client.post("/api/scan", json={"domain": "fixture.example", "authorized": True,
        "mode": "full", "approval_id": approval_id})
    assert result.status_code == 202, result.text
    scan = scope_env.db.get(Scan, UUID(result.json()["job_id"]))
    assert scan.domain_verification_id == claim.id
    assert scope_env.publish.call_count == 1


@pytest.mark.parametrize("required", [False, True])
def test_authenticated_owner_provided_claim_key_must_match_original_proof(scope_env, monkeypatch, required):
    monkeypatch.setattr(settings, "REQUIRE_DOMAIN_VERIFICATION", required)
    _, approval_id = _record(scope_env)
    _claim(scope_env, key_hash="0"*64)
    result = scope_env.client.post("/api/scan", json={"domain": "fixture.example", "authorized": True,
        "mode": "full", "approval_id": approval_id, "claim_key": "wrong-key"})
    assert result.status_code == 403
    assert scope_env.db.query(Scan).count() == 0
    assert not scope_env.publish.called


@pytest.mark.parametrize("invalid", ["wrong_owner", "expired", "pending"])
def test_authenticated_admission_without_key_cannot_use_invalid_proof(scope_env, monkeypatch, invalid):
    monkeypatch.setattr(settings, "REQUIRE_DOMAIN_VERIFICATION", True)
    _, approval_id = _record(scope_env)
    claim = _claim(scope_env)
    if invalid == "wrong_owner":
        claim.user_id = scope_env.owners[1].id
    elif invalid == "expired":
        claim.expires_at = datetime.now(timezone.utc)-timedelta(seconds=1)
    else:
        claim.status = "pending"
    scope_env.db.commit()
    result = scope_env.client.post("/api/scan", json={"domain": "fixture.example", "authorized": True,
        "mode": "full", "approval_id": approval_id})
    assert result.status_code == 403
    assert not scope_env.publish.called


@pytest.mark.parametrize("authenticated,key", [(True, "fixture-proof"), (False, None),
                                               (False, "wrong-key"), (False, "fixture-proof")])
def test_optional_owner_key_and_required_accountless_key(scope_env, monkeypatch, authenticated, key):
    from routers.verify import _hash_key
    monkeypatch.setattr(settings, "REQUIRE_DOMAIN_VERIFICATION", True)
    _, approval_id = _record(scope_env)
    claim = _claim(scope_env, key_hash=_hash_key("fixture-proof"))
    monkeypatch.setattr(settings, "REQUIRE_AUTH", authenticated)
    result = scope_env.client.post("/api/scan", json={"domain": "fixture.example", "authorized": True,
        "mode": "full", "approval_id": approval_id, "claim_key": key})
    allowed = key == "fixture-proof"
    assert result.status_code == (202 if allowed else 403), result.text
    assert scope_env.publish.call_count == int(allowed)
    if allowed and authenticated:
        scan = scope_env.db.get(Scan, UUID(result.json()["job_id"]))
        assert scan.domain_verification_id == claim.id
