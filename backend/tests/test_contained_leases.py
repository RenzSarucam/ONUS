"""Offline lease checks with a shared, locked row and real scope policy."""
import copy
import hashlib
import io
import json
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

import contained_leases as leases
from config import settings


TOKEN = "a1" * 32


class Store:
    def __init__(self):
        self.lock = threading.RLock()
        self.scan = SimpleNamespace(
            id=uuid.uuid4(), user_id=uuid.uuid4(), domain="juiceshop.test",
            status="running", authorized=True, credentialed=False, scan_type="full",
            raw_findings={"headers": [{"keep": True}], "_tool_http_used": 0},
        )
        self.owner = SimpleNamespace(id=self.scan.user_id, email_verified=True,
                                     email="operator@fixture.invalid")
        now = datetime.now(timezone.utc)
        from tasks.base_task import SCAN_MODULE_IDS
        self.application = SimpleNamespace(id=uuid.uuid4(), owner_id=self.owner.id,
                                           domain=self.scan.domain)
        self.approval = SimpleNamespace(id=uuid.uuid4(), application_id=self.application.id,
            owner_id=self.owner.id, starts_at=now-timedelta(minutes=1),
            expires_at=now+timedelta(hours=1), revoked_at=None, modules=list(SCAN_MODULE_IDS),
            evidence_sha256="a"*64, operator_attested=True)
        self.claim = SimpleNamespace(id=uuid.uuid4(), user_id=self.owner.id,
            domain=self.scan.domain, status="verified", expires_at=now+timedelta(hours=1))
        self.scan.approval_id = self.approval.id
        self.scan.domain_verification_id = self.claim.id
        self.lock_count = 0
        self.scans = [self.scan]


class Query:
    def __init__(self, db):
        self.db = db
        self.clauses = []

    def filter(self, *clauses):
        self.clauses.extend(clauses)
        return self

    def with_for_update(self):
        self.db.store.lock.acquire()
        self.db.locked = True
        self.db.store.lock_count += 1
        return self

    def populate_existing(self):
        return self

    def first(self):
        return next(iter(self), None)

    def yield_per(self, _size):
        return self

    def __iter__(self):
        for row in self.db.store.scans:
            if all(getattr(row, clause.left.key) == clause.right.value for clause in self.clauses):
                yield row


class DB:
    def __init__(self, store):
        self.store = store
        self.locked = False
        self.commits = 0

    def query(self, _model):
        return Query(self)

    def get(self, model, record_id, **kwargs):
        from models import Application, AssessmentApproval, DomainVerification, User
        records = {User: self.store.owner, Application: self.store.application,
                   AssessmentApproval: self.store.approval, DomainVerification: self.store.claim}
        row = records.get(model)
        return row if row is not None and record_id == row.id else None

    def commit(self):
        self.commits += 1
        self.rollback()

    def rollback(self):
        if self.locked:
            self.store.lock.release()
            self.locked = False

    def close(self):
        self.rollback()


@pytest.fixture
def context(tmp_path, monkeypatch):
    import target_policy
    from routers import verify

    registry = tmp_path / "targets.json"
    registry.write_text(json.dumps({"targets": [{"host": "juiceshop.test", "modes": ["full"]}]}))
    monkeypatch.setattr(target_policy, "TARGET_FILE", registry)
    monkeypatch.setattr(settings, "REQUIRE_AUTH", True)
    monkeypatch.setattr(settings, "REQUIRE_DOMAIN_VERIFICATION", False)
    monkeypatch.setattr(settings, "SCANNER_BACKEND", "local")
    monkeypatch.setattr(settings, "OPERATOR_EMAILS", "operator@fixture.invalid")
    monkeypatch.setattr(verify, "user_owns_domain", lambda db, owner, domain: True)
    monkeypatch.setenv("ONUS_LOCAL_LAB_JUICESHOP", "1")
    monkeypatch.setenv("ONUS_LAB_FULL", "1")
    monkeypatch.setenv("ONUS_CONTAINED_TOOLS", "enumeration,nuclei,webscan")
    clock = [1000.0]
    monkeypatch.setattr(leases.time, "time", lambda: clock[0])
    store = Store()
    return SimpleNamespace(store=store, db=DB(store), scan=store.scan,
                           registry=registry, clock=clock)


def enqueue(context, module="nuclei"):
    return leases.enqueue(context.db, str(context.scan.id), context.scan.domain, module)


def start(context, module="nuclei"):
    request_id = enqueue(context, module)
    result = leases.claim(context.db, str(context.scan.id), module, request_id, TOKEN)
    return request_id, result


def permit(context, request_id, module="nuclei", token=TOKEN, consume=True):
    return leases.permit(context.db, str(context.scan.id), module, request_id, token, consume)


def result(module="nuclei", **changes):
    value = {"module": module, "status": "success", "findings": [
        {"module": module, "target": "juiceshop.test", "type": "missing_csp"}]}
    value.update(changes)
    return value


def test_enqueue_preserves_raw_state_and_pending_returns_minimal_identifiers(context):
    original = context.scan.raw_findings
    request_id = enqueue(context)
    assert str(uuid.UUID(request_id)) == request_id
    assert original == {"headers": [{"keep": True}], "_tool_http_used": 0}
    assert leases.pending(context.db) == [{"scan_id": str(context.scan.id),
                                          "domain": "juiceshop.test", "module": "nuclei",
                                          "request_id": request_id}]
    assert context.scan.raw_findings["headers"] == [{"keep": True}]
    assert context.store.lock_count >= 1


def test_claim_is_single_use_and_persists_only_hash(context):
    request_id, claimed = start(context)
    assert claimed == {"scan_id": str(context.scan.id), "domain": "juiceshop.test", "target_url": None,
                       "module": "nuclei", "request_id": request_id,
                       "deadline": 1060.0, "budget": 4}
    lease = context.scan.raw_findings["_tool_leases"]["nuclei"]
    assert lease["token_hash"] == hashlib.sha256(TOKEN.encode()).hexdigest()
    assert TOKEN not in json.dumps(context.scan.raw_findings)
    with pytest.raises(PermissionError):
        leases.claim(context.db, str(context.scan.id), "nuclei", request_id, TOKEN)
    assert leases.pending(context.db) == []


def test_permit_probe_does_not_consume_but_requests_do(context):
    request_id, _ = start(context)
    assert permit(context, request_id, consume=False) == {"allowed": True, "remaining": 4}
    assert context.scan.raw_findings["_tool_http_used"] == 0
    assert permit(context, request_id) == {"allowed": True, "remaining": 3}
    assert context.scan.raw_findings["_tool_http_used"] == 1


@pytest.mark.parametrize("changes", ["token", "id", "module", "expired", "cancelled", "registry", "owner"])
def test_permit_revalidates_capability_scan_and_current_scope(context, changes):
    request_id, _ = start(context)
    module, token = "nuclei", TOKEN
    if changes == "token":
        token = "b" * 64
    elif changes == "id":
        request_id = str(uuid.uuid4())
    elif changes == "module":
        module = "enumeration"
    elif changes == "expired":
        context.clock[0] = 1060.0
    elif changes == "cancelled":
        context.scan.status = "cancelled"
    elif changes == "registry":
        context.registry.write_text('{"targets":[]}')
    elif changes == "owner":
        context.store.owner.email_verified = False
    assert permit(context, request_id, module=module, token=token) == {"allowed": False, "remaining": 0}
    assert context.scan.raw_findings["_tool_http_used"] == 0


def test_owner_id_cannot_change_mid_lease(context):
    request_id, _ = start(context)
    context.scan.user_id = uuid.uuid4()
    context.store.owner.id = context.scan.user_id
    assert permit(context, request_id)["allowed"] is False


def test_atomic_module_budget_across_competing_sessions(context):
    request_id, _ = start(context)
    def consume(_index):
        return leases.permit(DB(context.store), str(context.scan.id), "nuclei", request_id, TOKEN, True)
    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(consume, range(20)))
    assert sum(item["allowed"] for item in decisions) == 4
    assert context.scan.raw_findings["_tool_http_used"] == 4
    assert context.scan.raw_findings["_tool_leases"]["nuclei"]["used"] == 4


def test_global_budget_survives_retries_and_caps_claim(context):
    context.scan.raw_findings["_tool_http_used"] = 49
    request_id, claimed = start(context)
    assert claimed["budget"] == 1
    assert permit(context, request_id) == {"allowed": True, "remaining": 0}
    assert permit(context, request_id)["allowed"] is False
    assert context.scan.raw_findings["_tool_http_used"] == 50
    assert leases.finish(context.db, str(context.scan.id), "nuclei", request_id, result()) is True
    with pytest.raises(PermissionError):
        enqueue(context)


def test_finish_persists_valid_result_and_retry_archives_metadata(context):
    request_id, _ = start(context)
    permit(context, request_id)
    envelope = result()
    original = copy.deepcopy(envelope)
    assert leases.finish(context.db, str(context.scan.id), "nuclei", request_id, envelope) is True
    assert envelope == original
    old_raw = context.scan.raw_findings
    request_id2 = enqueue(context)
    assert request_id2 != request_id
    assert old_raw["_tool_leases"]["nuclei"]["result"] == envelope
    lease = context.scan.raw_findings["_tool_leases"]["nuclei"]
    assert lease["history"][-1]["id"] == request_id
    assert lease["history"][-1]["used"] == 1
    assert "token_hash" not in lease["history"][-1]
    assert context.scan.raw_findings["_tool_http_used"] == 1


@pytest.mark.parametrize("condition", ["cancelled", "registry", "expired", "owner"])
def test_finish_after_cancel_expiry_or_revocation_discards_all_findings(context, condition):
    request_id, _ = start(context)
    if condition == "cancelled":
        context.scan.status = "cancelled"
    elif condition == "registry":
        context.registry.write_text('{"targets":[]}')
    elif condition == "expired":
        context.clock[0] = 1061
    else:
        context.store.owner.email_verified = False
    assert leases.finish(context.db, str(context.scan.id), "nuclei", request_id, result()) is False
    lease = context.scan.raw_findings["_tool_leases"]["nuclei"]
    assert lease["state"] == "done"
    assert lease["result"]["status"] in {"failed", "cancelled"}
    assert lease["result"]["findings"] == []


@pytest.mark.parametrize("envelope", [result(module="webscan"), result(findings=[{"target": "evil.test"}]),
                                       result(findings=[{"target": "juiceshop.test"}] * 101),
                                       result(extra="s" * (1024 * 1024)), result(findings={}),
                                       result(extra=float("nan")), result(status=[])])
def test_finish_rejects_malformed_results_without_storing_findings(context, envelope):
    request_id, _ = start(context)
    assert leases.finish(context.db, str(context.scan.id), "nuclei", request_id, envelope) is False
    assert context.scan.raw_findings["_tool_leases"]["nuclei"]["result"]["findings"] == []


@pytest.mark.parametrize("module,domain,mode", [("headers", "juiceshop.test", "full"),
                                                ("nuclei", "example.com", "full"),
                                                ("nuclei", "juiceshop.test", "quick")])
def test_enabled_is_exact_scope(context, module, domain, mode):
    assert leases.enabled(module, domain, mode) is False


def test_enabling_requires_hosted_local_full_and_explicit_module(context, monkeypatch):
    assert leases.enabled("nuclei", "juiceshop.test", "full")
    monkeypatch.setenv("ONUS_CONTAINED_TOOLS", "enumeration")
    assert not leases.enabled("nuclei", "juiceshop.test", "full")
    monkeypatch.setenv("ONUS_CONTAINED_TOOLS", "nuclei")
    monkeypatch.setattr(settings, "REQUIRE_AUTH", False)
    assert not leases.enabled("nuclei", "juiceshop.test", "full")


@pytest.mark.parametrize("token", ["", "bad", "a" * 63, "g" * 64, None])
def test_claim_refuses_invalid_token_format(context, token):
    request_id = enqueue(context)
    with pytest.raises(PermissionError):
        leases.claim(context.db, str(context.scan.id), "nuclei", request_id, token)


def test_permit_router_requires_only_capability_and_uses_fixed_denial(context):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from database import get_db
    from routers.contained import router

    request_id, _ = start(context)
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_db] = lambda: context.db
    url = f"/api/internal/scans/{context.scan.id}/tools/nuclei/{request_id}/permit"
    with TestClient(app) as client:
        accepted = client.post(url, headers={"X-ONUS-Lease": TOKEN}, json={})
        assert accepted.status_code == 200
        assert accepted.json() == {"allowed": True, "remaining": 4}
        denied = client.post(url, headers={"X-ONUS-Lease": "SECRET"}, json={"consume": True})
        assert denied.status_code == 403
        assert denied.json() == {"detail": "Contained tool permission refused"}
        assert client.post(url, json={}).status_code == 403
        assert client.post(url, headers={"X-ONUS-Lease": TOKEN}, json={"consume": "true"}).status_code == 422


def test_pending_caps_output_at_twenty_authorized_requests(context):
    enqueue(context)
    for _ in range(25):
        scan = copy.deepcopy(context.scan)
        scan.id = uuid.uuid4()
        context.store.scans.append(scan)
    requests = leases.pending(context.db)
    assert len(requests) == 20
    assert all(set(item) == {"scan_id", "domain", "module", "request_id"} for item in requests)


def test_revocation_hides_pending_and_blocks_claim(context):
    request_id = enqueue(context)
    context.registry.write_text('{"targets":[]}')
    assert leases.pending(context.db) == []
    with pytest.raises(PermissionError):
        leases.claim(context.db, str(context.scan.id), "nuclei", request_id, TOKEN)


def test_two_modules_compete_atomically_for_last_global_request(context):
    context.scan.raw_findings["_tool_http_used"] = 49
    nuclei_id, _ = start(context)
    webscan_id, _ = start(context, "webscan")
    def consume(index):
        module, request_id = ("nuclei", nuclei_id) if index % 2 else ("webscan", webscan_id)
        return leases.permit(DB(context.store), str(context.scan.id), module, request_id, TOKEN, True)
    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(consume, range(12)))
    assert sum(item["allowed"] for item in decisions) == 1
    assert context.scan.raw_findings["_tool_http_used"] == 50


def test_enqueue_does_not_replace_a_live_claim_and_is_idempotent_when_pending(context):
    request_id = enqueue(context)
    assert enqueue(context) == request_id
    leases.claim(context.db, str(context.scan.id), "nuclei", request_id, TOKEN)
    with pytest.raises(PermissionError):
        enqueue(context)
    assert context.scan.raw_findings["_tool_leases"]["nuclei"]["id"] == request_id


def test_cli_fixed_actions_return_minimal_json_without_token(context, monkeypatch):
    import database
    monkeypatch.setattr(database, "SessionLocal", lambda: context.db)
    request_id = enqueue(context)
    output = io.StringIO()
    assert leases.main(["pending"], io.BytesIO(b"{}"), output) == 0
    assert json.loads(output.getvalue())[0]["request_id"] == request_id
    output = io.StringIO()
    claim_body = {"scan_id": str(context.scan.id), "module": "nuclei",
                  "request_id": request_id, "token": TOKEN}
    assert leases.main(["claim"], io.BytesIO(json.dumps(claim_body).encode()), output) == 0
    assert TOKEN not in output.getvalue()
    assert "token_hash" not in output.getvalue()
    assert json.loads(output.getvalue())["budget"] == 4
    output = io.StringIO()
    finish_body = {key: value for key, value in claim_body.items() if key != "token"}
    finish_body["result"] = result()
    assert leases.main(["finish"], io.BytesIO(json.dumps(finish_body).encode()), output) == 0
    assert json.loads(output.getvalue()) == {"finished": True}


@pytest.mark.parametrize("raw", [b"[]", b"{", b'{"token":"SECRET"}', b"x" * (1024 * 1024 + 4097)])
def test_cli_rejects_unexpected_or_oversized_input_with_sanitized_error(context, monkeypatch, raw):
    import database
    monkeypatch.setattr(database, "SessionLocal", lambda: context.db)
    output = io.StringIO()
    assert leases.main(["pending"], io.BytesIO(raw), output) == 1
    assert json.loads(output.getvalue()) == {"ok": False, "error": "Contained tool operation refused"}


@pytest.mark.parametrize("arguments", [[], ["unknown"], ["claim", "--url", "http://SECRET"]])
def test_cli_invalid_actions_also_return_only_minimal_json(arguments):
    output = io.StringIO()
    assert leases.main(arguments, io.BytesIO(b"{}"), output) == 1
    assert json.loads(output.getvalue()) == {"ok": False, "error": "Contained tool operation refused"}
