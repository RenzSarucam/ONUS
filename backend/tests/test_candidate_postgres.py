"""Integration test for a disposable, migrated review database only."""
import os
from uuid import uuid4
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy.engine import make_url

from config import settings
from database import SessionLocal
from models import Application, AssessmentApproval, DomainVerification, Report, Scan, ScanStatus, User
from routers.scan import create_scan
from routers.scan import submit_scan_decision
from schemas import ScanDecisionRequest, ScanRequest
from tasks.base_task import build_module_result, update_module_status
from tasks.scan_orchestrator import _finalize


@pytest.mark.skipif(os.environ.get("ONUS_DISPOSABLE_DB_TEST") != "1", reason="requires disposable PostgreSQL")
@pytest.mark.parametrize("revocation", ["cancel", "origin", "signature", "modules", "operator"])
def test_operator_tool_lease_rechecks_signed_origin_and_cancellation(monkeypatch, revocation):
    from datetime import datetime, timezone
    import contained_leases
    from engagements import confirmation_digest
    from tasks.base_task import SCAN_MODULE_IDS
    assert (make_url(settings.DATABASE_URL).host, make_url(settings.DATABASE_URL).database) == ("127.0.0.1", "review")
    email = f"native-operator-{uuid4()}@fixture.invalid"
    monkeypatch.setattr(settings, "OPERATOR_EMAILS", email)
    monkeypatch.setenv("ONUS_CONTAINED_TOOLS", "nuclei,enumeration,webscan")
    with SessionLocal() as db:
        owner = User(email=email, email_verified=True)
        db.add(owner)
        db.flush()
        scan = Scan(user_id=owner.id, domain="192.168.1.20",
                    target_url="http://192.168.1.20:8080/App/",
                    authorization_policy="operator_confirmation",
                    authorization_confirmed_at=datetime.now(timezone.utc),
                    authorized_modules=list(SCAN_MODULE_IDS), authorized=True,
                    credentialed=False, scan_type="full", status=ScanStatus.running)
        db.add(scan)
        db.flush()
        scan.authorization_digest = confirmation_digest(scan)
        db.commit()
        request_id = contained_leases.enqueue(db, scan.id, scan.domain, "nuclei")
        claim = contained_leases.claim(db, scan.id, "nuclei", request_id, "a1" * 32)
        assert claim["target_url"] == scan.target_url
        assert contained_leases.permit(db, scan.id, "nuclei", request_id, "a1" * 32, True)["allowed"]
        with SessionLocal() as revoker:
            persisted = revoker.get(Scan, scan.id)
            if revocation == "cancel":
                persisted.status = ScanStatus.cancelled
            elif revocation == "origin":
                persisted.target_url = "http://192.168.1.20:9090/Other/"
            elif revocation == "signature":
                persisted.authorization_digest = "0" * 64
            elif revocation == "modules":
                persisted.authorized_modules = ["headers"]
            else:
                revoker.get(User, owner.id).email_verified = False
            revoker.commit()
        assert not contained_leases.permit(db, scan.id, "nuclei", request_id, "a1" * 32, False)["allowed"]
        assert not contained_leases.finish(db, scan.id, "nuclei", request_id, {
            "module": "nuclei", "status": "success", "findings": []})
        db.expire_all()
        assert db.get(Scan, scan.id).raw_findings["_tool_http_used"] == 1
        result = db.get(Scan, scan.id).raw_findings["_tool_leases"]["nuclei"]["result"]
        assert result["status"] == ("cancelled" if revocation == "cancel" else "failed")
        assert result["findings"] == []


def _approved_scope(db, owner, domain):
    """Persist attributable authorization rather than replacing scope checks."""
    from datetime import datetime, timedelta, timezone
    from tasks.base_task import SCAN_MODULE_IDS
    now = datetime.now(timezone.utc)
    application = Application(owner_id=owner.id, name="Native integration fixture", domain=domain,
                              developer_contact="developer@fixture.invalid")
    db.add(application)
    db.flush()
    approval = AssessmentApproval(application_id=application.id, owner_id=owner.id,
        approved_by="Fixture developer", evidence_reference="fixture://signed-approval",
        evidence_sha256="a" * 64, operator_attested=True, modules=list(SCAN_MODULE_IDS),
        starts_at=now - timedelta(minutes=1), expires_at=now + timedelta(hours=1))
    claim = DomainVerification(user_id=owner.id, domain=domain, method="http_file", token=uuid4().hex,
        status="verified", verified_at=now, expires_at=now + timedelta(hours=1))
    db.add_all([approval, claim])
    db.flush()
    return approval, claim


@pytest.mark.skipif(os.environ.get("ONUS_DISPOSABLE_DB_TEST") != "1", reason="requires disposable PostgreSQL")
def test_native_original_approval_and_claim_are_revalidated(approved_test_targets, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from tasks.dispatch import require_scan_scope
    assert (make_url(settings.DATABASE_URL).host, make_url(settings.DATABASE_URL).database) == ("127.0.0.1", "review")
    monkeypatch.setattr(settings, "REQUIRE_AUTH", True)
    with SessionLocal() as db:
        owner = User(email=f"{uuid4()}@fixture.invalid", email_verified=True)
        db.add(owner)
        db.flush()
        monkeypatch.setattr(settings, "OPERATOR_EMAILS", owner.email)
        approval, claim = _approved_scope(db, owner, "example.com")
        scan = Scan(user_id=owner.id, domain="example.com", scan_type="full", authorized=True,
                    credentialed=False, approval_id=approval.id, domain_verification_id=claim.id,
                    status=ScanStatus.running)
        db.add(scan)
        db.commit()
        require_scan_scope(db, scan, scan.domain, None)
        # A new verification must never replace the claim accepted with this scan.
        claim.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        _approved_scope(db, owner, scan.domain)
        db.commit()
        with pytest.raises(PermissionError, match="Original domain verification"):
            require_scan_scope(db, scan, scan.domain, None)
        claim.expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
        db.commit()
        require_scan_scope(db, scan, scan.domain, None)
        # A worker session must observe a revocation committed by another session.
        with SessionLocal() as revoker:
            revoker.get(AssessmentApproval, approval.id).revoked_at = datetime.now(timezone.utc)
            revoker.commit()
        with pytest.raises(PermissionError, match="Valid assessment approval"):
            require_scan_scope(db, scan, scan.domain, None)


@pytest.mark.skipif(os.environ.get("ONUS_DISPOSABLE_DB_TEST") != "1", reason="requires disposable PostgreSQL")
def test_owner_dedup_and_report_transaction(approved_test_targets, monkeypatch):
    url = make_url(settings.DATABASE_URL)
    assert (url.host, url.database) == ("127.0.0.1", "review")
    monkeypatch.setattr(settings, "REQUIRE_AUTH", True)
    monkeypatch.setattr(settings, "MAX_CONCURRENT_SCANS", 1000)
    with SessionLocal() as db:
        owners = [User(email=f"{uuid4()}@fixture.invalid", email_verified=True) for _ in range(2)]
        db.add_all(owners)
        db.commit()
        monkeypatch.setattr(settings, "OPERATOR_EMAILS", owners[0].email)
        approval, _ = _approved_scope(db, owners[0], "example.com")
        req = ScanRequest(domain="example.com", authorized=True, mode="quick", approval_id=approval.id)
        for owner, mode, credentialed in [(owners[1], "quick", False), (owners[0], "full", False),
                                         (owners[0], "quick", True), (owners[0], "quick", None)]:
            db.add(Scan(user_id=owner.id, domain=req.domain, scan_type=mode, authorized=True,
                        credentialed=credentialed, status=ScanStatus.running))
        db.commit()
        with patch("security.get_current_user", return_value=owners[0]), patch("security.enforce_rate_limit"), patch(
            "tasks.scan_orchestrator.scan_orchestrator.delay"
        ) as publish:
            first = create_scan(req, MagicMock(), db)
            assert publish.call_count == 1
            assert create_scan(req, MagicMock(), db).job_id == first.job_id
            assert publish.call_count == 1
        scan = db.get(Scan, first.job_id)
        scan.status = ScanStatus.running
        db.commit()
        update_module_status(str(scan.id), "headers", "failed", domain="wrong.invalid")
        db.refresh(scan)
        assert scan.module_statuses["headers"] == "queued"
        update_module_status(str(scan.id), "headers", "running", domain=scan.domain)
        db.refresh(scan)
        assert scan.module_statuses["headers"] == "running"
        update_module_status(str(scan.id), "headers", "complete", domain=scan.domain)
        update_module_status(str(scan.id), "headers", "failed", domain=scan.domain)
        db.refresh(scan)
        assert scan.module_statuses["headers"] == "complete"
        results = [build_module_result(m, [], status="success" if m == "headers" else "skipped")
                   for m in scan.module_statuses]
        with patch("analysis.ollama_client.analyse", return_value={"ai_unavailable": True}), patch(
            "tasks.auth_store.delete_scan_auth"
        ), patch("tasks.scan_orchestrator._prune_zap_session"):
            _finalize(results, str(scan.id), scan.domain)
            _finalize(results, str(scan.id), scan.domain)
        db.refresh(scan)
        assert scan.status == ScanStatus.complete
        assert scan.ai_analysis["ai_unavailable"] is True
        assert scan.module_statuses == {"headers": "complete", "ssl_tls": "skipped", "tech_fingerprint": "skipped"}
        report = db.query(Report).filter_by(scan_id=scan.id).one()
        assert report.pdf_data.startswith(b"%PDF")
        with patch("security.get_current_user", return_value=owners[0]), patch("security.enforce_rate_limit"), patch(
            "tasks.scan_orchestrator.scan_orchestrator.delay"
        ):
            queued = create_scan(req, MagicMock(), db)
            response = submit_scan_decision(queued.job_id, ScanDecisionRequest(action="cancel"), MagicMock(), db)
        assert response.status == "cancelled"
        update_module_status(str(queued.job_id), "headers", "running", domain=req.domain)
        db.expire_all()
        assert set(db.get(Scan, queued.job_id).module_statuses.values()) == {"cancelled"}


@pytest.mark.skipif(os.environ.get("ONUS_DISPOSABLE_DB_TEST") != "1", reason="requires disposable PostgreSQL")
def test_challenge_lifecycle_and_concurrent_completion(approved_test_targets, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timedelta
    from threading import Barrier
    from fastapi import HTTPException
    from models import DomainVerification
    from routers import verify
    from schemas import DomainVerifyRequest

    url = make_url(settings.DATABASE_URL)
    assert (url.host, url.database) == ("127.0.0.1", "review")
    monkeypatch.setattr(verify, "enforce_rate_limit", lambda *args: None)
    monkeypatch.setattr(verify, "verify_domain_control", lambda *args: pytest.fail("unexpected network check"))
    request = DomainVerifyRequest(domain="example.com")
    with SessionLocal() as db:
        owner = User(email=f"{uuid4()}@fixture.invalid", email_verified=True)
        db.add(owner)
        db.commit()
        owner_id = owner.id
        old = verify.issue_challenge(request, db, owner)
        row = db.get(DomainVerification, old.verification_id)
        row.created_at = datetime.utcnow() - timedelta(days=30)
        db.commit()
        assert not verify.check_challenge(row.id, db, owner).verified
        fresh = verify.issue_challenge(request, db, owner)
        assert fresh.token != old.token
        assert verify.issue_challenge(request, db, owner).verification_id == fresh.verification_id
        row.status = "verified"
        row.expires_at = datetime.utcnow() - timedelta(seconds=1)
        db.commit()
        assert not verify.check_challenge(row.id, db, owner).verified

    barrier = Barrier(2, timeout=10)
    def observe(*args):
        barrier.wait()
        return True, "fixture"
    monkeypatch.setattr(verify, "verify_domain_control", observe)

    def complete():
        with SessionLocal() as db:
            try:
                return verify.check_challenge(fresh.verification_id, db, db.get(User, owner_id)).claim_key
            except HTTPException as exc:
                assert exc.status_code == 409
                return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        calls = [pool.submit(complete) for _ in range(2)]
        keys = [key for call in calls if (key := call.result())]
    assert len(keys) == 1
    with SessionLocal() as db:
        assert verify.domain_has_valid_claim(db, request.domain, keys[0])
        repeat = verify.check_challenge(fresh.verification_id, db, db.get(User, owner_id))
        assert repeat.verified and repeat.claim_key is None


@pytest.mark.skipif(os.environ.get("ONUS_DISPOSABLE_DB_TEST") != "1", reason="requires disposable services")
def test_worker_registration_and_report_session_isolation(monkeypatch):
    import time
    from urllib.parse import urlsplit
    import redis
    from fastapi.testclient import TestClient
    from main import app as api
    from security import create_session, destroy_session
    from tasks.base_task import SCAN_MODULE_IDS
    from tasks.celery_app import app as celery

    assert (make_url(settings.DATABASE_URL).host, make_url(settings.DATABASE_URL).database) == ("127.0.0.1", "review")
    assert urlsplit(settings.REDIS_URL).hostname == "127.0.0.1"
    with pytest.raises(redis.exceptions.AuthenticationError):
        redis.Redis(host="127.0.0.1", socket_timeout=2).ping()
    for _ in range(10):
        replies = celery.control.inspect(timeout=1).registered()
        if replies:
            break
        time.sleep(0.5)
    assert replies and len(replies) == 1
    registered = next(iter(replies.values()))
    for module in SCAN_MODULE_IDS:
        assert any(name.endswith(f".run_{module}") for name in registered)

    with SessionLocal() as db:
        owners = [User(email=f"{uuid4()}@fixture.invalid", email_verified=True) for _ in range(2)]
        db.add_all(owners)
        db.flush()
        monkeypatch.setattr(settings, "OPERATOR_EMAILS", ",".join(user.email for user in owners))
        scan = Scan(user_id=owners[0].id, domain="example.com", authorized=True, credentialed=False,
                    scan_type="quick", status=ScanStatus.complete)
        db.add(scan)
        db.flush()
        data = b"%PDF-1.4 synthetic access-control fixture"
        db.add(Report(scan_id=scan.id, pdf_data=data))
        db.commit()
        tokens = [create_session(user.id) for user in owners]
        path = f"/api/scan/{scan.id}/report"
    with TestClient(api, base_url="http://localhost") as client:
        assert client.get(path).status_code == 401
        client.cookies.set(settings.SESSION_COOKIE_NAME, tokens[1])
        assert client.get(path).status_code == 404
        client.cookies.set(settings.SESSION_COOKIE_NAME, tokens[0])
        response = client.get(path)
        assert response.status_code == 200 and response.content == data
        assert response.headers["content-type"] == "application/pdf"
        destroy_session(tokens[0])
        assert client.get(path).status_code == 401


@pytest.mark.skipif(os.environ.get("ONUS_DISPOSABLE_DB_TEST") != "1", reason="requires disposable services")
def test_operator_login_otp_and_logout(monkeypatch):
    from fastapi.testclient import TestClient
    from main import app
    from routers import auth

    email = f"operator-{uuid4().hex}@example.com"
    credentials = {"email": email, "password": uuid4().hex + "9A"}
    delivered = {}
    monkeypatch.setattr(settings, "OPERATOR_EMAILS", email)
    monkeypatch.setattr(auth, "send_otp_email", lambda address, code: delivered.update({address: code}))
    with TestClient(app, base_url="https://localhost") as client:
        assert client.post("/api/auth/signup", json=credentials).status_code == 201
        proof = {"email": email, "code": delivered[email]}
        verified = client.post("/api/auth/verify-otp", json=proof)
        assert verified.status_code == 200 and verified.json()["email_verified"]
        assert "httponly" in verified.headers["set-cookie"].lower()
        assert client.post("/api/auth/verify-otp", json=proof).status_code == 400
        assert client.post("/api/auth/logout").status_code == 200
        assert client.get("/api/auth/me").status_code == 401
        assert client.post("/api/auth/login", json={**credentials, "password": "incorrect"}).status_code == 401
        assert client.post("/api/auth/login", json=credentials).status_code == 200
        assert client.get("/api/auth/me").json()["email"] == email


@pytest.mark.skipif(os.environ.get("ONUS_DISPOSABLE_DB_TEST") != "1", reason="requires disposable services")
def test_concurrent_otp_consumption_and_attempt_limit(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    import security

    email = f"{uuid4().hex}@fixture.invalid"
    def submit(code):
        barrier.wait(timeout=10)
        return security.verify_otp(email, code)

    with ThreadPoolExecutor(max_workers=6) as pool:
        code = security.issue_otp(email)
        barrier = Barrier(6)
        results = list(pool.map(submit, [code] * 6))
        assert results.count(security.OTP_OK) == 1
        assert results.count(security.OTP_EXPIRED) == 5
        monkeypatch.setattr(settings, "OTP_MAX_ATTEMPTS", 3)
        security.issue_otp(email)
        barrier = Barrier(6)
        results = list(pool.map(submit, ["invalid"] * 6))
        assert results.count(security.OTP_INCORRECT) == 2
        assert results.count(security.OTP_TOO_MANY) == 1
        assert results.count(security.OTP_EXPIRED) == 3

@pytest.mark.skipif(os.environ.get("ONUS_DISPOSABLE_DB_TEST") != "1", reason="requires disposable services")
def test_imported_supplement_api(approved_test_targets, monkeypatch):
    import json
    from fastapi.testclient import TestClient
    from main import app
    from models import EvidenceSupplement
    from security import create_session
    import target_policy

    url = make_url(settings.DATABASE_URL)
    assert (url.host, url.database) == ("127.0.0.1", "review")
    host = "fixture.example"
    target_policy.TARGET_FILE.write_text(json.dumps({"targets": [
        {"host": host, "modes": ["quick"], "allow_evidence_import": True}]}))
    with SessionLocal() as db:
        owners = [User(email=f"{uuid4()}@fixture.invalid", email_verified=True) for _ in range(2)]
        db.add_all(owners)
        db.flush()
        scan = Scan(domain=host, authorized=True, user_id=owners[0].id, status=ScanStatus.failed,
                    module_statuses={"ssl_tls": "skipped", "tech_fingerprint": "skipped"})
        db.add(scan)
        db.commit()
        identity = scan.id
        tokens = [create_session(user.id) for user in owners]
        monkeypatch.setattr(settings, "OPERATOR_EMAILS", ",".join(user.email for user in owners))
    path = f"/api/scan/{identity}/evidence"
    capture = {"host": host, "headers": {"Server": "Caddy"}, "observed_at": "2026-01-01T00:00:00Z"}
    with TestClient(app, base_url="https://localhost") as client:
        assert client.put(path, json=capture).status_code == 401
        client.cookies.set(settings.SESSION_COOKIE_NAME, tokens[1])
        assert client.put(path, json=capture).status_code == client.get(path).status_code == 404
        client.cookies.set(settings.SESSION_COOKIE_NAME, tokens[0])
        assert client.put(path, json={**capture, "tls": {}}).status_code == 422
        assert client.get(path).status_code == 404
        assert client.put(path, json={**capture, "host": "other.example"}).status_code == 403
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier = Barrier(2)
        def race_import():
            with TestClient(app, base_url="https://localhost") as peer:
                peer.cookies.set(settings.SESSION_COOKIE_NAME, tokens[0])
                barrier.wait(timeout=10)
                return peer.put(path, json=capture)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first, saved = list(pool.map(lambda _: race_import(), range(2)))
        assert first.status_code == saved.status_code == 200 and first.json() == saved.json()
        assert saved.status_code == 200 and saved.json()["status"] == "partial"
        assert saved.json() == client.put(path, json=capture).json() == client.get(path).json()
        assert client.put(path, json={**capture, "headers": {}}).status_code == 409
        assert client.get(path + "?pdf=true").content.startswith(b"%PDF")
    with SessionLocal() as db:
        assert db.query(EvidenceSupplement).filter_by(scan_id=identity).count() == 1
        scan = db.get(Scan, identity)
        assert scan.status == ScanStatus.failed and scan.module_statuses["ssl_tls"] == "skipped"
        assert scan.raw_findings is None and scan.risk_score is None


@pytest.mark.skipif(os.environ.get("ONUS_DISPOSABLE_DB_TEST") != "1", reason="requires disposable PostgreSQL")
def test_shared_technology_native_persistence(approved_test_targets, monkeypatch):
    import json
    import target_policy
    from datetime import datetime, timezone
    from tasks.shared_technology import derive
    from routers.scan import get_findings
    from routers.report import download_report

    url = make_url(settings.DATABASE_URL)
    assert (url.host, url.database) == ("127.0.0.1", "review")
    monkeypatch.setenv("ONUS_SHARED_TECH", "1")
    monkeypatch.setenv("ONUS_LOCAL_LAB_JUICESHOP", "1")
    monkeypatch.setattr(settings, "SCANNER_BACKEND", "local")
    monkeypatch.setattr(settings, "REQUIRE_AUTH", True)
    target_policy.TARGET_FILE.write_text(json.dumps({"targets":[{"host":"juiceshop.test","modes":["quick"]}]}))
    with SessionLocal() as db:
        user = User(email=f"{uuid4()}@fixture.invalid", email_verified=True)
        db.add(user)
        db.flush()
        monkeypatch.setattr(settings, "OPERATOR_EMAILS", user.email)
        approval, _ = _approved_scope(db, user, "juiceshop.test")
        scan = Scan(domain="juiceshop.test", scan_type="quick", user_id=user.id, authorized=True,
                    approval_id=approval.id, credentialed=False, status=ScanStatus.running,
                    module_statuses={"headers":"running","tech_fingerprint":"queued","ssl_tls":"skipped"})
        db.add(scan)
        db.commit()
        parent = build_module_result("headers", [], status="success")
        parent["http_observation"] = {"scan_id":str(scan.id),"domain":scan.domain,
             "observed_at":datetime.now(timezone.utc).isoformat(),"headers":{"Server":"Caddy"}}
        result = derive(parent,str(scan.id),scan.domain)
        assert result["status"] == "success" and len(result["findings"]) == 1
        with patch("analysis.ollama_client.analyse",return_value={"ai_unavailable":True}), patch(
            "tasks.auth_store.delete_scan_auth"), patch("tasks.scan_orchestrator._prune_zap_session"):
            _finalize([parent,result,build_module_result("ssl_tls",[],status="skipped")],str(scan.id),scan.domain)
        db.refresh(scan)
        assert scan.status == ScanStatus.complete
        assert scan.module_statuses["tech_fingerprint"] == "complete"
        assert scan.ai_analysis["findings"][0]["source"] == "live_http_response"
        assert scan.ai_analysis["findings"][0]["scan_id"] == str(scan.id)
        with patch("security.get_current_user",return_value=user):
            output = get_findings(scan.id,MagicMock(),db)
            assert len(output.findings) == 1 and output.risk_score == 0
            assert download_report(scan.id,MagicMock(),db).media_type == "application/pdf"
        report = db.query(Report).filter(Report.scan_id == scan.id).one()
        from pypdf import PdfReader
        from io import BytesIO
        text = "\n".join(p.extract_text() for p in PdfReader(BytesIO(report.pdf_data)).pages)
        assert "Caddy" in text and "tech_fingerprint" in text
