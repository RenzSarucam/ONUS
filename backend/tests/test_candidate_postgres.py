"""Integration test for a disposable, migrated review database only."""
import os
from uuid import uuid4
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy.engine import make_url

from config import settings
from database import SessionLocal
from models import Report, Scan, ScanStatus, User
from routers.scan import create_scan
from routers.scan import submit_scan_decision
from schemas import ScanDecisionRequest, ScanRequest
from tasks.base_task import build_module_result, update_module_status
from tasks.scan_orchestrator import _finalize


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
        req = ScanRequest(domain="example.com", authorized=True, mode="quick")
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
        update_module_status(str(scan.id), "headers", "running")
        db.refresh(scan)
        assert scan.module_statuses["headers"] == "running"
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
        update_module_status(str(queued.job_id), "headers", "running")
        db.expire_all()
        assert set(db.get(Scan, queued.job_id).module_statuses.values()) == {"cancelled"}
