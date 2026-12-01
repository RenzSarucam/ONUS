"""Tool request accounting survives operator decisions and report finalisation."""
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from models import ScanStatus
from tasks.scan_orchestrator import _finalize, _pause_for_decision


@pytest.mark.parametrize("transition", ["pause", "finalize"])
def test_pipeline_preserves_tool_budget_and_lease_audit(transition):
    control = {"_tool_http_used": 49, "_tool_leases": {
        "nuclei": {"state": "done", "used": 4, "history": [{"used": 4}]}}}
    scan = SimpleNamespace(id="fixture-id", domain="fixture.example",
                           status=ScanStatus.running, module_statuses={},
                           execution_profile=None,
                           raw_findings={**control, "old_payload": "obsolete"})
    db = MagicMock()
    db.query.return_value.filter.return_value.with_for_update.return_value.first.return_value = scan
    db.query.return_value.filter.return_value.populate_existing.return_value.with_for_update.return_value.first.return_value = scan
    with patch("database.SessionLocal", return_value=db), patch(
        "tasks.scan_orchestrator._score_and_describe", return_value={"risk_score": 0}
    ), patch("analysis.aggregator.aggregate", return_value={"findings": []}), patch(
        "reports.generator.generate_pdf", return_value=b"%PDF-fixture"
    ), patch("tasks.scan_orchestrator._prune_zap_session"), patch(
        "tasks.auth_store.delete_scan_auth"
    ), patch("tasks.queue_scheduler.promote_queued_scans"), patch("tasks.dispatch.require_scan_scope") as require_scope:
        if transition == "pause":
            _pause_for_decision([], scan.id, {"nuclei": 1})
        else:
            _finalize([], scan.id, scan.domain)
    assert scan.raw_findings["_tool_http_used"] == 49
    assert scan.raw_findings["_tool_leases"] == control["_tool_leases"]
    assert "old_payload" not in scan.raw_findings
    assert scan.status == (ScanStatus.awaiting_user_decision if transition == "pause"
                           else ScanStatus.complete)
    assert require_scope.call_count == (2 if transition == 'finalize' else 0)
