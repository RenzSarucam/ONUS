from unittest.mock import MagicMock, patch
from uuid import uuid4
import pytest
from fastapi import HTTPException
from models import ScanStatus
from routers.scan import submit_scan_decision
from schemas import ScanDecisionRequest


def test_empty_retry_refused_before_dispatch():
    scan = MagicMock(status=ScanStatus.awaiting_user_decision, raw_findings={"module_results": []})
    with patch("routers.scan.get_owned_scan_or_404", return_value=scan), patch(
        "tasks.scan_orchestrator.retry_failed_modules.delay"
    ) as retry, pytest.raises(HTTPException) as exc:
        submit_scan_decision(uuid4(), ScanDecisionRequest(action="retry"), MagicMock(), MagicMock())
    assert exc.value.status_code == 409
    retry.assert_not_called()


@pytest.mark.parametrize("action", ["retry", "continue", "cancel"])
def test_terminal_decision_refused(action):
    scan = MagicMock(status=ScanStatus.cancelled)
    with patch("routers.scan.get_owned_scan_or_404", return_value=scan), pytest.raises(HTTPException) as exc:
        submit_scan_decision(uuid4(), ScanDecisionRequest(action=action), MagicMock(), MagicMock())
    assert exc.value.status_code == 409
