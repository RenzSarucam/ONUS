from unittest.mock import MagicMock, patch
import requests
from tasks.tech_fingerprint import scan_tech_fingerprint
from net_guard import scan_transport_scope


def test_successful_scoped_fingerprint(approved_test_targets):
    response=MagicMock(status_code=200, headers={"Server":"Caddy","Set-Cookie":"private-marker"})
    with scan_transport_scope("fixture.example", "quick", lambda: True), patch(
        "tasks.tech_fingerprint.guarded_get", return_value=response) as get:
        result=scan_tech_fingerprint("fixture-job","fixture.example")
    assert result["status"] == "success"
    assert len(result["findings"]) == 1
    assert result["findings"][0]["tool"] == "guarded_http"
    assert result["findings"][0]["scan_id"] == "fixture-job"
    assert "private-marker" not in str(result)
    get.assert_called_once_with("https://fixture.example", follow=False, timeout=(3,5), stream=True)
    response.close.assert_called_once()


def test_no_scope_denies_before_http(approved_test_targets):
    with patch("tasks.tech_fingerprint.guarded_get") as get:
        assert scan_tech_fingerprint("fixture-job","fixture.example")["status"] == "failed"
        get.assert_not_called()


def test_timeout_is_not_success(approved_test_targets):
    with scan_transport_scope("fixture.example", "quick", lambda: True), patch(
        "tasks.tech_fingerprint.guarded_get", side_effect=requests.Timeout):
        assert scan_tech_fingerprint("fixture-job","fixture.example")["status"] == "timeout"

def test_redirect_and_revocation_discard_findings(approved_test_targets):
    for status in (301, 500):
        response=MagicMock(status_code=status)
        with scan_transport_scope("fixture.example", "quick", lambda: True), patch(
            "tasks.tech_fingerprint.guarded_get", return_value=response):
            assert scan_tech_fingerprint("fixture-job","fixture.example")["status"] == "failed"
        response.close.assert_called_once()
    response=MagicMock(status_code=200, headers={"Server":"Caddy"})
    check=MagicMock(side_effect=[True, False])
    with scan_transport_scope("fixture.example", "quick", check), patch(
        "tasks.tech_fingerprint.guarded_get", return_value=response):
        result=scan_tech_fingerprint("fixture-job","fixture.example")
    assert result["status"] == "failed" and result["findings"] == []
