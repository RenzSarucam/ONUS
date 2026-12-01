from unittest.mock import patch
import pytest
from tasks.shared_technology import derive, expand


def test_successful_reuse_and_job_binding(approved_test_targets,monkeypatch):
    import target_policy
    target_policy.TARGET_FILE.write_text('{"targets":[{"host":"juiceshop.test","modes":["quick"]}]}')
    monkeypatch.setenv("ONUS_SHARED_TECH","1")
    parent={"module":"headers","status":"success","http_observation":{"scan_id":"job",
            "domain":"juiceshop.test","observed_at":"2026-11-19T00:00:00Z","headers":{"X-Powered-By":"Express"}}}
    with patch("tasks.dispatch._authorized_mode",return_value="quick"), patch("socket.socket",side_effect=AssertionError("Unexpected connection")):
        result=derive(parent,"job","juiceshop.test")
        assert result["status"]=="success" and result["findings"][0]["tool"]=="shared_guarded_http"
        assert derive(parent,"other","juiceshop.test")["status"]=="failed"
    parent["shared_technology"]=result
    assert [r["module"] for r in expand([parent])]==["headers","tech_fingerprint"]
    assert "shared_technology" in parent


def test_revoked_job_discards_observations(monkeypatch):
    monkeypatch.setenv("ONUS_SHARED_TECH","1")
    with patch("tasks.dispatch._authorized_mode",side_effect=PermissionError):
        assert derive({},"job","juiceshop.test")["status"]=="failed"


def test_headers_task_shares_single_response(approved_test_targets,monkeypatch):
    from tasks.headers import run_headers
    from tests.test_headers import _mock_resp
    import target_policy
    target_policy.TARGET_FILE.write_text('{"targets":[{"host":"juiceshop.test","modes":["quick"]}]}')
    monkeypatch.setenv("ONUS_SHARED_TECH","1")
    response=_mock_resp({"X-Powered-By":"Express"},url="http://juiceshop.test")
    with patch("tasks.dispatch._authorized_mode",return_value="quick"), patch(
        "net_guard.assert_public_host"), patch("net_guard.guarded_get",return_value=response) as get, patch(
        "tasks.headers.update_module_status"):
        result=run_headers("job","juiceshop.test")
    assert get.call_count==1
    expanded=expand([result])
    assert [r["status"] for r in expanded]==["success","success"]
    assert expanded[1]["findings"][0]["source"]=="live_http_response"


def test_retry_replaces_both_shared_modules():
    from tasks.scan_orchestrator import _merge_retry_results
    previous=[{"module":"headers","status":"failed"},
              {"module":"tech_fingerprint","status":"skipped"},
              {"module":"ssl_tls","status":"skipped"}]
    retry=[{"module":"headers","status":"success",
            "shared_technology":{"module":"tech_fingerprint","status":"success"}}]
    with patch("tasks.scan_orchestrator._finalize") as finalize:
        _merge_retry_results(retry,"job","juiceshop.test",previous,["headers"])
    merged=finalize.call_args.args[0]
    assert [r["status"] for r in merged]==["success","success","skipped"]


def test_headers_wrapper_keeps_result_when_confirmation_revoked_after_dispatch(monkeypatch):
    from tasks.headers import run_headers
    monkeypatch.setattr('tasks.headers.update_module_status', lambda *a, **kw: None)
    monkeypatch.setattr('tasks.dispatch.dispatch_scan', lambda *a: {'module':'headers','status':'success','findings':[]})
    monkeypatch.setattr('tasks.dispatch._authorized_mode', lambda *a: (_ for _ in ()).throw(PermissionError('revoked')))
    assert run_headers.run('job', 'fixture.example')['status'] == 'success'


def test_cancellation_after_interpretation_discards_results(approved_test_targets,monkeypatch):
    import target_policy
    target_policy.TARGET_FILE.write_text('{"targets":[{"host":"juiceshop.test","modes":["quick"]}]}')
    monkeypatch.setenv("ONUS_SHARED_TECH","1")
    parent={"module":"headers","status":"success","http_observation":{"scan_id":"job",
            "domain":"juiceshop.test","observed_at":"2026-11-19T00:00:00Z","headers":{"Server":"Caddy"}}}
    with patch("tasks.dispatch._authorized_mode",side_effect=["quick",PermissionError()]):
        result=derive(parent,"job","juiceshop.test")
    assert result["status"]=="failed" and result["findings"]==[]


def test_standalone_technology_dispatch_cannot_add_request(monkeypatch):
    from tasks.dispatch import dispatch_scan
    monkeypatch.setenv("ONUS_SHARED_TECH","1")
    # Dispatch now reads the persisted profile before choosing the collector.
    monkeypatch.setattr('tasks.dispatch._authorized_mode', lambda *args: 'quick')
    with patch("tasks.dispatch._pure_fn") as pure:
        assert dispatch_scan("tech_fingerprint","job","juiceshop.test")["status"]=="skipped"
        pure.assert_not_called()


def test_full_only_approval_can_interpret_shared_evidence(approved_test_targets,monkeypatch):
    import target_policy
    target_policy.TARGET_FILE.write_text('{"targets":[{"host":"juiceshop.test","modes":["full"]}]}')
    monkeypatch.setenv("ONUS_SHARED_TECH","1")
    monkeypatch.setenv("ONUS_LAB_FULL","1")
    parent={"module":"headers","status":"success","http_observation":{"scan_id":"job",
            "domain":"juiceshop.test","observed_at":"2026-11-19T00:00:00Z","headers":{"Server":"Caddy"}}}
    with patch("tasks.dispatch._authorized_mode",return_value="full"):
        assert derive(parent,"job","juiceshop.test")["status"]=="success"
