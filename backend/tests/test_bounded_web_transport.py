from unittest.mock import patch,MagicMock
from contextlib import nullcontext
from tasks.bounded_web import collect
from net_guard import scan_transport_scope


def test_bounded_owasp_live_transport_contract(approved_test_targets,monkeypatch):
    import target_policy
    target_policy.TARGET_FILE.write_text('{"targets":[{"host":"juiceshop.test","modes":["quick","full"]}]}')
    monkeypatch.setenv("ONUS_CONTAINED_WEB","1")
    monkeypatch.setenv("ONUS_LAB_FULL","1")
    def reply(url,**kwargs):
        result=MagicMock(status_code=500 if url.endswith("%27") else 200,headers={})
        result.iter_content.return_value=[b"SQLITE_ERROR" if url.endswith("%27") else b'{"user":{}}']
        return result
    with patch("tasks.bounded_web.transport_deadline",return_value=nullcontext()), scan_transport_scope("juiceshop.test","full",lambda: True),patch("tasks.dispatch._authorized_mode",return_value="full"),patch(
        "tasks.bounded_web.guarded_get",side_effect=reply) as get:
        result=collect("owasp","job","juiceshop.test")
    assert result["status"]=="partial" and result["request_count"]==5
    assert any(f["type"]=="error_disclosure" for f in result["findings"])
    assert all(c.kwargs["follow"] is False and c.kwargs["stream"] is True for c in get.call_args_list)
    assert all(c.kwargs["headers"]=={"Accept-Encoding":"identity"} for c in get.call_args_list)


def test_bounded_lab_refuses_other_origin(approved_test_targets):
    with patch("tasks.bounded_web.transport_deadline",return_value=nullcontext()),patch("tasks.dispatch._authorized_mode",return_value="full"),patch("tasks.bounded_web.guarded_get") as get:
        assert collect("owasp","job","fixture.example")["status"]=="failed"
        get.assert_not_called()


def test_duplicate_csp_observation_correlates_with_headers():
    from analysis.contained_web_checks import owasp
    from analysis.aggregator import aggregate
    from tasks.headers import _check_csp
    from tasks.base_task import build_module_result
    def fetch(path):
        return {"status":200,"headers":{},"body":b'{"user":{}}'}
    first=build_module_result("headers",_check_csp("","juiceshop.test"))
    second=owasp("juiceshop.test",fetch)
    findings=[f for f in aggregate([first,second])["findings"] if f["type"]=="missing_csp"]
    assert len(findings)==1
    assert set(findings[0]["found_by"])=={"headers","owasp"}
