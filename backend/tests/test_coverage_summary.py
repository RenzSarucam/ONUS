from tasks.scan_orchestrator import _incomplete_modules_warning


def test_expected_partial_coverage_and_http_tls_skip_are_not_failed_modules():
    summary = _incomplete_modules_warning([
        {'module':'headers','status':'success'},
        {'module':'webscan','status':'partial','tool_statuses':{'zap':'success','nikto':'success','katana':'success'}},
        {'module':'owasp','status':'partial'},
        {'module':'ssl_tls','status':'skipped','error':'TLS not applicable to an HTTP target'},
    ])
    assert 'Limited coverage: webscan, owasp' in summary
    assert 'Not applicable: ssl_tls (HTTP target)' in summary
    assert 'failed' not in summary.lower()


def test_actual_tool_failures_are_still_explicit_in_partial_module_summary():
    summary = _incomplete_modules_warning([
        {'module':'webscan','status':'partial','tool_statuses':{'zap':'failed','nikto':'timeout','katana':'success'}}])
    assert 'Failed tools: webscan (zap, nikto)' in summary


def test_actual_module_failures_and_unavailable_modules_remain_visible():
    summary = _incomplete_modules_warning([
        {'module':'headers','status':'timeout'}, {'module':'nuclei','status':'skipped','error':'Runtime unavailable'}])
    assert 'Failed or unfinished modules: headers' in summary
    assert 'Skipped modules: nuclei' in summary


def test_successful_assessment_has_no_incomplete_status_summary():
    assert _incomplete_modules_warning([{'module':'headers','status':'success'}]) is None
