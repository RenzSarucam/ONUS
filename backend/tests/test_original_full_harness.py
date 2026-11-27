"""Synthetic target contracts and fail-closed acceptance evidence; no Docker or external network."""
import importlib.util
import json
from pathlib import Path
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.parse import urlencode
import pytest

ROOT = Path(__file__).resolve().parents[2]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def fixture_target(tmp_path, monkeypatch):
    target = load(ROOT/'scripts/fixtures/original_full_target.py', 'original_fixture')
    monkeypatch.setattr(target, 'STATS_PATH', tmp_path/'stats.json')
    monkeypatch.setenv('ONUS_FIXTURE_REQUIRE_AUTH', '1')
    monkeypatch.setenv('ONUS_FIXTURE_USERNAME', 'synthetic')
    monkeypatch.setenv('ONUS_FIXTURE_PASSWORD', 'test-only-secret')
    server = ThreadingHTTPServer(('127.0.0.1', 0), target.Target)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    def request(method, path, body=None, headers=None):
        client = HTTPConnection(*server.server_address, timeout=3)
        client.request(method, path, body=body, headers=headers or {})
        response = client.getresponse()
        result = response.status, dict(response.getheaders()), response.read()
        client.close()
        return result
    yield target, request
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)


@pytest.mark.parametrize('kind', ['form', 'json'])
def test_real_fixture_login_unlocks_synthetic_probes_without_retaining_secrets(fixture_target, kind):
    target, request = fixture_target
    assert request('GET', '/search?q=fixture')[0] == 401
    credentials = {'username': 'synthetic', 'password': 'test-only-secret'}
    raw = json.dumps(credentials) if kind == 'json' else urlencode(credentials)
    status, headers, body = request('POST', '/api/login' if kind == 'json' else '/login', raw,
        {'Content-Type': 'application/json' if kind == 'json' else 'application/x-www-form-urlencoded'})
    assert status == 200
    auth = ({'Authorization': 'Bearer '+json.loads(body)['authentication']['token']} if kind == 'json'
        else {'Cookie': headers['Set-Cookie'].split(';')[0]})
    assert b'SQLSTATE' in request('GET', '/search?'+urlencode({'q': "'"}), headers=auth)[2]
    payload = '<script>alert("inert-fixture")</script>'
    status, response_headers, body = request('GET', '/search?'+urlencode({'q': payload}), headers=auth)
    assert status == 200 and response_headers['Content-Type'] == 'text/plain'
    assert payload.encode() in body
    telemetry = target.STATS_PATH.read_text()
    assert 'test-only-secret' not in telemetry and target.TOKEN not in telemetry
    assert target.STATS['authenticated_search_requests'] == 2


def test_fixture_traversal_is_fixed_stand_in_and_redirect_never_fetches_destination(fixture_target):
    target, request = fixture_target
    assert request('GET', '/../../etc/passwd')[2] == target.PASSWD
    status, headers, body = request('GET', '/redirect?next=https%3A%2F%2Fevil-vapt-test.example.com')
    assert status == 302 and headers['Location'] == 'https://evil-vapt-test.example.com'
    assert body == b''
    assert target.STATS['traversal_responses'] == target.STATS['redirect_responses'] == 1


def test_module_selection_without_actual_execution_cannot_pass_acceptance(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT/'scripts'))
    harness = load(ROOT/'scripts/test_original_full_runtime.py', 'original_harness')
    persisted = {'execution_profile': 'original', 'confirmation_valid': True}
    findings = {'module_execution': [{'module': module, 'status': 'success'} for module in harness.MODULES], 'findings': []}
    result = harness.evidence_checks(persisted, findings, harness.MODULES, {})
    assert result['fixture_checks_passed'] is False
    assert result['full_functionality_demonstrated'] is False
    assert any('no actual tool invocations' in error for error in result['errors'])
    assert any('missing original execution provenance' in error for error in result['errors'])


@pytest.mark.parametrize('status,tool_status,scanner_errors,expected_modules,expected_tools', [
    ('success', 'success', [], True, True),
    ('partial', 'failed', [], False, False),
    ('success', 'timeout', [], False, False),
    ('success', 'success', [{'component': 'fixture', 'line': 1}], False, True),
])
def test_acceptance_flags_reject_native_failures_and_scanner_errors(monkeypatch, status, tool_status,
        scanner_errors, expected_modules, expected_tools):
    monkeypatch.syspath_prepend(str(ROOT/'scripts'))
    harness = load(ROOT/'scripts/test_original_full_runtime.py', 'original_harness')
    findings = {'module_execution': [{'module': 'recon', 'status': status,
        'source': 'original_self_hosted', 'execution_profile': 'original',
        'not_applicable': ['Subdomain discovery (literal IP target)'],
        'execution_coverage': {'tool_runs': [{'tool': 'nmap', 'status': tool_status}], 'scanner_errors': scanner_errors}}],
        'findings': [{'type': kind} for kind in ('missing_csp', 'server_version_exposed', 'cookie_missing_httponly')]}
    result = harness.evidence_checks({'execution_profile': 'original', 'confirmation_valid': True}, findings, {'recon'}, {})
    assert result['applicable_modules_successful'] is expected_modules
    assert result['native_tools_successful'] is expected_tools
    assert result['fixture_checks_passed'] is (expected_modules and expected_tools)
    assert result['full_functionality_demonstrated'] is False
    assert any(isinstance(entry, dict) and entry.get('not_applicable') for entry in result['limitations'])


@pytest.mark.parametrize('remaining_members,expected', [([], True),
    ([{'pid': 42, 'status': 'zombie'}], False),
    ([{'pid': 42, 'status': 'running'}], False)])
def test_cancellation_requires_persisted_cancel_and_complete_group_cleanup(monkeypatch, remaining_members, expected):
    monkeypatch.syspath_prepend(str(ROOT/'scripts'))
    harness = load(ROOT/'scripts/test_original_full_runtime.py', 'original_harness')
    now, cancelled = [0.0], []
    def sleep(seconds):
        now[0] += seconds
    def processes(groups):
        if not cancelled:
            return {'runners': [{'pid': 41}], 'native': [{'pid': 42}],
                    'groups': [41], 'group_members': [{'pid': 42}]}
        return {'runners': [], 'native': [], 'groups': list(groups),
                'group_members': remaining_members}
    result = harness.cancellation_trial(lambda: 'fixture', cancelled.append,
        lambda identity: {'status': 'cancelled', 'report_count': 0}, processes,
        clock=lambda: now[0], sleep=sleep, cleanup_timeout=5)
    assert cancelled == ['fixture']
    assert result['passed'] is expected
    assert result['observed_native_execution']['native']
