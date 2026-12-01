import threading
import time
from datetime import datetime, timezone

import pytest
import net_guard
from scan_target import parse_scan_target
from restored_scanners import owasp


def test_independent_anonymous_tests_overlap_with_scope_and_cookie_isolation():
    target = parse_scan_target('http://fixture.example/app')
    session = owasp._make_session(None)
    session.cookies.set('visitor', 'original')
    gate = threading.Barrier(2)
    lock = threading.Lock()
    active, peak = 0, 0
    def check(client, url, domain):
        nonlocal active, peak
        assert client is not session
        assert client.cookies.get('visitor') == 'original'
        assert net_guard.require_transport_scope(domain) == 'full'
        with lock:
            active += 1
            peak = max(peak, active)
        gate.wait(timeout=2)
        client.cookies.set('visitor', 'changed')
        with lock:
            active -= 1
        return [{'type': threading.current_thread().name}]
    with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
        findings, budget_hit = owasp._run_test_families(
            session, target.url, target.host, 'fixture', (check, check), time.monotonic(), parallel=True)
    assert len(findings) == 2 and not budget_hit
    assert peak == 2
    assert session.cookies.get('visitor') == 'original'


def test_authenticated_tests_keep_one_session_and_execution_order():
    session = owasp._make_session(None)
    calls = []
    def first(client, *args):
        assert client is session
        client.cookies.set('state', 'first')
        calls.append('first')
        return [{'type': 'first'}]
    def second(client, *args):
        assert client.cookies.get('state') == 'first'
        calls.append('second')
        return [{'type': 'second'}]
    result, budget_hit = owasp._run_test_families(
        session, 'http://fixture.example/app', 'fixture.example', 'fixture',
        (first, second), time.monotonic(), parallel=False)
    assert calls == ['first', 'second']
    assert result == [{'type': 'first'}, {'type': 'second'}] and not budget_hit


def test_finished_status_serializes_actual_end_time_in_utc():
    from schemas import ScanStatusResponse
    value = ScanStatusResponse(job_id='00000000-0000-0000-0000-000000000001',
        domain='fixture.example', status='complete', progress=100, modules={},
        started_at=datetime(2026, 11, 27, 6, 37, 55),
        completed_at=datetime(2026, 11, 27, 7, 1, 47))
    assert value.model_dump(mode='json')['completed_at'] == '2026-11-27T07:01:47+00:00'


def test_real_guarded_http_preserves_payloads_and_parallel_request_limit(monkeypatch):
    from collections import Counter
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    lock = threading.Lock()
    paths = []
    active, peak = 0, 0
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            nonlocal active, peak
            with lock:
                paths.append(self.path)
                active += 1
                peak = max(peak, active)
            try:
                time.sleep(.015)
                body = b'<html>Owned benign HTTP fixture</html>'
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                with lock:
                    active -= 1
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    # Only this owned fixture resolves to loopback, inside network-none tests.
    monkeypatch.setattr(net_guard, 'resolve_public_ips', lambda host: ['127.0.0.1'])
    target = parse_scan_target(f'http://fixture.example:{server.server_port}/app?q=hello')
    families = (owasp.test_sqli, owasp.test_xss, owasp.test_path_traversal,
                owasp.test_open_redirect, owasp.test_error_disclosure)
    try:
        captured = []
        for parallel in (False, True):
            paths.clear()
            with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
                with owasp._make_session(None) as session:
                    findings, hit = owasp._run_test_families(session, target.url,
                        target.host, 'fixture', families, time.monotonic(), parallel=parallel)
            assert not hit and findings == []
            captured.append(Counter(paths))
        assert captured[0] == captured[1] and sum(captured[0].values()) == 21
        assert peak == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def test_expired_owasp_budget_never_starts_more_families(monkeypatch):
    monkeypatch.setattr(owasp, '_OWASP_TIME_BUDGET_SECONDS', 1)
    def forbidden(*args):
        pytest.fail('Expired budget started another test')
    with owasp._make_session(None) as session:
        findings, hit = owasp._run_test_families(session, 'http://fixture.example/',
            'fixture.example', 'fixture', (forbidden, forbidden), time.monotonic()-2, parallel=True)
    assert hit and findings == []


@pytest.mark.skipif(__import__('os').name != 'posix', reason='Runner uses Linux SIGUSR1')
def test_soft_timeout_returns_promptly_while_parallel_request_is_blocked():
    import signal
    from celery.exceptions import SoftTimeLimitExceeded
    entered = threading.Event()
    release = threading.Event()
    calls = []
    def blocked(*args):
        calls.append('started')
        entered.set()
        release.wait(2)
        return []
    def interrupt():
        entered.wait(1)
        __import__('os').kill(__import__('os').getpid(), signal.SIGUSR1)
    old = signal.signal(signal.SIGUSR1, lambda *args: (_ for _ in ()).throw(SoftTimeLimitExceeded()))
    timer = threading.Thread(target=interrupt, daemon=True)
    started = time.monotonic()
    try:
        timer.start()
        with owasp._make_session(None) as session:
            with pytest.raises(SoftTimeLimitExceeded):
                owasp._run_test_families(session, 'http://fixture.example/', 'fixture.example',
                    'fixture', (blocked, blocked, blocked, blocked), started, parallel=True)
        assert time.monotonic()-started < .75
        assert len(calls) <= 2
    finally:
        release.set()
        timer.join(2)
        signal.signal(signal.SIGUSR1, old)


def test_partial_url_findings_survive_parallel_soft_timeout(monkeypatch):
    from celery.exceptions import SoftTimeLimitExceeded
    def finished(*args):
        return [{'type': 'retained-evidence'}]
    def interrupted(*args):
        time.sleep(.02)
        raise SoftTimeLimitExceeded()
    with owasp._make_session(None) as session:
        with pytest.raises(SoftTimeLimitExceeded) as raised:
            owasp._run_test_families(session, 'http://fixture.example/', 'fixture.example',
                'fixture', (finished, interrupted), time.monotonic(), parallel=True)
    assert raised.value.partial_findings == [{'type': 'retained-evidence'}]


def test_authenticated_url_findings_survive_later_family_soft_timeout():
    from celery.exceptions import SoftTimeLimitExceeded
    def finished(*args):
        return [{'type': 'retained-authenticated-evidence'}]
    def interrupted(*args):
        raise SoftTimeLimitExceeded()
    with owasp._make_session(None) as session:
        with pytest.raises(SoftTimeLimitExceeded) as raised:
            owasp._run_test_families(session, 'http://fixture.example/', 'fixture.example',
                'fixture', (finished, interrupted), time.monotonic(), parallel=False)
    assert raised.value.partial_findings == [{'type': 'retained-authenticated-evidence'}]
