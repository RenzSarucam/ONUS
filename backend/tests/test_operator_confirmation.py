from uuid import UUID
import pytest

from tests.test_engagement_api import scope_env


@pytest.fixture
def local(scope_env, monkeypatch):
    from config import settings
    monkeypatch.setattr(settings, 'SCAN_AUTHORIZATION_POLICY', 'operator_confirmation', raising=False)
    return scope_env


@pytest.mark.parametrize('mode', ['quick', 'full'])
def test_local_submission_records_exact_confirmation_without_approval(local, mode):
    from models import Scan
    response = local.client.post('/api/scan', json={'domain': 'http://192.168.1.20:8080/App/', 'authorization_policy': 'operator_confirmation', 'authorized': True, 'mode': mode})
    assert response.status_code == 202, response.text
    scan = local.db.get(Scan, UUID(response.json()['job_id']))
    assert scan.domain == '192.168.1.20'
    assert scan.target_url == 'http://192.168.1.20:8080/App/'
    assert scan.authorization_policy == 'operator_confirmation'
    assert scan.authorization_confirmed_at is not None
    assert scan.user_id == local.owners[0].id
    assert scan.approval_id is None and scan.domain_verification_id is None
    assert set(scan.authorized_modules) == (set(['headers', 'ssl_tls', 'tech_fingerprint']) if mode == 'quick' else set(['recon', 'headers', 'ssl_tls', 'tech_fingerprint', 'owasp', 'nuclei', 'enumeration', 'webscan']))


def test_each_confirmation_creates_a_distinct_scan(local):
    body = {'domain': 'fixture.example', 'authorization_policy': 'operator_confirmation', 'authorized': True, 'mode': 'quick'}
    first, second = [local.client.post('/api/scan', json=body) for _ in range(2)]
    assert first.status_code == second.status_code == 202
    assert first.json()['job_id'] != second.json()['job_id']


@pytest.mark.parametrize('host', ['127.0.0.1', '169.254.169.254', '0.0.0.0', '224.0.0.1', 'localhost', 'foo.localhost', '[::1]', '[::ffff:127.0.0.1]', '100.64.0.1'])
def test_local_still_rejects_forbidden_destinations(local, host):
    response = local.client.post('/api/scan', json={'domain': f'http://{host}/', 'authorization_policy': 'operator_confirmation', 'authorized': True})
    assert response.status_code in (403, 422)


def test_local_requires_checked_and_verified_operator_even_when_auth_flag_off(local, monkeypatch):
    from config import settings
    monkeypatch.setattr(settings, 'REQUIRE_AUTH', False)
    body = {'domain': 'fixture.example', 'authorization_policy': 'operator_confirmation', 'authorized': False}
    assert local.client.post('/api/scan', json=body).status_code == 403
    body['authorized'] = True
    local.owners[0].email_verified = False
    local.db.commit()
    assert local.client.post('/api/scan', json=body).status_code == 403
    local.client.cookies.clear()
    assert local.client.post('/api/scan', json=body).status_code == 401


def test_capabilities_describe_local_policy(local):
    caps = local.client.get('/api/scan/modules').json()
    assert caps['authorization_policy'] == 'operator_confirmation'
    assert caps['requires_operator_confirmation'] is True
    assert caps['requires_developer_approval'] is False
    assert caps['requires_domain_verification'] is False
    assert caps['allows_lan_targets'] is True


@pytest.mark.parametrize('accepted', [False, True])
def test_local_capabilities_reflect_contained_runtime_acceptance(local, monkeypatch, accepted):
    from tasks import base_task
    monkeypatch.setattr(base_task, 'module_execution_available', lambda module: accepted)
    modules = {module['id']: module for module in local.client.get('/api/scan/modules').json()['modules']}
    for module in ('nuclei', 'enumeration', 'webscan'):
        assert modules[module]['execution_available'] is accepted


def confirmed_scan(local, mode='quick'):
    from models import Scan
    response = local.client.post('/api/scan', json={'domain': 'http://192.168.1.20:8080/App/', 'authorization_policy': 'operator_confirmation', 'authorized': True, 'mode': mode})
    assert response.status_code == 202, response.text
    scan = local.db.get(Scan, UUID(response.json()['job_id']))
    scan.status = 'running'
    local.db.commit()
    return scan


def test_persisted_policy_survives_deployment_change_and_rechecks_consent(local, monkeypatch):
    from tasks.dispatch import require_scan_scope
    from config import settings
    scan = confirmed_scan(local)
    monkeypatch.setattr(settings, 'SCAN_AUTHORIZATION_POLICY', 'managed')
    require_scan_scope(local.db, scan, scan.domain, None)
    scan.target_url = 'http://192.168.1.20:8080/admin/'
    with pytest.raises(PermissionError):
        require_scan_scope(local.db, scan, scan.domain, None)


@pytest.mark.parametrize('change', ['modules', 'time', 'owner', 'unchecked', 'unknown_policy'])
def test_modified_confirmation_cannot_authorize_execution(local, change):
    from tasks.dispatch import require_scan_scope
    scan = confirmed_scan(local)
    if change == 'modules': scan.authorized_modules = ['headers']
    if change == 'time': scan.authorization_confirmed_at = None
    if change == 'owner': scan.user_id = local.owners[1].id
    if change == 'unchecked': scan.authorized = False
    if change == 'unknown_policy': scan.authorization_policy = 'unknown'
    with pytest.raises(PermissionError):
        require_scan_scope(local.db, scan, scan.domain, None)


def test_local_transport_checks_url_and_all_dns_answers_before_connecting(monkeypatch):
    from net_guard import scan_transport_scope, checked_origin, resolve_public_ips, SsrfBlocked
    from scan_target import parse_scan_target
    target = parse_scan_target('http://192.168.1.20:8080/App/')
    with scan_transport_scope(target.host, 'quick', lambda: True, target=target):
        assert checked_origin(target.url) == ('http', '192.168.1.20', 8080)
        monkeypatch.setattr('socket.getaddrinfo', lambda *a: [(2, 1, 6, '', ('192.168.1.20', 0))])
        assert resolve_public_ips(target.host) == ['192.168.1.20']
        for url in ['http://192.168.1.20:8080/Other', 'http://192.168.1.20:8081/App/', 'https://192.168.1.20:8080/App/', 'http://other.example:8080/App/']:
            with pytest.raises(SsrfBlocked): checked_origin(url)
    with scan_transport_scope(target.host, 'quick', lambda: False, target=target):
        with pytest.raises(SsrfBlocked): checked_origin(target.url)


@pytest.mark.parametrize('answers', [['192.168.1.20'], ['93.184.216.34','192.168.1.20'], ['93.184.216.34','169.254.169.254'], ['::ffff:192.168.1.20']])
def test_hostname_confirmation_never_grants_unconfirmed_lan_addresses(monkeypatch, answers):
    from net_guard import scan_transport_scope, resolve_public_ips, SsrfBlocked
    from scan_target import parse_scan_target
    target = parse_scan_target('https://fixture.example/')
    monkeypatch.setattr('socket.getaddrinfo', lambda *a: [(2, 1, 6, '', (ip, 0)) for ip in answers])
    with scan_transport_scope(target.host, 'quick', lambda: True, target=target):
        with pytest.raises(SsrfBlocked): resolve_public_ips(target.host)


@pytest.mark.parametrize('module', ['nuclei', 'enumeration', 'webscan'])
def test_full_confirmation_binds_tool_lease_to_original_url(local, monkeypatch, module):
    import contained_leases as leases
    from config import settings
    scan = confirmed_scan(local, 'full')
    monkeypatch.setattr(settings, 'REQUIRE_AUTH', False)
    monkeypatch.setenv('ONUS_CONTAINED_TOOLS', 'nuclei,enumeration,webscan')
    request_id = leases.enqueue(local.db, scan.id, scan.domain, module)
    claimed = leases.claim(local.db, scan.id, module, request_id, 'a1' * 32)
    assert claimed['target_url'] == 'http://192.168.1.20:8080/App/'
    assert leases.permit(local.db, scan.id, module, request_id, 'a1' * 32, True)['allowed']
    scan.target_url = 'http://192.168.1.20:8081/App/'
    local.db.commit()
    assert not leases.permit(local.db, scan.id, module, request_id, 'a1' * 32, False)['allowed']


def test_dispatched_headers_uses_persisted_url_and_cancel_stops_execution(local, monkeypatch):
    from sqlalchemy.orm import Session
    from requests import Response
    from tasks.dispatch import dispatch_scan
    from tasks.base_task import build_module_result
    import net_guard
    scan = confirmed_scan(local)
    scan_id, host = scan.id, scan.domain
    monkeypatch.setattr('database.SessionLocal', lambda: Session(local.db.bind))
    observed = []
    def get(url, **kwargs):
        assert net_guard.checked_origin(url) == ('http', '192.168.1.20', 8080)
        observed.append(url)
        response = Response()
        response.status_code, response.url = 200, url
        response._content, response._content_consumed = b'', True
        return response
    monkeypatch.setattr('net_guard.guarded_get', get)
    first = dispatch_scan('headers', scan_id, host)
    assert first['status'] == 'success'
    assert first['http_observation']['domain'] == host
    assert observed == ['http://192.168.1.20:8080/App/']
    tls = dispatch_scan('ssl_tls', scan_id, host)
    assert tls['status'] == 'skipped' and 'not applicable' in tls['error']
    scan.status = 'cancelled'
    local.db.commit()
    assert dispatch_scan('headers', scan_id, host)['status'] == 'failed'
    assert len(observed) == 1


def test_confirmed_full_bounded_collectors_use_original_scheme_and_port(local, monkeypatch):
    from sqlalchemy.orm import Session
    from unittest.mock import MagicMock
    from tasks.dispatch import dispatch_scan
    from contextlib import nullcontext
    scan = confirmed_scan(local, mode='full')
    monkeypatch.setattr('database.SessionLocal', lambda: Session(local.db.bind))
    monkeypatch.setattr('tasks.bounded_web.transport_deadline', lambda _: nullcontext())
    urls = []
    def get(url, **kwargs):
        urls.append(url)
        response = MagicMock(status_code=404 if url.endswith('/robots.txt') else 200, headers={})
        response.iter_content.return_value = [b'{}']
        return response
    monkeypatch.setattr('tasks.bounded_web.guarded_get', get)
    assert dispatch_scan('recon', scan.id, scan.domain)['status'] == 'success'
    assert dispatch_scan('owasp', scan.id, scan.domain)['status'] in ('success', 'partial')
    assert urls and all(url.startswith('http://192.168.1.20:8080/') for url in urls)


def test_owasp_uses_confirmed_login_path_when_root_redirects_and_body_exceeds_64k(local, monkeypatch):
    from contextlib import nullcontext
    from urllib.parse import urlsplit
    from sqlalchemy.orm import Session
    from unittest.mock import MagicMock
    from tasks.dispatch import dispatch_scan
    from engagements import confirmation_digest
    scan = confirmed_scan(local, mode='full')
    scan.target_url = 'http://192.168.1.20:8080/rop/login?Return=%2Fapp'
    scan.authorization_digest = confirmation_digest(scan)
    local.db.commit()
    monkeypatch.setattr('database.SessionLocal', lambda: Session(local.db.bind))
    monkeypatch.setattr('tasks.bounded_web.transport_deadline', lambda _: nullcontext())
    urls = []
    def get(url, **kwargs):
        urls.append(url)
        path = urlsplit(url).path
        response = MagicMock(status_code=302 if path == '/' else 200, headers={})
        response.iter_content.return_value = [b'x' * 81920]
        return response
    monkeypatch.setattr('tasks.bounded_web.guarded_get', get)
    result = dispatch_scan('owasp', scan.id, scan.domain)
    assert result['status'] == 'partial', result
    assert urls[0] == scan.target_url
    assert all(urlsplit(url).path == '/rop/login' for url in urls[:4])
    assert all('Return=%2Fapp' in url for url in urls[:4])
    assert result['request_count'] == 5
    assert any(finding['type'] == 'missing_csp' for finding in result['findings'])


def test_confirmation_is_bound_to_the_original_scan_id(local):
    from engagements import require_scan_authorization
    from uuid import uuid4
    scan = confirmed_scan(local)
    scan.id = uuid4()
    with pytest.raises(PermissionError): require_scan_authorization(local.db, scan)


def test_stale_displayed_policy_is_not_silently_changed(local):
    body = {'domain': 'fixture.example', 'authorized': True, 'mode': 'quick', 'authorization_policy': 'managed'}
    response = local.client.post('/api/scan', json=body)
    assert response.status_code == 409
    assert response.json()['detail']['code'] == 'AUTHORIZATION_POLICY_CHANGED'
    body.pop('authorization_policy')
    assert local.client.post('/api/scan', json=body).status_code == 409


def test_confirmed_headers_derives_technology_without_second_request(local, monkeypatch):
    from sqlalchemy.orm import Session
    from tasks.headers import run_headers
    scan = confirmed_scan(local)
    monkeypatch.setattr('database.SessionLocal', lambda: Session(local.db.bind))
    monkeypatch.setattr('tasks.headers.update_module_status', lambda *a, **kw: None)
    monkeypatch.setattr('tasks.dispatch.dispatch_scan', lambda *a: {'module':'headers','status':'success','findings':[],
        'http_observation': {'scan_id': scan.id, 'domain': scan.domain,
            'observed_at': '2026-11-24T00:00:00Z', 'headers': {'Server': 'Caddy'}}})
    result = run_headers.run(scan.id, scan.domain)
    assert result['shared_technology']['status'] == 'success'
    assert result['shared_technology']['request_count'] == 0
