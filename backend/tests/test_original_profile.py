"""Original execution must be bound to durable operator consent, never env alone."""
from uuid import UUID
import pytest
from tests.test_operator_confirmation import local
from tests.test_engagement_api import scope_env


def confirmed_scan(local):
    from config import settings
    from models import Scan
    response = local.client.post('/api/scan', json={
        'domain': 'http://192.168.1.20:8080/App/', 'authorized': True, 'mode': 'quick',
        'execution_profile': settings.SCANNER_EXECUTION_PROFILE,
        'authorization_policy': 'operator_confirmation',
    })
    assert response.status_code == 202, response.text
    scan = local.db.get(Scan, UUID(response.json()['job_id']))
    scan.status = 'running'
    local.db.commit()
    return scan


def test_original_profile_is_persisted_and_signed(local, monkeypatch):
    from config import settings
    from engagements import require_scan_authorization
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', 'original', raising=False)
    scan = confirmed_scan(local)
    assert scan.execution_profile == 'original'
    require_scan_authorization(local.db, scan)
    scan.execution_profile = 'bounded'
    with pytest.raises(PermissionError):
        require_scan_authorization(local.db, scan)


def test_env_change_cannot_widen_existing_confirmation(local, monkeypatch):
    from config import settings
    from tasks.dispatch import _authorized_mode
    import database
    scan = confirmed_scan(local)
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', 'original', raising=False)
    monkeypatch.setattr(database, 'SessionLocal', lambda: local.db)
    mode = _authorized_mode(scan.id, scan.domain, 'headers', None)
    assert mode.execution_profile == 'bounded'


def test_original_credentials_are_stored_before_dispatch(local, monkeypatch):
    from config import settings
    from models import Scan
    from tasks import auth_store
    from unittest.mock import Mock
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', 'original', raising=False)
    store = Mock()
    monkeypatch.setattr(auth_store, 'store_scan_auth', store)
    response = local.client.post('/api/scan', json={
        'domain': 'http://192.168.1.20:8080/App/', 'authorized': True,
        'authorization_policy': 'operator_confirmation',
        'execution_profile': 'original',
        'auth': {'login_url': 'http://192.168.1.20:8080/login', 'username': 'fixture', 'password': 'fixture'},
    })
    assert response.status_code == 202, response.text
    scan = local.db.get(Scan, UUID(response.json()['job_id']))
    assert scan.credentialed is True
    store.assert_called_once()
    from tasks.dispatch import require_scan_scope
    require_scan_scope(local.db, scan, scan.domain, {'username': 'fixture'})


def test_original_profile_requires_local_confirmation(scope_env, monkeypatch):
    from config import settings
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', 'original', raising=False)
    response = scope_env.client.post('/api/scan', json={'domain': 'fixture.example', 'authorized': True})
    assert response.status_code == 409


@pytest.mark.parametrize('configured, submitted', [('original', None), ('original', 'bounded'), ('bounded', 'original')])
def test_stale_profile_confirmation_never_widens_scope(local, monkeypatch, configured, submitted):
    from config import settings
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', configured)
    body = {'domain': 'fixture.example', 'authorized': True, 'authorization_policy': 'operator_confirmation'}
    if submitted is not None:
        body['execution_profile'] = submitted
    response = local.client.post('/api/scan', json=body)
    assert response.status_code == 409
    assert response.json()['detail']['code'] == 'AUTHORIZATION_PROFILE_CHANGED'
    local.publish.assert_not_called()


@pytest.mark.parametrize('login', ['https://other.example/login', 'http://192.168.1.20:8081/login', 'https://192.168.1.20:8080/login'])
def test_original_login_requires_exact_origin(local, monkeypatch, login):
    from config import settings
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', 'original')
    response = local.client.post('/api/scan', json={
        'domain': 'http://192.168.1.20:8080/App/', 'authorized': True,
        'authorization_policy': 'operator_confirmation',
        'execution_profile': 'original',
        'auth': {'login_url': login, 'username': 'fixture', 'password': 'fixture'},
    })
    assert response.status_code == 422


def test_original_dispatch_uses_original_runtime(monkeypatch):
    from tasks import dispatch, restored_runtime
    from scan_target import parse_scan_target
    from unittest.mock import Mock
    mode = dispatch.ConfirmedMode('quick', parse_scan_target('http://192.168.1.20:8080/App/'), 'original')
    monkeypatch.setattr(dispatch, '_get_auth', lambda *args: None)
    monkeypatch.setattr(dispatch, '_authorized_mode', lambda *args: mode)
    monkeypatch.setattr(restored_runtime, 'available', lambda module: True)
    collect = Mock(return_value={'module': 'tech_fingerprint', 'status': 'success'})
    monkeypatch.setattr(restored_runtime, 'collect', collect)
    assert dispatch.dispatch_scan('tech_fingerprint', 'fixture-id', '192.168.1.20')['status'] == 'success'
    collect.assert_called_once_with('tech_fingerprint', 'fixture-id', '192.168.1.20', mode, None, quick=True)


def test_original_never_uses_shared_headers_even_after_config_switch(local, monkeypatch):
    from config import settings
    from tasks.shared_technology import enabled_for_scan
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', 'original')
    scan = confirmed_scan(local)
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', 'bounded')
    assert enabled_for_scan(scan) is False


@pytest.mark.parametrize('profile', ['bounded', 'original'])
def test_owasp_fetches_target_auth_only_for_original_jobs(local, monkeypatch, profile):
    from config import settings
    from tasks import dispatch, auth_store
    import database
    from unittest.mock import Mock
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', profile)
    scan = confirmed_scan(local)
    monkeypatch.setattr(database, 'SessionLocal', lambda: local.db)
    get = Mock(return_value={'username': 'fixture'})
    monkeypatch.setattr(auth_store, 'get_scan_auth', get)
    assert dispatch._get_auth('owasp', scan.id) == ({'username': 'fixture'} if profile == 'original' else None)
    assert get.call_count == (1 if profile == 'original' else 0)


def test_original_capabilities_require_actual_runtime_acceptance(local, monkeypatch):
    from config import settings
    from tasks import restored_runtime
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', 'original')
    monkeypatch.setattr(restored_runtime, 'available', lambda module: False)
    caps = local.client.get('/api/scan/modules').json()
    assert caps['execution_profile'] == 'original'
    assert caps['requires_original_runtime'] is True
    assert caps['credentialed_scans_available'] is False
    assert not any(module['execution_available'] for module in caps['modules'])
    assert 'WhatWeb' in next(module['description'] for module in caps['modules'] if module['id'] == 'tech_fingerprint')


@pytest.mark.parametrize('profile', ['bounded', 'original'])
def test_finalization_verifies_only_original_before_scoring(local, monkeypatch, profile):
    from config import settings
    from tasks import scan_orchestrator, restored_runtime, auth_store
    from tasks.base_task import build_module_result
    import database
    import reports.generator
    from unittest.mock import Mock
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', profile)
    monkeypatch.setattr(settings, 'ENABLE_VERIFICATION', True)
    scan = confirmed_scan(local)
    scan.module_statuses = {'headers': 'running'}
    local.db.commit()
    monkeypatch.setattr(database, 'SessionLocal', lambda: local.db)
    verified = [{'type': 'fixture', 'severity': 'Informational', 'title': 'Unverified fixture'}]
    verify = Mock(return_value=verified)
    monkeypatch.setattr(restored_runtime, 'verify', verify)
    score = Mock(return_value={'risk_score': 0, 'findings': []})
    monkeypatch.setattr(scan_orchestrator, '_score_and_describe', score)
    monkeypatch.setattr(reports.generator, 'generate_pdf', lambda *a, **k: b'fixture-pdf')
    monkeypatch.setattr(auth_store, 'delete_scan_auth', lambda *a: None)
    result = build_module_result('headers', [{'type': 'fixture', 'title': 'Fixture', 'severity': 'High'}], status='success')
    scan_orchestrator._finalize([result], scan.id, scan.domain)
    assert scan.status == 'complete'
    assert verify.call_count == (1 if profile == 'original' else 0)
    if profile == 'original':
        assert score.call_args.args[0]['findings'] == verified


@pytest.mark.parametrize('profile,phase', [('original', 'verify'), ('original', 'score'),
    ('original', 'pdf'), ('original', 'pdf_error'), ('bounded', 'score'), ('bounded', 'pdf')])
def test_cancelled_analysis_cannot_publish_report_or_resurrect_scan(local, monkeypatch, profile, phase):
    from config import settings
    from models import Scan, Report
    from sqlalchemy.orm import Session
    from tasks import scan_orchestrator, restored_runtime, auth_store
    from tasks.base_task import build_module_result
    import database
    import reports.generator
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', profile)
    monkeypatch.setattr(settings, 'ENABLE_VERIFICATION', True)
    scan = confirmed_scan(local)
    scan_id, domain = scan.id, scan.domain
    scan.module_statuses = {'headers': 'running'}
    local.db.commit()
    def cancel_in_other_session():
        with Session(local.db.bind) as other:
            current = other.get(Scan, scan_id)
            current.status = 'cancelled'
            other.commit()
    def verify(*args):
        if phase == 'verify':
            cancel_in_other_session()
        return []
    def score(*args):
        if phase == 'score':
            cancel_in_other_session()
        return {'risk_score': 0, 'findings': []}
    def pdf(*args, **kwargs):
        if phase in ('pdf', 'pdf_error'):
            cancel_in_other_session()
            if phase == 'pdf_error':
                raise RuntimeError('Synthetic PDF failure after cancellation')
        return b'fixture-pdf'
    monkeypatch.setattr(database, 'SessionLocal', lambda: local.db)
    monkeypatch.setattr(restored_runtime, 'verify', verify)
    monkeypatch.setattr(scan_orchestrator, '_score_and_describe', score)
    monkeypatch.setattr(reports.generator, 'generate_pdf', pdf)
    monkeypatch.setattr(auth_store, 'delete_scan_auth', lambda *args: None)
    result = build_module_result('headers', [], status='success')
    scan_orchestrator._finalize([result], scan_id, domain)
    local.db.expire_all()
    assert local.db.get(Scan, scan_id).status == 'cancelled'
    assert local.db.query(Report).filter(Report.scan_id == scan_id).count() == 0


def test_operator_revocation_during_verification_prevents_late_report(local, monkeypatch):
    from config import settings
    from models import Scan, Report, User
    from sqlalchemy.orm import Session
    from tasks import scan_orchestrator, restored_runtime
    from tasks.base_task import build_module_result
    import database
    from unittest.mock import Mock
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', 'original')
    monkeypatch.setattr(settings, 'ENABLE_VERIFICATION', True)
    scan = confirmed_scan(local)
    scan.module_statuses = {'headers': 'running'}
    local.db.commit()
    scan_id, domain, owner_id = scan.id, scan.domain, scan.user_id
    def revoke(*args):
        with Session(local.db.bind) as other:
            owner = other.get(User, owner_id)
            owner.email_verified = False
            other.commit()
        return []
    monkeypatch.setattr(database, 'SessionLocal', lambda: local.db)
    monkeypatch.setattr(restored_runtime, 'verify', revoke)
    score = Mock()
    monkeypatch.setattr(scan_orchestrator, '_score_and_describe', score)
    scan_orchestrator._finalize([build_module_result('headers', [], status='success')], scan_id, domain)
    local.db.expire_all()
    assert local.db.get(Scan, scan_id).status == 'failed'
    assert local.db.query(Report).filter(Report.scan_id == scan_id).count() == 0
    score.assert_not_called()


def test_operator_can_cancel_analysis(local):
    scan = confirmed_scan(local)
    scan.status = 'analysing'
    local.db.commit()
    response = local.client.post(f'/api/scan/{scan.id}/decision', json={'action': 'cancel'})
    assert response.status_code == 200, response.text
    assert response.json()['status'] == 'cancelled'


@pytest.mark.parametrize('stored_profile', [None, 'bounded', 'original'])
def test_status_descriptions_follow_durable_profile_after_config_switch(local, monkeypatch, stored_profile):
    from config import settings
    from tasks.base_task import ORIGINAL_DESCRIPTIONS, SCAN_MODULES
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', stored_profile or 'bounded')
    scan = confirmed_scan(local)
    scan.execution_profile = stored_profile
    local.db.commit()
    local.db.refresh(scan)
    monkeypatch.setattr(settings, 'SCANNER_EXECUTION_PROFILE', 'bounded' if stored_profile == 'original' else 'original')
    response = local.client.get(f'/api/scan/{scan.id}/status')
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload['execution_profile'] == (stored_profile or 'bounded')
    expected = ORIGINAL_DESCRIPTIONS if stored_profile == 'original' else {row['id']: row['description'] for row in SCAN_MODULES}
    assert payload['module_descriptions'] == {module: expected[module] for module in scan.module_statuses}
