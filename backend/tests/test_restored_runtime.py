"""Original workers require accepted assets and live consent, not just a flag."""
import json
import os
import sys
import time
from types import SimpleNamespace

import pytest

from tasks import restored_runtime as runtime


@pytest.fixture
def accepted(monkeypatch, tmp_path):
    settings = SimpleNamespace(SCANNER_EXECUTION_PROFILE='original', SCANNER_BACKEND='local',
        SCAN_AUTHORIZATION_POLICY='operator_confirmation', SCAN_TIMEOUT_MULTIPLIER=1)
    monkeypatch.setattr(runtime, 'settings', settings)
    monkeypatch.setattr(runtime, 'source_fingerprint', lambda: 'c' * 64)
    image = 'sha256:' + 'a' * 64
    monkeypatch.setenv('ONUS_ORIGINAL_IMAGE_ID', image)
    path = tmp_path / 'runtime.json'
    monkeypatch.setenv('ONUS_ORIGINAL_RUNTIME_MANIFEST', str(path))
    manifest = {'profile': 'onus-original-local-v1', 'accepted': True,
        'image': image, 'source_fingerprint': 'c' * 64,
        'modules': {'nuclei': {'available': True}, 'headers': {'available': True}}}
    path.write_text(json.dumps(manifest))
    return path, manifest


def test_original_availability_requires_matching_accepted_image_and_source(accepted):
    assert runtime.available('nuclei')
    path, manifest = accepted
    for key, value in [('accepted', False), ('image', 'sha256:' + 'b' * 64),
                       ('source_fingerprint', 'd' * 64), ('profile', 'network-none-unix-v1')]:
        changed = {**manifest, key: value}
        path.write_text(json.dumps(changed))
        assert not runtime.available('nuclei')
    assert not runtime.available('unknown')


def test_original_profile_is_local_operator_only(accepted):
    runtime.settings.SCAN_AUTHORIZATION_POLICY = 'managed'
    assert not runtime.available('nuclei')
    runtime.settings.SCAN_AUTHORIZATION_POLICY = 'operator_confirmation'
    runtime.settings.SCANNER_EXECUTION_PROFILE = 'bounded'
    assert not runtime.available('nuclei')


def test_child_environment_excludes_operational_secrets(monkeypatch, tmp_path):
    monkeypatch.setenv('DATABASE_URL', 'postgresql://owner:DB_SECRET@postgres/real')
    monkeypatch.setenv('REDIS_URL', 'redis://:REDIS_SECRET@redis/0')
    monkeypatch.setenv('SECRET_KEY', 'OPERATIONAL_SIGNING_SECRET')
    monkeypatch.setenv('SMTP_PASSWORD', 'MAIL_SECRET')
    monkeypatch.setenv('GITHUB_MODELS_TOKEN', 'AI_SECRET')
    monkeypatch.setenv('ONUS_ORIGINAL_TEMPLATES', '/unaccepted/templates')
    monkeypatch.setenv('ONUS_ORIGINAL_WORDLIST', '/unaccepted/wordlist.txt')
    env = runtime.child_environment(tmp_path)
    serialized = json.dumps(env)
    assert not any(s in serialized for s in ['DB_SECRET', 'REDIS_SECRET',
        'OPERATIONAL_SIGNING_SECRET', 'MAIL_SECRET', 'AI_SECRET'])
    assert env['HOME'] == str(tmp_path)
    assert env['ONUS_ORIGINAL_TEMPLATES'] == '/opt/onus-assets/nuclei'
    assert env['ONUS_ORIGINAL_WORDLIST'] == '/opt/wordlists/common.txt'


def test_supervisor_returns_only_complete_json_after_final_authorization(monkeypatch):
    monkeypatch.setattr(runtime, '_command', lambda: [sys.executable, '-c',
        'import json; print(json.dumps({"module":"headers","status":"success","findings":[]}))'])
    checks = []
    result = runtime.supervise({'module': 'headers'}, lambda: checks.append(True), seconds=3)
    assert result['status'] == 'success'
    assert len(checks) >= 2


def test_supervisor_refuses_before_spawning_when_consent_revoked(monkeypatch):
    monkeypatch.setattr(runtime.subprocess, 'Popen', lambda *a, **kw: pytest.fail('spawned without consent'))
    def revoked():
        raise PermissionError('synthetic revoked authorization')
    with pytest.raises(PermissionError):
        runtime.supervise({'module': 'nuclei'}, revoked, seconds=3)


def test_supervisor_terminates_on_cancellation_while_child_runs(monkeypatch):
    monkeypatch.setattr(runtime, '_command', lambda: [sys.executable, '-c', 'import time; time.sleep(20)'])
    checks = [0]
    def revoked():
        checks[0] += 1
        if checks[0] > 2:
            raise PermissionError('revoked')
    started = time.monotonic()
    with pytest.raises(PermissionError):
        runtime.supervise({'module': 'nuclei'}, revoked, seconds=5)
    assert time.monotonic() - started < 3


def test_supervisor_deadline_is_not_replaced_by_long_original_tool_budget(monkeypatch):
    monkeypatch.setattr(runtime, '_command', lambda: [sys.executable, '-c', 'import time; time.sleep(20)'])
    with pytest.raises(TimeoutError):
        runtime.supervise({'module': 'nuclei'}, lambda: None, seconds=.15)


def test_supervisor_refuses_oversized_output(monkeypatch):
    monkeypatch.setattr(runtime, 'MAX_RESULT_BYTES', 1024)
    monkeypatch.setattr(runtime, '_command', lambda: [sys.executable, '-c', 'print("x"*2048)'])
    with pytest.raises(ValueError):
        runtime.supervise({'module': 'nuclei'}, lambda: None, seconds=3)


def test_original_tool_coverage_and_revision_survive_report_aggregation():
    from analysis.aggregator import aggregate
    coverage = {'missing_tools': [], 'missing_assets': [],
                'tool_runs': [{'tool': 'nuclei', 'status': 'success'}]}
    result = aggregate([{'module': 'nuclei', 'status': 'success', 'findings': [],
        'execution_profile': 'original', 'upstream_revision': 'a' * 40,
        'execution_coverage': coverage}])
    recorded = result['module_execution'][0]
    assert recorded['execution_profile'] == 'original'
    assert recorded['upstream_revision'] == 'a' * 40
    assert recorded['execution_coverage'] == coverage


def test_verification_failure_preserves_findings_not_opted_into_replay(monkeypatch):
    from tasks import auth_store
    monkeypatch.setattr(runtime, 'available', lambda module: True)
    monkeypatch.setattr(auth_store, 'get_scan_auth', lambda scan_id: None)
    mode = SimpleNamespace(target=SimpleNamespace(url='https://fixture.example/'))
    monkeypatch.setattr(runtime, '_load_scope', lambda *a, **kw: mode)
    def failed(*args, **kwargs):
        raise RuntimeError('fixture verifier unavailable')
    monkeypatch.setattr(runtime, 'supervise', failed)
    definitive = {'type': 'sqli_error_based', 'confidence': 'confirmed', 'verifiable': False}
    replay = {'type': 'reflected_xss', 'confidence': 'probable', 'verifiable': True}
    result = runtime.verify('fixture', 'fixture.example', [definitive, replay])
    assert result[0] == definitive
    assert result[1]['confidence'] == 'unverified'
    assert replay['confidence'] == 'probable'


def test_credentialed_replay_refuses_missing_target_credentials(monkeypatch):
    from tasks import dispatch
    import database
    row = SimpleNamespace(status='analysing', execution_profile='original',
        credentialed=True, authorized_modules=['headers'], scan_type='full',
        target_url='https://fixture.example/')
    class Session:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def get(self, *args, **kwargs): return row
    monkeypatch.setattr(database, 'SessionLocal', Session)
    monkeypatch.setattr(dispatch, 'require_scan_scope', lambda *args: None)
    with pytest.raises(PermissionError, match='credentials'):
        runtime._load_scope('12345678-1234-1234-1234-123456789abc', 'fixture.example',
                            'headers', None, verifying=True)


def test_parent_soft_limit_is_reported_as_timeout(monkeypatch):
    from celery.exceptions import SoftTimeLimitExceeded
    from tasks.dispatch import ConfirmedMode
    from scan_target import parse_scan_target
    mode = ConfirmedMode('full', parse_scan_target('https://fixture.example/'))
    monkeypatch.setattr(runtime, 'available', lambda module: True)
    monkeypatch.setattr(runtime, '_load_scope', lambda *args, **kw: mode)
    def timeout(*args, **kw): raise SoftTimeLimitExceeded()
    monkeypatch.setattr(runtime, 'supervise', timeout)
    result = runtime.collect('nuclei', 'fixture', 'fixture.example', mode)
    assert result['status'] == 'timeout'


@pytest.mark.skipif(os.name != 'posix', reason='Linux supervised scanner signals')
def test_supervisor_allows_soft_signal_to_return_existing_findings(monkeypatch):
    script = ('import signal,time,json,sys; '
        'signal.signal(signal.SIGUSR1,lambda *a:(print(json.dumps({"module":"recon","status":"timeout","findings":[{"type":"open_port"}]})),sys.exit(0))); '
        'time.sleep(20)')
    monkeypatch.setattr(runtime, '_command', lambda: [sys.executable, '-c', script])
    result = runtime.supervise({'module': 'recon'}, lambda: None, seconds=2, soft_seconds=.3)
    assert result['status'] == 'timeout' and len(result['findings']) == 1
