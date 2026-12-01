"""Supervised original self-hosted scans, with durable consent revalidation."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from uuid import UUID
from celery.exceptions import SoftTimeLimitExceeded

from config import settings

PROFILE = 'onus-original-local-v1'
MODULES = {'recon', 'webscan', 'ssl_tls', 'headers', 'owasp', 'tech_fingerprint', 'nuclei', 'enumeration'}
MAX_RESULT_BYTES = 8 * 1024 * 1024
_DIGEST = re.compile(r'sha256:[a-f0-9]{64}\Z')
_BASE_SECONDS = {'recon': 1800, 'webscan': 540, 'ssl_tls': 360, 'headers': 180,
                 'owasp': 600, 'tech_fingerprint': 150, 'nuclei': 720, 'enumeration': 280}
_SOFT_SECONDS = {'recon': 1650, 'webscan': 480, 'ssl_tls': 300, 'headers': 300,
                 'owasp': 540, 'tech_fingerprint': 120, 'nuclei': 660, 'enumeration': 220}


def source_fingerprint():
    """Fingerprint executable backend source, independently of Git/dirty state."""
    root = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob('*') if p.suffix in {'.py', '.js'}):
        relative = path.relative_to(root)
        if any(part in {'tests', '__pycache__', '.venv', 'venv'} for part in relative.parts):
            continue
        digest.update(relative.as_posix().encode() + b'\0' + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def available(module):
    if (module not in MODULES or getattr(settings, 'SCANNER_EXECUTION_PROFILE', 'bounded') != 'original'
            or settings.SCANNER_BACKEND != 'local'
            or settings.SCAN_AUTHORIZATION_POLICY != 'operator_confirmation'):
        return False
    try:
        path = Path(os.environ['ONUS_ORIGINAL_RUNTIME_MANIFEST'])
        if path.stat().st_size > 65536:
            return False
        manifest = json.loads(path.read_text(encoding='utf-8-sig'))
        image = os.environ['ONUS_ORIGINAL_IMAGE_ID']
        return (bool(_DIGEST.fullmatch(image)) and manifest.get('profile') == PROFILE
            and manifest.get('accepted') is True and manifest.get('image') == image
            and manifest.get('source_fingerprint') == source_fingerprint()
            and manifest['modules'][module].get('available') is True)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return False


def child_environment(directory):
    """The scanner does not receive platform credentials from the worker."""
    allowed = ('PATH', 'SYSTEMROOT', 'WINDIR', 'PYTHONPATH', 'LANG', 'LC_ALL',
               'SSL_CERT_FILE', 'SSL_CERT_DIR', 'REQUESTS_CA_BUNDLE',
               'ONUS_ORIGINAL_VERIFY_TLS', 'PLAYWRIGHT_BROWSERS_PATH')
    env = {name: os.environ[name] for name in allowed if name in os.environ}
    root = str(Path(__file__).resolve().parents[1])
    env['PYTHONPATH'] = root + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
    env.update(HOME=str(directory), TMPDIR=str(directory), TEMP=str(directory), TMP=str(directory),
        PYTHONDONTWRITEBYTECODE='1', PYTHONUNBUFFERED='1',
        DATABASE_URL=f'postgresql://scanner:{secrets.token_hex(24)}@127.0.0.1:1/no_database',
        REDIS_URL='redis://127.0.0.1:1/0', SECRET_KEY=secrets.token_hex(32),
        REQUIRE_AUTH='true', OPERATOR_EMAILS='child@fixture.invalid',
        SCAN_AUTHORIZATION_POLICY='operator_confirmation', SCANNER_EXECUTION_PROFILE='original',
        SCAN_TIMEOUT_MULTIPLIER=str(settings.SCAN_TIMEOUT_MULTIPLIER), GOMAXPROCS='2',
        ONUS_ORIGINAL_TEMPLATES='/opt/onus-assets/nuclei',
        ONUS_ORIGINAL_WORDLIST='/opt/wordlists/common.txt',
        ZAP_SESSIONS_DIR=str(Path(directory) / 'zap-sessions'))
    if os.name == 'posix':
        env['PATH'] = '/opt/java/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
        env['JAVA_HOME'] = '/opt/java'
    return env


def _command():
    return [sys.executable, '-B', '-m', 'restored_scanners.runner']


def _limits():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024, 32 * 1024 * 1024))


def _kill(process):
    if process is None:
        return
    if os.name == 'posix':
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    elif process.poll() is None:
        process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def supervise(payload, authorized, *, seconds, soft_seconds=None):
    authorized()
    request = json.dumps({**payload, 'parent_pid': os.getpid()}, ensure_ascii=True).encode()
    if len(request) > 2 * MAX_RESULT_BYTES:
        raise ValueError('Original scan input exceeds budget')
    process = None
    with tempfile.TemporaryDirectory(prefix='onus-original-') as work, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            process = subprocess.Popen(_command(), stdin=subprocess.PIPE, stdout=out, stderr=err,
                env=child_environment(work), cwd=work,
                start_new_session=(os.name == 'posix'),
                preexec_fn=_limits if os.name == 'posix' else None)
            process.stdin.write(request)
            process.stdin.close()
            started = time.monotonic()
            deadline = started + seconds
            signalled = False
            while process.poll() is None:
                authorized()
                if max(os.fstat(out.fileno()).st_size, os.fstat(err.fileno()).st_size) > MAX_RESULT_BYTES:
                    raise ValueError('Original scanner output exceeds budget')
                if time.monotonic() >= deadline:
                    raise TimeoutError('Original scanner exceeded its module deadline')
                if (soft_seconds is not None and not signalled and os.name == 'posix'
                        and time.monotonic() - started >= soft_seconds):
                    try:
                        process.send_signal(signal.SIGUSR1)
                    except ProcessLookupError:
                        pass
                    signalled = True
                time.sleep(.1)
            authorized()
            if process.returncode != 0:
                raise RuntimeError('Original scanner process did not finish successfully')
            out.seek(0)
            raw = out.read(MAX_RESULT_BYTES + 1)
            if len(raw) > MAX_RESULT_BYTES or os.fstat(err.fileno()).st_size > MAX_RESULT_BYTES:
                raise ValueError('Original scanner output exceeds budget')
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise ValueError('Original scanner returned invalid envelope')
            return result
        finally:
            _kill(process)


def _load_scope(scan_id, domain, module, auth, *, verifying=False):
    from database import SessionLocal
    from models import Scan
    from scan_target import parse_scan_target
    from tasks.dispatch import ConfirmedMode, require_scan_scope
    identity = UUID(scan_id)
    if str(identity) != scan_id:
        raise PermissionError('Invalid scan identity')
    with SessionLocal() as db:
        scan = db.get(Scan, identity, populate_existing=True)
        allowed_status = {'running', 'analysing'} if verifying else {'running'}
        if (scan is None or scan.status not in allowed_status
                or getattr(scan, 'execution_profile', None) != 'original'
                or module not in (scan.authorized_modules or [])):
            raise PermissionError('Original scanner execution is not currently authorized')
        require_scan_scope(db, scan, domain, auth)
        if verifying and scan.credentialed and auth is None:
            raise PermissionError('Target credentials expired before verification')
        return ConfirmedMode(scan.scan_type, parse_scan_target(scan.target_url))


def collect(module, scan_id, domain, mode, auth=None, *, quick=False):
    from tasks.base_task import build_module_result
    if not available(module):
        return build_module_result(module, [], status='skipped', error='Accepted original scanner runtime is required')
    started = time.monotonic()
    try:
        scope = _load_scope(scan_id, domain, module, auth)
        expected = (str(mode), mode.target.url)
        if (str(scope), scope.target.url) != expected:
            raise PermissionError('Changed original target scope')
        if module == 'ssl_tls' and scope.target.scheme == 'http':
            return build_module_result(module, [], status='skipped', error='TLS not applicable to an HTTP target')
        def recheck():
            if not available(module):
                raise PermissionError('Original runtime acceptance changed')
            current = _load_scope(scan_id, domain, module, auth)
            if (str(current), current.target.url) != expected:
                raise PermissionError('Original scan scope changed')
        scale = settings.SCAN_TIMEOUT_MULTIPLIER
        deadline = min(max(_BASE_SECONDS[module], round(_BASE_SECONDS[module] * scale)),
                       max(_SOFT_SECONDS[module], round(_SOFT_SECONDS[module] * scale)) - 10)
        result = supervise({'operation': 'scan', 'module': module, 'scan_id': scan_id,
            'domain': domain, 'target_url': scope.target.url, 'mode': str(scope),
            'quick': quick, 'auth': auth}, recheck,
            seconds=deadline, soft_seconds=max(1, deadline - 10))
        if (result.get('module') != module or result.get('status') not in {'success', 'partial', 'failed', 'timeout', 'skipped'}
                or not isinstance(result.get('findings'), list)
                or len(result['findings']) > 10000 or any(not isinstance(f, dict) for f in result['findings'])):
            raise ValueError('Original scanner result contract mismatch')
        result.update(source='original_self_hosted', execution_profile='original',
                      duration_seconds=round(time.monotonic() - started, 2), finding_count=len(result['findings']))
        coverage = result.get('execution_coverage') or {}
        statuses = {}
        rank = {'success': 0, 'running': 1, 'failed': 2, 'timeout': 3}
        for run in coverage.get('tool_runs', []):
            tool = Path(run.get('tool', 'unknown')).name
            status = run.get('status', 'failed')
            if rank.get(status, 2) >= rank.get(statuses.get(tool, 'success'), 0):
                statuses[tool] = status
        for tool in coverage.get('missing_tools', []):
            statuses[tool] = 'unavailable'
        result['tool_statuses'] = statuses
        result['assessed'] = list(result.get('assessed') or []) + [tool for tool, state in statuses.items() if state == 'success']
        if module == 'headers' and result['status'] == 'success':
            result['assessed'].append('Security response headers and cookies')
        if module == 'owasp' and result['status'] == 'success':
            result['assessed'].append('Same-origin crawl and original OWASP test families')
        result['not_assessed'] = list(result.get('not_assessed') or []) + [str(asset) for asset in coverage.get('missing_assets', [])]
        if module == 'owasp' and auth is None:
            result['not_assessed'].append('Authenticated IDOR (target credentials not supplied)')
        return result
    except (TimeoutError, subprocess.TimeoutExpired, SoftTimeLimitExceeded):
        return build_module_result(module, [], status='timeout', error='Original scanner exceeded its module deadline')
    except Exception:
        return build_module_result(module, [], status='failed', error='Original scanner authorization or execution failed')


def verify(scan_id, domain, findings):
    """Replay only original read-only evidence while the scan remains authorized."""
    from tasks.auth_store import get_scan_auth
    try:
        if not available('headers'):
            raise PermissionError('Original runtime verification unavailable')
        auth = get_scan_auth(scan_id)
        scope = _load_scope(scan_id, domain, 'headers', auth, verifying=True)
        expected = (str(scope), scope.target.url)
        def recheck():
            if not available('headers'):
                raise PermissionError('Original runtime acceptance changed')
            current = _load_scope(scan_id, domain, 'headers', auth, verifying=True)
            if (str(current), current.target.url) != expected:
                raise PermissionError('Verification scope changed')
        result = supervise({'operation': 'verify', 'scan_id': scan_id, 'domain': domain,
            'target_url': scope.target.url, 'mode': str(scope), 'findings': findings, 'auth': auth},
            recheck, seconds=max(70, round(70 * settings.SCAN_TIMEOUT_MULTIPLIER)))
        verified = result.get('findings')
        if not isinstance(verified, list) or len(verified) != len(findings) or any(not isinstance(f, dict) for f in verified):
            raise ValueError('Verification did not preserve all findings')
        return verified
    except Exception:
        return [{**finding, 'confidence': 'unverified',
                 'verification_note': 'Original evidence verification did not complete'}
                if finding.get('verifiable') else dict(finding) for finding in findings]
