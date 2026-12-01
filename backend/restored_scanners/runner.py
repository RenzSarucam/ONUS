"""One original scan per supervised process; no database or broker access."""
from contextlib import redirect_stdout
import json
import os
import signal
import sys
from uuid import UUID


def _parent_guard(parent_pid):
    if type(parent_pid) is not int or parent_pid < 1:
        raise ValueError('Invalid supervisor')
    if os.name == 'posix' and sys.platform.startswith('linux'):
        import ctypes
        def terminate_group(*args):
            os.killpg(os.getpgrp(), signal.SIGKILL)
        signal.signal(signal.SIGTERM, terminate_group)
        if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGTERM, 0, 0, 0) != 0:
            raise RuntimeError('Cannot bind scanner lifetime to supervisor')
        if os.getppid() != parent_pid:
            terminate_group()


def dispatch(request):
    from net_guard import scan_transport_scope
    from scan_target import parse_scan_target
    from restored_scanners import execute, verify
    if request.get('operation') not in {'scan', 'verify'}:
        raise ValueError('Unknown operation')
    if str(UUID(request['scan_id'])) != request['scan_id']:
        raise ValueError('Invalid scan identity')
    target = parse_scan_target(request['target_url'])
    if target.host != request['domain'] or target.url != request['target_url']:
        raise ValueError('Target mismatch')
    mode = request['mode']
    if mode not in {'quick', 'full'}:
        raise ValueError('Unknown scan mode')
    auth = request.get('auth')
    if auth is not None and not isinstance(auth, dict):
        raise ValueError('Invalid target credentials')
    def authorized():
        return os.getppid() == request['parent_pid'] if os.name == 'posix' else True
    with scan_transport_scope(target.host, mode, authorized, target=target), redirect_stdout(sys.stderr):
        if request['operation'] == 'verify':
            return {'findings': verify(request['findings'], target.host, auth=auth)}
        module = request['module']
        if mode == 'quick' and module not in {'headers', 'ssl_tls', 'tech_fingerprint'}:
            raise ValueError('Active module outside Quick scope')
        return execute(module, request['scan_id'], target.host, auth=auth, quick=mode == 'quick')


def main():
    try:
        if os.name == 'posix':
            def soft_deadline(*args):
                from celery.exceptions import SoftTimeLimitExceeded
                raise SoftTimeLimitExceeded()
            signal.signal(signal.SIGUSR1, soft_deadline)
        raw = sys.stdin.buffer.read(16 * 1024 * 1024 + 1)
        if len(raw) > 16 * 1024 * 1024:
            raise ValueError('Input budget exceeded')
        request = json.loads(raw)
        _parent_guard(request['parent_pid'])
        result = dispatch(request)
        sys.stdout.write(json.dumps(result, ensure_ascii=True))
        return 0
    except Exception:
        print('Original scanner process refused or failed', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
