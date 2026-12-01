import logging
import os

from config import settings
from tasks.base_task import build_module_result, module_ids_for_mode, module_execution_available

logger = logging.getLogger(__name__)

# Modules whose pure half actually uses an authenticated session (schemas.py's
# AuthConfig, stashed in Redis by routers/scan.py). The dispatcher fetches it
# once and passes it in, so the pure half never reads Redis itself. Every other
# module gets auth=None and ignores the param.
_AUTH_MODULES = {'webscan'}

# The one module whose id ('nuclei') differs from its file name ('nuclei_scan').
# The pure function is still `scan_<id>` (scan_nuclei) - only the import path
# differs. Modal function names also use `scan_<id>` (see modal_app/scanners.py).
_MODULE_FILE = {'nuclei': 'nuclei_scan'}


def _pure_fn(module: str):
    """Lazily import the module's pure `scan_<module>` half (avoids a circular
    import: tasks/<module>.py imports this module for its run_ task)."""
    import importlib
    mod = importlib.import_module(f'tasks.{_MODULE_FILE.get(module, module)}')
    return getattr(mod, f'scan_{module}')


def _get_auth(module: str, scan_id: str):
    if module not in _AUTH_MODULES and module != 'owasp':
        return None
    if module == 'owasp':
        from database import SessionLocal
        from models import Scan
        with SessionLocal() as db:
            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if not scan or getattr(scan, 'execution_profile', None) != 'original':
                return None
    from tasks.auth_store import get_scan_auth
    return get_scan_auth(scan_id)


def require_scan_scope(db, scan, domain, auth):
    from models import User
    from target_policy import can_start_scan

    if scan.authorized is not True or scan.domain != domain or domain != domain.strip().lower().rstrip('.'):
        raise PermissionError("Scan authorization mismatch")
    mode = scan.scan_type
    authenticated = auth is not None
    if scan.credentialed is None or (authenticated and scan.credentialed is not True):
        raise PermissionError("Unknown or inconsistent credential intent")
    profile = getattr(scan, 'execution_profile', None) or 'bounded'
    policy = getattr(scan, 'authorization_policy', None)
    if profile not in ('bounded', 'original') or (profile == 'original' and policy != 'operator_confirmation'):
        raise PermissionError('Invalid execution profile')
    if scan.credentialed and profile != 'original':
        # Login and verifier clients do not yet share a verified transport boundary.
        raise PermissionError("Credentialed execution unavailable")
    policy = getattr(scan, 'authorization_policy', None)
    if policy == 'operator_confirmation':
        from engagements import require_scan_authorization
        require_scan_authorization(db, scan)
        return
    if policy not in (None, 'managed'):
        raise PermissionError('Unknown scan authorization policy')
    if not can_start_scan(domain, mode, authenticated):
        raise PermissionError("Target outside approved scope")
    if domain == 'juiceshop.test' and (
        os.environ.get('ONUS_LOCAL_LAB_JUICESHOP') != '1' or
        (mode != 'quick' and not (mode == 'full' and os.environ.get('ONUS_LAB_FULL') == '1'))
        or authenticated or settings.SCANNER_BACKEND != 'local'
    ):
        raise PermissionError("Local lab scope required")
    import ipaddress
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise PermissionError("IP literal targets are unavailable")
    if settings.REQUIRE_AUTH or policy == 'managed':
        from routers.verify import user_owns_domain
        owner = db.get(User, scan.user_id, populate_existing=True) if scan.user_id else None
        from security import operator_allowed
        if not owner or not owner.email_verified or not operator_allowed(owner.email):
            raise PermissionError("Verified owner required")
        from engagements import require_scan_authorization
        require_scan_authorization(db, scan)


class ExecutionUnavailable(PermissionError):
    """A selected module requires a transport boundary unavailable on this worker."""


class ConfirmedMode(str):
    """Carry the revalidated URL alongside the backward-compatible mode value."""
    def __new__(cls, mode, target, execution_profile='bounded'):
        result = super().__new__(cls, mode)
        result.target = target
        result.execution_profile = execution_profile
        return result


def _authorized_mode(scan_id, domain, module, auth):
    from database import SessionLocal
    from models import Scan

    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan or scan.status != 'running':
            raise PermissionError("No running scan")
        require_scan_scope(db, scan, domain, auth)
        if getattr(scan, 'execution_profile', None) == 'original' and scan.credentialed and module in ('webscan', 'owasp') and auth is None:
            raise PermissionError('Target authentication expired or unavailable')
        if module not in module_ids_for_mode(scan.scan_type):
            raise PermissionError("Module outside approved scope")
        if getattr(scan, 'authorization_policy', None) == 'operator_confirmation':
            if module not in ('headers', 'tech_fingerprint', 'recon', 'owasp', 'ssl_tls',
                              'nuclei', 'enumeration', 'webscan'):
                raise ExecutionUnavailable('This collector has not demonstrated exact URL scope for operator-confirmed jobs')
            from scan_target import parse_scan_target
            return ConfirmedMode(scan.scan_type, parse_scan_target(scan.target_url),
                                 getattr(scan, 'execution_profile', None) or 'bounded')
        if module in ("recon", "owasp"):
            from tasks.bounded_web import enabled
            if not enabled(domain, scan.scan_type):
                raise ExecutionUnavailable("Bounded Full lab scope required")
        if module == "ssl_tls":
            fixture = domain == "tls-fixture.test" and scan.scan_type == "quick" and os.environ.get("ONUS_TLS_FIXTURE") == "1"
            approved_public = domain != "tls-fixture.test" and os.environ.get("ONUS_APPROVED_TLS") == "1"
            if not (fixture or approved_public):
                raise ExecutionUnavailable("Verified TLS collector is not enabled for this profile")
        if module == "tech_fingerprint":
            from tasks.shared_technology import enabled
            if not enabled(domain, scan.scan_type):
                raise ExecutionUnavailable("Shared technology restricted to approved local Quick jobs")
        if not module_execution_available(module):
            raise ExecutionUnavailable("Independent tool egress isolation required")
        # Older live-mounted adapters do not implement this boundary.
        from net_guard import checked_origin
        checked_origin(f"https://{domain}")
        return scan.scan_type
    finally:
        db.close()


def dispatch_scan(module: str, scan_id: str, domain: str, quick: bool = False) -> dict:
    """Run a module's pure half locally or on Modal and return its
    build_module_result envelope. Pure routing - DB status writes stay in the
    run_<module> Celery task (module namespace). Never raises: a Modal
    transport/timeout failure becomes a failed/timeout envelope so the existing
    decision-flow (retry/continue/cancel) still fires.

    quick (tech_fingerprint only) selects WhatWeb-only, skipping WAFW00F's
    active WAF probes — the Quick Assessment profile."""
    try:
        auth = _get_auth(module, scan_id)
        mode = _authorized_mode(scan_id, domain, module, auth)
        target = getattr(mode, 'target', None)
        quick = mode == 'quick'
        if getattr(mode, 'execution_profile', 'bounded') == 'original':
            from tasks.restored_runtime import available, collect
            if not available(module):
                raise ExecutionUnavailable('Original runtime acceptance required')
            if module == 'ssl_tls' and target.scheme != 'https':
                return build_module_result(module, [], status='skipped', error='TLS not applicable to an HTTP target')
            return collect(module, scan_id, domain, mode, auth, quick=quick)
        if module == "tech_fingerprint":
            raise ExecutionUnavailable("Technology execution consumes authorized Headers evidence only")
        if not module_execution_available(module) and not (target is not None and module in ('recon', 'owasp', 'ssl_tls')):
            raise ExecutionUnavailable("Execution unavailable")
        from net_guard import assert_public_host, scan_transport_scope
        if module == "ssl_tls":
            if target is not None and target.scheme != 'https':
                return build_module_result(module, [], status='skipped', error='TLS not applicable to an HTTP target')
            if target is None:
                from tasks.tls_collector import destination
                destination(domain)
        elif target is None:
            assert_public_host(domain)
        if module in ("nuclei", "enumeration", "webscan"):
            from tasks.contained_tool import collect
            return collect(module, scan_id, domain)
        with scan_transport_scope(domain, mode, lambda: _authorized_mode(scan_id, domain, module, auth) == mode, target=target):
            return _pure_fn(module)(scan_id, domain, auth)
    except ExecutionUnavailable as exc:
        return build_module_result(module, [], {}, status="skipped", error=str(exc))
    except Exception as e:
        # A Modal timeout (container hit its function timeout) reports as
        # status='timeout' so the operator sees a timeout, not a generic
        # failure; anything else is 'failed'. Both are non-'success'.
        is_timeout = 'timeout' in type(e).__name__.lower()
        status = 'timeout' if is_timeout else 'failed'
        logger.error("dispatch: module %s %s for scan %s (backend=%s, error=%s)",
                     module, status, scan_id, settings.SCANNER_BACKEND, type(e).__name__)
        return build_module_result(module, [], {}, status=status,
                                   error=f'{type(e).__name__}: module execution refused or failed')
