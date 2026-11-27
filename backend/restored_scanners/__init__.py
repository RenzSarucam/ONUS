"""Original ONUS pure scanners; the caller supplies a confirmed transport scope."""
import importlib
import ipaddress
import logging
import os
import shutil
import time
from tasks.base_task import build_module_result
import net_guard
from restored_scanners import process

UPSTREAM_REVISION = '4fd65e68d7e346c13ad46d27548b500af937c046'
TOOLS = {
    'recon': ('nmap', 'subfinder', 'amass', 'httpx', 'naabu', 'whois'),
    'webscan': ('zap.sh', 'katana', 'nikto'),
    'ssl_tls': ('testssl.sh', 'sslscan'),
    'headers': (), 'owasp': (),
    'tech_fingerprint': ('whatweb', 'wafw00f'),
    'nuclei': ('nuclei',), 'enumeration': ('ffuf',),
}


def execute(module, scan_id, domain, auth=None, quick=False):
    if module not in TOOLS:
        raise ValueError('Unknown original scanner module')
    net_guard.require_transport_scope(domain)
    if quick and module not in ('headers', 'ssl_tls', 'tech_fingerprint'):
        raise ValueError('Active module excluded from quick assessment')
    tools = ('whatweb',) if quick and module == 'tech_fingerprint' else TOOLS[module]
    if module == 'recon':
        try:
            ipaddress.ip_address(domain)
            tools = ('nmap', 'httpx', 'naabu')
        except ValueError:
            pass
    missing = [tool for tool in tools if not shutil.which(tool)]
    assets = []
    if module == 'enumeration':
        from restored_scanners.enumeration import _WORDLIST
        from os.path import isfile
        if not isfile(_WORDLIST):
            assets.append(_WORDLIST)
    if module == 'nuclei':
        from restored_scanners.nuclei_scan import TEMPLATE_ROOT, TEMPLATE_CATEGORIES
        for category in TEMPLATE_CATEGORIES:
            path = os.path.join(TEMPLATE_ROOT, category)
            if not os.path.isdir(path):
                assets.append(path)
    records = []
    scanner_errors = []
    class ErrorCapture(logging.Handler):
        def emit(self, record):
            # Structured, bounded diagnostics avoid persisting login credentials
            # that an exception message might contain in a request URL.
            if record.levelno >= logging.ERROR and len(scanner_errors) < 100:
                scanner_errors.append({'component': record.name, 'line': record.lineno})
    handler = ErrorCapture()
    scanner_logger = logging.getLogger('restored_scanners')
    scanner_logger.addHandler(handler)
    token = process._records.set(records)
    start = time.monotonic()
    try:
        if missing and len(missing) == len(tools):
            result = build_module_result(module, [], status='failed', error='Required original tools are unavailable: ' + ', '.join(missing))
        elif assets:
            result = build_module_result(module, [], status='failed', error='Required original assets are unavailable: ' + ', '.join(assets))
        else:
            vendor = importlib.import_module('restored_scanners.' + ('nuclei_scan' if module == 'nuclei' else module))
            kwargs = {'auth': auth}
            if module == 'tech_fingerprint':
                kwargs['quick'] = quick
            result = getattr(vendor, 'scan_' + module)(scan_id, domain, **kwargs)
        failures = [entry for entry in records if entry['status'] != 'success']
        if result['status'] == 'success' and (missing or failures or scanner_errors):
            result['status'] = 'partial' if result['findings'] or any(r['status'] == 'success' for r in records) else 'failed'
            result['error'] = 'Original coverage incomplete; inspect execution_coverage'
        result.update(execution_profile='original', upstream_revision=UPSTREAM_REVISION,
            execution_coverage={'missing_tools': missing, 'missing_assets': assets, 'tool_runs': records, 'scanner_errors': scanner_errors},
            duration_seconds=round(time.monotonic()-start, 2))
        return result
    finally:
        scanner_logger.removeHandler(handler)
        process._records.reset(token)


def verify(findings, domain, auth=None):
    net_guard.require_transport_scope(domain)
    from restored_scanners.verifier import verify_findings
    if not auth:
        return verify_findings(findings)
    from restored_scanners.owasp import _make_session
    with _make_session(auth) as session:
        return verify_findings(findings, session=session)
