"""Offline, fail-closed inventory of an original-profile worker (never scans targets)."""
import argparse
import hashlib
import importlib
import json
from pathlib import Path
import re
import shutil
import subprocess

PROFILE = 'onus-original-local-v1'
TOOL_COMMANDS = {
    'nmap': ['--version'], 'subfinder': ['-version'], 'amass': ['-version'],
    'httpx': ['-version'], 'naabu': ['-version'], 'whois': ['--version'],
    'testssl.sh': ['--version'], 'sslscan': ['--version'],
    'whatweb': ['--version'], 'wafw00f': ['--version'],
    'nuclei': ['-version'], 'ffuf': ['-V'], 'nikto': ['-Version'],
    'katana': ['-version'], 'java': ['-version'],
    'perl': ['-MNet::SSLeay', '-MIO::Socket::SSL', '-e', 'print $Net::SSLeay::VERSION'],
    'zap.sh': ['-cmd', '-dir', '/tmp/onus-zap-inventory', '-version'],
}
CATEGORIES = ('cves', 'vulnerabilities', 'misconfiguration', 'exposed-panels',
              'technologies', 'exposures')
REQUIRED_ASSETS = tuple('nuclei/' + c for c in CATEGORIES) + (
    'nuclei/helpers', 'nuclei/compatibility',
    'wordlists/common.txt', 'wordlists/directories.txt', 'playwright')
MODULE_TOOLS = {
    'recon': ('nmap', 'subfinder', 'amass', 'httpx', 'naabu', 'whois'),
    'ssl_tls': ('testssl.sh', 'sslscan'), 'headers': (), 'owasp': (),
    'tech_fingerprint': ('whatweb', 'wafw00f'), 'nuclei': ('nuclei',),
    'enumeration': ('ffuf',), 'webscan': ('nikto', 'katana', 'java', 'zap.sh', 'perl'),
}
MODULE_ASSETS = {
    'nuclei': tuple('nuclei/' + c for c in CATEGORIES) + ('nuclei/helpers', 'nuclei/compatibility'),
    'enumeration': ('wordlists/common.txt', 'wordlists/directories.txt'),
    'webscan': ('playwright',),
}
PYTHON_SCANNERS = {
    'recon': 'recon', 'webscan': 'webscan', 'ssl_tls': 'ssl_tls',
    'headers': 'headers', 'owasp': 'owasp', 'tech_fingerprint': 'tech_fingerprint',
    'nuclei': 'nuclei_scan', 'enumeration': 'enumeration',
}
for _module in MODULE_TOOLS:
    MODULE_ASSETS[_module] = MODULE_ASSETS.get(_module, ()) + ('python/' + _module,)
REQUIRED_ASSETS += tuple('python/' + module for module in MODULE_TOOLS)


def file_hash(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def tree_hash(root):
    root = Path(root)
    digest = hashlib.sha256()
    for path in sorted((p for p in root.rglob('*') if p.is_file()),
                       key=lambda p: p.relative_to(root).as_posix()):
        digest.update(path.relative_to(root).as_posix().encode() + b'\0')
        digest.update(file_hash(path).encode() + b'\n')
    return digest.hexdigest()


def evaluate(tools, assets, *, image, source_fingerprint=None):
    modules = {}
    for module, required in MODULE_TOOLS.items():
        missing_tools = [t for t in required if not tools.get(t, {}).get('available')]
        missing_assets = [a for a in MODULE_ASSETS.get(module, ())
                          if not assets.get(a, {}).get('valid')]
        modules[module] = {
            'available': not (missing_tools or missing_assets),
            'missing_tools': missing_tools, 'missing_assets': missing_assets,
            'tool_versions': {t: tools.get(t, {}).get('version') for t in required},
            'assets': {a: assets.get(a) for a in MODULE_ASSETS.get(module, ())},
        }
    errors = ['controlled-fixture verification not supplied']
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', image or ''):
        errors.append('immutable image ID required')
    if not source_fingerprint:
        errors.append('source fingerprint missing')
    if not all(value['available'] for value in modules.values()):
        errors.append('mandatory module tools or assets missing')
    return {'profile': PROFILE, 'accepted': False, 'image': image,
            'source_fingerprint': source_fingerprint, 'modules': modules,
            'tools': tools, 'assets': assets, 'acceptance_errors': errors}


def probe_tools():
    result = {}
    for name, arguments in TOOL_COMMANDS.items():
        path = shutil.which(name)
        entry = {'path': path, 'available': False}
        if path:
            try:
                process = subprocess.run([path] + arguments, capture_output=True,
                                         text=True, timeout=30)
                output = re.sub(r'\x1b\[[0-9;]*m', '', process.stdout + process.stderr)
                entry.update(available=process.returncode == 0,
                             version=output.strip()[:4096], exit_code=process.returncode,
                             sha256=file_hash(Path(path).resolve()))
            except (OSError, subprocess.TimeoutExpired) as exc:
                entry['error'] = str(exc)
        result[name] = entry
    return result


def probe_assets(root, lock):
    result = {}
    for name, expected in lock['assets'].items():
        path = root / name
        actual = tree_hash(path) if path.is_dir() else file_hash(path) if path.is_file() else None
        result[name] = {'path': str(path), 'sha256': actual,
                        'valid': bool(actual and actual == expected['sha256'])}
        if path.is_dir():
            result[name]['files'] = sum(p.is_file() for p in path.rglob('*'))
    return result


def validate_templates(root):
    command = ['nuclei', '-validate', '-duc', '-ni', '-no-color', '-ud', str(root)]
    for category in CATEGORIES:
        command.extend(['-t', str(root / category)])
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=180)
        output = result.stdout + result.stderr
        return {'valid': result.returncode == 0, 'exit_code': result.returncode,
                'validation_output': output[-8192:]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'valid': False, 'error': str(exc)[:1024]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--assets-root', type=Path, default=Path('/opt/onus-assets'))
    parser.add_argument('--asset-lock', type=Path, default=Path('/opt/onus-assets/assets.lock.json'))
    parser.add_argument('--source-root', type=Path, default=Path('/app/backend'))
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    assets = probe_assets(args.assets_root, json.loads(args.asset_lock.read_text()))
    assets['nuclei/compatibility'] = validate_templates(args.assets_root / 'nuclei')
    # Browser execution is independently checked by the acceptance harness.
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, args=['--no-sandbox'])
            browser.new_page().set_content('<title>ONUS offline browser check</title>')
            browser.close()
        assets['playwright'] = {'valid': True, 'version': 'browser launch succeeded'}
    except Exception as exc:
        assets['playwright'] = {'valid': False, 'error': str(exc)[:1024]}
    import sys
    sys.path.insert(0, str(args.source_root))
    for module, source in PYTHON_SCANNERS.items():
        try:
            importlib.import_module('restored_scanners.' + source)
            if module == 'webscan':
                # The scanner imports its SDK lazily at daemon connection time.
                importlib.import_module('zapv2')
            assets['python/' + module] = {'valid': True, 'module': 'restored_scanners.' + source}
        except Exception as exc:
            assets['python/' + module] = {'valid': False, 'error': str(exc)[:1024]}
    from tasks.restored_runtime import source_fingerprint
    result = evaluate(probe_tools(), assets, image=args.image,
                      source_fingerprint=source_fingerprint())
    encoded = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        args.output.write_text(encoded + '\n', encoding='utf-8')
    else:
        print(encoded)
    return 0 if all(m['available'] for m in result['modules'].values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())
