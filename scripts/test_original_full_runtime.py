"""Run original scanners against a disposable synthetic target, never a user target.

Requires an existing immutable candidate image; this script never builds images,
mounts a Docker socket, changes the operational stack or scans a public target.
An inventory can bootstrap a fixture-only manifest, which is never production
acceptance. Reports preserve genuine partial, failed and timeout coverage.
"""
import argparse
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import time
import uuid

from run_contained_tools import docker, verify_local_engine
from test_operator_full_runtime import CLIENT, SEED

ROOT = Path(__file__).resolve().parents[1]
MODULES = {'recon', 'webscan', 'ssl_tls', 'headers', 'owasp', 'tech_fingerprint', 'nuclei', 'enumeration'}
QUICK = {'headers', 'ssl_tls', 'tech_fingerprint'}
INSPECT = r'''
import json, sys
from uuid import UUID
from database import SessionLocal
from models import Scan, Report
from engagements import require_scan_authorization
with SessionLocal() as db:
 scan=db.get(Scan, UUID(sys.stdin.read().strip()))
 require_scan_authorization(db, scan)
 print(json.dumps({'target_url':scan.target_url, 'execution_profile':scan.execution_profile,
  'authorization_policy':scan.authorization_policy, 'credentialed':scan.credentialed,
  'confirmation_valid':True, 'authorized_modules':scan.authorized_modules,
  'report_count':db.query(Report).filter(Report.scan_id==scan.id).count(),
  'status':scan.status.value, 'raw_findings':scan.raw_findings}, default=str))
'''
BROWSER = r'''
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {chromium} from 'playwright-core';
let input='';for await(const chunk of process.stdin)input+=chunk;
const spec=JSON.parse(input),base=new URL(spec.base);
assert.equal(base.hostname,'127.0.0.1');
const browser=await chromium.launch({channel:'msedge',headless:true});
try{
 const context=await browser.newContext({serviceWorkers:'block'});
 await context.route('**/*',r=>new URL(r.request().url()).origin===base.origin?r.continue():r.abort());
 const page=await context.newPage();await page.goto(base.origin+'/sign-in');
 await page.getByLabel('Email',{exact:true}).fill(spec.email);
 await page.getByLabel('Password',{exact:true}).fill(spec.password);
 const login=page.waitForResponse(r=>r.url()===base.origin+'/api/auth/login'&&r.request().method()==='POST');
 await page.getByRole('button',{name:'Sign in',exact:true}).click();assert.equal((await login).status(),200);
 await page.waitForURL(base.origin+'/scans');
 const caps=await context.request.get(base.origin+'/api/scan/modules');
 assert.equal((await caps.json()).execution_profile,'original');
 await page.goto(base.origin+'/scan/'+spec.scan_id+'/report');
 const link=page.getByRole('link',{name:'Download PDF',exact:true});await link.waitFor({state:'visible'});
 const [download]=await Promise.all([page.waitForEvent('download'),link.click()]);
 await download.saveAs(spec.output+'/browser-original-report.pdf');
 const bytes=await readFile(spec.output+'/browser-original-report.pdf');assert.equal(bytes.subarray(0,5).toString(),'%PDF-');
 await page.screenshot({path:spec.output+'/browser-original-report.png',fullPage:true});
 await context.request.post(base.origin+'/api/auth/logout');
 console.log(JSON.stringify({browser_passed:true,pdf_bytes:bytes.length}));
}finally{await browser.close();}
'''
PROCESS_SNAPSHOT = r'''
import json, os, sys
from pathlib import Path
import psutil
spec=json.load(sys.stdin)
groups=set(spec.get('groups', []))
roots=[]
for process in psutil.process_iter(['pid','ppid','name','cmdline','status']):
 try:
  command=process.info['cmdline'] or []
  if '-m' in command and command[command.index('-m')+1]=='restored_scanners.runner':
   roots.append(process)
   groups.add(os.getpgid(process.pid))
 except (psutil.Error, ProcessLookupError, IndexError): pass
def describe(process):
 return {'pid':process.pid,'ppid':process.ppid(),'pgid':os.getpgid(process.pid),
         'name':process.name(),'status':process.status()}
native=[]
names={'nmap','subfinder','amass','httpx','naabu','whois','sslscan','testssl.sh',
       'whatweb','wafw00f','nuclei','ffuf','nikto','nikto.pl','katana','java','zap.sh'}
for root in roots:
 try:
  for child in root.children(recursive=True):
   command=child.cmdline()
   if child.name() in names or any(Path(part).name in names for part in command[:3]):
    native.append(describe(child))
 except (psutil.Error, ProcessLookupError): pass
members=[]
for process in psutil.process_iter():
 try:
  if os.getpgid(process.pid) in groups: members.append(describe(process))
 except (psutil.Error, ProcessLookupError): pass
print(json.dumps({'runners':[describe(root) for root in roots if root.is_running()],
                  'native':native,'groups':sorted(groups),'group_members':members}))
'''


def cancellation_trial(submit, cancel, inspect_scan, processes, *, clock=time.monotonic,
                       sleep=time.sleep, start_timeout=120, cleanup_timeout=30):
    """Cancel only after observing a real native descendant, then prove cleanup."""
    scan_id = submit()
    result = {'scan_id': scan_id, 'passed': False, 'snapshots': []}
    groups = set()
    deadline = clock() + start_timeout
    while clock() < deadline:
        snapshot = processes(groups)
        groups.update(snapshot.get('groups', []))
        if snapshot.get('runners') and snapshot.get('native'):
            result['observed_native_execution'] = snapshot
            break
        sleep(.25)
    else:
        result['error'] = 'No original worker child with an actual native tool was observed before cancellation'
        return result
    cancel(scan_id)
    deadline, quiet_since = clock() + cleanup_timeout, None
    while clock() < deadline:
        persisted = inspect_scan(scan_id)
        snapshot = processes(groups)
        state = {'persisted_status': persisted.get('status'),
                 'report_count': persisted.get('report_count'), **snapshot}
        if not result['snapshots'] or state != result['snapshots'][-1]:
            result['snapshots'].append(state)
        clear = (persisted.get('status') == 'cancelled' and persisted.get('report_count') == 0
                 and not snapshot.get('runners') and not snapshot.get('native')
                 and not snapshot.get('group_members'))
        if clear:
            if quiet_since is None:
                quiet_since = clock()
            elif clock() - quiet_since >= 3:
                result.update(passed=True, persisted_cancelled=True, report_count=0,
                              remaining_runners=0, remaining_group_members=0)
                return result
        else:
            quiet_since = None
        sleep(.5)
    result['error'] = 'Cancellation did not preserve cancelled/no-report state and clear every observed worker tool group'
    return result


def telemetry_delta(before, after):
    result = {}
    for key, value in after.items():
        previous = before.get(key)
        if isinstance(value, int):
            result[key] = value - (previous or 0)
        elif isinstance(value, dict):
            result[key] = telemetry_delta(previous or {}, value)
    return result


def evidence_checks(persisted, findings, selected, stats, *, authenticated=False, tls=True):
    """Separate exercised fixture contracts from unproved real-world coverage."""
    errors = []
    applicable_modules_successful, native_tools_successful = True, True
    execution = {row['module']: row for row in findings.get('module_execution', [])}
    if set(execution) != selected:
        errors.append('Persisted execution does not contain the exact selected modules')
        applicable_modules_successful = False
    if persisted.get('execution_profile') != 'original' or not persisted.get('confirmation_valid'):
        errors.append('Original profile or signed durable confirmation missing')
    tool_runs, limitations = {}, []
    for module in sorted(selected):
        row = execution.get(module, {})
        if module == 'ssl_tls' and not tls:
            if row.get('status') != 'skipped':
                errors.append('HTTP-only TLS module was not recorded as not applicable')
                applicable_modules_successful = False
            limitations.append('TLS execution was not exercised by this HTTP-only run')
            continue
        if row.get('source') != 'original_self_hosted' or row.get('execution_profile') != 'original':
            errors.append(module + ': missing original execution provenance')
            applicable_modules_successful = False
        coverage = row.get('execution_coverage') or row.get('coverage') or {}
        runs = coverage.get('tool_runs', [])
        tool_runs[module] = runs
        if coverage.get('missing_tools') or coverage.get('missing_assets'):
            errors.append(module + ': mandatory tools or assets missing')
            native_tools_successful = False
            applicable_modules_successful = False
        if module not in ('headers', 'owasp') and not runs:
            errors.append(module + ': no actual tool invocations recorded')
            native_tools_successful = False
            applicable_modules_successful = False
        if row.get('not_applicable'):
            limitations.append({'module': module, 'not_applicable': row['not_applicable']})
        if row.get('status') != 'success':
            applicable_modules_successful = False
            errors.append(module + ': applicable module did not succeed (' + str(row.get('status')) + ')')
        if coverage.get('scanner_errors'):
            applicable_modules_successful = False
            errors.append(module + ': original scanner reported internal errors')
        if any(run.get('status') != 'success' for run in runs):
            native_tools_successful = False
            applicable_modules_successful = False
            errors.append(module + ': native tool execution failed or did not finish successfully')
        if row.get('status') != 'success' or coverage.get('scanner_errors') or any(run.get('status') != 'success' for run in runs):
            limitations.append({'module': module, 'status': row.get('status'),
                'tool_statuses': [{k: run[k] for k in ('tool', 'status', 'returncode') if k in run} for run in runs],
                'scanner_errors': coverage.get('scanner_errors', [])})
    families = {finding.get('type') for finding in findings.get('findings', [])}
    for family in ('missing_csp', 'server_version_exposed'):
        if family not in families:
            errors.append('Expected fixture header finding missing: ' + family)
    if 'headers' in selected:
        # The target intentionally emits fixture_observation=public. Its
        # missing HttpOnly attribute is inventory; no session purpose is known.
        observations = [finding for finding in findings.get('findings', [])
            if finding.get('type') == 'cookie_httponly_review'
            and (finding.get('details') or {}).get('cookie_context', {}).get('name') == 'fixture_observation']
        if not observations or any(finding.get('severity') != 'Informational'
                                  or finding.get('cvss_score') != 0 for finding in observations):
            errors.append('Expected unscored public fixture cookie observation missing or incorrectly scored')
    if 'owasp' in selected:
        for family in ('sqli_error_based', 'path_traversal', 'open_redirect'):
            if family not in families:
                errors.append('Expected original OWASP fixture finding missing: ' + family)
        if stats.get('sql_error_responses', 0) == 0 or stats.get('traversal_responses', 0) == 0:
            errors.append('Target telemetry does not demonstrate original SQL/traversal probes')
    if 'nuclei' in selected and not any(isinstance(family, str) and family.startswith('nuclei_') for family in families):
        errors.append('Original Nuclei produced no synthetic exposure finding')
    if 'enumeration' in selected and not any('enumeration' in finding.get('found_by', []) for finding in findings.get('findings', [])):
        errors.append('Original FFUF produced no synthetic path finding')
    if authenticated:
        if persisted.get('credentialed') is not True or 'auth_login_confirmed' not in families:
            errors.append('Original OWASP target login was not confirmed')
        if stats.get('login_successes', 0) < 2 or stats.get('authenticated_search_requests', 0) == 0:
            errors.append('Target telemetry does not demonstrate multiple scanner logins and protected search probes')
    limitations.extend([
        'The fixture has no real database, operating-system file disclosure or executable XSS; all matching bodies are synthetic.',
        'An IP-only internal target cannot establish public DNS, WHOIS, subdomain discovery or external service parity.',
        'No real-world CVE exploitation, comprehensive template coverage or original-functionality parity is implied by module selection.',
    ])
    return {'errors': errors, 'actual_tool_execution': tool_runs, 'finding_families': sorted(f for f in families if f),
            'limitations': limitations, 'full_functionality_demonstrated': False,
            'applicable_modules_successful': applicable_modules_successful,
            'native_tools_successful': native_tools_successful,
            'fixture_checks_passed': not errors}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app-image', required=True, help='Existing tool-enabled candidate; never built or pulled')
    parser.add_argument('--fixture-image', default='onus-remediation-qa:20261120-verified',
        help='Existing Python/cryptography fixture image, independent of scanner dependencies')
    parser.add_argument('--inventory', type=Path, help='Candidate offline inventory JSON; otherwise generate one in network=none')
    parser.add_argument('--frontend-image', help='Existing updated frontend image; required with --browser')
    parser.add_argument('--browser', action='store_true')
    parser.add_argument('--local-ai', action='store_true',
        help='Require real local Ollama/Qwen report analysis through the Docker Desktop host gateway')
    parser.add_argument('--ai-model', choices=('qwen2.5:7b','qwen2.5:3b'), default='qwen2.5:7b')
    parser.add_argument('--ai-max-findings', type=int, choices=range(1, 51), default=50)
    parser.add_argument('--ai-image', help='Existing CPU-only Ollama image; run AI within the isolated Docker stack')
    parser.add_argument('--ai-models', type=Path, default=Path('D:/ONUS-current-local/ai/models'))
    parser.add_argument('--ai-cpus', type=int, choices=(1,2,3,4), default=4)
    parser.add_argument('--ai-memory', choices=('3g','4g'), default='4g')
    parser.add_argument('--ai-repack', action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument('--timeout-multiplier', type=float, choices=(1.5, 2.0, 2.5, 3.0), default=1.5)
    parser.add_argument('--cancel-trial', action='store_true',
        help='First cancel a separate original Full fixture after real native execution; verify no child/group/report remains')
    parser.add_argument('--authenticated', action='store_true', help='Exercise fixture-only credentials in Full mode')
    parser.add_argument('--login-type', choices=('form', 'json'), default='form')
    parser.add_argument('--quick', action='store_true', help='Staging only: original Headers, TLS and WhatWeb; never full acceptance')
    parser.add_argument('--http', action='store_true', help='Explicit staging without TLS; TLS must remain skipped')
    parser.add_argument('--deadline', type=int, default=3300, help='Scan deadline in seconds, maximum 55 minutes')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.browser and not args.frontend_image:
        parser.error('--browser requires --frontend-image')
    if args.local_ai and not args.browser:
        parser.error('--local-ai requires --browser for report acceptance')
    if args.ai_image and not args.local_ai:
        parser.error('--ai-image requires --local-ai')
    if args.authenticated and args.quick:
        parser.error('--authenticated requires Full mode: Quick does not select login-capable collectors')
    if not 60 <= args.deadline <= 3300:
        parser.error('--deadline must be between 60 and 3300 seconds')
    verify_local_engine()
    args.output.mkdir(parents=True, exist_ok=False)
    output = args.output.resolve()
    public = output/'fixture-input'
    public.mkdir()
    project = 'onus-original-test-' + uuid.uuid4().hex[:12]
    label = 'io.onus.original-test'
    containers, networks = [], []
    selected = QUICK if args.quick else MODULES
    mode = 'quick' if args.quick else 'full'
    summary = {'project': project, 'operational_deployment_changed': False,
        'public_targets_scanned': False, 'full_functionality_demonstrated': False,
        'fixture_manifest_is_production_acceptance': False, 'mode': mode,
        'authenticated': args.authenticated, 'checks': {}}
    summary['timeout_multiplier'] = args.timeout_multiplier

    def write(name, value):
        (output/name).write_text(json.dumps(value, indent=2), encoding='utf-8')

    def image_id(reference):
        return json.loads(docker('image', 'inspect', reference).stdout)[0]['Id']

    def create(service, network, image, command, *, env=None, extra=(), user='1000:1000', worker=False,
               memory=None, cpus=None):
        name = project+'-'+service
        containers.append(name)
        options = ['--name', name, '--pull', 'never', '--network', network,
            '--label', label+'='+project, '--user', user,
            '--memory', memory or ('4g' if worker else '768m'), '--cpus', cpus or ('2' if worker else '1'),
            '--pids-limit', '512' if worker else '128', '--security-opt', 'no-new-privileges:true']
        if worker:
            # Native tools can become orphaned during whole-group cancellation.
            # PID 1 must reap them; Celery itself does not reap adopted children.
            options += ['--init']
        if user != '0:0':
            options += ['--cap-drop', 'ALL', '--read-only', '--tmpfs', '/tmp:size=1024m,mode=1777']
        for key, value in (env or {}).items():
            options += ['--env', key+'='+value]
        docker('create', *options, *extra, '--entrypoint', command[0], image, *command[1:])
        return name

    def connect(name, network):
        docker('network', 'connect', network, name)

    def python(name, source, body=None, timeout=30):
        return docker('exec', '-i', name, 'python', '-B', '-c', source,
            body=json.dumps(body).encode() if body is not None else b'', timeout=timeout)

    def api(path, body=None, method='GET', expected=200):
        spec = {'path': path, 'method': method}
        if body is not None:
            spec['body'] = body
        value = json.loads(python(backend, CLIENT, spec).stdout)
        if value['status'] != expected:
            # Never put an authenticated submission body into persisted diagnostics.
            raise AssertionError(f'{method} {path}: HTTP {value["status"]}, expected {expected}')
        return value['data']

    try:
        app_image = image_id(args.app_image)
        summary['app_image'] = app_image
        email = 'original-operator@fixture.invalid'
        password, pg_password, redis_password = [secrets.token_hex(32) for _ in range(3)]
        env = {'DATABASE_URL': f'postgresql://review:{pg_password}@postgres/review',
            'REDIS_URL': f'redis://:{redis_password}@redis:6379/0', 'SECRET_KEY': secrets.token_hex(32),
            'REQUIRE_AUTH': 'true', 'OPERATOR_EMAILS': email,
            'SCAN_AUTHORIZATION_POLICY': 'operator_confirmation', 'SCANNER_EXECUTION_PROFILE': 'original',
            'SCANNER_BACKEND': 'local', 'ALLOWED_HOSTS': '127.0.0.1,localhost,backend',
            'ENABLE_VERIFICATION': 'true', 'SCAN_TIMEOUT_MULTIPLIER': str(args.timeout_multiplier),
            'ONUS_ORIGINAL_IMAGE_ID': app_image, 'ONUS_ORIGINAL_RUNTIME_MANIFEST': '/fixture/runtime.json',
            'ONUS_ORIGINAL_TEMPLATES': '/opt/onus-assets/nuclei', 'ZAP_URL': '',
            'EMAIL_DEV_CONSOLE_OK': 'true', 'OLLAMA_URL': 'http://127.0.0.1:1',
            'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONUNBUFFERED': '1'}
        if args.inventory:
            inventory = json.loads(args.inventory.read_text(encoding='utf-8-sig'))
        else:
            name = create('inventory', 'none', app_image,
                ['python', '/app/scripts/original_runtime_inventory.py', '--image', app_image], env=env)
            result = docker('start', '-a', name, timeout=600, check=False)
            (output/'inventory.stderr').write_bytes(result.stderr[-65536:])
            inventory = json.loads(result.stdout)
            if result.returncode:
                raise AssertionError('Candidate inventory failed; see inventory diagnostics')
        write('inventory.json', inventory)
        if args.local_ai:
            env['OLLAMA_URL'] = 'http://host.docker.internal:11434'
            env['LLM_PROVIDER'] = 'ollama'
            env['OLLAMA_MODEL'] = args.ai_model
            env['AI_MAX_FINDINGS'] = str(args.ai_max_findings)
            summary['ai_model'] = args.ai_model
            summary['ai_max_findings'] = args.ai_max_findings
        assert inventory.get('image') == app_image, 'Inventory belongs to a different candidate image'
        assert inventory.get('profile') == 'onus-original-local-v1', 'Unexpected inventory profile'
        assert set(inventory.get('modules', {})) == MODULES, 'Incomplete candidate inventory'
        assert all(row.get('available') for row in inventory['modules'].values()), 'Mandatory original tool/assets unavailable'
        # Bootstrap only this internal test stack. This is never emitted as an
        # accepted operational manifest or used by the owner's running worker.
        manifest = {**inventory, 'accepted': True, 'fixture_only': True,
            'acceptance_errors': ['Controlled fixture execution is in progress; not production acceptance']}
        (public/'runtime.json').write_text(json.dumps(manifest), encoding='utf-8')
        for kind in ('dashboard', 'database', 'broker', 'lab'):
            name = project+'_'+kind
            networks.append(name)
            docker('network', 'create', '--internal', '--label', label+'='+project, name)
        dashboard, database, redisnet, lab = networks
        ai_network = None
        if args.ai_image:
            assert args.ai_models.is_dir(), 'Local model directory missing'
            ai_network = project+'_ai'
            networks.append(ai_network)
            docker('network', 'create', '--internal', '--label', label+'='+project, ai_network)
            summary['ai_runtime_image'] = image_id(args.ai_image)
            summary['ai_runtime_backend'] = 'contained_ollama'
            summary['ai_cpus'] = args.ai_cpus
            summary['ai_memory'] = args.ai_memory
            summary['ai_repack'] = args.ai_repack
            env['OLLAMA_URL'] = 'http://ai:11434'
            ai = create('ai', ai_network, summary['ai_runtime_image'], ['/usr/bin/ollama', 'serve'],
                env={'HOME': '/tmp', 'OLLAMA_MODELS': '/models', 'OLLAMA_HOST': '0.0.0.0:11434',
                     'OLLAMA_NO_CLOUD': '1', 'OLLAMA_NUM_PARALLEL': '1', 'OLLAMA_MAX_LOADED_MODELS': '1',
                     'OLLAMA_KEEP_ALIVE': '0', 'OLLAMA_CONTEXT_LENGTH': '8192', 'OLLAMA_VULKAN': '0',
                     'LLAMA_ARG_REPACK': '1' if args.ai_repack else '0'},
                memory=args.ai_memory, cpus=str(args.ai_cpus),
                extra=['--network-alias', 'ai', '--mount',
                       f'type=bind,source={args.ai_models.resolve()},target=/models,readonly'])
            docker('start', ai)
            for _ in range(60):
                if docker('exec', '-e', 'OLLAMA_HOST=127.0.0.1:11434', ai, '/usr/bin/ollama', 'list', check=False).returncode == 0:
                    break
                time.sleep(.5)
            else:
                raise RuntimeError('Contained local AI did not start')
        fixture_password = secrets.token_hex(24)
        summary['fixture_image'] = image_id(args.fixture_image)
        fixture = create('fixture', lab, summary['fixture_image'], ['python', '-u', '/fixture-target.py'], env={
            'ONUS_FIXTURE_TLS': '0' if args.http else '1',
            'ONUS_FIXTURE_REQUIRE_AUTH': '1' if args.authenticated else '0',
            'ONUS_FIXTURE_USERNAME': 'fixture-user', 'ONUS_FIXTURE_PASSWORD': fixture_password}, extra=[
            '--network-alias', 'original-fixture.test', '--mount',
            f'type=bind,source={ROOT / "scripts/fixtures/original_full_target.py"},target=/fixture-target.py,readonly'])
        docker('start', fixture)
        target_ip = json.loads(docker('inspect', fixture).stdout)[0]['NetworkSettings']['Networks'][lab]['IPAddress']
        target = f'{"http" if args.http else "https"}://{target_ip}:8088/App/'
        if not args.http:
            for _ in range(60):
                cert = docker(
                    'exec', fixture, 'python', '-c', "from pathlib import Path;print(Path('/tmp/fixture-cert.pem').read_text())", check=False)
                if cert.returncode == 0:
                    break
                time.sleep(.5)
            assert cert.stdout.startswith(b'-----BEGIN CERTIFICATE-----'), 'Fixture certificate was not generated'
            (public/'ca.pem').write_bytes(cert.stdout)
            summary['fixture_certificate_sha256'] = hashlib.sha256(cert.stdout).hexdigest()
            env.update(REQUESTS_CA_BUNDLE='/fixture/ca.pem', SSL_CERT_FILE='/fixture/ca.pem')
        mounts = ['--mount', f'type=bind,source={public},target=/fixture,readonly']
        pg = create('postgres', database, image_id('postgres:16-alpine'), ['docker-entrypoint.sh', 'postgres'],
            env={'POSTGRES_USER': 'review', 'POSTGRES_DB': 'review', 'POSTGRES_PASSWORD': pg_password},
            extra=['--network-alias', 'postgres', '--tmpfs', '/var/lib/postgresql/data:size=256m'], user='0:0')
        docker('start', pg)
        for _ in range(60):
            if docker('exec', pg, 'pg_isready', '-U', 'review', '-d', 'review', check=False).returncode == 0:
                break
            time.sleep(.5)
        else:
            raise RuntimeError('Disposable Postgres did not become ready')
        redis = create('redis', redisnet, image_id('redis:7-alpine'),
            ['sh', '-c', 'exec redis-server --save "" --appendonly no --requirepass "$REDISCLI_AUTH"'],
            env={'REDISCLI_AUTH': redis_password}, extra=['--network-alias', 'redis', '--tmpfs', '/data:size=64m'])
        browser_base = None
        if args.browser:
            summary['frontend_image'] = image_id(args.frontend_image)
            edge = project+'_edge'
            networks.append(edge)
            docker('network', 'create', '--label', label+'='+project, edge)
            front = create('frontend', dashboard, summary['frontend_image'], ['node', 'server.js'],
                extra=['--network-alias', 'frontend'])
            ingress = create('ingress', edge, app_image, ['python', '/fixture-ingress.py'], extra=[
                '--publish', '127.0.0.1::8080', '--mount',
                f'type=bind,source={ROOT / "scripts/acceptance_ingress.py"},target=/fixture-ingress.py,readonly'])
            connect(ingress, dashboard)
            docker('start', front, ingress)
            port = json.loads(docker('inspect', ingress).stdout)[0]['NetworkSettings']['Ports']['8080/tcp'][0]['HostPort']
            browser_base = f'http://127.0.0.1:{port}'
            env.update(APP_URL=browser_base, CORS_ORIGINS=browser_base)
        backend = create('backend', dashboard, app_image,
            ['python', '-m', 'uvicorn', 'main:app', '--host', '0.0.0.0', '--port', '8000'],
            env=env, extra=[*mounts, '--network-alias', 'backend'])
        connect(backend, database)
        connect(backend, redisnet)
        if ai_network:
            connect(backend, ai_network)
        worker = create('worker', database, app_image,
            ['python', '-m', 'celery', '-A', 'tasks.celery_app', 'worker', '--concurrency=4',
             '--prefetch-multiplier=1', '--without-mingle', '--without-gossip', '--loglevel=info'],
            env=env, extra=mounts, worker=True)
        connect(worker, redisnet)
        connect(worker, lab)
        if ai_network:
            connect(worker, ai_network)
        elif args.local_ai:
            # Only this disposable worker gains host access for local inference.
            # Fixture targets and all test-owned state retain their own networks.
            connect(worker, edge)
        migrate = create('migrate', database, app_image,
            ['python', '-m', 'alembic', '-c', '/app/alembic.ini', 'upgrade', 'head'],
            env=env, extra=[*mounts, '--workdir', '/app'])
        docker('start', '-a', migrate, timeout=90)
        assert json.loads(docker('inspect', migrate).stdout)[0]['State']['ExitCode'] == 0, 'Candidate migrations failed'
        docker('start', redis, backend, worker)
        for _ in range(90):
            ready = docker('exec', backend, 'python', '-c',
                "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/health/ready',timeout=3).close()", check=False)
            if ready.returncode == 0:
                break
            time.sleep(.5)
        else:
            raise RuntimeError('Disposable original API did not become ready')
        fingerprint = python(backend, 'from tasks.restored_runtime import source_fingerprint; print(source_fingerprint())').stdout.decode().strip()
        assert fingerprint == inventory.get('source_fingerprint'), 'Candidate source does not match inventory'
        python(backend, SEED, {'email': email, 'password': password})
        api('/api/auth/login', {'email': email, 'password': password}, 'POST')
        caps = api('/api/scan/modules')
        write('capabilities.json', caps)
        assert caps['execution_profile'] == 'original' and caps['authorization_policy'] == 'operator_confirmation', caps
        assert all(row['execution_available'] for row in caps['modules']), caps
        submission = {'domain': target, 'authorized': True, 'mode': mode,
            'authorization_policy': 'operator_confirmation', 'execution_profile': 'original'}
        if args.authenticated:
            origin = target.removesuffix('/App/')
            submission['auth'] = {'login_url': origin+('/api/login' if args.login_type == 'json' else '/login'),
                'username': 'fixture-user', 'password': fixture_password, 'login_type': args.login_type,
                'username_field': 'username', 'password_field': 'password',
                'logged_in_indicator': 'ONUS_FIXTURE_LOGGED_IN',
                'token_json_path': 'authentication.token'}
        if args.cancel_trial:
            trial_submission = {**submission, 'mode': 'full'}
            def inspect_trial(identity):
                return json.loads(docker('exec', '-i', backend, 'python', '-B', '-c', INSPECT, body=identity.encode()).stdout)
            trial = cancellation_trial(
                lambda: str(api('/api/scan', trial_submission, 'POST', 202)['job_id']),
                lambda identity: api(f'/api/scan/{identity}/decision', {'action': 'cancel'}, 'POST'),
                inspect_trial,
                lambda groups: json.loads(python(worker, PROCESS_SNAPSHOT, {'groups': sorted(groups)}).stdout))
            summary['cancellation_trial'] = trial
            write('cancellation-trial.json', trial)
            assert trial['passed'], trial.get('error')
        baseline_stats = json.loads(python(fixture,
            "from pathlib import Path;print(Path('/tmp/original-fixture-stats.json').read_text())").stdout)
        write('target-telemetry-before-main.json', baseline_stats)
        scan_id = str(api('/api/scan', submission, 'POST', 202)['job_id'])
        summary.update(scan_id=scan_id, target_url=target)
        deadline, previous, continued = time.monotonic()+args.deadline, None, False
        transitions = []
        while time.monotonic() < deadline:
            status = api(f'/api/scan/{scan_id}/status')
            if status != previous:
                transitions.append(status)
                write('status-transitions.json', transitions)
                print(json.dumps({'scan_id': scan_id, 'status': status['status'], 'modules': status.get('modules')}), flush=True)
                previous = status
            if status['status'] == 'awaiting_user_decision' and not continued:
                persisted = json.loads(docker('exec', '-i', backend, 'python', '-B', '-c', INSPECT, body=scan_id.encode()).stdout)
                write('before-continue.json', persisted)
                # Preserve genuine failures; continue only to test truthful PDF
                # persistence. There is no retry, status rewrite or rescan.
                summary['continued_with_failed_modules_for_report'] = True
                api(f'/api/scan/{scan_id}/decision', {'action': 'continue'}, 'POST')
                continued = True
            elif status['status'] in ('complete', 'failed', 'cancelled'):
                break
            time.sleep(2)
        else:
            raise TimeoutError('Original fixture reached its bounded scan deadline')
        summary['status'] = status
        persisted = json.loads(docker('exec', '-i', backend, 'python', '-B', '-c', INSPECT, body=scan_id.encode()).stdout)
        write('persisted.json', persisted)
        assert persisted['target_url'] == target, 'Confirmed exact target changed'
        assert set(persisted['authorized_modules']) == selected
        stats = json.loads(python(fixture, "from pathlib import Path;print(Path('/tmp/original-fixture-stats.json').read_text())").stdout)
        write('target-telemetry.json', stats)
        main_stats = telemetry_delta(baseline_stats, stats)
        write('target-telemetry-main-delta.json', main_stats)
        assert status['status'] == 'complete', 'Original scan did not produce a complete report; inspect genuine module failures'
        findings = api(f'/api/scan/{scan_id}/findings')
        write('findings.json', findings)
        if args.local_ai:
            assert findings.get('ai_unavailable') is False, 'Real local AI analysis fell back'
            assert findings.get('executive_summary'), 'AI executive summary missing'
            summary['ai_analysis_passed'] = True
        pdf = api(f'/api/scan/{scan_id}/report')
        assert pdf['pdf_signature'] and pdf['pdf_bytes'] > 1000, pdf
        summary['pdf'] = pdf
        checks = evidence_checks(persisted, findings, selected, main_stats, authenticated=args.authenticated, tls=not args.http)
        summary.update(checks)
        if args.browser:
            result = subprocess.run(['node', '--input-type=module', '-e', BROWSER],
                input=json.dumps({'base': browser_base, 'email': email, 'password': password,
                    'scan_id': scan_id, 'output': str(output)}).encode(),
                cwd=ROOT/'scripts/fixtures', capture_output=True, timeout=120)
            (output/'browser.stderr').write_bytes(result.stderr[-65536:])
            (output/'browser.stdout').write_bytes(result.stdout[-65536:])
            assert result.returncode == 0, 'Original browser report check failed; see browser.stderr'
            summary['browser'] = json.loads(result.stdout)
            actual = hashlib.sha256((output/'browser-original-report.pdf').read_bytes()).hexdigest()
            assert actual == pdf['sha256'], 'Browser and API PDF digests differ'
        summary['checks']['real_api_postgres_redis_celery_pdf'] = True
        summary['checks']['all_eight_selected'] = selected == MODULES
        summary['passed'] = checks['fixture_checks_passed']
        write('summary.json', summary)
        if checks['errors']:
            raise AssertionError('Original fixture contracts failed; inspect summary.json errors and authentic tool coverage')
        print(json.dumps({'fixture_checks_passed': True, 'full_functionality_demonstrated': False,
            'scan_id': scan_id, 'pdf': pdf}), flush=True)
    except BaseException as exc:
        summary['passed'] = False
        summary['error'] = str(exc)
        raise
    finally:
        cleanup_errors, evidence_errors = [], []
        for name in reversed(containers):
            try:
                record = json.loads(docker('inspect', name, check=False).stdout or b'[]')
                if record and (record[0]['Config'].get('Labels') or {}).get(label) == project:
                    try:
                        logs = docker('logs', '--tail', '200', name, check=False)
                        (output/(name+'.log')).write_bytes((logs.stdout+logs.stderr)[-262144:])
                    except Exception as exc:
                        evidence_errors.append({'resource': name, 'error': str(exc)})
                    docker('rm', '-f', '-v', name)
            except Exception as exc:
                cleanup_errors.append({'resource': name, 'error': str(exc)})
        for name in reversed(networks):
            try:
                record = json.loads(docker('network', 'inspect', name, check=False).stdout or b'[]')
                if record and (record[0].get('Labels') or {}).get(label) == project:
                    docker('network', 'rm', name)
            except Exception as exc:
                cleanup_errors.append({'resource': name, 'error': str(exc)})
        summary['cleanup_errors'] = cleanup_errors
        summary['evidence_errors'] = evidence_errors
        if cleanup_errors:
            summary['passed'] = False
        write('summary.json', summary)
        if cleanup_errors:
            raise RuntimeError('Disposable original fixture cleanup needs inspection; see summary.json')


if __name__ == '__main__':
    main()
