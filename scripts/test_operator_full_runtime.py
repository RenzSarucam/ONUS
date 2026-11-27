"""Exercise real operator-confirmed Full jobs in a disposable, internal-only stack.

Uses existing local images, synthetic identities and a generated HTTP fixture.
The temporary runtime manifest is confined to this fixture stack. No running
installation is changed and no external targets or package downloads are used.
"""
import argparse
import hashlib
import json
from pathlib import Path
from queue import Queue
import secrets
import subprocess
from threading import Thread
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import run_contained_tools as broker

ROOT = Path(__file__).resolve().parents[1]
MODULES = {"recon", "webscan", "ssl_tls", "headers", "owasp",
           "tech_fingerprint", "nuclei", "enumeration"}
SEED = r'''
import json, sys
from database import SessionLocal
from models import User
from security import hash_password
credentials=json.load(sys.stdin)
with SessionLocal() as db:
 db.add(User(email=credentials['email'], email_verified=True,
             password_hash=hash_password(credentials['password'])))
 db.commit()
'''
CLIENT = r'''
import hashlib, http.cookiejar, json, sys, urllib.request, urllib.error
from pathlib import Path
spec=json.load(sys.stdin)
jar=http.cookiejar.LWPCookieJar('/tmp/full-fixture.cookies')
if Path(jar.filename).exists(): jar.load(ignore_discard=True)
opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
body=json.dumps(spec['body']).encode() if 'body' in spec else None
request=urllib.request.Request('http://127.0.0.1:8000'+spec['path'], data=body,
 headers={'Content-Type':'application/json'}, method=spec.get('method', 'GET'))
try: response=opener.open(request, timeout=10)
except urllib.error.HTTPError as error: response=error
raw=response.read(4*1024*1024)
jar.save(ignore_discard=True)
data=({'pdf_bytes':len(raw), 'sha256':hashlib.sha256(raw).hexdigest(),
       'pdf_signature':raw.startswith(b'%PDF-')}
      if response.headers.get_content_type()=='application/pdf'
      else json.loads(raw))
print(json.dumps({'status':response.code, 'data':data}))
'''
INSPECT = r'''
import json, sys
from database import SessionLocal
from models import Scan
with SessionLocal() as db:
 scan=db.get(Scan, sys.stdin.read().strip())
 print(json.dumps({'target_url':scan.target_url, 'raw_findings':scan.raw_findings}))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app-image', default='onus-remediation-qa:20261120-verified')
    parser.add_argument('--proxy-image', default='onus-vapt-api:6aa29cf')
    parser.add_argument('--tool-image', default='onus-vapt-tools:6aa29cf')
    parser.add_argument('--zap-image', default='onus-vapt-zap:6aa29cf')
    parser.add_argument('--https', action='store_true', help='Trust a generated certificate only inside fresh fixture images')
    parser.add_argument('--browser', action='store_true', help='Submit through the real dashboard and download its PDF in Edge')
    parser.add_argument('--frontend-image', default='onus-operator-front:5d49f68')
    parser.add_argument('--fixture-image', default='onus-remediation-qa:20261120-verified')
    parser.add_argument('--login-page-fixture', action='store_true', help='Root redirects; confirmed login page exceeds 64 KiB')
    parser.add_argument('--dynamic-login-fixture', action='store_true', help='Changing HTML/CSP nonces on a large confirmed login page')
    parser.add_argument('--git-head-fixture', action='store_true', help='Require corroborated Git HEAD exposure from the candidate Nuclei profile')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.dynamic_login_fixture:
        args.login_page_fixture = True
    broker.verify_local_engine()
    args.output.mkdir(parents=True, exist_ok=False)
    output = args.output.resolve()
    project = 'onus-full-test-' + uuid.uuid4().hex[:12]
    label = 'io.onus.full-test'
    containers, networks, fixture_images = [], [], []
    browser_process = None
    browser_stderr = None
    summary = {'project': project, 'synthetic_permission_api': False,
               'operational_deployment_changed': False, 'checks': {}}
    docker = broker.docker
    original_run_one = broker.run_one_tool

    def capture_tool(config, job, token, tool):
        raw, observations = original_run_one(config, job, token, tool)
        if tool == 'nuclei' and args.git_head_fixture:
            assert b'refs/heads/synthetic-fixture' not in raw, 'Raw Git content retained by scanner'
            for line in raw.splitlines():
                if line.strip():
                    result = json.loads(line)
                    assert 'request' not in result and 'response' not in result, 'Raw HTTP output retained'
        (output/(tool+'.raw')).write_bytes(raw)
        (output/(tool+'.observations.json')).write_text(json.dumps(observations, indent=2))
        return raw, observations

    broker.run_one_tool = capture_tool

    def image_id(reference):
        return json.loads(docker('image', 'inspect', reference).stdout)[0]['Id']

    def create(service, network, image, command, *, env=None, extra=(), user='1000:1000'):
        name = project + '-' + service
        containers.append(name)
        options = ['--name', name, '--pull', 'never', '--network', network,
                   '--label', label+'='+project,
                   '--label', 'com.docker.compose.project='+project,
                   '--label', 'com.docker.compose.service='+service,
                   '--user', user, '--memory', '768m', '--cpus', '1',
                   '--pids-limit', '128', '--security-opt', 'no-new-privileges:true']
        if user != '0:0':
            options += ['--cap-drop', 'ALL', '--read-only', '--tmpfs', '/tmp:size=192m,mode=1777']
        for key, value in (env or {}).items():
            options += ['--env', key+'='+value]
        docker('create', *options, *extra, '--entrypoint', command[0], image, *command[1:])
        return name

    def connect(service, network, alias=None):
        docker('network', 'connect', *(['--alias', alias] if alias else []), network, service)

    def exec_python(container, source, body=None):
        return docker('exec', '-i', container, 'python', '-B', '-c', source,
                      body=json.dumps(body).encode() if body is not None else b'', timeout=30)

    def api(path, body=None, method='GET', expected=200):
        spec = {'path': path, 'method': method}
        if body is not None:
            spec['body'] = body
        value = json.loads(exec_python(backend, CLIENT, spec).stdout)
        if value['status'] != expected:
            raise AssertionError(f'{method} {path}: {value}')
        return value['data']

    try:
        images = {key: image_id(getattr(args, key)) for key in
                  ('app_image', 'proxy_image', 'tool_image', 'zap_image')}
        summary['images'] = images
        summary['base_images'] = dict(images)
        evidence = ROOT / '.tmp/runtime-evidence-port-6aa29cf/summary.json'
        digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
        manifest = {'profile': 'network-none-unix-v1', 'tools': {
            module: {'image': images['tool_image'], 'accepted': True,
                     'acceptance_sha256': digest,
                     **({'zap_image': images['zap_image']} if module == 'webscan' else {})}
            for module in ('nuclei', 'enumeration', 'webscan')}}
        (output/'fixture-runtime.json').write_text(json.dumps(manifest))
        (output/'registry.json').write_text('{"targets":[]}')
        for kind in ('dashboard', 'database', 'broker', 'lab'):
            name = project+'_'+kind
            networks.append(name)
            docker('network', 'create', '--internal', '--label', label+'='+project,
                   '--label', 'com.docker.compose.project='+project, name)
        dashboard, database, redisnet, lab = networks
        pg_password, redis_password = secrets.token_hex(32), secrets.token_hex(32)
        email, password = 'full-operator@fixture.invalid', secrets.token_hex(24)+'aA9!'
        env = {'DATABASE_URL': f'postgresql://review:{pg_password}@postgres/review',
               'REDIS_URL': f'redis://:{redis_password}@redis:6379/0',
               'SECRET_KEY': secrets.token_hex(32), 'REQUIRE_AUTH': 'true',
               'SCAN_AUTHORIZATION_POLICY': 'operator_confirmation', 'OPERATOR_EMAILS': email,
               'ALLOWED_HOSTS': '127.0.0.1,localhost,backend',
               'PYTHONPATH': '/review/backend', 'PYTHONDONTWRITEBYTECODE': '1',
               'ONUS_SHARED_TECH': '1', 'ONUS_APPROVED_HTTP': '1',
               'ONUS_CONTAINED_TOOLS': 'nuclei,enumeration,webscan',
               'ONUS_TOOL_RUNTIME_MANIFEST': '/fixture/fixture-runtime.json'}
        mounts = ['--workdir', '/review', '--mount',
                  f'type=bind,source={ROOT / "backend"},target=/review/backend,readonly',
                  '--mount', f'type=bind,source={ROOT / "migrations"},target=/review/migrations,readonly',
                  '--mount', f'type=bind,source={ROOT / "alembic.ini"},target=/review/alembic.ini,readonly',
                  '--mount', f'type=bind,source={output},target=/fixture,readonly']
        pg = create('postgres', database, 'postgres:16-alpine', ['docker-entrypoint.sh', 'postgres'],
                    env={'POSTGRES_USER': 'review', 'POSTGRES_DB': 'review', 'POSTGRES_PASSWORD': pg_password},
                    extra=['--network-alias', 'postgres', '--tmpfs', '/var/lib/postgresql/data:size=192m'], user='0:0')
        docker('start', pg)
        for _ in range(40):
            if docker('exec', pg, 'pg_isready', '-U', 'review', '-d', 'review', check=False).returncode == 0:
                break
            time.sleep(.25)
        redis = create('redis', redisnet, 'redis:7-alpine',
                       ['sh', '-c', 'exec redis-server --save "" --appendonly no --requirepass "$REDISCLI_AUTH"'],
                       env={'REDISCLI_AUTH': redis_password},
                       extra=['--network-alias', 'redis', '--tmpfs', '/data:size=32m'])
        fixture = create('fixture', lab, image_id(args.fixture_image), ['python', '-u', '/fixture-target.py'],
                         env={'ONUS_FIXTURE_TLS': '1' if args.https else '0',
                              'ONUS_FIXTURE_LOGIN_PAGE': '1' if args.login_page_fixture else '0',
                              'ONUS_FIXTURE_DYNAMIC_PAGE': '1' if args.dynamic_login_fixture else '0',
                              'ONUS_FIXTURE_GIT_HEAD': '1' if args.git_head_fixture else '0'}, extra=['--mount',
                         f'type=bind,source={ROOT / "scripts/fixtures/operator_full_target.py"},target=/fixture-target.py,readonly'])
        docker('start', fixture)
        if args.https:
            for _ in range(40):
                cert = docker('exec', fixture, 'python', '-c',
                              "import sys;sys.stdout.buffer.write(open('/tmp/fixture-cert.pem','rb').read())", check=False)
                if cert.returncode == 0:
                    break
                time.sleep(.25)
            assert cert.stdout.startswith(b'-----BEGIN CERTIFICATE-----'), 'Fixture certificate unavailable'
            (output/'ca.pem').write_bytes(cert.stdout)
            summary['fixture_certificate_sha256'] = hashlib.sha256(cert.stdout).hexdigest()
            for role in ('app', 'proxy'):
                tag = project+'-'+role+':fixture'
                fixture_images.append(tag)
                dockerfile = output/('Dockerfile.'+role)
                dockerfile.write_text(f'FROM {getattr(args, role+"_image")}\nUSER 0:0\nCOPY ca.pem /fixture-ca.pem\n'
                    'RUN python -c "import certifi,ssl; from pathlib import Path; cert=Path(\'/fixture-ca.pem\').read_bytes(); '
                    'paths={certifi.where(),ssl.get_default_verify_paths().cafile}; '
                    '[Path(p).write_bytes(Path(p).read_bytes()+cert) for p in paths if p]"\nUSER 1000:1000\n')
                docker('build', '--pull=false', '--network=none', '--label', label+'='+project,
                       '-t', tag, '-f', str(dockerfile), str(output), timeout=90)
                images[role+'_image'] = image_id(tag)
        if args.browser:
            edge = project+'_edge'
            networks.append(edge)
            docker('network', 'create', '--label', label+'='+project, edge)
            front = create('frontend', dashboard, image_id(args.frontend_image), ['node', 'server.js'],
                           extra=['--network-alias', 'frontend'])
            ingress = create('ingress', edge, images['app_image'], ['python', '/fixture-ingress.py'],
                             extra=['--publish', '127.0.0.1::8080', '--mount',
                             f'type=bind,source={ROOT / "scripts/acceptance_ingress.py"},target=/fixture-ingress.py,readonly'])
            connect(ingress, dashboard)
            docker('start', front, ingress)
            port = json.loads(docker('inspect', ingress).stdout)[0]['NetworkSettings']['Ports']['8080/tcp'][0]['HostPort']
            browser_base = f'http://127.0.0.1:{port}'
            env.update(APP_URL=browser_base, CORS_ORIGINS=browser_base)
        backend = create('backend', dashboard, images['app_image'],
                         ['python', '-m', 'uvicorn', 'main:app', '--host', '0.0.0.0', '--port', '8000'],
                         env=env, extra=[*mounts, '--network-alias', 'backend'])
        connect(backend, database); connect(backend, redisnet)
        worker = create('worker', database, images['app_image'],
                        ['celery', '-A', 'tasks.celery_app', 'worker', '--concurrency=2',
                         '--prefetch-multiplier=1', '--without-mingle', '--without-gossip'], env=env, extra=mounts)
        connect(worker, redisnet); connect(worker, lab)
        migrate = create('migrate', database, images['app_image'],
                         ['python', '-m', 'alembic', '-c', '/review/alembic.ini', 'upgrade', 'head'],
                         env=env, extra=mounts)
        docker('start', '-a', migrate)
        assert json.loads(docker('inspect', migrate).stdout)[0]['State']['ExitCode'] == 0
        docker('start', redis, backend, worker)
        for _ in range(50):
            ready = docker(
                'exec', backend, 'python', '-c', "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/health/ready').close()", check=False)
            if ready.returncode == 0:
                break
            time.sleep(.5)
        else:
            raise RuntimeError('Disposable API did not become ready')
        exec_python(backend, SEED, {'email': email, 'password': password})
        api('/api/auth/login', {'email': email, 'password': password}, 'POST')
        summary['checks']['authenticated_login'] = True
        capabilities = api('/api/scan/modules')
        assert all(module['execution_available'] for module in capabilities['modules']), capabilities
        summary['checks']['eight_capabilities_available'] = True
        target_ip = json.loads(docker('inspect', fixture).stdout)[0]['NetworkSettings']['Networks'][lab]['IPAddress']
        target_path = '/rop/login?Return=%2Fapp' if args.login_page_fixture else '/App/'
        target = f'{"https" if args.https else "http"}://{target_ip}:8088{target_path}'
        if args.browser:
            browser_stderr = (output/'browser.stderr').open('wb')
            browser_process = subprocess.Popen(['node', str(ROOT/'scripts/fixtures/operator-full-browser.mjs')],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=browser_stderr)
            browser_process.stdin.write(json.dumps({'base': browser_base, 'email': email,
                'password': password, 'target': target, 'output': str(output)}).encode())
            browser_process.stdin.close()
            browser_process.stdin = None
            first_line = Queue()
            Thread(target=lambda: first_line.put(browser_process.stdout.readline()), daemon=True).start()
            line = first_line.get(timeout=60)
            if not line:
                raise RuntimeError('Browser submission failed; see browser.stderr')
            submission = json.loads(line)
        else:
            submission = api('/api/scan', {'domain': target, 'mode': 'full', 'authorized': True,
                             'authorization_policy': 'operator_confirmation'}, 'POST', 202)
        scan_id = str(submission['job_id'])
        summary.update(scan_id=scan_id, target_url=target)
        worker_id = json.loads(docker('inspect', worker).stdout)[0]['Id']
        config = {'project': project, 'worker': worker_id, 'proxy_image': images['proxy_image'],
                  'registry_file': str(output/'registry.json'), 'dashboard_network': dashboard,
                  'target_network': lab}
        broker.verify_host(broker.validate_config(config))
        deadline, last = time.monotonic()+360, None
        with ThreadPoolExecutor(max_workers=broker.MAX_PARALLEL_JOBS) as executor:
            active = {}
            while time.monotonic() < deadline:
                status = api(f'/api/scan/{scan_id}/status')
                if status != last:
                    print(json.dumps({'scan_id': scan_id, 'status': status}), flush=True)
                    last = status
                if status['status'] in ('complete', 'failed', 'awaiting_user_decision'):
                    break
                broker.dispatch_pending(config, executor, active)
                time.sleep(.5)
        summary['status'] = status
        assert status['status'] == 'complete', status
        assert set(status['modules']) == MODULES, status
        assert status['modules']['ssl_tls'] == ('complete' if args.https else 'skipped'), status
        assert all(value in ('complete', 'partial') for module, value in
                   status['modules'].items() if module != 'ssl_tls'), status
        findings = api(f'/api/scan/{scan_id}/findings')
        execution = {entry['module']: entry for entry in findings['module_execution']}
        assert len(findings['module_execution']) == 8, execution
        for module, tools in {'nuclei': ['nuclei'], 'enumeration': ['ffuf'],
                              'webscan': ['zap', 'nikto', 'katana']}.items():
            entry = execution[module]
            assert entry['tool_statuses'] == {tool: 'success' for tool in tools}, entry
            assert entry['source'] == 'live_contained_tool', entry
            assert 0 < entry['request_count'] <= entry['request_budget'], entry
            for tool in tools:
                assert entry['tool_images'][tool] == images['zap_image' if tool == 'zap' else 'tool_image']
        nuclei_matches = [finding for finding in findings['findings'] if finding['type'] == 'missing_csp'
                          and 'nuclei' in finding['found_by']]
        assert bool(nuclei_matches) is (not args.dynamic_login_fixture), findings
        git_matches = [finding for finding in findings['findings'] if finding['type'] == 'exposed_git_head']
        assert bool(git_matches) is args.git_head_fixture, findings
        if args.git_head_fixture:
            assert len(git_matches) == 1 and 'nuclei' in git_matches[0]['found_by'], git_matches
            assert git_matches[0]['severity'] == 'Medium', git_matches
            assert 'refs/heads/synthetic-fixture' not in json.dumps(git_matches), git_matches
        assert any(finding['type'] == 'server_version_exposed' for finding in findings['findings'])
        persisted = json.loads(docker('exec', '-i', backend, 'python', '-B', '-c', INSPECT,
                                     body=scan_id.encode()).stdout)
        assert persisted['target_url'] == target, persisted
        raw = persisted['raw_findings']
        if args.git_head_fixture:
            assert 'refs/heads/synthetic-fixture' not in json.dumps(raw), 'Raw Git content persisted'
            summary['git_head_regression'] = {'finding_count': 1, 'raw_content_persisted': False,
                                             'scanner_raw_http_omitted': True}
        assert 0 < raw['_tool_http_used'] <= 50, raw
        for module in ('nuclei', 'enumeration', 'webscan'):
            assert raw['_tool_leases'][module]['result']['source'] == 'live_contained_tool'
            if module == 'nuclei' and args.dynamic_login_fixture and not args.git_head_fixture:
                assert raw['_tool_leases'][module]['result']['findings'] == []
            else:
                assert raw['_tool_leases'][module]['result']['findings']
        summary['persisted_http_used'] = raw['_tool_http_used']
        if args.login_page_fixture:
            paths = json.loads(exec_python(fixture,
                "import json;print(json.dumps([json.loads(line) for line in open('/tmp/request-paths.jsonl')]))").stdout)
            assert '/rop/login' in paths and '/' not in paths, paths
            summary['login_page_regression'] = {'root_requested': False,
                'login_requests': paths.count('/rop/login'), 'login_body_over_64k': True}
        if args.dynamic_login_fixture:
            summary['dynamic_page_regression'] = {}
            for tool in ('zap','nikto'):
                observations = json.loads((output/(tool+'.observations.json')).read_text())
                digests = {entry['sha256'] for entry in observations if entry['path']=='/'}
                assert len(digests) > 1, (tool, observations)
                summary['dynamic_page_regression'][tool] = {'distinct_homepage_bodies':len(digests),
                    'status':'success'}
            assert 'did not complete successfully' not in findings['incomplete_modules_warning']
        summary['findings'] = findings
        pdf = api(f'/api/scan/{scan_id}/report')
        assert pdf['pdf_signature'] and pdf['pdf_bytes'] > 1000, pdf
        summary['pdf'] = pdf
        if args.browser:
            browser_stdout, _ = browser_process.communicate(timeout=45)
            (output/'browser.stdout').write_bytes(browser_stdout)
            assert browser_process.returncode == 0, 'Browser report failed; see browser.stderr'
            browser_result = json.loads(browser_stdout.strip())
            assert browser_result['browser_passed'] is True
            assert hashlib.sha256((output/'browser-full-report.pdf').read_bytes()).hexdigest() == pdf['sha256']
            summary['browser'] = browser_result
        summary['checks']['real_api_worker_broker_pdf'] = True
        summary['passed'] = True
        print(json.dumps({'passed': True, 'scan_id': scan_id, 'pdf': pdf}), flush=True)
    except Exception as exc:
        summary['passed'] = False
        summary['error'] = str(exc)
        raise
    finally:
        if browser_process is not None and browser_process.poll() is None:
            browser_process.kill()
            browser_process.wait(timeout=10)
        if browser_stderr is not None:
            browser_stderr.close()
        cleanup_errors, evidence_errors = [], []
        for name in reversed(containers):
            try:
                record = json.loads(docker('inspect', name, check=False).stdout or b'[]')
                if record and (record[0]['Config'].get('Labels') or {}).get(label) == project:
                    try:
                        logs = docker('logs', '--tail', '200', name, check=False)
                        (output/(name+'.log')).write_bytes(logs.stdout+logs.stderr)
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
        summary['evidence_errors'] = evidence_errors
        for tag in fixture_images:
            try:
                record = json.loads(docker('image', 'inspect', tag, check=False).stdout or b'[]')
                if record and (record[0]['Config'].get('Labels') or {}).get(label) == project:
                    docker('image', 'rm', tag)
            except Exception as exc:
                cleanup_errors.append({'resource': tag, 'error': str(exc)})
        summary['cleanup_errors'] = cleanup_errors
        if cleanup_errors:
            summary['passed'] = False
        (output/'summary.json').write_text(json.dumps(summary, indent=2))
        if cleanup_errors:
            raise RuntimeError('Disposable fixture cleanup needs inspection; see summary.json')


if __name__ == '__main__':
    main()
