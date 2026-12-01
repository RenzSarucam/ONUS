"""Offline regression tests for upstream scanner restoration."""
import importlib
import json
from pathlib import Path
import pytest
import net_guard
from scan_target import parse_scan_target


def test_original_pure_modules_exist_without_celery_registration():
    for name in ('recon', 'webscan', 'ssl_tls', 'headers', 'owasp', 'tech_fingerprint', 'nuclei_scan', 'enumeration', 'auth_login'):
        module = importlib.import_module('restored_scanners.' + name)
        assert not hasattr(module, 'app')


def test_target_resolver_retains_exact_confirmed_url():
    from restored_scanners.compat import resolve_target_url
    target = parse_scan_target('http://example.com:8080/app?q=one')
    with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
        assert resolve_target_url(target.host) == target.url


def test_guarded_session_keeps_auth_cookies_and_rejects_redirect_before_send(monkeypatch):
    from restored_scanners.transport import Session
    target = parse_scan_target('http://example.com:8080/app')
    sent = []
    def send(adapter, request, **kwargs):
        import requests
        sent.append(request)
        response = requests.Response()
        response.status_code = 302
        response.headers['Location'] = 'http://other.example:8080/private'
        response.url = request.url
        response.request = request
        response._content = b''
        response.raw = __import__('io').BytesIO(b'')
        return response
    monkeypatch.setattr('requests.adapters.HTTPAdapter.send', send)
    session = Session()
    session.headers['Authorization'] = 'Bearer secret'
    session.cookies.set('sid', 'secret', domain='example.com')
    with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
        with pytest.raises(net_guard.SsrfBlocked):
            session.get(target.url)
    assert len(sent) == 1
    assert sent[0].headers['Authorization'] == 'Bearer secret'
    assert 'sid=secret' in sent[0].headers['Cookie']
    assert session.trust_env is False


def test_nuclei_timeout_retains_all_streamed_finding_classes(tmp_path, monkeypatch):
    from restored_scanners import nuclei_scan
    out_path = tmp_path / 'nuclei_run.jsonl'
    def timeout(*args, **kwargs):
        out_path.write_text(json.dumps({'template-id': 'CVE-2020-1234', 'info': {'severity': 'critical', 'name': 'CVE', 'classification': {'cve-id': ['CVE-2020-1234']}}}) + '\n' + json.dumps({'template-id': 'exposed-backup', 'info': {'severity': 'high', 'name': 'Backup'}}) + '\n{truncated')
        raise nuclei_scan.subprocess.TimeoutExpired('nuclei', 1)
    monkeypatch.setattr(nuclei_scan, 'output_path', lambda *args: str(out_path))
    monkeypatch.setattr(nuclei_scan.subprocess, 'run', timeout)
    findings = nuclei_scan._run_nuclei('run', 'https://example.com', 'example.com')
    assert [item['type'] for item in findings] == ['nuclei_CVE-2020-1234', 'nuclei_exposed-backup']
    assert findings[0]['cve_id'] == 'CVE-2020-1234'


def test_missing_original_tools_cannot_report_clean_success(monkeypatch):
    import restored_scanners
    monkeypatch.setattr(restored_scanners.shutil, 'which', lambda tool: None)
    target = parse_scan_target('https://example.com/')
    with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
        result = restored_scanners.execute('nuclei', 'run', target.host)
    assert result['status'] == 'failed'
    assert 'nuclei' in result['execution_coverage']['missing_tools']

def test_full_original_profile_allows_traversal_payload_paths_only_in_confirmed_origin():
    from restored_scanners.transport import checked_origin
    target = parse_scan_target('http://example.com:8080/app?q=one')
    with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
        assert checked_origin('http://example.com:8080/..%2f..%2fetc/passwd') == ('http', 'example.com', 8080)
        with pytest.raises(net_guard.SsrfBlocked):
            checked_origin('http://other.example:8080/..%2fetc/passwd')
        with pytest.raises(net_guard.SsrfBlocked):
            checked_origin('http://example.com:8081/..%2fetc/passwd')


def test_original_tls_uses_confirmed_https_port(monkeypatch):
    from restored_scanners import ssl_tls
    target = parse_scan_target('https://example.com:8443/app')
    connections = []
    class Socket:
        def __enter__(self): return self
        def __exit__(self, *args): pass
    monkeypatch.setattr(ssl_tls.net_guard, 'resolve_public_ips', lambda host: ['93.184.216.34'])
    monkeypatch.setattr(ssl_tls.socket, 'create_connection', lambda endpoint, **kw: (connections.append(endpoint), Socket())[1])
    with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
        assert ssl_tls._https_reachable(target.host)
    assert connections == [('93.184.216.34', 8443)]


def test_threaded_original_baselines_keep_approval_context():
    from restored_scanners.compat import ThreadPoolExecutor, resolve_target_url
    target = parse_scan_target('http://example.com:8080/app')
    with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert pool.submit(resolve_target_url, target.host).result() == target.url


def test_passive_original_verifier_imports_without_playwright():
    from restored_scanners.verifier import _merge_url_params
    assert _merge_url_params('http://example.com/?q=old', {'q': 'new'}) == 'http://example.com/?q=new'

def test_tool_capture_is_bounded_and_records_overflow(monkeypatch):
    from restored_scanners import process
    import sys
    records = []
    token = process._records.set(records)
    monkeypatch.setattr(process, 'MAX_OUTPUT_BYTES', 1024)
    try:
        result = process.run([sys.executable, '-c', 'import sys; sys.stdout.write("x"*2048)'], capture_output=True, timeout=10)
    finally:
        process._records.reset(token)
    assert len(result.stdout) == 1024
    assert records[0]['status'] == 'failed'
    assert records[0]['error'] == 'Tool output exceeded capture limit'


def test_enumeration_paths_extend_confirmed_base_before_query(monkeypatch):
    from restored_scanners import enumeration
    seen = []
    class Response:
        status_code = 404
        content = b'not here'
    monkeypatch.setattr(enumeration.net_guard, 'guarded_get', lambda url, **kw: (seen.append(url), Response())[1])
    enumeration._calibrate_baseline('http://example.com:8080/app/?q=one')
    assert len(seen) == 5
    assert all(url.startswith('http://example.com:8080/app/') and url.endswith('?q=one') for url in seen)
    assert all('//app' not in url and 'q=one/' not in url for url in seen)

def test_original_uses_local_zap_without_touching_shared_service(monkeypatch):
    from restored_scanners import webscan
    monkeypatch.setattr(webscan.settings, 'ZAP_URL', 'http://shared-zap:8090')
    started = []
    monkeypatch.setattr(webscan, '_wait_for_zap', lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError('Shared ZAP must not be contacted')))
    monkeypatch.setattr(webscan, '_start_zap', lambda scan_id, port: (started.append(scan_id), None)[1])
    findings, version, disconnected = webscan._run_zap('one', 'example.com', 'https://example.com')
    assert started == ['one']


def test_original_sqli_executes_upstream_error_detection(monkeypatch):
    from restored_scanners import owasp
    import requests
    def request(method, url, **kwargs):
        response = requests.Response()
        response.status_code = 200
        response._content = b'You have an error in your SQL syntax' if "'" in str(kwargs.get('params')) else b'normal page'
        return response
    monkeypatch.setattr(owasp.net_guard, 'guarded_request', request)
    findings = owasp.test_sqli(None, 'http://example.com:8080/app?id=1', 'example.com')
    assert findings[0]['type'] == 'sqli_error_based'
    assert findings[0]['confidence'] == 'confirmed'


def test_original_testssl_parser_preserves_graded_findings(tmp_path):
    from restored_scanners.ssl_tls import _parse_testssl_json
    path = tmp_path / 'tls.json'
    path.write_text(json.dumps([{'id':'heartbleed','severity':'CRITICAL','finding':'Heartbleed vulnerability detected'},{'id':'TLS1_2','severity':'OK','finding':'TLS 1.2 offered'}]))
    findings = _parse_testssl_json(str(path), 'example.com', 'one')
    assert len(findings) == 1
    assert findings[0]['severity'] == 'Critical'
    assert 'heartbleed' in findings[0]['type']

def test_swallowed_original_parser_error_cannot_report_clean_success(tmp_path, monkeypatch):
    import restored_scanners
    from restored_scanners import tech_fingerprint
    path = tmp_path / 'whatweb.json'
    monkeypatch.setattr(tech_fingerprint, 'output_path', lambda *args: str(path))
    monkeypatch.setattr(restored_scanners.shutil, 'which', lambda tool: '/tools/' + tool)
    def corrupt(*args, **kwargs):
        path.write_text('[{"plugins": {"PHP": {"version": [123]}}}]')
    monkeypatch.setattr(tech_fingerprint.subprocess, 'run', corrupt)
    monkeypatch.setattr(tech_fingerprint, 'get_tool_version', lambda *args: 'test-version')
    target = parse_scan_target('https://example.com/')
    with net_guard.scan_transport_scope(target.host, 'quick', lambda: True, target=target):
        result = restored_scanners.execute('tech_fingerprint', 'one', target.host, quick=True)
    assert result['status'] != 'success'


def test_failed_target_login_reports_partial_authenticated_coverage(monkeypatch):
    from restored_scanners import owasp
    from types import SimpleNamespace
    target = parse_scan_target('https://example.com/')
    monkeypatch.setattr(owasp, '_make_session', lambda auth: SimpleNamespace(login_result={'attempted': True, 'outcome': 'failed', 'detail': 'Login failed'}))
    monkeypatch.setattr(owasp, '_discover_urls', lambda *args: [])
    with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
        result = owasp.scan_owasp('one', target.host, auth={'login_url': target.url})
    assert result['status'] == 'partial'
    assert 'authentication' in result['error'].lower()


def test_managed_zap_daemon_shutdown_counts_as_completed_not_failed():
    from restored_scanners import process
    import sys
    records = []
    token = process._records.set(records)
    try:
        child = process.Popen([sys.executable, '-c', 'pass'], stdout=process.DEVNULL, stderr=process.DEVNULL)
        child.wait(timeout=10)
    finally:
        process._records.reset(token)
    assert records[0]['status'] == 'success'

def test_authenticated_browser_replay_uses_original_guarded_session(monkeypatch):
    from restored_scanners import transport
    from types import SimpleNamespace
    import requests
    client = transport.Session()
    client.headers['Authorization'] = 'Bearer token'
    seen = []
    def guarded(method, url, **kwargs):
        seen.append(kwargs.get('session'))
        response = requests.Response()
        response.status_code = 200
        response._content = b'ok'
        return response
    monkeypatch.setattr(transport, 'guarded_request', guarded)
    route = SimpleNamespace(request=SimpleNamespace(method='GET', url='https://example.com/app', all_headers=lambda: {}), fulfill=lambda **kwargs: None, abort=lambda: None)
    transport.fulfill_browser_route(route, session=client)
    assert seen == [client]

def test_json_auth_preserves_login_cookies_and_token_on_same_session(monkeypatch):
    from restored_scanners import auth_login, owasp
    import requests
    def login(method, url, **kwargs):
        client = kwargs.get('session')
        if client is not None:
            client.cookies.set('login_sid', 'owner', domain='example.com')
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"authentication":{"token":"owner-token"}}'
        return response
    monkeypatch.setattr(auth_login.net_guard, 'guarded_request', login)
    client = owasp._make_session({'login_type':'json', 'token_json_path':'authentication.token', 'login_url':'https://example.com/login', 'username_field':'user','password_field':'pass','username':'owner','password':'secret'})
    assert client.cookies.get('login_sid') == 'owner'
    assert client.headers['Authorization'] == 'Bearer owner-token'

@pytest.mark.parametrize('ready,expected', [(False,'failed'), (True,'success')])
def test_daemon_termination_requires_confirmed_readiness(monkeypatch, ready, expected):
    from restored_scanners import process
    from types import SimpleNamespace
    monkeypatch.setattr(process._subprocess.Popen, 'wait', lambda *args, **kwargs: -15)
    child = SimpleNamespace(_record={'status':'running'}, _managed_daemon=True, _daemon_ready=ready, _daemon_stopping=True)
    # Call the method on a real subclass instance without starting a process;
    # the OS wait result is simulated for Linux SIGTERM on this Windows host.
    instance = process.Popen.__new__(process.Popen)
    instance.__dict__.update(child.__dict__)
    instance._child_created = False
    process.Popen.wait(instance)
    assert instance._record['status'] == expected


def test_nuclei_omits_raw_responses_and_embedded_templates(monkeypatch, tmp_path):
    from restored_scanners import nuclei_scan
    commands = []
    monkeypatch.setattr(nuclei_scan.subprocess, 'run', lambda args, **kwargs: commands.append(args))
    monkeypatch.setattr(nuclei_scan, 'output_path', lambda *args: str(tmp_path/'empty.jsonl'))
    nuclei_scan._run_nuclei('one', 'https://example.com/app', 'example.com')
    assert '-omit-raw' in commands[0]
    assert '-omit-template' in commands[0]
    assert commands[0][commands[0].index('-ud')+1] == nuclei_scan.TEMPLATE_ROOT


def test_local_zap_has_private_home_directory(monkeypatch):
    from restored_scanners import webscan
    from types import SimpleNamespace
    commands = []
    monkeypatch.setattr(webscan.shutil, 'which', lambda name: '/tools/zap.sh')
    monkeypatch.setattr(webscan.subprocess, 'Popen', lambda args, **kwargs: (commands.append(args),SimpleNamespace(pid=123))[1])
    webscan._start_zap('one', 12000)
    webscan._start_zap('two', 12001)
    for setting in ('autoupdate.checkOnStart=false', 'autoupdate.downloadNewRelease=false', 'autoupdate.installAddonUpdates=false', 'autoupdate.installScannerRules=false'):
        assert setting in commands[0]
    assert '-dir' in commands[0]
    assert commands[0][commands[0].index('-dir')+1] != commands[1][commands[1].index('-dir')+1]

def test_guarded_session_honors_explicit_ca_without_environment_proxies(monkeypatch):
    from restored_scanners.transport import Session
    monkeypatch.setenv('REQUESTS_CA_BUNDLE', '/approved/test-ca.pem')
    monkeypatch.setenv('HTTPS_PROXY', 'http://untrusted-proxy.invalid:8888')
    client = Session()
    assert client.verify == '/approved/test-ca.pem'
    assert client.trust_env is False


def test_guarded_session_bounds_received_body(monkeypatch):
    from restored_scanners import transport
    import requests
    monkeypatch.setattr(transport, 'MAX_RESPONSE_BYTES', 16, raising=False)
    response = requests.Response()
    response.status_code = 200
    response._content = b'x' * 17
    response.url = 'https://example.com/'
    monkeypatch.setattr('requests.adapters.HTTPAdapter.send', lambda *args, **kw: response)
    target = parse_scan_target('https://example.com/')
    with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
        with pytest.raises(requests.RequestException, match='response exceeded'):
            transport.Session().get(target.url)

@pytest.mark.parametrize('preloaded', [False, True])
def test_guarded_body_bound_applies_to_streamed_and_preloaded_responses(monkeypatch, preloaded):
    from restored_scanners import transport
    import requests
    import io
    monkeypatch.setattr(transport, 'MAX_RESPONSE_BYTES', 16)
    response = requests.Response()
    response.status_code = 200
    response.url = 'https://example.com/'
    if preloaded:
        response._content = b'x' * 17
    else:
        response.raw = io.BytesIO(b'x' * 17)
    monkeypatch.setattr('requests.adapters.HTTPAdapter.send', lambda *args, **kw: response)
    target = parse_scan_target('https://example.com/')
    with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
        with pytest.raises(requests.RequestException, match='response exceeded'):
            transport.Session().get(target.url)


def test_explicit_original_invalid_tls_probe_overrides_configured_ca(monkeypatch):
    from restored_scanners.transport import Session
    import requests
    monkeypatch.setenv('REQUESTS_CA_BUNDLE', '/approved/test-ca.pem')
    received = []
    def send(adapter, request, **kwargs):
        received.append(kwargs['verify'])
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        response._content = b'ok'
        return response
    monkeypatch.setattr('requests.adapters.HTTPAdapter.send', send)
    target = parse_scan_target('https://example.com/')
    with net_guard.scan_transport_scope(target.host, 'full', lambda: True, target=target):
        Session().get(target.url, verify=False)
    assert received == [False]

def test_naabu_uses_valid_connect_mode_without_failed_syn_attempt(tmp_path, monkeypatch):
    from restored_scanners import recon
    from types import SimpleNamespace
    calls = []
    monkeypatch.setattr(recon, 'output_path', lambda filename: str(tmp_path/filename))
    def run(args, **kwargs):
        calls.append(args)
        (tmp_path/'naabu_one.json').write_text('{"host":"app.example.com","port":8080}\n')
        return SimpleNamespace(returncode=0, stderr=b'', stdout=b'')
    monkeypatch.setattr(recon.subprocess, 'run', run)
    findings = recon._run_naabu('one', 'example.com', [{'url':'https://app.example.com'}])
    assert len(calls) == 1
    assert calls[0][calls[0].index('-scan-type')+1] == 'c'
    assert calls[0][calls[0].index('-top-ports')+1] == '1000'
    assert '-sT' not in calls[0]
    assert findings[0]['type'] == 'open_port_naabu'
    assert 'CONNECT' in findings[0]['evidence']

def test_ip_recon_skips_domain_only_tools_and_probes_exact_confirmed_url(monkeypatch):
    from restored_scanners import recon
    target = parse_scan_target('http://192.168.50.5:8080/app?q=one')
    calls = []
    monkeypatch.setattr(recon, '_run_nmap', lambda scan_id, domain: (calls.append(('nmap',domain)),[])[1])
    def httpx(scan_id, domain, targets):
        calls.append(('httpx', targets))
        return [{'url': target.url, 'status_code':200, 'tech':[]}]
    monkeypatch.setattr(recon, '_run_httpx', httpx)
    monkeypatch.setattr(recon, '_run_naabu', lambda scan_id,domain,hosts: (calls.append(('naabu',hosts)),[])[1])
    for name in ('_run_subfinder','_run_amass','_run_whois','_run_dns'):
        monkeypatch.setattr(recon,name,lambda *args: (_ for _ in ()).throw(AssertionError('Domain-only tool ran on an IP')))
    monkeypatch.setattr(recon,'get_tool_version',lambda *args:'test-version')
    with net_guard.scan_transport_scope(target.host,'full',lambda:True,target=target):
        result = recon.scan_recon('one',target.host)
    assert result['status'] == 'success'
    assert ('httpx',[target.url]) in calls
    assert any('WHOIS' in item for item in result['not_applicable'])
    assert set(result['tool_versions']) == {'nmap','httpx','naabu'}


def test_httpx_explicit_input_keeps_scheme_port_path_without_tls_expansion(tmp_path, monkeypatch):
    from restored_scanners import recon
    calls = []
    supplied = []
    monkeypatch.setattr(recon,'output_path',lambda filename:str(tmp_path/filename))
    def run(args, **kwargs):
        calls.append(args)
        supplied.extend(Path(args[args.index('-l')+1]).read_text().splitlines())
    monkeypatch.setattr(recon.subprocess,'run',run)
    recon._run_httpx('one','192.168.50.5',['http://192.168.50.5:8080/app?q=one'])
    assert supplied == ['http://192.168.50.5:8080/app?q=one']
    assert '-no-fallback-scheme' in calls[0]
    assert '-tls-probe' not in calls[0]
    assert '-follow-redirects' not in calls[0]
    assert '-follow-host-redirects' not in calls[0]


def test_ip_recon_inventory_does_not_require_domain_only_binaries(monkeypatch):
    import restored_scanners
    from restored_scanners import recon
    monkeypatch.setattr(restored_scanners.shutil,'which',lambda tool:('/tools/'+tool) if tool in ('nmap','httpx','naabu') else None)
    monkeypatch.setattr(recon,'scan_recon',lambda *args,**kwargs: {'module':'recon','status':'success','findings':[]})
    target = parse_scan_target('http://192.168.50.5:8080/app')
    with net_guard.scan_transport_scope(target.host,'full',lambda:True,target=target):
        result = restored_scanners.execute('recon','one',target.host)
    assert result['status'] == 'success'
    assert result['execution_coverage']['missing_tools'] == []

def test_nuclei_uses_retained_no_interactsh_flag(tmp_path, monkeypatch):
    from restored_scanners import nuclei_scan
    commands = []
    monkeypatch.setattr(nuclei_scan.subprocess, 'run', lambda args, **kwargs: commands.append(args))
    monkeypatch.setattr(nuclei_scan, 'output_path', lambda *args: str(tmp_path/'empty.jsonl'))
    nuclei_scan._run_nuclei('one', 'https://example.com', 'example.com')
    assert '-no-interactsh' in commands[0]
    assert '-disable-interactsh' not in commands[0]


@pytest.mark.parametrize('nested', [False, True])
def test_katana_supported_jsonl_command_parses_flat_and_nested_endpoints(tmp_path, monkeypatch, nested):
    from restored_scanners import webscan
    commands = []
    output = tmp_path/'katana.jsonl'
    monkeypatch.setattr(webscan, 'output_path', lambda *args: str(output))
    endpoint = 'http://example.com:8080/app/js-route'
    def run(args, **kwargs):
        commands.append(args)
        item = {'request': {'endpoint':endpoint,'method':'GET'}, 'response': {'status_code':200}} if nested else {'endpoint':endpoint,'method':'GET','status_code':200}
        output.write_text(json.dumps(item)+'\n')
    monkeypatch.setattr(webscan.subprocess, 'run', run)
    findings = webscan._run_katana('one','example.com','http://example.com:8080/app/')
    assert '-jsonl' in commands[0]
    assert '-json' not in commands[0]
    assert '-omit-body' not in commands[0]  # Native fixture proved this disables JS discovery.
    assert '-jc' in commands[0]
    assert commands[0][commands[0].index('-kf')+1] == 'all'
    assert commands[0][commands[0].index('-d')+1] == '3'
    assert findings[0]['endpoint'] == endpoint
    assert 'Status: 200' in findings[0]['evidence']
