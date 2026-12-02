"""ROP report regressions: owned responses only, no target traffic."""
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests
from restored_scanners import headers, webscan


def scan_response(monkeypatch, url='http://10.10.99.81:99/rop/login', cookies=(), status=200):
    response = requests.Response()
    response.url = url
    response.status_code = status
    response._content = b'Owned fixture'
    response.headers.update({'Content-Security-Policy': "default-src 'self'", 'X-Content-Type-Options': 'nosniff'})
    response.raw = SimpleNamespace(headers=SimpleNamespace(getlist=lambda key: list(cookies)))
    monkeypatch.setattr(headers.net_guard, 'resolve_target_url', lambda domain: url)
    monkeypatch.setattr(headers.net_guard, 'guarded_get', lambda *args, **kwargs: response)
    return headers._run_headers('fixture', 'fixture.example')


@pytest.mark.parametrize('url', ['http://fixture.example/app', 'https://10.10.99.81/app'])
def test_hsts_requires_https_dns_host(monkeypatch, url):
    findings = scan_response(monkeypatch, url)
    assert not any(f['type'] == 'missing_hsts' for f in findings)
    assert any(f['type'] == 'hsts_not_applicable' for f in findings)


def test_https_hostname_still_gets_missing_hsts(monkeypatch):
    assert any(f['type'] == 'missing_hsts' for f in scan_response(monkeypatch, 'https://fixture.example/app'))


def test_csrf_cookie_not_treated_as_httponly_session_cookie(monkeypatch):
    findings = scan_response(monkeypatch, cookies=('XSRF-TOKEN=synthetic; Path=/; SameSite=Lax',
        'reorderpro-session=synthetic; Path=/; SameSite=Lax'))
    assert not any(f['type'] == 'cookie_missing_httponly' and 'XSRF-TOKEN' in f['title'] for f in findings)
    assert any(f['type'] == 'cookie_javascript_access' and 'XSRF-TOKEN' in f['title'] for f in findings)
    assert any(f['type'] == 'cookie_missing_httponly' and 'reorderpro-session' in f['title'] for f in findings)
    assert not any(f['type'] == 'cookie_missing_samesite' for f in findings)


def test_cookie_same_site_values_are_preserved(monkeypatch):
    findings = scan_response(monkeypatch, cookies=('session=synthetic; Secure; HttpOnly; SameSite=None',))
    assert not any(f['type'] == 'cookie_missing_samesite' for f in findings)


def test_header_findings_retain_actual_response_scope(monkeypatch):
    findings = scan_response(monkeypatch, 'https://fixture.example/login/', status=403)
    assert findings
    for finding in findings:
        context = finding['details']['response_context']
        assert context['url'] == 'https://fixture.example/login/'
        assert context['http_status'] == 403
        assert context['method'] == 'GET'


def test_alert_urls_never_establish_crawler_discovery_gap():
    value = webscan._js_hidden_endpoints_finding('fixture.example', [],
        [{'endpoint': 'https://fixture.example/app', 'http_status': 200}])
    assert value is None or value['severity'] == 'Informational'
    if value:
        assert 'only visible' not in value['title'].lower()


def test_context_observations_have_no_cvss_or_owasp_risk():
    from analysis.cvss_scorer import score_finding
    for type_ in ('js_hidden_endpoints', 'crawl_coverage_observation', 'hsts_not_applicable',
                  'cookie_javascript_access', 'nikto_header_observation', 'open_port',
                  'subdomain_found', 'exposed_path_403', 'headers_present_summary',
                  'crawled_endpoint_katana'):
        result = score_finding({'type': type_, 'severity': 'Low'})
        assert result['cvss_score'] == 0
        assert result['cvss_vector'] is None
        assert result['severity'] == 'Informational'
        assert not result['owasp_category']


def test_successful_subset_does_not_establish_full_coverage():
    from analysis.report_integrity import coverage_limited
    assert coverage_limited([{'module': 'headers', 'status': 'success'}])
    modules = [{'module': name, 'status': 'success'} for name in
               ('owasp', 'recon', 'nuclei', 'headers', 'ssl_tls', 'webscan',
                'enumeration', 'tech_fingerprint')]
    assert not coverage_limited(modules)


def test_ai_response_context_is_bounded_and_redacted():
    from analysis.ollama_client import _shape_for_prompt
    finding = {'details': {'response_context': {
        'url': 'https://fixture.example/app?access_token=synthetic-secret',
        'method': 'GET', 'http_status': 403,
        'headers': {'content-security-policy': 'x' * 4096, 'set-cookie': 'session=secret'},
        'raw_body': 'not-for-the-model'}}}
    value = _shape_for_prompt([finding])[0]['response_context']
    assert 'synthetic-secret' not in json.dumps(value)
    assert 'raw_body' not in value and 'set-cookie' not in value['headers']
    assert len(value['headers']['content-security-policy']) == 1024


def test_different_response_paths_are_not_merged():
    from analysis.aggregator import aggregate
    base = {'module': 'headers', 'type': 'missing_csp', 'evidence': 'CSP not present',
            'target': 'fixture.example', 'title': 'Missing CSP', 'severity': 'Low'}
    findings = [dict(base, details={'response_context': {'url': url, 'http_status': status, 'method': 'GET'}})
                for url, status in [('https://fixture.example/app', 200), ('https://fixture.example/app/', 403)]]
    result = aggregate([{'module': 'headers', 'status': 'success', 'findings': findings}])
    assert len(result['findings']) == 2


def test_primary_summary_cannot_publish_untrusted_ai_header_claims(monkeypatch):
    from analysis import ollama_client
    from tasks.scan_orchestrator import _score_and_describe
    monkeypatch.setattr(ollama_client, 'analyse', lambda *args: {
        'executive_summary': 'The site is missing Content-Security-Policy and is secure otherwise.',
        'descriptions': {}, 'ai_unavailable': False})
    finding = {'finding_id': 'f1', 'type': 'headers_present_summary', 'module': 'headers',
               'title': 'Observed headers', 'severity': 'Informational',
               'evidence': json.dumps({'content-security-policy': "default-src 'self'"})}
    value = _score_and_describe({'findings': [finding], 'module_execution': [
        {'module': 'webscan', 'status': 'partial', 'tool_statuses': {'zap.sh': 'failed'}}]}, 'fixture.example')
    assert 'site is missing' not in value['executive_summary']
    assert 'secure otherwise' not in value['executive_summary']
    assert 'limited' in value['executive_summary'].lower() or 'incomplete' in value['executive_summary'].lower()


def test_style_inline_policy_is_not_a_script_inline_weakness():
    findings = headers._check_csp("script-src 'self'; style-src 'unsafe-inline'", 'fixture.example')
    assert not any(f['type'] == 'csp_unsafe_inline' for f in findings)


def test_nonce_script_policy_does_not_enable_unsafe_inline_fallback():
    findings = headers._check_csp("script-src 'self' 'nonce-c3ludGhldGlj' 'unsafe-inline'", 'fixture.example')
    assert not any(f['type'] == 'csp_unsafe_inline' for f in findings)


def test_pdf_cover_warns_on_partial_assessment_and_preserves_response_scope(monkeypatch):
    from datetime import datetime, timezone
    from uuid import uuid4
    import weasyprint
    from reports.generator import generate_pdf
    captured = {}
    def renderer(*args, **kwargs):
        captured['html'] = kwargs['string']
        return SimpleNamespace(write_pdf=lambda: b'%PDF-fixture')
    monkeypatch.setattr(weasyprint, 'HTML', renderer)
    scan = SimpleNamespace(id=uuid4(), domain='fixture.example', scan_type='full',
        started_at=datetime.now(timezone.utc), completed_at=datetime.now(timezone.utc))
    finding = {'finding_id': 'f1', 'module': 'headers', 'type': 'missing_csp',
        'title': 'Missing CSP', 'severity': 'Low', 'priority': 4, 'cvss_score': 3.1,
        'evidence': 'Header absent', 'remediation': 'Verify this response.',
        'details': {'response_context': {'url': 'https://fixture.example/login/', 'method': 'GET', 'http_status': 403}}}
    generate_pdf(scan, {'risk_score': 11, 'findings': [finding], 'module_execution': [
        {'module': 'webscan', 'status': 'partial', 'tool_statuses': {'zap.sh': 'failed'}}]}, store_in_db=False)
    html = captured['html']
    assert 'Limited Assessment' in html
    assert 'Observed Findings Score' in html
    assert '>Low Risk<' not in html
    assert 'https://fixture.example/login/' in html and '403' in html
