import copy
import json
from unittest.mock import Mock

import pytest
import requests

from analysis import ollama_client as ai


def finding(identity='native-1', **fields):
    return {'finding_id': identity, 'type': 'zap_40018', 'module': 'webscan',
            'title': 'Synthetic injection indication', 'evidence': 'fixture-only evidence',
            'priority': 2, 'severity': 'High', 'cvss_score': 7.5,
            'owasp_category': 'A03:2021 - Injection', **fields}


@pytest.fixture
def provider(monkeypatch):
    response = Mock()
    response.json.return_value = {'message': {'content': json.dumps({
        'executive_summary': 'The synthetic fixture needs an input handling review.',
        'findings': [{'finding_id': 'native-1', 'description': 'The fixture returned a database error.',
                      'remediation': '1) Use parameterized database queries. 2) Retest the input.'}]
    })}}
    post = Mock(return_value=response)
    monkeypatch.setattr(ai, '_post_json', post)
    monkeypatch.setattr(ai.settings, 'LLM_PROVIDER', 'ollama')
    monkeypatch.setattr(ai.settings, 'OLLAMA_URL', 'http://ai.fixture.invalid:11434')
    return post, response


def test_analysis_calls_model_and_preserves_input_scores(provider):
    post, _ = provider
    inputs = [finding()]
    before = copy.deepcopy(inputs)
    result = ai.analyse(inputs, 'synthetic.fixture.invalid')
    assert result['ai_unavailable'] is False
    assert 'database error' in result['descriptions']['native-1']['description']
    assert inputs == before
    post.assert_called_once()
    assert post.call_args.args[0].endswith('/api/chat')
    assert post.call_args.kwargs['json']['model'] == ai.settings.OLLAMA_MODEL
    assert post.call_args.kwargs['json']['stream'] is False
    assert post.call_args.kwargs['json']['options'].get('use_mmap') is True


def test_local_ai_uses_short_ids_and_constrained_response_shape(provider):
    post, response = provider
    response.json.return_value = {'message': {'content': json.dumps({
        'executive_summary': 'Synthetic fixture summary.',
        'findings': [{'finding_id': 'F1', 'description': 'The fixture returned an error.',
                      'remediation': '1) Use parameterized database queries.'}]})}}
    original_id = 'native-finding-with-a-long-identifier-0123456789abcdef'
    value = ai.analyse([finding(original_id)], 'synthetic.fixture.invalid')
    assert value['ai_unavailable'] is False
    assert set(value['descriptions']) == {original_id}
    payload = post.call_args.kwargs['json']
    assert '"finding_id": "F1"' in payload['messages'][1]['content']
    assert original_id not in payload['messages'][1]['content']
    schema = payload['format']
    assert schema['required'] == ['executive_summary', 'findings']
    items = schema['properties']['findings']
    assert items['minItems'] == items['maxItems'] == 1
    assert items['items']['properties']['finding_id']['enum'] == ['F1']


def test_large_reports_batch_the_same_selected_ids_and_full_totals(provider):
    post, response = provider
    submitted = []
    def answer(*args, **kwargs):
        content = kwargs['json']['messages'][1]['content']
        shaped = json.JSONDecoder().raw_decode(content.split('Analyze these VAPT findings for synthetic.fixture.invalid: ', 1)[1])[0]
        submitted.extend(row['finding_id'] for row in shaped)
        assert len(shaped) <= 3
        assert '"total_findings": 55' in content
        response.json.return_value = {'message': {'content': json.dumps({
            'executive_summary': 'Summary based on the full scan.',
            'findings': [{'finding_id': row['finding_id'], 'description': 'Concrete evidence.',
                          'remediation': '1) Set the database query parameters.'} for row in shaped]})}}
        return response
    post.side_effect = answer
    result = ai.analyse([finding(str(i)) for i in range(55)], 'synthetic.fixture.invalid')
    assert result['ai_unavailable'] is False
    assert len(submitted) == 50 and set(submitted) == {'F1', 'F2', 'F3'}
    assert set(result['descriptions']) == {str(i) for i in range(50)}


def test_local_report_limit_preserves_priority_and_full_summary_context(provider, monkeypatch):
    monkeypatch.setattr(ai.settings, 'AI_MAX_FINDINGS', 3)
    post, response = provider
    response.json.return_value = {'message': {'content': json.dumps({
        'executive_summary': 'The full report contains other findings too.',
        'findings': [{'finding_id': identity, 'description': 'Concrete evidence.',
                      'remediation': '1) Set the database query parameters.'} for identity in ('b', 'c', 'd')]})}}
    inputs = [finding('a', priority=5), finding('b', priority=1), finding('c', priority=2), finding('d', priority=3)]
    before = copy.deepcopy(inputs)
    result = ai.analyse(inputs, 'synthetic.fixture.invalid')
    assert result['ai_unavailable'] is False
    assert set(result['descriptions']) == {'b', 'c', 'd'}
    assert inputs == before
    content = post.call_args.kwargs['json']['messages'][1]['content']
    assert '"finding_id": "a"' not in content
    assert '"total_findings": 4' in content
    assert '1 additional findings' in content


def test_empty_model_explanations_do_not_claim_ai_success(provider):
    _, response = provider
    response.json.return_value = {'message': {'content': json.dumps({
        'executive_summary': 'A summary alone.', 'findings': []})}}
    assert ai.analyse([finding()], 'synthetic.fixture.invalid')['ai_unavailable'] is True


@pytest.mark.parametrize('payload', [[], {'executive_summary': '', 'findings': []},
    {'executive_summary': {'bad': 'type'}, 'findings': []},
    {'executive_summary': 'summary', 'findings': 'bad'}])
def test_invalid_model_contract_retries_then_falls_back(provider, payload):
    post, response = provider
    response.json.return_value = {'message': {'content': json.dumps(payload)}}
    result = ai.analyse([finding()], 'synthetic.fixture.invalid')
    assert result['ai_unavailable'] is True
    assert result['descriptions']['native-1']['remediation']
    assert post.call_count == ai._JSON_RETRY_ATTEMPTS


def test_timeout_falls_back_without_retries(provider):
    post, _ = provider
    post.side_effect = requests.exceptions.Timeout('secret must not be logged')
    result = ai.analyse([finding()], 'synthetic.fixture.invalid')
    assert result['ai_unavailable'] is True
    post.assert_called_once()


def test_model_cannot_describe_unsent_or_template_findings(provider):
    post, response = provider
    response.json.return_value = {'message': {'content': json.dumps({
        'executive_summary': 'Synthetic fixture summary.', 'findings': [
            {'finding_id': identity, 'description': 'AI text', 'remediation': '1) Set a concrete header.'}
            for identity in ('native-1', 'invented', 'template-1')]
    })}}
    result = ai.analyse([finding(), finding('template-1', type='missing_csp')], 'synthetic.fixture.invalid')
    assert set(result['descriptions']) == {'native-1'}
    content = post.call_args.kwargs['json']['messages'][1]['content']
    assert 'template-1' not in content


def test_prompt_is_bounded_and_retains_full_scan_totals(provider):
    post, _ = provider
    result = ai.analyse([finding(str(i), title='x'*10000, evidence='y'*10000) for i in range(80)],
                        'synthetic.fixture.invalid')
    assert result['ai_unavailable'] is True  # Unrelated model IDs cannot pass.
    content = post.call_args.kwargs['json']['messages'][1]['content']
    assert len(content) < 18000
    assert '80' in content


def test_configured_github_provider_uses_existing_adapter_contract(provider, monkeypatch):
    post, response = provider
    monkeypatch.setattr(ai.settings, 'LLM_PROVIDER', 'github')
    monkeypatch.setattr(ai.settings, 'GITHUB_MODELS_TOKEN', 'synthetic-test-token')
    payload = response.json.return_value['message']['content']
    response.json.return_value = {'choices': [{'message': {'content': payload}}]}
    assert ai.analyse([finding()], 'synthetic.fixture.invalid')['ai_unavailable'] is False
    assert post.call_args.args[0].endswith('/chat/completions')
    assert post.call_args.kwargs['headers']['Authorization'] == 'Bearer synthetic-test-token'


@pytest.mark.parametrize('value', [{'bad': 'type'}, 42, True, [['nested']]])
def test_invalid_prose_is_never_rendered_as_python_repr(provider, value):
    _, response = provider
    response.json.return_value = {'message': {'content': json.dumps({
        'executive_summary': 'Synthetic fixture summary.',
        'findings': [{'finding_id': 'native-1', 'description': value, 'remediation': value}]})}}
    result = ai.analyse([finding()], 'synthetic.fixture.invalid')
    assert result['ai_unavailable'] is True
    assert str(value) not in result['descriptions']['native-1']['description']


@pytest.mark.parametrize('mode', ['normal', 'oversized', 'slow_body', 'slow_headers'])
def test_provider_transport_bounds_actual_loopback_responses(mode):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading
    import time
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_POST(self):
            try:
                if mode == 'slow_headers':
                    self.wfile.write(b'HTTP/1.0 200 OK\r\nX-Slow: ')
                    self.wfile.flush()
                    for _ in range(100):
                        self.wfile.write(b'x')
                        self.wfile.flush()
                        time.sleep(.02)
                    return
                body = b'{"ok": true}' if mode == 'normal' else b'x'*(1048577 if mode == 'oversized' else 100)
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                if mode == 'slow_body':
                    for value in body:
                        self.wfile.write(bytes([value]))
                        self.wfile.flush()
                        time.sleep(.02)
                else:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        started = time.monotonic()
        if mode == 'normal':
            assert ai._post_json(f'http://127.0.0.1:{server.server_port}/api/chat',
                                 json={}, headers={}, timeout=2).json() == {'ok': True}
        else:
            with pytest.raises((ValueError, requests.exceptions.Timeout, OSError, ai.http.client.HTTPException)):
                ai._post_json(f'http://127.0.0.1:{server.server_port}/api/chat', json={}, headers={},
                              timeout=.2 if mode.startswith('slow') else 2)
            assert time.monotonic()-started < 1.5
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)
