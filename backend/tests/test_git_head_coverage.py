"""Git exposure must be corroborated independently of scanner-authored claims."""
import json
from pathlib import Path
import re
import time

import pytest
import yaml

from analysis.contained_tool_parsers import parse_nuclei
from tool_runtime.proxy import JobContext

ORIGIN = 'http://127.0.0.1:8080'
PATH = '/.git/HEAD'


def context():
    return JobContext({'scan_id': '12345678-1234-1234-1234-123456789abc',
        'request_id': '12345678-1234-1234-1234-123456789abd', 'module': 'nuclei',
        'domain': '192.168.1.20', 'target_url': 'https://192.168.1.20:8443/App/',
        'token': 'a' * 64, 'deadline': time.time() + 60, 'api': 'http://backend:8000'})


def record():
    return json.dumps({'template-id': 'onus-git-head', 'matched-at': ORIGIN + PATH,
        'info': {'severity': 'critical'}, 'response': 'TOOL_SECRET'}).encode()


def observed(**changes):
    return {'path': PATH, 'status': 200, 'length': 21, 'sha256': 'a' * 64,
            'headers': {'content-type': 'text/plain'}, 'git_head': True, **changes}


@pytest.mark.parametrize('body', [b'ref: refs/heads/main\n', b'ref: refs/heads/feature/review\r\n',
                                  b'a' * 40 + b'\n', b'b' * 64 + b'\n'])
def test_proxy_recognizes_git_head_without_retaining_content(monkeypatch, tmp_path, body):
    monkeypatch.setattr('tool_runtime.proxy.OBSERVATIONS', str(tmp_path / 'observations.json'))
    job = context()
    job.record(PATH, 200, {'content-type': 'text/plain'}, body)
    saved = json.loads((tmp_path / 'observations.json').read_text())
    assert saved[0]['git_head'] is True
    assert body.decode().strip() not in json.dumps(saved)
    assert saved[0]['length'] == len(body)


@pytest.mark.parametrize('body,status,path', [
    (b'<html>ref: refs/heads/main</html>', 200, PATH),
    (b'ref: refs/heads/main\n<script>secret</script>', 200, PATH),
    (b'ref: refs/heads/main\n', 404, PATH), (b'ref: refs/heads/main\n', 200, '/'),
    (b'ref: refs/heads/../secret\n', 200, PATH), (b'ref: refs/heads/main.lock\n', 200, PATH),
    (b'ref: refs/heads/' + b'x' * 1024, 200, PATH), (b'not found', 200, PATH),
])
def test_proxy_does_not_treat_catchall_error_or_invalid_body_as_git(monkeypatch, tmp_path, body, status, path):
    monkeypatch.setattr('tool_runtime.proxy.OBSERVATIONS', str(tmp_path / 'observations.json'))
    job = context()
    job.record(path, status, {}, body)
    assert not job.observations[0].get('git_head', False)


def test_nuclei_git_path_is_fixed_and_uses_existing_budget():
    job = context()
    assert job.allowed_paths == {'/', PATH}
    assert job.max_requests == 4
    from tool_runtime.runner import invocation
    command, timeout, output, codes = invocation('nuclei')
    templates = command[command.index('-t') + 1].split(',')
    assert templates == ['/opt/onus/csp.yaml', '/opt/onus/git-head.yaml']
    assert '-omit-raw' in command
    assert timeout == 45 and output is None and codes == {0}


def test_git_finding_uses_fixed_evidence_and_deduplicates():
    result = parse_nuclei(record() + b'\n' + record(), 'fixture.example', ORIGIN, [observed()])
    assert len(result) == 1
    finding = result[0]
    assert finding['type'] == 'exposed_git_head'
    assert finding['severity'] == 'Medium'
    assert finding['confidence'] == 'unverified'
    assert PATH in finding['evidence'] and 'TOOL_SECRET' not in json.dumps(result)
    assert 'repository access' in finding['evidence'].lower()


@pytest.mark.parametrize('changes', [{'git_head': False}, {'status': 404}, {'status': 201},
                                    {'truncated': True}, {'length': 1025}])
def test_git_match_requires_complete_bounded_successful_content(changes):
    assert parse_nuclei(record(), 'fixture.example', ORIGIN, [observed(**changes)]) == []


def test_tool_match_without_trusted_content_predicate_is_not_evidence():
    observation = observed()
    del observation['git_head']
    assert parse_nuclei(record(), 'fixture.example', ORIGIN, [observation]) == []


@pytest.mark.parametrize('value', ['true', 1, [], None])
def test_git_content_predicate_must_be_boolean(value):
    with pytest.raises(ValueError):
        parse_nuclei(record(), 'fixture.example', ORIGIN, [observed(git_head=value)])


def test_git_match_cannot_borrow_another_paths_predicate():
    with pytest.raises(ValueError):
        parse_nuclei(record().replace(PATH.encode(), b'/admin'), 'fixture.example', ORIGIN,
                     [observed(path='/admin')])


def test_git_check_refuses_conflicting_bodies_even_when_both_look_like_git():
    with pytest.raises(ValueError):
        parse_nuclei(record(), 'fixture.example', ORIGIN,
                     [observed(), observed(sha256='b' * 64)])


def test_csp_template_cannot_use_git_metadata_as_homepage_evidence():
    forged = json.dumps({'template-id': 'onus-header-csp', 'matched-at': ORIGIN + PATH}).encode()
    with pytest.raises(ValueError):
        parse_nuclei(forged, 'fixture.example', ORIGIN,
            [observed(), observed(path='/', git_head=False,
                                  headers={'content-security-policy': 'present'})])


def test_git_template_and_proxy_share_bounded_body_rules():
    template = yaml.safe_load((Path(__file__).parents[1] / 'tool_runtime/git-head.yaml').read_text())
    assert template['id'] == 'onus-git-head'
    request = template['http'][0]
    assert request['method'] == 'GET' and request['path'] == ['{{BaseURL}}/.git/HEAD']
    assert request['redirects'] is False and request['matchers-condition'] == 'and'
    assert any(m.get('status') == [200] for m in request['matchers'])
    expression = next(m['regex'][0] for m in request['matchers'] if m['type'] == 'regex')
    assert re.fullmatch(expression, 'ref: refs/heads/main\n')
    assert not re.fullmatch(expression, '<html>ref: refs/heads/main</html>')


def test_git_metadata_has_dedicated_confidentiality_only_score_and_remediation():
    from analysis.cvss_scorer import score_finding
    from analysis.ollama_client import _TYPE_REMEDIATION
    finding = {'type': 'exposed_git_head', 'severity': 'Critical', 'confidence': 'unverified'}
    score = score_finding(finding)
    assert score['cvss_vector'] == 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'
    assert score['cvss_score'] == 5.3 and score['severity'] == 'Medium'
    assert score['owasp_category'] == 'A05:2021 - Security Misconfiguration'
    description, remediation = _TYPE_REMEDIATION['exposed_git_head']
    assert 'not established' in description
    assert '.git' in remediation
