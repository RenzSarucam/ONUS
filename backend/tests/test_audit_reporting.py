import pytest
from analysis.aggregator import aggregate
from analysis.cvss_scorer import parse_vector
from reports.sanitization import sanitize_report
from tasks.headers import _analyse_headers
from tests.test_headers import _mock_resp

@pytest.mark.parametrize('same_site', ['Strict', 'Lax', 'sTrIcT'])
def test_complete_analyzer_preserves_samesite(same_site):
    findings = _analyse_headers(_mock_resp({}, [f'session=value; Secure; HttpOnly; SameSite={same_site}']), 'fixture.example')
    assert not any(f['type'] == 'cookie_missing_samesite' for f in findings)

def test_full_evidence_survives_aggregation():
    evidence = 'evidence line\n' * 100
    assert aggregate([{'findings':[{'type':'test','evidence': evidence}]}])['findings'][0]['evidence'] == evidence

def test_structured_credentials_redacted():
    assert sanitize_report({'nested': [{'Authorization':'Bearer secret', 'api_key':'secret', 'session_token':'secret'}]}) == {'nested':[{'Authorization':'[REDACTED]', 'api_key':'[REDACTED]', 'session_token':'[REDACTED]'}]}

@pytest.mark.parametrize('prefix', ['', 'CVSS:3.1/'])
def test_complete_cvss_vector(prefix):
    assert parse_vector(prefix+'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')['AV'] == 'N'

@pytest.mark.parametrize('suffix', ['/extra', 'garbage'])
def test_cvss_trailing_garbage_rejected(suffix):
    with pytest.raises(ValueError): parse_vector('AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'+suffix)


def test_approximate_grouping_preserves_all_members_without_identical_claim():
    rows = [{'type':'fixture', 'target':'fixture.example', 'evidence':str(i)+'x'*700,
             'http_status':200, 'http_size':101} for i in range(6)]
    result = aggregate([{'findings':rows}])['findings'][0]
    assert 'identical' not in result['title']
    assert [member['evidence'] for member in result['details']['members']] == [row['evidence'] for row in rows]
    assert result['details']['matched_paths'] == [row['evidence'] for row in rows]


def test_grouped_remediation_does_not_assume_identical_bodies_or_safe_denial():
    from analysis.ollama_client import _generic_remediation
    description, remediation = _generic_remediation({'details': {'matched_paths': ['/one', '/two']}})
    assert 'exact same HTTP response' not in description
    assert 'No per-path action is needed' not in remediation
    assert 'bodies were not compared' in description


def test_execution_preserves_web_subtool_outcomes_and_image_provenance():
    output = aggregate([{'module':'webscan', 'status':'partial', 'findings':[],
        'tool_statuses': {'zap':'success', 'nikto':'timeout', 'katana':'failed'},
        'tool_images': {'zap':'sha256:'+'a'*64}}])
    execution = output['module_execution'][0]
    assert execution['tool_statuses'] == {'zap':'success', 'nikto':'timeout', 'katana':'failed'}
    assert execution['tool_images']['zap'] == 'sha256:'+'a'*64


def test_findings_contract_preserves_execution_and_structured_evidence():
    from schemas import FindingsResponse
    from tests.test_report import _make_analysis, _finding
    analysis = _make_analysis(findings=[dict(_finding(), target='fixture.example', type='fixture', details={'matched_paths':['/one']}, found_by=['headers'])])
    execution = [{'module':'recon','status':'skipped','not_assessed':['host discovery'],'provenance':{'source':'fixture'}}]
    payload = FindingsResponse(**analysis, module_execution=execution).model_dump()
    assert payload['module_execution'] == execution
    assert payload['findings'][0]['details'] == {'matched_paths':['/one']}
    assert payload['findings'][0]['found_by'] == ['headers']


@pytest.mark.parametrize('status', ['skipped','failed','partial','success'])
def test_zero_findings_pdf_does_not_assert_target_safety(status):
    import io
    from pypdf import PdfReader
    from reports.generator import generate_pdf
    from tests.test_report import _make_scan, _make_analysis
    analysis = _make_analysis()
    analysis['module_execution'] = [{'module':'recon','status':status}]
    pdf = generate_pdf(_make_scan(), analysis, store_in_db=False)
    # PDF line wrapping varies with the installed fonts on Linux and Windows.
    text = ' '.join(' '.join(page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages).split())
    assert 'well-configured' not in text
    assert 'does not establish target safety' in text


def test_long_pdf_evidence_paginated_and_visible():
    import io
    import pdfplumber
    from reports.generator import generate_pdf
    from tests.test_report import _make_scan, _make_analysis, _finding
    evidence = '\n'.join(f'EVIDENCE-LINE-{i:03d}' for i in range(100))
    pdf = generate_pdf(_make_scan(), _make_analysis(findings=[_finding(evidence=evidence)]), store_in_db=False)
    with pdfplumber.open(io.BytesIO(pdf)) as document:
        text = '\n'.join(page.extract_text() or '' for page in document.pages)
        assert 'EVIDENCE-LINE-099' in text
        # All lines must occupy the printable page, not clipped below a box/page.
        words = [word for page in document.pages for word in page.extract_words() if word['text'].startswith('EVIDENCE-LINE-')]
        assert len(words) == 100
        for page in document.pages:
            for word in page.extract_words():
                if word['text'].startswith('EVIDENCE-LINE-'):
                    assert 0 < word['top'] < word['bottom'] < page.height - 20
