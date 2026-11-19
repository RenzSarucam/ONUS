import io
from copy import deepcopy
import pytest
from pypdf import PdfReader
from reports.sanitization import sanitize_report
from reports.generator import generate_pdf
from tests.test_report import _make_scan, _make_analysis, _finding


@pytest.mark.parametrize("evidence", [
    "Authorization: Bearer private-secret",
    "Cookie: session=private-secret",
    'password=private-secret&next=/',
    'https://alice:private-secret@fixture.example/path',
    "contact developer@private.example",
    '{"access_token": "private-secret"}',
])
def test_sensitive_evidence_removed(evidence):
    data = {"findings": [{"evidence": evidence}]}
    original = deepcopy(data)
    sanitized = sanitize_report(data)
    assert "private-secret" not in str(sanitized)
    assert "developer@private.example" not in str(sanitized)
    assert data == original


def test_pdf_identity_and_limits():
    scan = _make_scan()
    analysis = _make_analysis(findings=[_finding()])
    analysis["findings"][0]["evidence"] = "Authorization: Bearer private-secret"
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(
        generate_pdf(scan, analysis, store_in_db=False))).pages)
    assert str(scan.id) in text
    assert "private-secret" not in text
    assert "Review limitations" in text

def test_confidence_summary_describes_evidence_without_inventing_replays():
    from reports.generator import _confidence_breakdown_line
    text = _confidence_breakdown_line({"confirmed":1,"probable":0,"unverified":1},2)
    assert "failed re-verification" not in text
    assert "via automated re-verification" not in text

def test_tls_observation_does_not_receive_weakness_prose():
    from analysis.ollama_client import _generic_remediation
    description,remediation=_generic_remediation({"module":"ssl_tls","type":"tls_session_observation"})
    assert "one certificate-verified" in description.lower()
    assert "weakness" not in description.lower()
    assert "regenerate" not in remediation.lower()


def test_product_advertisement_has_inventory_guidance():
    from analysis.ollama_client import _generic_remediation
    for kind in ("advertised_server","advertised_x_powered_by"):
        description,remediation=_generic_remediation({"module":"tech_fingerprint","type":kind})
        assert "HTTP response header" in description
        assert "installed version" in remediation
