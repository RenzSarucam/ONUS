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
