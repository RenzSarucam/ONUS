"""Report attribution belongs to the operator, without source promotion."""
import io
from pypdf import PdfReader

from reports.generator import generate_pdf
from tests.test_report import _make_analysis, _make_scan


def _pdf_text(pdf):
    return " ".join(" ".join(page.extract_text().split())
                    for page in PdfReader(io.BytesIO(pdf)).pages)


def test_pdf_omits_source_promotion_and_preserves_classification():
    scan = _make_scan()
    text = _pdf_text(generate_pdf(scan, _make_analysis(), store_in_db=False))
    lowered = text.casefold()
    for promotion in ("github.com", "maverickaayush", "developed by", "free to use",
                      "support the repo", "hosted scans are limited"):
        assert promotion not in lowered
    assert str(scan.id) in text
    assert "Confidential" in text
    assert "AUTHORIZEDUSEONLY" in "".join(text.upper().split())


def test_configured_preparer_is_literal_text(monkeypatch):
    from config import settings

    name = '<b>Alex & Morgan</b>'
    monkeypatch.setattr(settings, 'REPORT_PREPARED_BY', name, raising=False)
    text = _pdf_text(generate_pdf(_make_scan(), _make_analysis(), store_in_db=False))
    assert f'Prepared by {name}' in text


def test_blank_preparer_omits_attribution(monkeypatch):
    from config import settings

    monkeypatch.setattr(settings, 'REPORT_PREPARED_BY', '   ', raising=False)
    text = _pdf_text(generate_pdf(_make_scan(), _make_analysis(), store_in_db=False))
    assert 'Prepared by' not in text
