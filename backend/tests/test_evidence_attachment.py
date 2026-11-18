import io
import json
from uuid import uuid4

import pytest
from pypdf import PdfReader

from reports.evidence import prepare_attachment, render_attachment


def test_bound_provenance_and_pdf(tmp_path):
    host = "fixture.example"
    registry = tmp_path / "targets.json"
    registry.write_text(json.dumps({"targets": [{"host": host, "modes": ["quick"], "allow_evidence_import": True}]}))
    raw = json.dumps({"host": host, "observed_at": "2026-01-01T00:00:00Z",
                      "headers": {"Server": "Caddy", "Set-Cookie": "private-value"}}).encode()
    scan_id = uuid4()
    data = prepare_attachment(raw, scan_id, host, registry)
    assert json.loads(json.dumps(data)) == data
    assert data["coverage"] == {"ssl_tls": "skipped", "tech_fingerprint": "success"}
    assert data["status"] == "partial"
    assert data["findings"][0]["severity"] == "Informational"
    content = PdfReader(io.BytesIO(render_attachment(data))).pages[0].extract_text()
    for expected in ["Imported evidence", str(scan_id), host, "2026-01-01", "Caddy", data["sha256"][:24]]:
        assert expected in content
    assert "private-value" not in content
    with pytest.raises(PermissionError):
        prepare_attachment(raw, scan_id, "other.example", registry)
    registry.write_text(json.dumps({"targets": [{"host": host, "modes": ["quick"]}]}))
    with pytest.raises(PermissionError):
        prepare_attachment(raw, scan_id, host, registry)


@pytest.mark.parametrize("changes", [{"observed_at": "yesterday"}, {"tls": {"protocol": "bogus"}},
                                    {"headers": {"Server": "Caddy\nsecret"}}, {"host": "wrong.example"}])
def test_import_error_never_creates_partial_report(tmp_path, changes):
    host = "fixture.example"
    registry = tmp_path / "registry.json"
    registry.write_text(json.dumps({"targets": [{"host": host, "modes": ["quick"], "allow_evidence_import": True}]}))
    raw = json.dumps({"host": host, "observed_at": "2026-01-01T00:00:00Z", "headers": {}, **changes}).encode()
    with pytest.raises((PermissionError, ValueError)):
        prepare_attachment(raw, uuid4(), host, registry)


def test_malformed_registry_modes_deny(tmp_path):
    registry = tmp_path / "registry.json"
    registry.write_text(json.dumps({"targets": [{"host": "fixture.example", "modes": None, "allow_evidence_import": True}]}))
    with pytest.raises(PermissionError):
        prepare_attachment(b"{}", uuid4(), "fixture.example", registry)
