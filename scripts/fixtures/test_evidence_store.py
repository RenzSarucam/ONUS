"""Run directly after npm ci --prefix scripts/fixtures. Uses in-process WASM PostgreSQL."""
import base64
from importlib import import_module
from io import StringIO
import json
from pathlib import Path
import subprocess
from uuid import uuid4

from alembic.migration import MigrationContext
from alembic.operations import Operations

from reports.evidence import prepare_attachment, render_attachment


def test_disposable_postgres_storage(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[2]
    monkeypatch.syspath_prepend(str(root))
    migration = import_module("migrations.versions.da5613ca8ef4_evidence_supplement")
    sql = StringIO()
    context = MigrationContext.configure(dialect_name="postgresql", opts={"as_sql": True, "output_buffer": sql})
    with Operations.context(context):
        migration.upgrade()
    host = "fixture.example"
    registry = tmp_path / "registry.json"
    registry.write_text(json.dumps({"targets": [{"host": host, "modes": ["quick"], "allow_evidence_import": True}]}))
    raw = json.dumps({"host": host, "observed_at": "2026-01-01T00:00:00Z",
                      "headers": {"Server": "nginx"}, "tls": {"protocol": "TLSv1.1",
                      "not_before": "2025-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"}}).encode()
    data = prepare_attachment(raw, uuid4(), host, registry)
    assert data["status"] == "complete" and len(data["findings"]) == 2
    assert data["risk_score"] > 0
    fixture = {"ddl": sql.getvalue(), "manifest": data, "folder": str(tmp_path / "db"),
               "pdf": base64.b64encode(render_attachment(data)).decode("ascii")}
    subprocess.run(["node", str(root / "scripts/fixtures/evidence-store.mjs")],
                   input=json.dumps(fixture), text=True, check=True, timeout=90)
