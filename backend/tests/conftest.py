import json
from unittest.mock import patch

import pytest


@pytest.fixture
def approved_test_targets(tmp_path, monkeypatch):
    import target_policy

    registry = tmp_path / "targets.json"
    registry.write_text(json.dumps({"targets": [
        {"host": host, "modes": ["quick", "full"]}
        for host in ("fixture.example", "example.com")
    ]}))
    monkeypatch.setattr(target_policy, "TARGET_FILE", registry)


@pytest.fixture
def fixture_dns():
    with patch("net_guard.resolve_public_ips", return_value=["192.0.2.1"]):
        yield


@pytest.fixture
def authorized_module_job(fixture_dns):
    """Module behavior tests start after authorization. test_worker_scope covers the gate."""
    with patch("tasks.dispatch._authorized_mode", return_value="full"), patch(
        "tasks.auth_store.get_scan_auth", return_value=None
    ):
        yield
