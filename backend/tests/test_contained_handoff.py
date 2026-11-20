"""Handoff tests use the real durable lease policy; no scanner is simulated as live."""
import json
import pytest

from tests.test_contained_leases import context, DB, TOKEN


def test_read_result_returns_pending_then_same_job_envelope(context):
    import contained_leases as leases
    store = context.store
    request_id = leases.enqueue(DB(store), store.scan.id, store.scan.domain, "nuclei")
    assert leases.read_result(DB(store), store.scan.id, "nuclei", request_id) is None
    leases.claim(DB(store), store.scan.id, "nuclei", request_id, TOKEN)
    assert leases.finish(DB(store), store.scan.id, "nuclei", request_id, {
        "module": "nuclei", "status": "success", "findings": []})
    assert leases.read_result(DB(store), store.scan.id, "nuclei", request_id) == {
        "module": "nuclei", "status": "success", "findings": []}


def test_revoked_approval_cannot_release_stored_tool_findings(context):
    import contained_leases as leases
    from datetime import datetime, timezone
    store = context.store
    request_id = leases.enqueue(DB(store), store.scan.id, store.scan.domain, "nuclei")
    leases.claim(DB(store), store.scan.id, "nuclei", request_id, TOKEN)
    assert leases.finish(DB(store), store.scan.id, "nuclei", request_id, {
        "module": "nuclei", "status": "success", "findings": [{"target": store.scan.domain, "type": "missing_csp"}]})
    store.approval.revoked_at = datetime.now(timezone.utc)
    with pytest.raises(PermissionError):
        leases.read_result(DB(store), store.scan.id, "nuclei", request_id)


def test_unaccepted_runtime_never_enables_tool(monkeypatch, tmp_path):
    from tasks.contained_tool import runtime_available
    path = tmp_path / "runtime.json"
    monkeypatch.setenv("ONUS_TOOL_RUNTIME_MANIFEST", str(path))
    monkeypatch.setenv("ONUS_CONTAINED_TOOLS", "nuclei")
    assert not runtime_available("nuclei")
    path.write_text(json.dumps({"profile": "network-none-unix-v1", "tools": {
        "nuclei": {"image": "sha256:"+"a"*64, "accepted": False, "acceptance_sha256": "b"*64}}}))
    assert not runtime_available("nuclei")


def test_last_charged_request_can_revalidate_without_spending_again(context):
    import contained_leases as leases
    store = context.store
    request_id = leases.enqueue(DB(store), store.scan.id, store.scan.domain, "nuclei")
    leases.claim(DB(store), store.scan.id, "nuclei", request_id, TOKEN)
    for _ in range(4):
        assert leases.permit(DB(store), store.scan.id, "nuclei", request_id, TOKEN, True)["allowed"]
    assert leases.permit(DB(store), store.scan.id, "nuclei", request_id, TOKEN, False) == {"allowed": True, "remaining": 0}
    assert leases.permit(DB(store), store.scan.id, "nuclei", request_id, TOKEN, True)["allowed"] is False


def test_handoff_binds_original_accepted_image_and_manifest_revocation(context, monkeypatch, tmp_path):
    import contained_leases as leases
    from tasks.contained_tool import runtime_record
    record = {"image": "sha256:"+"a"*64, "accepted": True, "acceptance_sha256": "b"*64}
    path = tmp_path / "runtime.json"
    path.write_text(json.dumps({"profile": "network-none-unix-v1", "tools": {"nuclei": record}}))
    monkeypatch.setenv("ONUS_TOOL_RUNTIME_MANIFEST", str(path))
    runtime = runtime_record("nuclei")
    request_id = leases.enqueue(context.db, context.scan.id, context.scan.domain, "nuclei", runtime=runtime)
    claimed = leases.claim(context.db, context.scan.id, "nuclei", request_id, TOKEN)
    assert claimed["runtime"]["image"] == "sha256:"+"a"*64
    record["image"] = "sha256:"+"c"*64
    path.write_text(json.dumps({"profile": "network-none-unix-v1", "tools": {"nuclei": record}}))
    assert leases.permit(context.db, context.scan.id, "nuclei", request_id, TOKEN, False)["allowed"] is False
