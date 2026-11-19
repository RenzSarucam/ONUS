from unittest.mock import MagicMock,patch
import pytest
from tasks.tls_collector import collect,destination
from net_guard import scan_transport_scope


def test_tls_fixture_dns_requires_service_match(monkeypatch):
    monkeypatch.setenv("ONUS_TLS_FIXTURE","1")
    def records(host,*args,**kwargs):
        return [(2,1,6,"",("172.20.0.8" if host=="tls-fixture" else "172.20.0.9",443))]
    with patch("socket.getaddrinfo",side_effect=records),pytest.raises(PermissionError):
        destination("tls-fixture.test")
    with pytest.raises(PermissionError):
        destination("169.254.169.254")


def test_tls_requires_job_before_connection():
    with patch("socket.socket") as socket:
        assert collect("job","tls-fixture.test")["status"]=="failed"
        socket.assert_not_called()


def test_tls_timeout_and_cancelled_scope(approved_test_targets,monkeypatch):
    monkeypatch.setenv("ONUS_TLS_FIXTURE_CA","fixture.pem")
    import target_policy
    target_policy.TARGET_FILE.write_text('{"targets":[{"host":"tls-fixture.test","modes":["quick"]}]}')
    with scan_transport_scope("tls-fixture.test","quick",lambda: True), patch(
        "tasks.tls_collector.destination",return_value="172.20.0.8"),patch(
        "tasks.tls_collector.ssl.create_default_context",side_effect=TimeoutError):
        assert collect("job","tls-fixture.test")["status"]=="timeout"
    with scan_transport_scope("tls-fixture.test","quick",lambda: False),patch("socket.socket") as socket:
        assert collect("job","tls-fixture.test")["status"]=="failed"
        socket.assert_not_called()


def test_revoked_during_connect_prevents_handshake(approved_test_targets,monkeypatch):
    import target_policy
    target_policy.TARGET_FILE.write_text('{"targets":[{"host":"tls-fixture.test","modes":["quick"]}]}')
    monkeypatch.setenv("ONUS_TLS_FIXTURE_CA","fixture.pem")
    authorized=[True]
    context=MagicMock()
    raw=MagicMock()
    raw.getpeername.return_value=("172.20.0.8",443)
    raw.connect.side_effect=lambda address: authorized.__setitem__(0,False)
    manager=MagicMock()
    manager.__enter__.return_value=raw
    with scan_transport_scope("tls-fixture.test","quick",lambda: authorized[0]),patch(
        "tasks.tls_collector.destination",return_value="172.20.0.8"),patch(
        "tasks.tls_collector.ssl.create_default_context",return_value=context),patch(
        "tasks.tls_collector.socket.socket",return_value=manager):
        assert collect("job","tls-fixture.test")["status"]=="failed"
    context.wrap_socket.assert_not_called()
