"""Offline acceptance for the staged transport patch (no target DNS or HTTP)."""
from unittest.mock import patch

import pytest
import requests
from requests.adapters import HTTPAdapter

import net_guard


@pytest.mark.parametrize("host,alias,service,allowed", [
    ("juiceshop.test", "172.19.0.8", "172.19.0.8", True),
    ("juiceshop.test", "172.19.0.9", "172.19.0.8", False),
    ("juiceshop.test", "8.8.8.8", "8.8.8.8", False),
    ("juiceshop.test", "198.51.100.2", "198.51.100.2", False),
    ("redis", "172.19.0.8", "172.19.0.8", False),
])
def test_exact_lab_alias_requires_rfc1918_service_match(monkeypatch, host, alias, service, allowed):
    monkeypatch.setenv("ONUS_LOCAL_LAB_JUICESHOP", "1")
    def resolve(name, *args):
        return [(2, 1, 6, "", (service if name == "juice-shop" else alias, 0))]
    with patch("socket.getaddrinfo", side_effect=resolve):
        if allowed:
            assert net_guard.resolve_public_ips(host) == [alias]
        else:
            with pytest.raises(net_guard.SsrfBlocked):
                net_guard.resolve_public_ips(host)


@pytest.mark.parametrize("location", [
    "https://other.example/path", "http://fixture.example/plain",
    "https://fixture.example:444/path", "https://user@fixture.example/path",
])
def test_redirect_is_rejected_before_next_send(location):
    def redirect(adapter, request, **kwargs):
        assert kwargs["verify"] is True
        assert kwargs["proxies"] == {}
        response = requests.Response()
        response.status_code = 302
        response.headers["Location"] = location
        response.url = request.url
        response.request = request
        response._content = b""
        response._content_consumed = True
        return response

    with net_guard.scan_transport_scope("fixture.example", "quick", lambda: True), patch(
        "net_guard.can_start_scan", return_value=True
    ), patch.object(HTTPAdapter, "send", autospec=True, side_effect=redirect) as transport:
        with pytest.raises(net_guard.SsrfBlocked):
            net_guard.guarded_get("https://fixture.example/", verify=False)
        assert transport.call_count == 1


def test_revocation_between_validation_and_send():
    with net_guard.scan_transport_scope("fixture.example", "quick", lambda: True), patch(
        "net_guard.can_start_scan", side_effect=[True, False]
    ), patch.object(HTTPAdapter, "send") as transport:
        with pytest.raises(net_guard.SsrfBlocked):
            net_guard.guarded_get("https://fixture.example/")
        transport.assert_not_called()


def test_pin_uses_certificate_hostname_and_requires_trust():
    with patch("net_guard.resolve_public_ips", return_value=["192.0.2.1"]):
        pool = net_guard._PinnedPoolAdapter().get_connection("https://fixture.example")
    assert pool.host == "192.0.2.1"
    assert pool.assert_hostname == pool.conn_kw["server_hostname"] == "fixture.example"
    assert pool.cert_reqs == "CERT_REQUIRED"


def test_local_tls_handshake_checks_the_original_name(tmp_path):
    import ssl
    import subprocess
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from urllib3.exceptions import SSLError

    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=fixture.example", "-addext", "subjectAltName=DNS:fixture.example",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler, bind_and_activate=False) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.server_bind()
        server.server_activate()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch("net_guard.resolve_public_ips", return_value=["127.0.0.1"]):
                for host, trusted, ok in [("fixture.example", True, True), ("other.example", True, False),
                                          ("fixture.example", False, False)]:
                    pool = net_guard._PinnedPoolAdapter().get_connection(f"https://{host}:{server.server_port}")
                    if trusted:
                        pool.ca_certs = str(cert)
                    with pool:
                        if ok:
                            assert pool.request("GET", "/", timeout=2).status == 204
                        else:
                            with pytest.raises(SSLError):
                                pool.request("GET", "/", timeout=2)
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.parametrize("option", ["session", "auth", "cert"])
def test_guard_refuses_custom_transport_inputs(option):
    with requests.Session() as session, net_guard.scan_transport_scope("fixture.example", "quick", lambda: True), patch(
        "net_guard.can_start_scan", return_value=True
    ), patch.object(HTTPAdapter, "send") as transport:
        with pytest.raises(net_guard.SsrfBlocked):
            net_guard.guarded_get("https://fixture.example/", **{option: session if option == "session" else "fixture"})
        transport.assert_not_called()
