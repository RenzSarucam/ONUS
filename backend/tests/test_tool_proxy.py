"""Exercise proxy admission and byte limits against test-owned HTTP listeners."""
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import threading

import pytest


@pytest.fixture
def proxy():
    from tool_runtime.proxy import handler_for
    class Context:
        allowed_paths = {"/", "/robots.txt"}
        authorized = True
        calls = []
        observations = []
        def permit(self, consume):
            return self.authorized
        def fetch(self, path):
            self.calls.append(path)
            return 200, {"content-type": "text/plain"}, b"synthetic response"
        def record(self, *args):
            self.observations.append(args)
    context = Context()
    with ThreadingHTTPServer(("127.0.0.1", 0), handler_for(context)) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server.server_address, context
        finally:
            server.shutdown()
            thread.join()


def request(address, path, *, method="GET", headers=None):
    connection = HTTPConnection(*address, timeout=3)
    connection.request(method, path, headers={"Host": "127.0.0.1:8080", **(headers or {})})
    response = connection.getresponse()
    status, body = response.status, response.read()
    connection.close()
    return status, body


def test_proxy_forwards_only_approved_relative_path(proxy):
    address, context = proxy
    assert request(address, "/robots.txt") == (200, b"synthetic response")
    assert context.calls == ["/robots.txt"]
    assert len(context.observations) == 1


def test_nikto_loopback_host_without_port_cannot_select_a_destination(proxy):
    address, context = proxy
    assert request(address, '/', headers={'Host': '127.0.0.1'}) == (200, b'synthetic response')
    assert request(address, '/', headers={'Host': '127.0.0.1:8000'})[0] == 403
    assert context.calls == ['/']


@pytest.mark.parametrize("path", ["http://outside.invalid/", "//outside.invalid/", "/admin", "/?token=secret", "/%2e%2e/"])
def test_proxy_refuses_scope_expansion_without_upstream(proxy, path):
    address, context = proxy
    assert request(address, path)[0] == 403
    assert context.calls == []


def test_proxy_refuses_revoked_capability_before_request(proxy):
    address, context = proxy
    context.authorized = False
    assert request(address, "/")[0] == 403
    assert context.calls == []


def test_proxy_refuses_body_and_connect(proxy):
    address, context = proxy
    assert request(address, "/", headers={"Content-Length": "1"})[0] == 403
    assert request(address, "outside.invalid:443", method="CONNECT")[0] == 403
    assert context.calls == []


def test_proxy_preserves_negative_baseline_response(proxy):
    address, context = proxy
    context.fetch = lambda path: (404, {"content-type": "text/plain"}, b"not found")
    assert request(address, "/") == (404, b"not found")
    assert len(context.observations) == 1


def test_incomplete_request_is_closed_before_header_parsing_can_block(proxy):
    import socket
    address, context = proxy
    with socket.create_connection(address, timeout=4) as client:
        client.sendall(b"GET /")
        assert client.recv(1) == b""
    assert context.calls == []
