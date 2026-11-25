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


@pytest.mark.parametrize('target_url,expected', [
    ('http://192.168.1.20:8080/App/', 'http://192.168.1.20:8080/robots.txt'),
    ('https://example.org:8443/App/', 'https://example.org:8443/robots.txt'),
])
def test_confirmed_proxy_uses_original_scheme_host_and_port(monkeypatch, target_url, expected):
    import time
    from scan_target import parse_scan_target
    from tool_runtime.proxy import JobContext
    seen = []
    class Response:
        status_code = 200
        headers = {'content-type': 'text/plain'}
        def iter_content(self, size):
            yield b'fixture'
        def close(self):
            pass
    monkeypatch.setattr('net_guard.guarded_get',
                        lambda url, **kwargs: (seen.append(url) or Response()))
    config = {'scan_id': '12345678-1234-1234-1234-123456789abc',
              'request_id': '12345678-1234-1234-1234-123456789abd',
              'module': 'enumeration', 'domain': parse_scan_target(target_url).host,
              'target_url': target_url, 'token': 'a' * 64,
              'deadline': time.time() + 60, 'api': 'http://backend:8000'}
    context = JobContext(config)
    monkeypatch.setattr(context, 'permit', lambda consume: True)
    assert context.fetch('/robots.txt')[0] == 200
    assert seen == [expected]
    config['domain'] = 'other.example'
    with pytest.raises(ValueError, match='origin'):
        JobContext(config)


@pytest.mark.parametrize('size', [81920, 262145])
def test_proxy_serves_bounded_login_bodies_and_refuses_oversized_ones(proxy, size):
    address, context = proxy
    context.fetch = lambda path: (200, {'content-type': 'text/html'}, b'x' * size)
    status, body = request(address, '/')
    assert status == (200 if size <= 262144 else 502)
    if size <= 262144:
        assert body == b'x' * size
        assert len(context.observations) == 1
    else:
        assert context.observations == []


def test_confirmed_proxy_root_requests_the_exact_login_url(monkeypatch):
    import time
    from tool_runtime.proxy import JobContext
    seen = []
    class Response:
        status_code = 200
        headers = {'content-type': 'text/html'}
        closed = False
        def iter_content(self, size):
            for _ in range(10):
                yield b'x' * 8192
        def close(self):
            self.closed = True
    response = Response()
    monkeypatch.setattr('net_guard.guarded_get', lambda url, **kw: (seen.append(url) or response))
    target = 'http://192.168.1.20:99/rop/login?Return=%2Fapp'
    context = JobContext({'scan_id':'12345678-1234-1234-1234-123456789abc',
        'request_id':'12345678-1234-1234-1234-123456789abd', 'module':'nuclei',
        'domain':'192.168.1.20', 'target_url':target, 'token':'a'*64,
        'deadline':time.time()+60, 'api':'http://backend:8000'})
    monkeypatch.setattr(context, 'permit', lambda consume: True)
    status, headers, body = context.fetch('/')
    assert seen == [target]
    assert status == 200 and len(body) == 81920
    assert response.closed
