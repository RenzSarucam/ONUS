from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import http.client
import sys
import threading
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from acceptance_ingress import Proxy


def test_fixed_proxy_cookie_pdf_and_denial():
    calls = []
    class Upstream(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            self.send_response(200)
            self.send_header("Set-Cookie", "fixture=1; HttpOnly")
            self.end_headers()
            self.wfile.write(b"%PDF-fixture")
        def log_message(self, *args):
            pass
    with ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as upstream, ThreadingHTTPServer(("127.0.0.1", 0), Proxy) as proxy:
        proxy.upstream = upstream.server_address
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (upstream, proxy)]
        for t in threads: t.start()
        try:
            def request(path, headers={}):
                c=http.client.HTTPConnection(*proxy.server_address, timeout=3)
                c.request("GET", path, headers=headers)
                r=c.getresponse()
                result=r.status, r.getheader("Set-Cookie"), r.read()
                c.close()
                return result
            assert request("/api/report") == (200, "fixture=1; HttpOnly", b"%PDF-fixture")
            assert request("http://unauthorized.invalid/")[0] == 400
            assert request("/", {"Content-Length": "65537"})[0] == 413
            assert calls == ["/api/report"]
        finally:
            for s in (proxy, upstream): s.shutdown()
            for t in threads: t.join()
