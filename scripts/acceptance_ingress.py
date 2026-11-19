"""Fixed-upstream acceptance ingress. No credentials or scanner networks are mounted."""
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

MAX_REQUEST = 65536
MAX_RESPONSE = 32 * 1024 * 1024
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailer", "transfer-encoding", "upgrade"}


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def forward(self):
        if (not self.path.startswith("/") or self.path.startswith("//")
                or self.headers.get("Transfer-Encoding")
                or len(self.headers.get_all("Content-Length", [])) > 1):
            self.send_error(400)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return
        if not 0 <= length <= MAX_REQUEST:
            self.send_error(413)
            return
        self.connection.settimeout(15)
        host, port = self.server.upstream
        connection = HTTPConnection(host, port, timeout=20)
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                self.send_error(400)
                return
            excluded = HOP | {x.strip().lower() for x in self.headers.get("Connection", "").split(",")}
            headers = {k: v for k, v in self.headers.items() if k.lower() not in excluded | {"host"}}
            headers["Host"] = f"{host}:{port}"
            connection.request(self.command, self.path, body=body, headers=headers)
            response = connection.getresponse()
            content = response.read(MAX_RESPONSE + 1)
            if len(content) > MAX_RESPONSE:
                self.send_error(502)
                return
            self.send_response(response.status)
            excluded = HOP | {"content-length"} | {
                x.strip().lower() for x in (response.getheader("Connection") or "").split(",")}
            for name, value in response.getheaders():
                if name.lower() not in excluded:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(content)
        except (OSError, TimeoutError, HTTPException):
            self.send_error(502)
        finally:
            connection.close()
            self.close_connection = True

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = forward


class IngressServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args):
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(*args)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(15)
        return connection, address

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


def main():
    servers = []
    for port, host, upstream_port in ((8080, "frontend", 3000), (8081, "mail", 8025)):
        server = IngressServer(("0.0.0.0", port), Proxy)
        server.upstream = (host, upstream_port)
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Event().wait()


if __name__ == "__main__":
    main()
