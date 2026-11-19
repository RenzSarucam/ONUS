"""Disposable HTTPS fixture with synthetic local trust only."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import ssl


class Handler(BaseHTTPRequestHandler):
    server_version = "Caddy"
    sys_version = ""

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/fixture-cert.pem", "/fixture-key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.socket.settimeout(5)
    server.serve_forever()
