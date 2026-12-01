"""Synthetic HTTP/HTTPS fixture; its private key stays inside the target container."""
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import json
import secrets
from urllib.parse import urlsplit


class Target(BaseHTTPRequestHandler):
    server_version = 'SyntheticFixture/1.0'

    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == '/.git/HEAD' and os.getenv('ONUS_FIXTURE_GIT_HEAD') == '1':
            body = b'ref: refs/heads/synthetic-fixture\n'
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        login_fixture = os.getenv('ONUS_FIXTURE_LOGIN_PAGE') == '1'
        if login_fixture:
            with open('/tmp/request-paths.jsonl', 'a') as stream:
                stream.write(json.dumps(path)+'\n')
            if path == '/':
                self.send_response(302)
                self.send_header('Location', '/rop')
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            if path == '/rop/login':
                dynamic = os.getenv('ONUS_FIXTURE_DYNAMIC_PAGE') == '1'
                nonce = secrets.token_hex(12) if dynamic else ''
                body = (b'<html><a href="/admin">admin</a>' + nonce.encode() +
                        b' ' * 81920 + b'</html>')
                self.send_response(200)
                self.send_header('Content-Type', 'text/html')
                if dynamic:
                    self.send_header('Content-Security-Policy', "script-src 'nonce-"+nonce+"'")
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        ok = self.path in ('/App/', '/', '/admin', '/robots.txt')
        body = (b'User-agent: *\nDisallow: /admin\n' if self.path == '/robots.txt'
                else b'<html><a href="/admin">admin</a>synthetic fixture</html>' if ok
                else b'not found')
        self.send_response(200 if ok else 404)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == '__main__':
    server = ThreadingHTTPServer(('0.0.0.0', 8088), Target)
    if os.getenv('ONUS_FIXTURE_TLS') == '1':
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Disposable ONUS fixture')])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.SubjectAlternativeName([
                    x509.IPAddress(ipaddress.ip_address(socket.gethostbyname(socket.gethostname())))]), critical=False)
                .sign(key, hashes.SHA256()))
        Path('/tmp/fixture-cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        Path('/tmp/fixture-key.pem').write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain('/tmp/fixture-cert.pem', '/tmp/fixture-key.pem')
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
