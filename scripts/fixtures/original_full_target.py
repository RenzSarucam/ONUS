"""Synthetic scanner target: fixed responses only, no database or host-file reads.

The SQL errors, passwd line and configuration values below are deliberate test
strings. Reflected input is served as text/plain, so it cannot execute JavaScript.
Only this container receives its randomly generated fixture login credentials.
"""
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import threading
from urllib.parse import parse_qs, unquote, urlsplit

STATS = {'requests': 0, 'login_successes': 0, 'authenticated_requests': 0,
         'authenticated_search_requests': 0, 'sql_error_responses': 0,
         'inert_reflections': 0, 'traversal_responses': 0, 'redirect_responses': 0,
         'paths': {}, 'login_types': {}}
LOCK = threading.Lock()
STATS_PATH = Path(os.environ.get('ONUS_FIXTURE_STATS', '/tmp/original-fixture-stats.json'))
TOKEN = secrets.token_hex(24)
PASSWD = b'root:x:0:0:ONUS synthetic fixture:/synthetic:/bin/false\n'
HOME = b'''<!doctype html><html><head><title>ONUS synthetic target</title>
<meta name="generator" content="WordPress 6.0"></head><body>
<h1>Disposable original scanner fixture</h1>
<a href="/search?q=fixture">Search</a><a href="/item?id=1">Item</a>
<a href="/download?file=readme">Download</a><a href="/redirect?next=/App/">Redirect</a>
<a href="/admin">Admin</a><a href="/backup">Backup</a><a href="/login">Login</a>
<form action="/search" method="get"><input name="q" value="fixture"><input type="submit"></form>
</body></html>'''


def record(path, authenticated, **increments):
    """Retain bounded aggregate evidence, never queries, headers or passwords."""
    with LOCK:
        STATS['requests'] += 1
        STATS['authenticated_requests'] += int(authenticated)
        if len(STATS['paths']) < 200 or path in STATS['paths']:
            STATS['paths'][path[:160]] = STATS['paths'].get(path[:160], 0) + 1
        for key, value in increments.items():
            STATS[key] += value
        temporary = STATS_PATH.with_suffix('.tmp')
        temporary.write_text(json.dumps(STATS), encoding='utf-8')
        temporary.replace(STATS_PATH)


class Target(BaseHTTPRequestHandler):
    server_version = 'Apache/2.4.49'
    sys_version = 'ONUS-Synthetic'

    def log_message(self, *args):
        pass

    def authenticated(self):
        return ('onus_fixture_session=' + TOKEN in self.headers.get('Cookie', '') or
                self.headers.get('Authorization') == 'Bearer ' + TOKEN)

    def reply(self, code, body=b'', content_type='text/html', headers=None):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Powered-By', 'PHP/7.4.0')
        # Intentional cookie/header fixtures: no real sessions or user data.
        self.send_header('Set-Cookie', 'fixture_observation=public; Path=/')
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != 'HEAD':
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def do_GET(self):
        parsed = urlsplit(self.path)
        path, params = unquote(parsed.path), parse_qs(parsed.query, keep_blank_values=True)
        authenticated = self.authenticated()
        values = ' '.join(value for entries in params.values() for value in entries)
        increments = {}
        if path == '/login':
            record(path, authenticated)
            return self.reply(200, '<form method="post" action="/login"><input name="username">'
                '<input type="password" name="password"><input type="hidden" name="csrf" value="synthetic-csrf">'
                '<button type="submit">Login</button></form>')
        if path == '/api/login':
            record(path, authenticated)
            return self.reply(200, '{"fixture":"JSON login endpoint"}', 'application/json')
        protected = path in ('/search', '/item', '/download', '/account')
        if os.getenv('ONUS_FIXTURE_REQUIRE_AUTH') == '1' and protected and not authenticated:
            record(path, authenticated)
            return self.reply(401, 'Synthetic login required', 'text/plain')
        if path.endswith('/etc/passwd') or ('..' in values and 'passwd' in values):
            record(path, authenticated, traversal_responses=1)
            return self.reply(200, PASSWD, 'text/plain')
        for name in ('next', 'redirect', 'url', 'return', 'returnUrl', 'redirect_uri', 'continue', 'goto', 'dest', 'destination'):
            location = (params.get(name) or [''])[0]
            # Fixed scanner marker only: never fetch this URL or arbitrary input.
            if location.startswith('https://evil-vapt-test.example.com'):
                record(path, authenticated, redirect_responses=1)
                return self.reply(302, headers={'Location': location})
        if path in ('/search', '/item'):
            increments['authenticated_search_requests'] = int(authenticated)
            if '<' in values and '>' in values:
                record(path, authenticated, inert_reflections=1, **increments)
                return self.reply(200, 'Synthetic inert reflection: ' + values, 'text/plain')
            if "'" in values or '"' in values:
                record(path, authenticated, sql_error_responses=1, **increments)
                return self.reply(200, 'SQLSTATE[42000]: You have an error in your SQL syntax; '
                    'synthetic MySQL fixture error, no database is present.', 'text/plain')
            record(path, authenticated, inert_reflections=1, **increments)
            return self.reply(200, 'Synthetic inert reflection: ' + values, 'text/plain')
        record(path, authenticated)
        if path in ('/', '/App/', '/admin', '/account'):
            return self.reply(200, HOME + (b'<p>ONUS_FIXTURE_LOGGED_IN</p>' if authenticated else b''))
        if path == '/robots.txt':
            return self.reply(200, 'User-agent: *\nDisallow: /admin\nDisallow: /backup\n', 'text/plain')
        if path in ('/.env', '/App/.env'):
            return self.reply(200, 'APP_DEBUG=true\nAPP_NAME=ONUS_SYNTHETIC\nDB_HOST=synthetic-fixture\n', 'text/plain')
        if path in ('/.git/HEAD', '/App/.git/HEAD'):
            return self.reply(200, 'ref: refs/heads/onus-synthetic-fixture\n', 'text/plain')
        if path in ('/.git/config', '/App/.git/config'):
            return self.reply(200, '[core]\nrepositoryformatversion = 0\n[remote "origin"]\n'
                'url = https://fixture.invalid/onus-synthetic.git\n', 'text/plain')
        if path in ('/backup', '/backup/', '/server-status', '/phpinfo.php', '/config.php'):
            return self.reply(200, '<html><title>ONUS synthetic exposed fixture</title>'
                'phpinfo() PHP Version 7.4.0 Apache Server Status synthetic fixture</html>')
        if path == '/download':
            return self.reply(200, 'Synthetic readme', 'text/plain')
        return self.reply(404, 'Synthetic route not found', 'text/plain')

    do_HEAD = do_GET

    def do_POST(self):
        path = urlsplit(self.path).path
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            return self.reply(400)
        if not 0 <= length <= 65536:
            return self.reply(413)
        raw = self.rfile.read(length)
        kind = 'json' if self.headers.get('Content-Type', '').startswith('application/json') else 'form'
        try:
            data = json.loads(raw) if kind == 'json' else {k: v[-1] for k, v in parse_qs(raw.decode()).items()}
        except (ValueError, UnicodeDecodeError):
            return self.reply(400)
        if not isinstance(data, dict):
            return self.reply(400)
        accepted = (path in ('/login', '/api/login') and
            data.get('username') == os.environ.get('ONUS_FIXTURE_USERNAME', 'fixture-user') and
            data.get('password') == os.environ.get('ONUS_FIXTURE_PASSWORD', 'fixture-only-password'))
        if not accepted:
            record(path, False)
            return self.reply(401, 'Synthetic login failed', 'text/plain')
        with LOCK:
            STATS['login_types'][kind] = STATS['login_types'].get(kind, 0) + 1
        record(path, True, login_successes=1)
        if kind == 'json':
            return self.reply(200, json.dumps({'authentication': {'token': TOKEN}}), 'application/json')
        return self.reply(200, HOME + b'<p>ONUS_FIXTURE_LOGGED_IN</p>', headers={
            'Set-Cookie': 'onus_fixture_session=' + TOKEN + '; Path=/; HttpOnly; SameSite=Lax'})


def main():
    server = ThreadingHTTPServer(('0.0.0.0', int(os.environ.get('ONUS_FIXTURE_PORT', '8088'))), Target)
    server.daemon_threads = True
    if os.environ.get('ONUS_FIXTURE_TLS', '1') == '1':
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Disposable original ONUS fixture')])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('original-fixture.test'),
                x509.IPAddress(ipaddress.ip_address(socket.gethostbyname(socket.gethostname())))]), critical=False)
            .sign(key, hashes.SHA256()))
        Path('/tmp/fixture-cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        Path('/tmp/fixture-key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain('/tmp/fixture-cert.pem', '/tmp/fixture-key.pem')
        server.socket = context.wrap_socket(server.socket, server_side=True)
    record('__startup__', False)
    server.serve_forever()


if __name__ == '__main__':
    main()
