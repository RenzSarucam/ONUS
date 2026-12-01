"""Per-job Unix HTTP origin with fixed destination and capability accounting."""
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler
import re
import socketserver
import sys
import time
from uuid import UUID
from http_limits import MAX_HTTP_BODY_BYTES

PATHS = ("/", "/robots.txt", "/security.txt", "/.well-known/security.txt", "/admin", "/login", "/api")
BASELINE = "/onus-baseline-not-found"
SOCKET = "/run/onus-proxy/http.sock"
OBSERVATIONS = "/tmp/onus-observations.json"
GIT_HEAD_PATH = "/.git/HEAD"
# A deliberately small HEAD grammar; do not keep branch names or object IDs.
_GIT_HEAD = re.compile(rb"^(?:ref: refs/heads/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*|[0-9a-f]{40}|[0-9a-f]{64})\r?\n?$")


def handler_for(context):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def setup(self):
            # Apply before BaseHTTPRequestHandler reads its first request byte.
            self.request.settimeout(3)
            super().setup()
        def handle(self):
            deadline = getattr(context, "deadline", None)
            if deadline is None:
                return super().handle()
            from tasks.transport_deadline import transport_deadline
            remaining = min(30, deadline-time.time())
            if remaining <= 0:
                return
            try:
                # Parsing and body fetch share a whole-operation Linux deadline.
                with transport_deadline(remaining):
                    return super().handle()
            except (TimeoutError, OSError):
                self.close_connection = True
        def log_message(self, *args):
            pass
        def reply(self, status, body=b"", headers=None):
            self.send_response(status)
            for name, value in (headers or {}).items():
                if name.lower() in {"content-type", "content-security-policy", "x-frame-options",
                                    "strict-transport-security", "x-content-type-options", "server"}:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True
        def forward(self):
            self.connection.settimeout(10)
            if (self.command != "GET" or self.path not in context.allowed_paths
                    # Nikto omits the non-default port in its Host header. The
                    # header never selects the upstream: only this job's bound
                    # target is used, on the fixed loopback-to-Unix transport.
                    or self.headers.get_all("Host", []) not in (["127.0.0.1:8080"], ["127.0.0.1"])
                    or self.headers.get_all("Content-Length", []) not in ([], ["0"])
                    or self.headers.get("Transfer-Encoding")):
                return self.reply(403)
            try:
                if not context.permit(True):
                    return self.reply(403)
                status, headers, body = context.fetch(self.path)
                if (not isinstance(body, bytes) or len(body) > MAX_HTTP_BODY_BYTES
                        or not 200 <= status <= 599 or 300 <= status < 400 or not context.permit(False)):
                    return self.reply(502)
                context.record(self.path, status, headers, body)
                return self.reply(status, body, headers)
            except TimeoutError:
                # A consumed one-shot alarm must escape directly to handle().
                raise
            except Exception:
                return self.reply(502)
        do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_CONNECT = forward
    return Handler


class JobContext:
    def __init__(self, config):
        if (set(config) != {"scan_id", "domain", "module", "request_id", "token", "deadline", "api", "target_url"}
                or config["api"] != "http://backend:8000" or config["module"] not in ("nuclei", "enumeration", "webscan")
                or not re.fullmatch(r"[a-f0-9]{64}", config["token"])
                or not isinstance(config["deadline"], (int, float))
                or not time.time() < config["deadline"] <= time.time()+200):
            raise ValueError("Invalid job configuration")
        for key in ("scan_id", "request_id"):
            if str(UUID(config[key])) != config[key]:
                raise ValueError("Invalid job identity")
        from scan_target import parse_scan_target
        target_url = config["target_url"]
        if target_url is not None:
            from target_policy import validate_operator_host
            target = parse_scan_target(target_url)
            validate_operator_host(target.host)
            if target.url != target_url or target.host != config["domain"]:
                raise ValueError("Invalid confirmed origin")
        else:
            from schemas import normalize_domain
            if normalize_domain(config["domain"]) != config["domain"]:
                raise ValueError("Invalid exact target")
            target = None
        self.config = config
        self.target = target
        self.deadline = config["deadline"]
        self.allowed_paths = {"/", GIT_HEAD_PATH} if config["module"] == "nuclei" else set(PATHS) | {BASELINE}
        self.observations = []
        self.used = 0
        self.max_requests = {"nuclei": 4, "enumeration": 8, "webscan": 6}[config["module"]]
        self.last = 0.0

    def permit(self, consume):
        import requests
        if time.time() >= self.config["deadline"] or (consume and self.used >= self.max_requests):
            return False
        c = self.config
        url = f"{c['api']}/api/internal/scans/{c['scan_id']}/tools/{c['module']}/{c['request_id']}/permit"
        with requests.Session() as session:
            session.trust_env = False
            response = session.post(url, json={"consume": consume}, headers={"X-ONUS-Lease": c["token"]},
                                    timeout=(1, 2), allow_redirects=False)
            allowed = response.status_code == 200 and response.json().get("allowed") is True
            if consume and allowed:
                self.used += 1
            return allowed

    def fetch(self, path):
        from net_guard import guarded_get, require_transport_scope, scan_transport_scope
        time.sleep(max(0, .25-(time.monotonic()-self.last)))
        self.last = time.monotonic()
        host = self.config["domain"]
        if self.target is None:
            origin = f"{'http' if host == 'juiceshop.test' else 'https'}://{host}"
            url = f"{origin}{path}"
        else:
            from scan_target import confirmed_probe_url
            url = confirmed_probe_url(self.target, path)
        with scan_transport_scope(host, "full", lambda: self.permit(False), target=self.target):
            require_transport_scope(host)
            response = guarded_get(url, follow=False, stream=True,
                timeout=(2, 3), headers={"Accept-Encoding": "identity"})
            try:
                if response.headers.get("content-encoding", "identity").lower() != "identity":
                    raise ValueError("Compressed evidence unsupported")
                body = bytearray()
                for block in response.iter_content(8192):
                    require_transport_scope(host)
                    if len(body)+len(block) > MAX_HTTP_BODY_BYTES:
                        raise ValueError("Response byte budget exceeded")
                    body.extend(block)
                require_transport_scope(host)
                headers = {k.lower(): v for k, v in response.headers.items()
                    if k.lower() in {"content-type", "content-security-policy", "x-frame-options",
                                    "strict-transport-security", "x-content-type-options", "server"}}
                if any(len(v) > 4096 or re.search(r"[\x00-\x1f\x7f]", v) for v in headers.values()):
                    raise ValueError("Invalid response headers")
                return response.status_code, headers, bytes(body)
            finally:
                response.close()

    def record(self, path, status, headers, body):
        if len(self.observations) >= 50:
            raise ValueError("Observation budget exceeded")
        # Keep only parser-required header presence and safe media type, not raw secrets.
        safe_headers = {}
        if "content-security-policy" in headers:
            safe_headers["content-security-policy"] = "present"
        if "content-type" in headers:
            safe_headers["content-type"] = headers["content-type"].split(";", 1)[0][:128]
        observation = {"path": path, "status": status, "length": len(body),
            "sha256": hashlib.sha256(body).hexdigest(), "headers": safe_headers, "truncated": False}
        if path == GIT_HEAD_PATH:
            observation["git_head"] = bool(status == 200 and len(body) <= 1024 and _GIT_HEAD.fullmatch(body))
        self.observations.append(observation)
        temporary = OBSERVATIONS+".tmp"
        with open(temporary, "w", encoding="utf-8") as stream:
            json.dump(self.observations, stream)
        os.replace(temporary, OBSERVATIONS)


def main():
    context = JobContext(json.loads(sys.stdin.buffer.readline(8193)))
    with socketserver.UnixStreamServer(SOCKET, handler_for(context)) as server:
        os.chmod(SOCKET, 0o666)
        server.timeout = .5
        while time.time() < context.config["deadline"]:
            server.handle_request()


if __name__ == "__main__":
    main()
