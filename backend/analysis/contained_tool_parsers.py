"""Pure, bounded parsers for tool output corroborated by a per-job proxy.

Malformed or out-of-scope input raises ValueError with a fixed message. No
partial results are returned. Tool descriptions, headers, bodies, severity and
CVE claims are never evidence. The caller supplies the approved domain, exact
HTTP proxy origin and trusted proxy observations for this job.
"""
import json
import ipaddress
import re
from urllib.parse import urlsplit


MAX_INPUT_BYTES = 1024 * 1024
MAX_RECORDS = 100
MAX_OBSERVATIONS = 256
_PATH = re.compile(r"/[A-Za-z0-9/._~-]*\Z")
_DOMAIN = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?\Z")
_HEADER = re.compile(r"[a-z0-9!#$%&'*+.^_`|~-]{1,128}\Z")
_DIGEST = re.compile(r"[a-fA-F0-9]{64}\Z")
_SAFE_MEDIA_TYPES = {
    "text/html", "text/plain", "text/css", "text/javascript", "text/xml",
    "application/json", "application/problem+json", "application/xml",
    "application/javascript", "application/octet-stream", "application/pdf",
    "image/png", "image/jpeg", "image/gif", "image/svg+xml", "image/webp",
}


def _reject():
    raise ValueError("Invalid or out-of-scope contained tool input")


def _path(value):
    # No queries, fragments, escapes, control characters or ambiguous dot paths.
    if (type(value) is not str or len(value) > 256 or not _PATH.fullmatch(value)
            or "//" in value or any(part in {".", ".."} for part in value.split("/"))):
        _reject()
    return value


def _context(domain, proxy_origin):
    if type(domain) is not str:
        _reject()
    if not _DOMAIN.fullmatch(domain):
        try:
            address = ipaddress.ip_address(domain)
        except ValueError:
            _reject()
        if address.version != 6 or str(address) != domain:
            _reject()
    if type(proxy_origin) is not str or len(proxy_origin) > 512:
        _reject()
    try:
        origin = urlsplit(proxy_origin)
        port = origin.port
    except ValueError:
        _reject()
    if (origin.scheme != "http" or not origin.hostname or origin.username is not None
            or origin.password is not None or origin.path or origin.query or origin.fragment
            or proxy_origin != "http://" + origin.netloc
            or not proxy_origin.isascii() or any(ord(c) <= 32 for c in proxy_origin)
            or "\\" in proxy_origin or (port is not None and not 1 <= port <= 65535)):
        _reject()
    return proxy_origin


def _url_path(value, proxy_origin):
    if type(value) is not str or not value.startswith(proxy_origin + "/"):
        _reject()
    # Exact prefix plus a restricted absolute path prevents authority confusion.
    return _path(value[len(proxy_origin):])


def _integer(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        _reject()


def _observations(values, *, allow_body_variation=False):
    if type(values) is not list or len(values) > MAX_OBSERVATIONS:
        _reject()
    indexed = {}
    for item in values:
        if type(item) is not dict:
            _reject()
        path = _path(item.get("path"))
        _integer(item.get("status"), 100, 599)
        _integer(item.get("length"), 0, MAX_INPUT_BYTES)
        digest = item.get("sha256")
        if type(digest) is not str or not _DIGEST.fullmatch(digest):
            _reject()
        headers = item.get("headers")
        if type(headers) is not dict or len(headers) > 64:
            _reject()
        for name, value in headers.items():
            if (type(name) is not str or not _HEADER.fullmatch(name)
                    or type(value) is not str or len(value) > 4096
                    or any(ord(char) < 32 or ord(char) == 127 for char in value)):
                _reject()
        if "truncated" in item and type(item["truncated"]) is not bool:
            _reject()
        if "git_head" in item and type(item["git_head"]) is not bool:
            _reject()
        if item.get("git_head", False) and path != "/.git/HEAD":
            _reject()
        normalized = {"path": path, "status": item["status"], "length": item["length"],
                      "sha256": digest.lower(), "headers": dict(headers),
                      "truncated": item.get("truncated", False),
                      "git_head": item.get("git_head", False)}
        previous = indexed.get(path)
        if previous is not None and previous != normalized:
            # Header/path-only checks permit dynamic bodies only when status,
            # security headers and completeness agree. Keep no chosen digest.
            metadata = ('path', 'status', 'headers', 'truncated', 'git_head')
            if (not allow_body_variation or path == "/.git/HEAD" or
                    any(previous[key] != normalized[key] for key in metadata)):
                _reject()
            low, high = previous['length_range'] if previous.get('body_varies') else (
                previous['length'], previous['length'])
            normalized = {key: normalized[key] for key in metadata} | {
                'body_varies': True,
                'length_range': [min(low, item['length']), max(high, item['length'])]}
        indexed[path] = normalized
    return indexed


def _text(raw):
    if type(raw) is not bytes or len(raw) > MAX_INPUT_BYTES:
        _reject()
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        _reject()


def _unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            _reject()
        result[name] = value
    return result


def _constant(_value):
    _reject()


def _json(text):
    try:
        value = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_constant)
    except (ValueError, RecursionError):
        _reject()
    if type(value) is not dict:
        _reject()
    return value


def _finding(tool, domain, type_, title, evidence, severity):
    return {"module": tool, "tool": tool, "type": type_, "title": title,
            "target": domain, "evidence": evidence, "severity": severity,
            "confidence": "unverified", "found_by": [tool]}


def parse_nuclei(raw: bytes, domain: str, proxy_origin: str,
                 observations: list[dict]) -> list[dict]:
    """Accept reviewed CSP and Git HEAD checks with independent proxy evidence.

    Empty JSONL means no matches. A present CSP header, including an empty
    header value, does not qualify as absent. Git metadata requires a trusted
    complete bounded content predicate. Findings use fixed ONUS evidence.
    """
    origin = _context(domain, proxy_origin)
    indexed = _observations(observations, allow_body_variation=True)
    lines = [line for line in _text(raw).splitlines() if line.strip()]
    if len(lines) > MAX_RECORDS:
        _reject()
    found = False
    git_found = False
    for line in lines:
        record = _json(line)
        template = record.get("template-id")
        if template not in ("onus-header-csp", "onus-git-head"):
            _reject()
        path = _url_path(record.get("matched-at"), origin)
        observation = indexed.get(path)
        if observation is None:
            _reject()
        if template == "onus-git-head":
            if path != "/.git/HEAD":
                _reject()
            if (observation["status"] == 200 and not observation["truncated"]
                    and 0 < observation["length"] <= 1024 and observation["git_head"]):
                git_found = True
            continue
        if path != "/":
            _reject()
        if (200 <= observation["status"] < 300 and not observation["truncated"]
                and "content-security-policy" not in observation["headers"]):
            found = True
    findings = []
    if found:
        findings.append(_finding("nuclei", domain, "missing_csp", "Missing Content-Security-Policy header",
                                 "No CSP set - XSS mitigation policy absent", "Medium"))
    if git_found:
        findings.append(_finding("nuclei", domain, "exposed_git_head", "Exposed Git HEAD metadata",
            "Path: /.git/HEAD; status: 200; complete Git HEAD format observed; "
            "repository access and credential exposure not established", "Medium"))
    return findings


def _fingerprint(observation):
    return (observation["status"], observation["headers"].get("content-type", ""),
            observation["length"], observation["sha256"])


def parse_ffuf(raw: bytes, domain: str, proxy_origin: str, observations: list[dict],
               approved_paths: list[str], baseline_path: str) -> list[dict]:
    """Record approved distinct responses; endpoint observations are not flaws.

    A complete baseline must exist. Tool status/length must exactly match a
    trusted observation. An identical status/type/length/digest is a catch-all
    and suppressed. Evidence uses only the approved path, numeric metadata and
    a known media type, with parameters removed to avoid exposing secrets.
    """
    origin = _context(domain, proxy_origin)
    indexed = _observations(observations)
    if type(approved_paths) is not list or len(approved_paths) > MAX_RECORDS:
        _reject()
    approved = {_path(path) for path in approved_paths}
    baseline = indexed.get(_path(baseline_path))
    if baseline is None or baseline["truncated"]:
        _reject()
    document = _json(_text(raw))
    records = document.get("results")
    if type(records) is not list or len(records) > MAX_RECORDS:
        _reject()
    findings = []
    seen = set()
    for record in records:
        if type(record) is not dict:
            _reject()
        path = _url_path(record.get("url"), origin)
        if path not in approved or path == baseline_path:
            _reject()
        observation = indexed.get(path)
        _integer(record.get("status"), 100, 599)
        _integer(record.get("length"), 0, MAX_INPUT_BYTES)
        if (observation is None or record["status"] != observation["status"]
                or record["length"] != observation["length"]):
            _reject()
        if (observation["truncated"] or _fingerprint(observation) == _fingerprint(baseline)
                or path in seen):
            continue
        seen.add(path)
        media_type = observation["headers"].get("content-type", "").split(";", 1)[0].strip().lower()
        if media_type not in _SAFE_MEDIA_TYPES:
            media_type = "unknown"
        evidence = (f"Path: {path}; status: {observation['status']}; "
                    f"type: {media_type}; length: {observation['length']}")
        findings.append(_finding("ffuf", domain, "endpoint_response", "Observed distinct response",
                                 evidence, "Informational"))
    return findings
