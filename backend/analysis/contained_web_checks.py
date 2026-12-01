"""Bounded observations using a caller-authorized, relative-path fetch callback.

This module creates no transports. The caller owns authorization, cancellation,
credentials exclusion, numeric destination pinning, and total request budgets.
These checks neither enumerate services nor assess the complete OWASP Top 10.
"""
import ipaddress
import json
import re
from urllib.parse import unquote, urlsplit
from http_limits import MAX_HTTP_BODY_BYTES


_HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_BASELINE = "/rest/products/search?q=onus_control"
_QUOTE = "/rest/products/search?q=%27"
_REFLECTION = "/?onus_probe=ONUS_PROBE_MARKER"
_IDENTITY = "/rest/user/whoami"
_SQL_ERRORS = (b"sqlite_error", b"sqlite3.operationalerror", b"you have an error in your sql syntax",
               b"unterminated quoted string", b"unclosed quotation mark", b"sqlstate[",
               b"syntax error at or near", b"ora-00933", b"ora-01756")
_OWASP_NOT_ASSESSED = [
    "Full OWASP Top 10 coverage", "SQL injection exploitability", "Cross-site scripting exploitability",
    "Authenticated access control", "Authentication and session management", "Cryptographic failures",
    "Insecure design", "Vulnerable and outdated components", "Software and data integrity",
    "Security logging and monitoring", "Server-side request forgery",
]


def _result(module, findings, status, *, error=None, **coverage):
    return {"module": module, "status": status, "findings": findings,
            "finding_count": len(findings), "tool_versions": {}, "duration_seconds": 0.0,
            "error": error, **coverage}


def _finding(module, domain, kind, title, evidence, severity="Informational", confidence="unverified"):
    return {"module": module, "tool": "contained_" + module, "target": domain,
            "type": kind, "title": title, "evidence": evidence, "severity": severity,
            "confidence": confidence, "found_by": [module]}


def _timed_out(exc):
    kind = type(exc).__name__.lower()
    return isinstance(exc, TimeoutError) or "timeout" in kind or "timelimitexceeded" in kind


def _response(fetch, path):
    value = fetch(path)
    if not isinstance(value, dict) or set(value) != {"status", "headers", "body"}:
        raise ValueError("Invalid response envelope")
    status, headers, body = value["status"], value["headers"], value["body"]
    if type(status) is not int or not 100 <= status <= 599:
        raise ValueError("Invalid response status")
    if not isinstance(body, bytes) or len(body) > MAX_HTTP_BODY_BYTES:
        raise ValueError("Invalid response body")
    if not isinstance(headers, dict) or len(headers) > 64:
        raise ValueError("Invalid response headers")
    total = 0
    for key, content in headers.items():
        if (not isinstance(key, str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+", key)
                or len(key) > 256 or not isinstance(content, str) or len(content) > 8192
                or re.search(r"[\x00-\x08\x0a-\x1f\x7f]", content)):
            raise ValueError("Invalid response headers")
        total += len(key) + len(content)
    if total > 32768:
        raise ValueError("Response headers exceed limit")
    return value


def _relative_declaration(value):
    if not value or len(value) > 256:
        return False
    # Decode repeatedly to reject encoded authority delimiters and controls.
    decoded = value
    for _ in range(3):
        if (not decoded.startswith("/") or decoded.startswith("//") or "\\" in decoded
                or re.search(r"[\x00-\x20\x7f]", decoded)):
            return False
        parsed = urlsplit(decoded)
        if parsed.scheme or parsed.netloc:
            return False
        next_value = unquote(decoded)
        if next_value == decoded:
            return True
        decoded = next_value
    return False


def recon(domain: str, fetch, dns_addresses: list[str], *, confirmed=False) -> dict:
    """Record supplied approved DNS and at most ten robots declarations; follow none."""
    findings, paths = [], []
    coverage = {"assessed": [], "not_assessed": ["Port scanning", "Subdomain enumeration", "WHOIS"],
                "declared_disallow_paths": paths}
    try:
        from target_policy import operator_address_allowed
        if (not isinstance(domain, str) or not (_HOST.fullmatch(domain) or (confirmed and operator_address_allowed(domain))) or not callable(fetch)
                or not isinstance(dns_addresses, list) or not 1 <= len(dns_addresses) <= 16):
            raise ValueError("Invalid observation inputs")
        addresses = []
        for address in dns_addresses:
            if not isinstance(address, str) or len(address) > 45 or "%" in address:
                raise ValueError("Invalid approved DNS observation")
            canonical = str(ipaddress.ip_address(address))
            if canonical not in addresses:
                addresses.append(canonical)
        findings.append(_finding("recon", domain, "approved_dns_observation", "Approved DNS observation",
                                 "Caller-approved destination addresses: " + ", ".join(addresses),
                                 confidence="confirmed"))
        coverage["assessed"].append("Approved DNS observation")
        reply = _response(fetch, "/robots.txt")
        if reply["status"] == 404:
            coverage["assessed"].append("robots.txt absent (HTTP 404)")
        elif reply["status"] == 200:
            # An SPA fallback is not evidence of robots declarations.
            text = reply["body"].decode("utf-8", errors="replace")
            if not text.lstrip().startswith("<"):
                for line in text.splitlines():
                    directive, separator, value = line.partition(":")
                    if separator and directive.strip().lower() == "disallow":
                        value = value.split("#", 1)[0].strip()
                        if _relative_declaration(value) and value not in paths:
                            paths.append(value)
                            if len(paths) == 10:
                                break
            coverage["assessed"].append("robots.txt declarations")
            if paths:
                findings.append(_finding("recon", domain, "robots_disallow_observation",
                                         "Declared robots.txt exclusions",
                                         "Declared relative paths (not requested; no vulnerability inferred): " +
                                         ", ".join(paths)))
        else:
            coverage["not_assessed"].append("robots.txt declarations")
            return _result("recon", findings, "partial", error="robots.txt response unavailable", **coverage)
        return _result("recon", findings, "success", **coverage)
    except Exception as exc:
        coverage["not_assessed"].append("robots.txt declarations")
        timeout = _timed_out(exc)
        return _result("recon", findings, "partial" if findings else "timeout" if timeout else "failed",
                       error="Observation timed out" if timeout else "Observation refused or unavailable", **coverage)


def owasp(domain: str, fetch, *, profile="lab", confirmed=False) -> dict:
    """Five bounded GET indicators; never claim complete OWASP assessment."""
    findings, assessed, unavailable = [], [], []
    coverage = {"assessed": assessed, "not_assessed": list(_OWASP_NOT_ASSESSED)}
    from target_policy import operator_address_allowed
    if (not isinstance(domain, str) or not (_HOST.fullmatch(domain) or (confirmed and operator_address_allowed(domain))) or not callable(fetch)
            or (profile == "lab" and domain != "juiceshop.test")
            or profile not in ("lab", "approved_public")):
        return _result("owasp", [], "failed", error="Valid authorized target required", **coverage)
    baseline_path, quote_path, identity_path = (_BASELINE, _QUOTE, _IDENTITY) if domain == "juiceshop.test" else (
        "/?onus_probe=onus_control", "/?onus_probe=%27", "/.well-known/onus-assessment-identity")
    replies = {}
    checks = (("/", "CSP response header"), (baseline_path, "Search baseline"),
              (quote_path, "Database error disclosure indicator"),
              (_REFLECTION, "Inert marker reflection"), (identity_path, "Anonymous identity indicator"))
    try:
        for path, label in checks:
            reply = _response(fetch, path)
            # The quote probe may disclose a database error through an HTTP 500.
            acceptable = 200 <= reply["status"] < 300 or (path == quote_path and reply["status"] >= 400)
            if not acceptable:
                unavailable.append(label)
                continue
            replies[path] = reply
            assessed.append(label)
            if path == "/" and not reply["headers"].get("content-security-policy", "").strip():
                findings.append(_finding("owasp", domain, "missing_csp", "Content-Security-Policy header missing",
                                         "No CSP set - XSS mitigation policy absent", "Medium", "confirmed"))
            elif path == quote_path:
                if baseline_path not in replies:
                    unavailable.append(label)
                    assessed.remove(label)
                    continue
                baseline = replies[baseline_path]["body"].lower()
                probe = reply["body"].lower()
                if any(token in probe and token not in baseline for token in _SQL_ERRORS):
                    findings.append(_finding("owasp", domain, "error_disclosure", "Database error disclosure indicator",
                                             "Quote probe returned a known database error token absent from the control response. "
                                             "Exploitability was not assessed.", "Medium"))
            elif path == _REFLECTION and b"ONUS_PROBE_MARKER" in reply["body"]:
                findings.append(_finding("owasp", domain, "inert_marker_reflection", "Inert marker reflection observation",
                                         "The response contains the inert supplied marker. Script execution was not assessed."))
            elif path == identity_path:
                try:
                    payload = json.loads(reply["body"])
                except (ValueError, UnicodeError, RecursionError):
                    unavailable.append(label)
                    assessed.remove(label)
                    continue
                user = payload.get("user") if isinstance(payload, dict) else None
                identifier = user.get("id") if isinstance(user, dict) else None
                if ((type(identifier) is int and identifier > 0)
                        or (isinstance(identifier, str) and bool(identifier.strip()))):
                    findings.append(_finding("owasp", domain, "anonymous_identity_observation",
                                             "Potential anonymous identity disclosure",
                                             "The anonymous identity endpoint returned a nonempty user identifier. "
                                             "Personal data was omitted; authorization impact was not assessed."))
        coverage["not_assessed"].extend(unavailable)
        if not assessed:
            return _result("owasp", [], "failed", error="No indicator responses available", **coverage)
        return _result("owasp", findings, "partial", error="Some indicator responses unavailable" if unavailable else None,
                       **coverage)
    except Exception as exc:
        coverage["not_assessed"].extend(label for _, label in checks if label not in assessed)
        timeout = _timed_out(exc)
        return _result("owasp", findings, "partial" if assessed else "timeout" if timeout else "failed",
                       error="Indicator checks timed out" if timeout else "Indicator checks refused or unavailable", **coverage)
