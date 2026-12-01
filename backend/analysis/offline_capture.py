"""Analyze a bounded operator-supplied capture without opening a connection."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import ssl
import sys

from urllib3.util.ssl_match_hostname import CertificateError, match_hostname

from target_policy import can_start_scan


MAX_BYTES = 16384
_HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PRODUCTS = {"server": {"nginx": "nginx", "apache": "Apache", "caddy": "Caddy"},
             "x-powered-by": {"php": "PHP", "express": "Express", "asp.net": "ASP.NET"}}


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate evidence field")
        result[key] = value
    return result


def _time(value):
    if not isinstance(value, str):
        raise ValueError("A timezone-aware timestamp is required")
    instant = datetime.fromisoformat(value)
    if instant.tzinfo is None:
        raise ValueError("A timezone-aware timestamp is required")
    return instant


def analyze_product_headers(headers, host):
    """Interpret bounded response headers without deciding scan authorization."""
    if not isinstance(headers, dict) or len(headers) > 64:
        raise ValueError("Expected at most 64 header fields")
    seen, findings = set(), []
    for name, value in headers.items():
        key = name.lower()
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name) or key in seen:
            raise ValueError("Invalid or ambiguous header name")
        if not isinstance(value, str) or len(value) > 1024 or re.search(r"[\x00-\x08\x0a-\x1f\x7f]", value):
            raise ValueError("Invalid or ambiguous header")
        seen.add(key)
        if key not in _PRODUCTS:
            continue
        product = re.match(r"^([a-z0-9.]+)(?:/|\s|$)", value.strip(), re.I)
        label = _PRODUCTS[key].get(product[1].lower()) if product else None
        if label:
            findings.append({"module": "tech_fingerprint", "tool": "offline_capture",
                             "type": "advertised_" + key.replace("-", "_"),
                             "title": f"{label} advertised by response header",
                             "evidence": f"Supplied capture: {key}: {label}", "target": host,
                             "severity": "Informational", "found_by": ["tech_fingerprint"],
                             "confidence": "unverified"})
    return findings


def analyze(raw, host, registry, *, mode="quick", confirmed=False):
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
        raise ValueError("Capture exceeds the input limit")
    if confirmed:
        from target_policy import validate_operator_host
        validate_operator_host(host)
    else:
        if not _HOST.fullmatch(host) or host.endswith((".localhost", ".internal", ".local", ".home.arpa")):
            raise PermissionError("Expected an approved DNS hostname")
        if not can_start_scan(host, mode, registry=registry):
            raise PermissionError("No current approval for the requested mode")
    capture = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(capture, dict) or capture.get("host") != host:
        raise PermissionError("Capture host does not match approval")
    if set(capture) - {"host", "observed_at", "tls", "headers"} or not ({"tls", "headers"} & capture.keys()):
        raise ValueError("Unexpected or missing evidence section")
    observed = _time(capture.get("observed_at"))
    results = []

    def finding(module, kind, title, evidence, severity):
        return {"module": module, "tool": "offline_capture", "type": kind, "title": title,
                "evidence": "Supplied capture: " + evidence, "target": host, "severity": severity, "found_by": [module],
                "confidence": "unverified"}

    if "tls" in capture:
        tls = capture["tls"]
        if not isinstance(tls, dict) or set(tls) != {"protocol", "not_before", "not_after"}:
            raise ValueError("Expected a negotiated protocol and certificate validity window")
        protocol = tls["protocol"]
        if protocol not in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"):
            raise ValueError("Unsupported TLS observation")
        start, end = _time(tls["not_before"]), _time(tls["not_after"])
        if end < start:
            raise ValueError("Invalid certificate validity window")
        findings = []
        if protocol in ("TLSv1", "TLSv1.1"):
            findings.append(finding("ssl_tls", "tls10_enabled" if protocol == "TLSv1" else "tls11_enabled",
                                    "Capture records a legacy negotiated protocol", protocol, "Medium"))
        if observed > end or observed < start:
            expired = observed > end
            findings.append(finding("ssl_tls", "cert_expired" if expired else "cert_not_yet_valid",
                                    "Certificate outside validity window at capture time",
                                    f"Observed {observed.isoformat()}; window {start.isoformat()} to {end.isoformat()}",
                                    "Medium"))
        results.append({"module": "ssl_tls", "status": "success", "findings": findings})

    if "headers" in capture:
        findings = analyze_product_headers(capture["headers"], host)
        results.append({"module": "tech_fingerprint", "status": "success", "findings": findings})

    if not confirmed and not can_start_scan(host, mode, registry=registry):
        raise PermissionError("Target approval changed during analysis")
    return {"source": "operator_supplied_capture", "host": host, "observed_at": observed.isoformat(),
            "sha256": hashlib.sha256(raw).hexdigest(), "module_results": results}


def analyze_tls_session(session, host, registry, *, mode="quick", confirmed=False):
    """Read an already negotiated, verifying client TLS session; initiate no I/O."""
    if not isinstance(session, (ssl.SSLObject, ssl.SSLSocket)) or session.server_side or session.server_hostname != host:
        raise PermissionError("Expected a client TLS session for the exact approved host")
    if not confirmed and not can_start_scan(host, mode, registry=registry):
        raise PermissionError("No current approval for the requested mode")
    if session.context.verify_mode != ssl.CERT_REQUIRED or not session.context.check_hostname:
        raise PermissionError("Certificate and hostname verification are required")
    peer = session.getpeercert()
    der = session.getpeercert(binary_form=True)
    cipher = session.cipher()
    if not peer or not der or not cipher:
        raise ValueError("Missing negotiated peer evidence")

    import ipaddress
    try:
        ipaddress.ip_address(host)
        san_kind = 'IP Address'
    except ValueError:
        san_kind = 'DNS'
    if not any(kind == san_kind for kind, _ in peer.get("subjectAltName", ())):
        raise PermissionError("Peer certificate requires a matching subject alternative name")
    try:
        match_hostname(peer, host, hostname_checks_common_name=False)
    except CertificateError as exc:
        raise PermissionError("Peer certificate does not cover the approved host") from exc

    def timestamp(field):
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(peer[field]), timezone.utc).isoformat()

    capture = {"host": host, "observed_at": datetime.now(timezone.utc).isoformat(),
               "tls": {"protocol": session.version(), "not_before": timestamp("notBefore"),
                       "not_after": timestamp("notAfter")}}
    raw = json.dumps(capture, sort_keys=True, separators=(",", ":")).encode()
    result = analyze(raw, host, registry, mode=mode, confirmed=confirmed)
    result.update(source="verified_tls_socket" if isinstance(session, ssl.SSLSocket) else "client_memory_tls_session", observation=capture, cipher=cipher[0],
                  certificate_sha256=hashlib.sha256(der).hexdigest())
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--registry", required=True, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(analyze(sys.stdin.buffer.read(MAX_BYTES + 1), args.host, args.registry)))
    except (ValueError, PermissionError, RecursionError):
        parser.exit(2, "Capture rejected: check scope, size and evidence format.\n")


if __name__ == "__main__":
    main()
