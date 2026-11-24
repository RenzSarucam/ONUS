"""One verified handshake to the independently approved disposable TLS fixture."""
import ipaddress
import os
import socket
import ssl
import time
from celery.exceptions import SoftTimeLimitExceeded
from analysis.offline_capture import analyze_tls_session
from net_guard import require_transport_scope
from tasks.base_task import build_module_result


def destination(host):
    if host != "tls-fixture.test" and os.environ.get("ONUS_APPROVED_TLS") == "1":
        from net_guard import resolve_public_ips
        return resolve_public_ips(host)[0]
    if host != "tls-fixture.test" or os.environ.get("ONUS_TLS_FIXTURE") != "1":
        raise PermissionError("TLS fixture scope required")
    addresses = {r[4][0] for r in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
    service = {r[4][0] for r in socket.getaddrinfo("tls-fixture",443,type=socket.SOCK_STREAM)}
    if len(addresses) != 1 or addresses != service:
        raise PermissionError("TLS fixture DNS mismatch")
    address = addresses.pop()
    ip = ipaddress.ip_address(address)
    networks = map(ipaddress.ip_network, ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
    if ip.version != 4 or not any(ip in n for n in networks):
        raise PermissionError("Expected isolated fixture IPv4")
    return address


def collect(scan_id, host):
    started=time.monotonic()
    try:
        mode = require_transport_scope(host)
        target = getattr(mode, 'target', None)
        if target is not None and target.scheme != 'https':
            raise PermissionError('HTTPS target required')
        if target is not None:
            from net_guard import resolve_public_ips
            address = resolve_public_ips(host)[0]
        else:
            address=destination(host)
        port = target.port if target is not None else 443
        context=(ssl.create_default_context(cafile=os.environ["ONUS_TLS_FIXTURE_CA"])
                 if host == "tls-fixture.test" else ssl.create_default_context())
        context.check_hostname=True
        context.verify_mode=ssl.CERT_REQUIRED
        require_transport_scope(host)
        family = socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET
        with socket.socket(family,socket.SOCK_STREAM) as raw:
            raw.settimeout(3)
            raw.connect((address,port))
            if raw.getpeername()[:2] != (address,port):
                raise PermissionError("Connected peer mismatch")
            raw.settimeout(5)
            require_transport_scope(host)
            with context.wrap_socket(raw,server_hostname=host) as session:
                require_transport_scope(host)
                result=analyze_tls_session(session,host,None,mode=mode,confirmed=target is not None)
                require_transport_scope(host)
        if time.monotonic()-started > 10:
            raise TimeoutError()
        observation=result["observation"]["tls"]
        evidence=(f"Negotiated {observation['protocol']}; cipher {result['cipher']}; "
                  f"certificate SHA-256 {result['certificate_sha256']}; "
                  f"valid {observation['not_before']} to {observation['not_after']}. "
                  "One verified session; protocol and cipher enumeration not performed.")
        findings=result["module_results"][0]["findings"]
        findings.append({"module":"ssl_tls","tool":"verified_tls","type":"tls_session_observation",
                         "title":"Verified TLS session observation","target":host,"evidence":evidence,
                         "severity":"Informational","confidence":"confirmed","found_by":["ssl_tls"],
                         "scan_id":scan_id,"source":"live_tls_handshake","observed_at":result["observed_at"]})
        return build_module_result("ssl_tls",findings,status="success",duration_seconds=time.monotonic()-started)
    except (TimeoutError,socket.timeout,SoftTimeLimitExceeded):
        return build_module_result("ssl_tls",[],status="timeout",error="TLS handshake budget exceeded")
    except Exception:
        return build_module_result("ssl_tls",[],status="failed",error="TLS scope, trust or handshake validation failed")
