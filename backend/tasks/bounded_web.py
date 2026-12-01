"""Credential-free bounded HTTP checks for the explicitly approved Full local lab."""
from datetime import datetime, timezone
import os
import time
from urllib.parse import urlsplit
from net_guard import guarded_get, require_transport_scope, resolve_public_ips
from analysis.contained_web_checks import recon, owasp
from tasks.base_task import build_module_result
from tasks.transport_deadline import transport_deadline
from http_limits import MAX_HTTP_BODY_BYTES


def enabled(domain, mode):
    if getattr(mode, 'target', None) is not None:
        return mode == 'full' and mode.target.host == domain
    return (mode == "full" and ((domain != "juiceshop.test" and
            os.environ.get("ONUS_APPROVED_HTTP") == "1") or
            (domain == "juiceshop.test"
            and os.environ.get("ONUS_CONTAINED_WEB") == "1"
            and os.environ.get("ONUS_LAB_FULL") == "1")))


def collect(module, scan_id, domain, auth=None):
    started = time.monotonic()
    used = 0
    last = 0.0
    budget = {"recon": 1, "owasp": 5}.get(module, 0)

    def fetch(path):
        nonlocal used, last
        require_transport_scope(domain)
        if (not path.startswith("/") or path.startswith("//") or urlsplit(path).netloc
                or len(path) > 2048 or any(ord(c) < 32 for c in path)):
            raise PermissionError("Path outside relative scope")
        remaining = 25 - (time.monotonic() - started)
        if used >= budget or remaining <= 0:
            raise TimeoutError("Request budget exhausted")
        time.sleep(max(0, 0.25 - (time.monotonic() - last)))
        require_transport_scope(domain)
        used += 1
        last = time.monotonic()
        mode = require_transport_scope(domain)
        target = getattr(mode, 'target', None)
        if target is not None:
            from scan_target import confirmed_probe_url
            url = confirmed_probe_url(target, path)
        else:
            url = ('http' if domain == 'juiceshop.test' else 'https') + '://' + domain + path
        response = guarded_get(url, follow=False, stream=True,
                               timeout=(min(3, remaining), min(5, remaining)),
                               headers={"Accept-Encoding": "identity"})
        try:
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                raise ValueError("Encoded body unavailable in this bounded profile")
            if 300 <= response.status_code < 400:
                raise PermissionError("Redirects unavailable in this bounded profile")
            content = bytearray()
            for chunk in response.iter_content(8192):
                require_transport_scope(domain)
                if len(content) + len(chunk) > MAX_HTTP_BODY_BYTES:
                    raise ValueError("Response exceeds evidence limit")
                if time.monotonic() - started > 25:
                    raise TimeoutError("Module time budget exceeded")
                content.extend(chunk)
            return {"status": response.status_code, "headers": {k.lower(): v for k, v in response.headers.items()},
                    "body": bytes(content)}
        finally:
            response.close()

    try:
        with transport_deadline(25):
            from tasks.dispatch import _authorized_mode
            mode = _authorized_mode(scan_id, domain, module, auth)
            if not enabled(domain, mode) or auth is not None or not budget:
                raise PermissionError("Bounded Full lab scope required")
            require_transport_scope(domain)
            if module == "recon":
                addresses = resolve_public_ips(domain)
                result = recon(domain, fetch, addresses, confirmed=getattr(mode, 'target', None) is not None)
            else:
                result = owasp(domain, fetch, profile="lab" if domain == "juiceshop.test" else "approved_public",
                               confirmed=getattr(mode, 'target', None) is not None)
            if time.monotonic() - started >= 25:
                raise TimeoutError("Module time budget exceeded")
            require_transport_scope(domain)
            observed = datetime.now(timezone.utc).isoformat()
            for finding in result["findings"]:
                finding.update(scan_id=scan_id, source="live_guarded_http", observed_at=observed)
            result.update(duration_seconds=time.monotonic() - started, request_count=used, request_budget=budget)
            return result
    except TimeoutError:
        return build_module_result(module, [], status="timeout", error="Bounded module time limit exceeded")
    except Exception:
        return build_module_result(module, [], status="failed", error="Bounded module refused or failed")
