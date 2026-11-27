"""Bounded collector candidate. Worker admission remains independently gated."""
import json
import time
from datetime import datetime, timezone
import requests
from celery.exceptions import SoftTimeLimitExceeded
from analysis.offline_capture import analyze
from net_guard import guarded_get, require_transport_scope
from tasks.base_task import build_module_result


def scan_tech_fingerprint(scan_id, domain, auth=None):
    started = time.monotonic()
    response = None
    try:
        if auth is not None:
            raise PermissionError("Credentialed collection unavailable")
        require_transport_scope(domain)
        scheme = "http" if domain == "juiceshop.test" else "https"
        response = guarded_get(f"{scheme}://{domain}", follow=False, timeout=(3,5), stream=True)
        if not 200 <= response.status_code < 300:
            raise ValueError("Expected a successful origin response without redirects")
        captured = datetime.now(timezone.utc).isoformat()
        headers = {k: v for k, v in response.headers.items() if k.lower() in ("server", "x-powered-by")}
        payload = json.dumps({"host":domain, "observed_at":captured, "headers":headers}).encode()
        result = analyze(payload, domain, None)
        require_transport_scope(domain)
        if time.monotonic() - started > 10:
            raise requests.Timeout()
        findings = result["module_results"][0]["findings"]
        for finding in findings:
            finding.update(tool="guarded_http", scan_id=scan_id, observed_at=captured,
                           source="live_http_response")
            finding["evidence"] = finding["evidence"].replace("Supplied capture: ", "Observed response: ", 1)
        return build_module_result("tech_fingerprint", findings, {}, status="success",
                                   duration_seconds=time.monotonic()-started)
    except (requests.Timeout, SoftTimeLimitExceeded):
        return build_module_result("tech_fingerprint", [], {}, status="timeout", error="Collection budget exceeded")
    except Exception:
        return build_module_result("tech_fingerprint", [], {}, status="failed", error="Collection refused or failed")
    finally:
        if response is not None:
            response.close()

from tasks.base_task import BaseTask, terminal_module_status, update_module_status
from tasks.celery_app import app
from tasks.base_task import module_task_limits
from tasks.dispatch import dispatch_scan


@app.task(base=BaseTask, name="tasks.tech_fingerprint.run_tech_fingerprint", **module_task_limits("tech_fingerprint", 20, 25))
def run_tech_fingerprint(scan_id: str, domain: str, quick: bool = False) -> dict:
    update_module_status(scan_id, "tech_fingerprint", "running", domain=domain)
    from tasks.shared_technology import enabled_for_scan, derive
    from database import SessionLocal
    from models import Scan
    with SessionLocal() as db:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        shared = bool(scan and enabled_for_scan(scan))
        stored = (scan.raw_findings or {}).get("module_results", []) if scan else []
        parent = next((r for r in stored if r.get("module") == "headers"), {})
    if shared:
        result = derive(parent, scan_id, domain)
    else:
        result = dispatch_scan("tech_fingerprint", scan_id, domain)
    update_module_status(scan_id, "tech_fingerprint", terminal_module_status(result), domain=domain)
    return result
