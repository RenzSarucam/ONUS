"""Bounded lab collector with explicit worker-admission gates."""
from tasks.base_task import BaseTask, terminal_module_status, update_module_status
from tasks.celery_app import app
from tasks.dispatch import dispatch_scan


def scan_owasp(scan_id, domain, auth=None):
    from tasks.bounded_web import collect
    return collect("owasp", scan_id, domain, auth)


@app.task(base=BaseTask, name="tasks.owasp.run_owasp", soft_time_limit=35, time_limit=40)
def run_owasp(scan_id: str, domain: str) -> dict:
    result = dispatch_scan("owasp", scan_id, domain)
    update_module_status(scan_id, "owasp", terminal_module_status(result), domain=domain)
    return result
