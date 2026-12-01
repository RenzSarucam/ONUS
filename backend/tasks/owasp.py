"""Bounded lab collector with explicit worker-admission gates."""
from tasks.base_task import BaseTask, terminal_module_status, update_module_status
from tasks.celery_app import app
from tasks.base_task import module_task_limits
from tasks.dispatch import dispatch_scan


def scan_owasp(scan_id, domain, auth=None):
    from tasks.bounded_web import collect
    return collect("owasp", scan_id, domain, auth)


@app.task(base=BaseTask, name="tasks.owasp.run_owasp", **module_task_limits("owasp", 35, 40))
def run_owasp(scan_id: str, domain: str) -> dict:
    update_module_status(scan_id, "owasp", "running", domain=domain)
    result = dispatch_scan("owasp", scan_id, domain)
    update_module_status(scan_id, "owasp", terminal_module_status(result), domain=domain)
    return result
