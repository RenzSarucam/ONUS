"""Registered task with execution disabled pending independent containment."""
from tasks.base_task import BaseTask, terminal_module_status, update_module_status
from tasks.celery_app import app
from tasks.base_task import module_task_limits
from tasks.dispatch import dispatch_scan


def scan_ssl_tls(scan_id, domain, auth=None):
    from tasks.tls_collector import collect
    return collect(scan_id, domain)


@app.task(base=BaseTask, name="tasks.ssl_tls.run_ssl_tls", **module_task_limits("ssl_tls", 20, 25))
def run_ssl_tls(scan_id: str, domain: str) -> dict:
    update_module_status(scan_id, "ssl_tls", "running", domain=domain)
    result = dispatch_scan("ssl_tls", scan_id, domain)
    update_module_status(scan_id, "ssl_tls", terminal_module_status(result), domain=domain)
    return result
