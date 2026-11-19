"""Registered task with execution disabled pending independent containment."""
from tasks.base_task import BaseTask, terminal_module_status, update_module_status
from tasks.celery_app import app
from tasks.dispatch import dispatch_scan


def scan_ssl_tls(scan_id, domain, auth=None):
    from tasks.tls_collector import collect
    return collect(scan_id, domain)


@app.task(base=BaseTask, name="tasks.ssl_tls.run_ssl_tls", soft_time_limit=20, time_limit=25)
def run_ssl_tls(scan_id: str, domain: str) -> dict:
    result = dispatch_scan("ssl_tls", scan_id, domain)
    update_module_status(scan_id, "ssl_tls", terminal_module_status(result), domain=domain)
    return result
