"""Registered task with execution disabled pending independent containment."""
from tasks.base_task import BaseTask, terminal_module_status, update_module_status
from tasks.celery_app import app
from tasks.dispatch import dispatch_scan
from tasks.base_task import scaled_timeout

_RECON_HARD_LIMIT = scaled_timeout(1800)


@app.task(base=BaseTask, name="tasks.recon.run_recon")
def run_recon(scan_id: str, domain: str) -> dict:
    result = dispatch_scan("recon", scan_id, domain)
    update_module_status(scan_id, "recon", terminal_module_status(result), domain=domain)
    return result
