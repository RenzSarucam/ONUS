"""Bounded lab collector with explicit worker-admission gates."""
from tasks.base_task import BaseTask, terminal_module_status, update_module_status
from tasks.celery_app import app
from tasks.base_task import module_task_limits
from tasks.dispatch import dispatch_scan

_RECON_HARD_LIMIT = module_task_limits("recon", 35, 40)["time_limit"]


def scan_recon(scan_id, domain, auth=None):
    from tasks.bounded_web import collect
    return collect("recon", scan_id, domain, auth)


@app.task(base=BaseTask, name="tasks.recon.run_recon", **module_task_limits("recon", 35, _RECON_HARD_LIMIT))
def run_recon(scan_id: str, domain: str) -> dict:
    update_module_status(scan_id, "recon", "running", domain=domain)
    result = dispatch_scan("recon", scan_id, domain)
    update_module_status(scan_id, "recon", terminal_module_status(result), domain=domain)
    return result
