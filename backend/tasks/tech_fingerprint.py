"""Registered task with execution disabled pending independent containment."""
from tasks.base_task import BaseTask, terminal_module_status, update_module_status
from tasks.celery_app import app
from tasks.dispatch import dispatch_scan


@app.task(base=BaseTask, name="tasks.tech_fingerprint.run_tech_fingerprint")
def run_tech_fingerprint(scan_id: str, domain: str, quick: bool = False) -> dict:
    result = dispatch_scan("tech_fingerprint", scan_id, domain)
    update_module_status(scan_id, "tech_fingerprint", terminal_module_status(result), domain=domain)
    return result
