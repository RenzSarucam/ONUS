"""Registered task with execution disabled pending independent containment."""
from tasks.base_task import BaseTask, terminal_module_status, update_module_status
from tasks.celery_app import app
from tasks.dispatch import dispatch_scan


@app.task(base=BaseTask, name="tasks.enumeration.run_enumeration")
def run_enumeration(scan_id: str, domain: str) -> dict:
    result = dispatch_scan("enumeration", scan_id, domain)
    update_module_status(scan_id, "enumeration", terminal_module_status(result), domain=domain)
    return result
