"""Registered task with execution disabled pending independent containment."""
from tasks.base_task import BaseTask, terminal_module_status, update_module_status
from tasks.celery_app import app
from tasks.dispatch import dispatch_scan
from tasks.contained_tool import TOOL_HARD_LIMIT


@app.task(base=BaseTask, name="tasks.enumeration.run_enumeration", soft_time_limit=TOOL_HARD_LIMIT-10, time_limit=TOOL_HARD_LIMIT)
def run_enumeration(scan_id: str, domain: str) -> dict:
    result = dispatch_scan("enumeration", scan_id, domain)
    update_module_status(scan_id, "enumeration", terminal_module_status(result), domain=domain)
    return result
