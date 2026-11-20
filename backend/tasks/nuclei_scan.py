"""Registered task with execution disabled pending independent containment."""
from tasks.base_task import BaseTask, terminal_module_status, update_module_status
from tasks.celery_app import app
from tasks.dispatch import dispatch_scan
from tasks.contained_tool import TOOL_HARD_LIMIT


@app.task(base=BaseTask, name="tasks.nuclei_scan.run_nuclei", soft_time_limit=TOOL_HARD_LIMIT-10, time_limit=TOOL_HARD_LIMIT)
def run_nuclei(scan_id: str, domain: str) -> dict:
    result = dispatch_scan("nuclei", scan_id, domain)
    update_module_status(scan_id, "nuclei", terminal_module_status(result), domain=domain)
    return result
