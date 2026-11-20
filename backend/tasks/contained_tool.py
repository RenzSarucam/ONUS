"""Worker handoff to an independently contained trusted host broker.

No tools or Docker socket run in the Celery worker. A runtime acceptance
manifest is required in addition to the operator's explicit module flags.
Missing infrastructure never falls back to an unrestricted local process.
"""
import json
import os
from pathlib import Path
import re
import time
from celery.exceptions import SoftTimeLimitExceeded

from tasks.base_task import build_module_result

TOOL_HARD_LIMIT = 240
PROFILE = "network-none-unix-v1"
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")


def runtime_record(module):
    if module not in {"nuclei", "enumeration", "webscan"} or module not in {
            value.strip() for value in os.getenv("ONUS_CONTAINED_TOOLS", "").split(",")}:
        return None
    try:
        path = Path(os.environ["ONUS_TOOL_RUNTIME_MANIFEST"])
        if path.stat().st_size > 16384:
            return None
        manifest = json.loads(path.read_text(encoding="utf-8"))
        record = manifest["tools"][module]
        accepted = (manifest.get("profile") == PROFILE and record.get("accepted") is True
                and _DIGEST.fullmatch(record.get("image", "")) is not None
                and re.fullmatch(r"[a-f0-9]{64}", record.get("acceptance_sha256", "")) is not None)
        if module == "webscan":
            accepted = accepted and _DIGEST.fullmatch(record.get("zap_image", "")) is not None
        if not accepted:
            return None
        return {"image": record["image"], "acceptance_sha256": record["acceptance_sha256"],
                **({"zap_image": record["zap_image"]} if module == "webscan" else {})}
    except (OSError, KeyError, ValueError, TypeError, AttributeError):
        return None


def runtime_available(module):
    return runtime_record(module) is not None


def collect(module, scan_id, domain):
    from database import SessionLocal
    from contained_leases import enqueue, read_result, abandon, POLICY
    runtime = runtime_record(module)
    if runtime is None:
        return build_module_result(module, [], status="skipped", error="Contained runtime acceptance is required")
    started = time.monotonic()
    request_id = None
    completed = False
    try:
        with SessionLocal() as db:
            request_id = enqueue(db, scan_id, domain, module, runtime=runtime)
        while time.monotonic() - started < POLICY[module]["seconds"] + 15:
            with SessionLocal() as db:
                result = read_result(db, scan_id, module, request_id)
            if result is not None:
                completed = True
                result["duration_seconds"] = round(time.monotonic() - started, 2)
                return result
            time.sleep(0.25)
        return build_module_result(module, [], status="timeout", error="Contained broker did not complete within the job budget")
    except SoftTimeLimitExceeded:
        return build_module_result(module, [], status="timeout", error="Contained tool task deadline exceeded")
    except Exception:
        return build_module_result(module, [], status="failed", error="Contained handoff refused or unavailable")
    finally:
        if request_id is not None and not completed:
            try:
                with SessionLocal() as db:
                    abandon(db, scan_id, module, request_id)
            except Exception:
                # Original scope/status rechecks still refuse late results.
                pass
