"""Database capabilities for a fixed set of contained local lab tools.

All mutable operations lock the Scan row and replace copied JSON. Each helper
owns its transaction. Only the trusted host broker calls claim/finish; tools
receive no database credentials and use the permit endpoint via their proxy.
"""
import copy
import hashlib
import json
import math
import os
import re
import secrets
import sys
import time
import uuid

from config import settings
from models import Scan
from tasks.dispatch import require_scan_scope


POLICY = {"enumeration": {"budget": 8, "seconds": 60},
          "nuclei": {"budget": 4, "seconds": 60},
          "webscan": {"budget": 20, "seconds": 180}}
GLOBAL_HTTP_BUDGET = 50
MAX_RESULT_BYTES = 1024 * 1024
MAX_ATTEMPTS = 100
_TOKEN = re.compile(r"[a-fA-F0-9]{64}\Z")
_DENIED = {"allowed": False, "remaining": 0}


def enabled(module, domain, mode, *, operator_confirmed=False):
    """Feature availability only; every operation also checks current scope."""
    return (type(module) is str and module in POLICY
            and (operator_confirmed or domain == "juiceshop.test" or os.environ.get("ONUS_APPROVED_HTTP") == "1")
            and mode == "full" and (operator_confirmed or settings.REQUIRE_AUTH is True)
            and settings.SCANNER_BACKEND == "local"
            and (operator_confirmed or os.environ.get("ONUS_LAB_FULL") == "1")
            and module in {value.strip() for value in os.environ.get("ONUS_CONTAINED_TOOLS", "").split(",")})


def _refuse():
    raise PermissionError("Contained tool operation refused")


def _uuid(value):
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        _refuse()


def _locked(db, scan_id):
    scan = (db.query(Scan).filter(Scan.id == _uuid(scan_id)).with_for_update()
            .populate_existing().first())
    if scan is None:
        _refuse()
    return scan


def _authorize(db, scan, module, domain=None, lease=None):
    operator_confirmed = getattr(scan, 'authorization_policy', None) == 'operator_confirmation'
    if (scan.status != "running" or not scan.user_id
            or not enabled(module, scan.domain, scan.scan_type, operator_confirmed=operator_confirmed)
            or (domain is not None and scan.domain != domain)
            or (lease is not None and lease.get("owner_id") != str(scan.user_id))):
        _refuse()
    require_scan_scope(db, scan, scan.domain, None)
    if lease is not None and (lease.get("target_url") != (scan.target_url if operator_confirmed else None)
            or lease.get("authorization_digest") != (scan.authorization_digest if operator_confirmed else None)):
        _refuse()
    if lease is not None and lease.get("runtime") is not None:
        from tasks.contained_tool import runtime_record
        if runtime_record(module) != lease["runtime"]:
            _refuse()


def _raw(scan):
    if scan.raw_findings is None:
        value = {}
    elif type(scan.raw_findings) is dict:
        value = copy.deepcopy(scan.raw_findings)
    else:
        _refuse()
    if type(value.get("_tool_leases", {})) is not dict:
        _refuse()
    used = value.get("_tool_http_used", 0)
    if type(used) is not int or not 0 <= used <= GLOBAL_HTTP_BUDGET:
        _refuse()
    value.setdefault("_tool_leases", {})
    value.setdefault("_tool_http_used", 0)
    return value


def _lease(raw, module, request_id):
    if type(module) is not str or module not in POLICY:
        _refuse()
    if type(request_id) is not str or str(_uuid(request_id)) != request_id:
        _refuse()
    lease = raw["_tool_leases"].get(module)
    if type(lease) is not dict or lease.get("id") != request_id:
        _refuse()
    return lease


def _remaining(raw, lease, module):
    used = lease.get("used")
    if type(used) is not int or not 0 <= used <= POLICY[module]["budget"]:
        _refuse()
    return min(POLICY[module]["budget"] - used, GLOBAL_HTTP_BUDGET - raw["_tool_http_used"])


def _live(lease):
    deadline = lease.get("deadline")
    return (lease.get("state") == "running" and type(deadline) in (int, float)
            and math.isfinite(deadline) and time.time() < deadline)


def enqueue(db, scan_id, domain, module, *, runtime=None) -> str:
    """Queue one request; pending requests are idempotent, live claims exclusive."""
    try:
        scan = _locked(db, scan_id)
        _authorize(db, scan, module, domain)
        if runtime is not None:
            from tasks.contained_tool import runtime_record
            if runtime_record(module) != runtime:
                _refuse()
        raw = _raw(scan)
        if raw["_tool_http_used"] >= GLOBAL_HTTP_BUDGET:
            _refuse()
        previous = raw["_tool_leases"].get(module)
        history = []
        if previous is not None:
            if type(previous) is not dict:
                _refuse()
            if previous.get("state") == "pending":
                _authorize(db, scan, module, domain, previous)
                request_id = str(_uuid(previous.get("id")))
                db.commit()
                return request_id
            if _live(previous):
                _refuse()
            history = previous.get("history", [])
            if type(history) is not list or len(history) >= MAX_ATTEMPTS - 1:
                _refuse()
            audit = {key: previous[key] for key in ("id", "state", "deadline", "used", "finished_at")
                     if key in previous}
            if type(previous.get("result")) is dict:
                audit["status"] = previous["result"].get("status")
            history = history + [audit]
        request_id = str(uuid.uuid4())
        operator_confirmed = getattr(scan, 'authorization_policy', None) == 'operator_confirmation'
        raw["_tool_leases"][module] = {"id": request_id, "state": "pending", "deadline": 0,
                                      "used": 0, "owner_id": str(scan.user_id), "history": history,
                                      "target_url": scan.target_url if operator_confirmed else None,
                                      "authorization_digest": scan.authorization_digest if operator_confirmed else None}
        if runtime is not None:
            raw["_tool_leases"][module]["runtime"] = runtime
        scan.raw_findings = raw
        db.commit()
        return request_id
    except Exception:
        db.rollback()
        raise


def pending(db) -> list:
    """Return at most twenty authorized request identifiers, without secrets."""
    result = []
    try:
        rows = db.query(Scan).filter(Scan.status == "running").yield_per(50)
        for scan in rows:
            raw = scan.raw_findings if type(scan.raw_findings) is dict else {}
            entries = raw.get("_tool_leases", {})
            if type(entries) is not dict:
                continue
            for module in POLICY:
                lease = entries.get(module)
                if type(lease) is not dict or lease.get("state") != "pending":
                    continue
                try:
                    _authorize(db, scan, module, lease=lease)
                    request_id = str(_uuid(lease.get("id")))
                except PermissionError:
                    continue
                result.append({"scan_id": str(scan.id), "domain": scan.domain,
                               "module": module, "request_id": request_id,
                               **({"runtime": lease["runtime"]} if lease.get("runtime") is not None else {})})
                if len(result) == 20:
                    db.commit()
                    return result
        db.commit()
        return result
    except Exception:
        db.rollback()
        raise


def claim(db, scan_id, module, request_id, token) -> dict:
    """Exchange one pending request for a deadline and hashed capability."""
    try:
        if type(token) is not str or not _TOKEN.fullmatch(token):
            _refuse()
        scan = _locked(db, scan_id)
        raw = _raw(scan)
        lease = _lease(raw, module, request_id)
        _authorize(db, scan, module, lease=lease)
        remaining = _remaining(raw, lease, module)
        if lease.get("state") != "pending" or remaining <= 0:
            _refuse()
        deadline = time.time() + POLICY[module]["seconds"]
        lease.update(state="running", deadline=deadline, granted_budget=remaining,
                     token_hash=hashlib.sha256(token.encode("ascii")).hexdigest())
        scan.raw_findings = raw
        db.commit()
        return {"scan_id": str(scan.id), "domain": scan.domain, "module": module,
                "request_id": request_id, "deadline": deadline, "budget": remaining,
                "target_url": lease.get("target_url"),
                **({"runtime": lease["runtime"]} if lease.get("runtime") is not None else {})}
    except Exception:
        db.rollback()
        raise


def permit(db, scan_id, module, request_id, token, consume: bool) -> dict:
    """Revalidate live scope and atomically account for one upstream request."""
    try:
        if type(consume) is not bool or type(token) is not str or not _TOKEN.fullmatch(token):
            _refuse()
        scan = _locked(db, scan_id)
        raw = _raw(scan)
        lease = _lease(raw, module, request_id)
        _authorize(db, scan, module, lease=lease)
        expected = lease.get("token_hash")
        supplied = hashlib.sha256(token.encode("ascii")).hexdigest()
        if (not _live(lease) or type(expected) is not str or not _TOKEN.fullmatch(expected)
                or not secrets.compare_digest(expected, supplied)):
            _refuse()
        remaining = _remaining(raw, lease, module)
        if consume and remaining <= 0:
            _refuse()
        if consume:
            lease["used"] += 1
            raw["_tool_http_used"] += 1
            scan.raw_findings = raw
            remaining -= 1
        db.commit()
        return {"allowed": True, "remaining": remaining}
    except PermissionError:
        db.rollback()
        return dict(_DENIED)
    except Exception:
        db.rollback()
        raise


def _result(value, module, domain):
    if type(value) is not dict or value.get("module") != module:
        return None
    findings = value.get("findings")
    if (type(findings) is not list or len(findings) > 100
            or any(type(finding) is not dict or finding.get("target") != domain for finding in findings)
            or type(value.get("status")) is not str
            or value.get("status") not in {"success", "failed", "timeout", "partial", "skipped", "cancelled"}):
        return None
    try:
        encoded = json.dumps(value, allow_nan=False, ensure_ascii=True).encode("utf-8")
        if len(encoded) > MAX_RESULT_BYTES:
            return None
        return json.loads(encoded)
    except (TypeError, ValueError, RecursionError, OverflowError):
        return None


def finish(db, scan_id, module, request_id, result: dict) -> bool:
    """Complete only a current authorized lease; revoke/cancel discards findings."""
    try:
        scan = _locked(db, scan_id)
        raw = _raw(scan)
        lease = _lease(raw, module, request_id)
        if lease.get("state") != "running":
            _refuse()
        valid = True
        try:
            _authorize(db, scan, module, lease=lease)
        except PermissionError:
            valid = False
        envelope = _result(result, module, scan.domain) if valid and _live(lease) else None
        accepted = envelope is not None
        if not accepted:
            envelope = {"module": module, "status": "cancelled" if scan.status == "cancelled" else "failed",
                        "findings": [], "error": "Contained tool result refused"}
        elif envelope["status"] not in {"success", "partial"}:
            envelope["findings"] = []
        if lease.get("runtime") is not None:
            envelope.update(request_count=lease["used"], request_budget=lease["granted_budget"])
        lease.update(state="done", finished_at=time.time(), result=envelope)
        lease.pop("token_hash", None)
        scan.raw_findings = raw
        db.commit()
        return accepted
    except PermissionError:
        db.rollback()
        return False
    except Exception:
        db.rollback()
        raise


def read_result(db, scan_id, module, request_id):
    """Release only a same-job result under current original authorization."""
    try:
        scan = _locked(db, scan_id)
        raw = _raw(scan)
        lease = _lease(raw, module, request_id)
        _authorize(db, scan, module, lease=lease)
        result = None
        if lease.get("state") == "done":
            result = _result(lease.get("result"), module, scan.domain)
            if result is None:
                _refuse()
            if result["status"] not in {"success", "partial"}:
                result["findings"] = []
        db.commit()
        return result
    except Exception:
        db.rollback()
        raise


def abandon(db, scan_id, module, request_id):
    """Close a timed-out worker request so it cannot be claimed later."""
    try:
        scan = _locked(db, scan_id)
        raw = _raw(scan)
        lease = _lease(raw, module, request_id)
        if lease.get("state") in ("pending", "running"):
            lease.update(state="done", finished_at=time.time(), result={"module": module,
                "status": "timeout", "findings": [], "error": "Worker handoff deadline exceeded"})
            lease.pop("token_hash", None)
            scan.raw_findings = raw
        db.commit()
    except Exception:
        db.rollback()
        raise


def main(argv=None, stdin=None, stdout=None):
    """Minimal fixed-action JSON CLI for the trusted host; never prints tokens."""
    arguments = sys.argv[1:] if argv is None else argv
    stream = sys.stdin.buffer if stdin is None else stdin
    output = sys.stdout if stdout is None else stdout
    db = None
    try:
        if len(arguments) != 1 or arguments[0] not in ("pending", "claim", "finish"):
            _refuse()
        action = arguments[0]
        body = stream.read(MAX_RESULT_BYTES + 4097)
        if len(body) > MAX_RESULT_BYTES + 4096:
            _refuse()
        data = json.loads(body) if body.strip() else {}
        if type(data) is not dict:
            _refuse()
        from database import SessionLocal
        db = SessionLocal()
        if action == "pending":
            if data:
                _refuse()
            response = pending(db)
        elif action == "claim":
            if set(data) != {"scan_id", "module", "request_id", "token"}:
                _refuse()
            response = claim(db, **data)
        else:
            if set(data) != {"scan_id", "module", "request_id", "result"}:
                _refuse()
            response = {"finished": finish(db, **data)}
        output.write(json.dumps(response, allow_nan=False) + "\n")
        return 0
    except Exception:
        if db is not None:
            db.rollback()
        output.write('{"ok":false,"error":"Contained tool operation refused"}\n')
        return 1
    finally:
        if db is not None:
            db.close()


if __name__ == "__main__":
    raise SystemExit(main())
