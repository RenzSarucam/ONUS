"""Derive technology findings from one authorized Headers observation."""
import json
import os
from analysis.offline_capture import analyze, analyze_product_headers
from tasks.base_task import build_module_result


def enabled(domain, mode="quick"):
    if getattr(mode, 'execution_profile', 'bounded') == 'original':
        return False
    if getattr(mode, 'target', None) is not None:
        return mode.target.host == domain
    return (os.environ.get("ONUS_SHARED_TECH") == "1" and mode in ("quick", "full") and
            ((domain != "juiceshop.test" and os.environ.get("ONUS_APPROVED_HTTP") == "1") or
             (domain == "juiceshop.test" and (mode == "quick" or os.environ.get("ONUS_LAB_FULL") == "1"))))


def enabled_for_scan(scan):
    """Consult durable job scope, including when a worker's config changed."""
    if getattr(scan, 'execution_profile', None) == 'original':
        return False
    if getattr(scan, 'authorization_policy', None) == 'operator_confirmation':
        return True
    return enabled(scan.domain, scan.scan_type)


def derive(parent, scan_id, domain):
    from tasks.dispatch import _authorized_mode
    try:
        mode = _authorized_mode(scan_id, domain, "tech_fingerprint", None)
        if not enabled(domain, mode):
            raise PermissionError("Shared collector restricted to approved local Quick jobs")
        if parent.get("status") != "success":
            return build_module_result("tech_fingerprint", [], status="skipped", error="Headers observation unavailable")
        observation = parent.get("http_observation", {})
        if observation.get("scan_id") != scan_id or observation.get("domain") != domain:
            raise PermissionError("Observation job mismatch")
        capture = {"host": domain, "observed_at": observation["observed_at"], "headers": observation["headers"]}
        if getattr(mode, 'target', None) is not None:
            findings = analyze_product_headers(observation['headers'], domain)
        else:
            result = analyze(json.dumps(capture).encode(), domain, None, mode=mode)
            findings = result["module_results"][0]["findings"]
        _authorized_mode(scan_id, domain, "tech_fingerprint", None)
        for finding in findings:
            finding.update(tool="shared_guarded_http", source="live_http_response",
                           scan_id=scan_id, observed_at=observation["observed_at"])
            finding["evidence"] = finding["evidence"].replace("Supplied capture: ", "Observed response: ", 1)
        envelope = build_module_result("tech_fingerprint", findings, status="success")
        envelope.update(request_count=0, request_budget=0)
        return envelope
    except PermissionError as exc:
        from tasks.dispatch import ExecutionUnavailable
        if isinstance(exc, ExecutionUnavailable):
            return build_module_result('tech_fingerprint', [], status='skipped', error=str(exc))
        return build_module_result("tech_fingerprint", [], status="failed", error="Shared observation refused")
    except Exception:
        return build_module_result("tech_fingerprint", [], status="failed", error="Shared observation refused")


def expand(results):
    expanded = []
    for result in results:
        result = dict(result)
        companion = result.pop("shared_technology", None)
        expanded.append(result)
        if companion is not None:
            if result.get("module") != "headers" or companion.get("module") != "tech_fingerprint":
                raise ValueError("Unexpected companion result")
            expanded.append(companion)
    return expanded
