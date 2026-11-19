"""Owner-scoped supplemental reports from bounded offline evidence."""
from io import BytesIO
from textwrap import wrap

from analysis.aggregator import aggregate
from analysis.cvss_scorer import compute_risk_score, score_finding
from analysis.offline_capture import analyze
from reports.sanitization import sanitize_report
from target_policy import get_target


def require_import_permission(host, registry=None):
    entry = get_target(host, registry=registry)
    modes = entry.get("modes") if entry else None
    if not isinstance(modes, list) or "quick" not in modes or entry.get("allow_evidence_import") is not True:
        raise PermissionError("Evidence imports require explicit target approval")


def prepare_attachment(raw, scan_id, host, registry=None):
    require_import_permission(host, registry)
    result = analyze(raw, host, registry)
    merged = aggregate(result["module_results"])
    findings = [dict(f, **score_finding(f)) for f in merged["findings"]]
    coverage = {"ssl_tls": "skipped", "tech_fingerprint": "skipped"}
    for module in result["module_results"]:
        coverage[module["module"]] = module["status"]
    return {"scan_id": str(scan_id), "domain": host, "source": result["source"],
            "observed_at": result["observed_at"], "sha256": result["sha256"],
            "status": "partial" if "skipped" in coverage.values() else "complete",
            "coverage": coverage, "findings": findings, "risk_score": compute_risk_score(findings)}


def render_attachment(data):
    from reportlab.pdfgen.canvas import Canvas

    data = sanitize_report(data)
    buffer = BytesIO()
    pdf = Canvas(buffer)
    pdf.setTitle("Imported evidence supplement")
    lines = ["Imported evidence supplement", "Operator-supplied observations. No live collection.",
             "Scan " + data["scan_id"], "Approved domain " + data["domain"],
             "Captured " + data["observed_at"], "Capture SHA-256", data["sha256"],
             "Import coverage " + data["status"], "Supplement risk score " + str(data["risk_score"])]
    lines.extend(f"{module} {status}" for module, status in data["coverage"].items())
    for finding in data["findings"]:
        lines.extend([f"{finding['severity']} | {finding['title']}", finding["evidence"]])
    y = 790
    for line in lines:
        for segment in wrap(line, width=73):
            if y < 45:
                pdf.showPage()
                y = 790
            pdf.drawString(40, y, segment)
            y -= 17
    pdf.save()
    return buffer.getvalue()
