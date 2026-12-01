"""Curated Web Scan output, corroborated by trusted per-tool HTTP observations.

Only CSP absence and informational observed paths are currently supported.
Tool prose, CVSS, CVEs and discovered external links never become findings.
"""
import json
from analysis.contained_tool_parsers import (
    _context, _observations, _text, _json, _url_path, _finding, _unique_object, _constant,
)


def parse_web_output(tool, raw, domain, origin, observations):
    origin = _context(domain, origin)
    indexed = _observations(observations, allow_body_variation=True)
    text = _text(raw)
    paths, missing_csp = set(), set()
    if tool == "zap":
        sites = _json(text).get("site")
        if not isinstance(sites, list) or len(sites) > 1:
            raise ValueError("Invalid contained ZAP sites")
        for site in sites:
            if not isinstance(site, dict) or site.get("@name") != origin:
                raise ValueError("ZAP origin mismatch")
            alerts = site.get("alerts", [])
            if not isinstance(alerts, list) or len(alerts) > 100:
                raise ValueError("ZAP alert budget exceeded")
            for alert in alerts:
                if not isinstance(alert, dict):
                    raise ValueError("Invalid ZAP alert")
                if str(alert.get("pluginid")) != "10038":
                    continue
                instances = alert.get("instances", [])
                if not isinstance(instances, list) or len(instances) > 100:
                    raise ValueError("Invalid ZAP instances")
                for instance in instances:
                    if not isinstance(instance, dict) or instance.get("method") != "GET":
                        continue
                    uri = instance.get("uri")
                    missing_csp.add(_url_path(origin+"/" if uri == origin else uri, origin))
    elif tool == "nikto":
        try:
            sites = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_constant)
        except (ValueError, RecursionError):
            raise ValueError("Invalid Nikto JSON") from None
        if not isinstance(sites, list) or len(sites) > 1:
            raise ValueError("Invalid Nikto sites")
        for site in sites:
            if not isinstance(site, dict) or site.get("host") != "127.0.0.1" or str(site.get("port")) != "8080":
                raise ValueError("Nikto origin mismatch")
            records = site.get("vulnerabilities")
            if not isinstance(records, list) or len(records) > 100:
                raise ValueError("Invalid Nikto records")
            for record in records:
                if not isinstance(record, dict) or record.get("method") != "GET":
                    continue
                value = record.get("url")
                if not isinstance(value, str):
                    raise ValueError("Invalid Nikto URL")
                path = _url_path(origin+value if value.startswith("/") else value, origin)
                if "content-security-policy" in str(record.get("msg", "")).lower():
                    missing_csp.add(path)
    elif tool == "katana":
        lines = [line for line in text.splitlines() if line.strip()]
        if len(lines) > 100:
            raise ValueError("Katana record budget exceeded")
        for line in lines:
            record = _json(line)
            request = record.get("request", {})
            endpoint = request.get("endpoint") if isinstance(request, dict) else None
            if not isinstance(endpoint, str):
                raise ValueError("Invalid Katana request")
            # Discovery is not evidence that a destination was requested.
            try:
                path = _url_path(endpoint, origin)
            except ValueError:
                continue
            if path in indexed:
                paths.add(path)
    else:
        raise ValueError("Unsupported Web Scan tool")
    findings = []
    for path in sorted(missing_csp):
        observation = indexed.get(path)
        if (observation and 200 <= observation["status"] < 300 and not observation["truncated"]
                and "content-security-policy" not in observation["headers"]):
            finding = _finding(tool, domain, "missing_csp", "Missing Content-Security-Policy header",
                "No CSP set - XSS mitigation policy absent", "Medium")
            finding.update(module="webscan", found_by=["webscan", tool], details={"path": path})
            findings.append(finding)
    for path in sorted(paths):
        observation = indexed[path]
        if observation["truncated"]:
            continue
        if observation.get('body_varies'):
            low, high = observation['length_range']
            length = f'{low}-{high} bytes (content varies)'
        else:
            length = str(observation['length'])
        finding = _finding(tool, domain, "endpoint_response", "Observed crawler response",
            f"Approved path {path}; HTTP {observation['status']}; response length {length}", "Informational")
        finding.update(module="webscan", found_by=["webscan", tool], details={"path": path})
        findings.append(finding)
    return findings
