"""Trusted local Docker host broker. Never mount its Docker socket into a tool.

This is an explicit operator entrypoint, not started by the API or Compose.
Only newly created per-request containers/volumes are removed on completion.
Runtime acceptance must be completed before populating a worker manifest.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
IDENTITY = re.compile(r"[a-f0-9]{12,64}\Z")
MAX_PARALLEL_JOBS = 3


def validate_config(config):
    if (not isinstance(config, dict) or set(config) != {"project", "worker", "proxy_image", "registry_file", "target_network", "dashboard_network"}
            or any(type(value) is not str for value in config.values())):
        raise ValueError("Unexpected broker configuration")
    project = config["project"]
    if (not isinstance(project, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project)
            or not IDENTITY.fullmatch(config["worker"]) or not DIGEST.fullmatch(config["proxy_image"])
            or config["dashboard_network"] != project+"_dashboard"
            or config["target_network"] not in {project+"_lab", project+"_outbound"}):
        raise ValueError("Broker identity or isolated network mismatch")
    path = Path(config["registry_file"])
    if not path.is_absolute() or not path.is_file() or path.stat().st_size > 1024*1024:
        raise ValueError("Select a bounded operator-owned target registry")
    return config


def docker(*args, body=None, timeout=15, check=True):
    limit, size = 2*1024*1024, [0]
    overflow, lock = threading.Event(), threading.Lock()
    process = subprocess.Popen(["docker", *args], stdin=subprocess.PIPE if body is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    outputs = [[], []]
    def drain(stream, destination):
        try:
            while True:
                block = stream.read(8192)
                if not block:
                    break
                with lock:
                    size[0] += len(block)
                    if size[0] > limit:
                        overflow.set()
                        break
                    destination.append(block)
        finally:
            stream.close()
    def write_input():
        try:
            process.stdin.write(body)
        except (BrokenPipeError, OSError):
            pass
        finally:
            process.stdin.close()
    threads = [threading.Thread(target=drain, args=(process.stdout, outputs[0]), daemon=True),
               threading.Thread(target=drain, args=(process.stderr, outputs[1]), daemon=True)]
    if body is not None:
        threads.append(threading.Thread(target=write_input, daemon=True))
    for thread in threads:
        thread.start()
    deadline = time.monotonic()+timeout
    try:
        while process.poll() is None:
            if overflow.wait(.01):
                raise ValueError("Docker response exceeds transport byte budget")
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(["docker", *args], timeout)
        for thread in threads:
            thread.join(max(0, deadline-time.monotonic()))
        if overflow.is_set():
            raise ValueError("Docker response exceeds transport byte budget")
        if any(thread.is_alive() for thread in threads):
            raise subprocess.TimeoutExpired(["docker", *args], timeout)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        for thread in threads:
            thread.join(1)
    result = subprocess.CompletedProcess(["docker", *args], process.returncode,
                                        b"".join(outputs[0]), b"".join(outputs[1]))
    if check and result.returncode:
        raise RuntimeError("Contained Docker operation failed")
    return result


def lease(config, action, body=None):
    result = docker("exec", "-i", config["worker"], "python", "-B", "-m", "contained_leases", action,
                    body=json.dumps(body or {}).encode())
    return json.loads(result.stdout)


def verify_local_engine():
    """Refuse remote endpoints before any operator-owned resource mutation."""
    if os.getenv("DOCKER_HOST"):
        raise ValueError("Use an explicitly selected local Docker context")
    context_name = docker("context", "show").stdout.decode().strip()
    context = json.loads(docker("context", "inspect", context_name).stdout)[0]
    if not context["Endpoints"]["docker"]["Host"].startswith(("unix:///", "npipe:////./pipe/")):
        raise ValueError("Local Docker endpoint required")


def verify_host(config):
    verify_local_engine()
    worker = json.loads(docker("inspect", config["worker"]).stdout)[0]
    labels = worker["Config"].get("Labels") or {}
    if (not worker["State"]["Running"] or labels.get("com.docker.compose.project") != config["project"]
            or labels.get("com.docker.compose.service") != "worker"):
        raise ValueError("Worker does not belong to selected project")
    for network in (config["dashboard_network"], config["target_network"]):
        record = json.loads(docker("network", "inspect", network).stdout)[0]
        if (record.get("Labels") or {}).get("com.docker.compose.project") != config["project"]:
            raise ValueError("Network does not belong to selected project")
        if network.endswith(("_dashboard", "_lab")) and record.get("Internal") is not True:
            raise ValueError("Control and lab networks must be internal")


def _options(name, request_id, *, memory="384m", network="none", tmp_size="96m"):
    return ["--name", name, "--pull", "never", "--network", network, "--user", "1000:1000",
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--pids-limit", "128", "--memory", memory, "--cpus", "1", "--tmpfs", f"/tmp:size={tmp_size},mode=1777",
        "--label", "io.onus.tool.request="+request_id]


def _inspect_tool(identity, expected_image, *, tool=None):
    record = json.loads(docker("inspect", identity).stdout)[0]
    host = record["HostConfig"]
    if (record["Image"] != expected_image or host["NetworkMode"] != "none"
            or host.get("Privileged") or record["Config"].get("User") != "1000:1000"
            or not host.get("ReadonlyRootfs") or "ALL" not in host.get("CapDrop", [])
            or "no-new-privileges:true" not in host.get("SecurityOpt", [])
            or host.get("Memory", 0) <= 0 or host.get("PidsLimit", 0) <= 0):
        raise ValueError("Effective scanner containment differs from approved profile")
    mounts = record.get("Mounts", [])
    sockets = [m for m in mounts if m["Destination"] == "/run/onus-proxy" and m.get("Type") == "volume" and not m.get("RW")]
    temporary = {"/tmp", "/zap/wrk"} if tool == "zap" else {"/tmp"}
    if len(sockets) != 1 or any(m not in sockets and not (m.get("Type") == "tmpfs" and m["Destination"] in temporary) for m in mounts):
        raise ValueError("Scanner received an unexpected or writable mount")


def _cleanup(containers, volumes, request_id):
    for identity in reversed(containers):
        record = json.loads(docker("inspect", identity, check=False).stdout or b"[]")
        if record and (record[0]["Config"].get("Labels") or {}).get("io.onus.tool.request") == request_id:
            docker("rm", "-f", "-v", identity, check=False)
    for name in volumes:
        record = json.loads(docker("volume", "inspect", name, check=False).stdout or b"[]")
        if record and (record[0].get("Labels") or {}).get("io.onus.tool.request") == request_id:
            docker("volume", "rm", name, check=False)


def run_one_tool(config, job, token, tool):
    """Tool has no network interfaces beyond loopback and only one RO socket mount."""
    containers, volumes, proxy_client = [], [], None
    request_id = job["request_id"]
    name = "onus-tool-"+uuid.uuid4().hex
    volume = name+"-socket"
    remaining = lambda: max(1, min(220, int(job["deadline"]-time.time())))
    try:
        volumes.append(volume)
        docker("volume", "create", "--label", "io.onus.tool.request="+request_id, volume)
        # The root helper only initializes its own empty volume. No host socket or network.
        helper_name = name+"-init"
        containers.append(helper_name)
        helper = docker("create", "--name", helper_name, "--pull", "never", "--network", "none", "--user", "0:0", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--read-only", "--memory", "64m", "--pids-limit", "16",
            "--label", "io.onus.tool.request="+request_id,
            "--mount", f"type=volume,src={volume},dst=/share", "--entrypoint", "python", config["proxy_image"],
            "-c", "import os; os.chmod('/share',0o777)").stdout.decode().strip()
        docker("start", "-a", helper)
        args = _options(name+"-proxy", request_id, memory="192m", network=config["dashboard_network"])
        args += ["--network", config["target_network"], "-i",
            "--mount", f"type=volume,src={volume},dst=/run/onus-proxy",
            "--mount", f"type=bind,src={Path(config['registry_file']).resolve()},dst=/app/backend/approved_targets.json,readonly",
            "--env", "ONUS_LOCAL_LAB_JUICESHOP="+("1" if job["domain"] == "juiceshop.test" else "0"),
            "--entrypoint", "python", config["proxy_image"], "-B", "-m", "tool_runtime.proxy"]
        containers.append(name+"-proxy")
        proxy_id = docker("create", *args).stdout.decode().strip()
        proxy_client = subprocess.Popen(["docker", "start", "-ai", proxy_id], stdin=subprocess.PIPE,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        proxy_client.stdin.write(json.dumps({k: job[k] for k in ("scan_id", "domain", "module", "request_id", "deadline", "target_url")}
                                          | {"token": token, "api": "http://backend:8000"}).encode()+b"\n")
        proxy_client.stdin.close()
        ready = False
        for _ in range(16):
            probe = docker("exec", proxy_id, "python", "-B", "-c",
                "import os,sys;sys.exit(0 if os.path.exists('/run/onus-proxy/http.sock') else 1)", check=False)
            if probe.returncode == 0:
                ready = True
                break
            if time.time() >= job["deadline"]:
                break
            time.sleep(.25)
        if not ready:
            raise RuntimeError("Proxy did not become ready")
        image = job["runtime"]["zap_image" if tool == "zap" else "image"]
        if not DIGEST.fullmatch(image):
            raise ValueError("Immutable tool image required")
        args = _options(name, request_id, memory="1024m" if tool == "zap" else "384m",
                        tmp_size="256m" if tool == "zap" else "96m")
        if tool == "zap":
            args += ["--tmpfs", "/zap/wrk:size=64m,mode=1777"]
        args += ["--mount", f"type=volume,src={volume},dst=/run/onus-proxy,readonly",
                 "--entrypoint", "python", image, "-B", "-m", "tool_runtime.runner", tool]
        containers.append(name)
        identity = docker("create", *args).stdout.decode().strip()
        _inspect_tool(identity, image, tool=tool)
        output = docker("start", "-a", identity, timeout=remaining(), check=False)
        report = json.loads(output.stdout)
        if report.get("tool") != tool or report.get("status") != "success":
            raise RuntimeError("Scanner execution did not complete")
        raw = base64.b64decode(report.get("output_b64", ""), validate=True)
        if len(raw) > 1024*1024:
            raise ValueError("Scanner output too large")
        observations = json.loads(docker("exec", proxy_id, "python", "-B", "-c",
            "import sys;f=open('/tmp/onus-observations.json','rb');sys.stdout.buffer.write(f.read(65537))").stdout)
        if not observations:
            raise ValueError("No target request corroborated scanner execution")
        return raw, observations
    finally:
        _cleanup(containers, volumes, request_id)
        if proxy_client is not None:
            try:
                proxy_client.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy_client.kill()
                proxy_client.wait(timeout=5)


def execute(config, request):
    from analysis.contained_tool_parsers import parse_nuclei, parse_ffuf
    from analysis.contained_webscan import parse_web_output
    from tool_runtime.proxy import PATHS, BASELINE
    module = request["module"]
    runtime = request.get("runtime")
    if module not in {"nuclei", "enumeration", "webscan"} or not isinstance(runtime, dict):
        raise ValueError("Unaccepted tool request")
    token = secrets.token_hex(32)
    job = lease(config, "claim", {k: request[k] for k in ("scan_id", "module", "request_id")} | {"token": token})
    findings, statuses, count = [], {}, 0
    tools = {"nuclei": ("nuclei",), "enumeration": ("ffuf",), "webscan": ("zap", "nikto", "katana")}[module]
    try:
        for tool in tools:
            if time.time() >= job["deadline"]:
                statuses[tool] = "timeout"
                continue
            try:
                raw, observations = run_one_tool(config, job, token, tool)
                count += len(observations)
                if tool == "nuclei":
                    values = parse_nuclei(raw, job["domain"], "http://127.0.0.1:8080", observations)
                elif tool == "ffuf":
                    values = parse_ffuf(raw, job["domain"], "http://127.0.0.1:8080", observations, list(PATHS), BASELINE)
                    for finding in values:
                        finding["module"] = "enumeration"
                else:
                    values = parse_web_output(tool, raw, job["domain"], "http://127.0.0.1:8080", observations)
                for finding in values:
                    if job.get('target_url') is not None:
                        from urllib.parse import urlsplit
                        upstream_path = urlsplit(job['target_url']).path or '/'
                        if module == 'nuclei' or finding.get('details', {}).get('path') == '/':
                            finding['details'] = {**finding.get('details', {}), 'path': upstream_path}
                            finding['evidence'] = finding.get('evidence', '').replace(
                                'Approved path /;', f'Approved path {upstream_path};')
                    finding.update(source="live_contained_tool", scan_id=job["scan_id"])
                findings.extend(values)
                statuses[tool] = "success"
            except Exception:
                statuses[tool] = "failed"
        successes = sum(s == "success" for s in statuses.values())
        status = "partial" if module == "webscan" and successes else "success" if successes == len(tools) else "failed"
        envelope = {"module": module, "status": status, "findings": findings if successes else [],
            "finding_count": len(findings) if successes else 0, "tool_statuses": statuses,
            "tool_images": {tool: job["runtime"]["zap_image" if tool == "zap" else "image"] for tool in tools},
            "source": "live_contained_tool", "assessed": [tool for tool, state in statuses.items() if state == "success"],
            "request_count": count, "not_assessed": ["Unreviewed templates and paths", "Comprehensive vulnerability/exploitability coverage"],
            "error": None if successes == len(tools) else "Some contained tools did not complete"}
        return lease(config, "finish", {k: request[k] for k in ("scan_id", "module", "request_id")} | {"result": envelope})
    except Exception:
        lease(config, "finish", {k: request[k] for k in ("scan_id", "module", "request_id")} |
            {"result": {"module": module, "status": "failed", "findings": [], "error": "Contained broker failed"}})
        raise


def dispatch_pending(config, executor, active):
    """Keep short tool jobs moving while a bounded Web Scan is in flight."""
    completed = []
    for request_id, (request, future) in list(active.items()):
        if future.done():
            accepted = future.result()
            del active[request_id]
            completed.append({"scan_id": request["scan_id"], "module": request["module"],
                              "processed": isinstance(accepted, dict) and accepted.get("finished") is True})
    if len(active) < MAX_PARALLEL_JOBS:
        for request in lease(config, "pending"):
            request_id = request["request_id"]
            if request_id not in active:
                active[request_id] = (request, executor.submit(execute, config, request))
            if len(active) >= MAX_PARALLEL_JOBS:
                break
    return completed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    try:
        if args.config.stat().st_size > 16384:
            raise ValueError("Broker config too large")
        config = validate_config(json.loads(args.config.read_text(encoding="utf-8-sig")))
        verify_host(config)
        with ThreadPoolExecutor(max_workers=MAX_PARALLEL_JOBS) as executor:
            active = {}
            while True:
                for result in dispatch_pending(config, executor, active):
                    print(json.dumps(result), flush=True)
                if args.once and not active:
                    return 0
                time.sleep(.25)
    except Exception:
        print("Contained broker refused or failed; no unguarded fallback was enabled.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
