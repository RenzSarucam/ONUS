"""Fixed scanner commands. This entrypoint must run with Docker network=none."""
import base64
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile

from tool_runtime.proxy import PATHS, BASELINE
from tool_runtime.relay import start

LIMIT = 1024*1024
ORIGIN = "http://127.0.0.1:8080"


def invocation(tool):
    """No target, templates, arguments or executable can come from job input."""
    if tool == "nuclei":
        return (["/opt/onus/bin/nuclei", "-u", ORIGIN, "-t", "/opt/onus/csp.yaml,/opt/onus/git-head.yaml", "-jsonl", "-silent", "-omit-raw",
            "-disable-update-check", "-no-interactsh", "-rate-limit", "2", "-concurrency", "1",
            "-bulk-size", "1", "-retries", "0", "-timeout", "5"], 45, None, {0})
    if tool == "ffuf":
        return (["/opt/onus/bin/ffuf", "-u", ORIGIN+"/FUZZ", "-w", "/opt/onus/paths.txt",
            "-t", "1", "-rate", "2", "-timeout", "5", "-maxtime", "50", "-mc", "all",
            "-of", "json", "-o", "/tmp/ffuf.json", "-noninteractive"], 55, "/tmp/ffuf.json", {0})
    if tool == "katana":
        return (["/opt/onus/bin/katana", "-u", ORIGIN, "-depth", "1", "-js-crawl", "-jsonl", "-silent",
            "-concurrency", "1", "-parallelism", "1", "-rate-limit", "2", "-timeout", "3",
            "-crawl-duration", "15s", "-disable-update-check"], 20, None, {0})
    if tool == "nikto":
        return (["perl", "/opt/onus/nikto/program/nikto.pl", "-h", ORIGIN, "-maxtime", "25s",
            "-timeout", "3", "-Pause", "0.25", "-Tuning", "23", "-nointeractive", "-nocheck",
            "-config", "/opt/onus/nikto/program/nikto.conf.default", "-Format", "json", "-output", "/tmp/nikto.json"],
            30, "/tmp/nikto.json", {0})
    if tool == "zap":
        return (["python", "/zap/zap-baseline.py", "-t", ORIGIN, "-m", "1", "-T", "2", "-I",
            "-J", "zap.json", "-z", "-silent -dir /tmp/zap -config autoupdate.checkOnStart=false -config autoupdate.installAddonUpdates=false"],
            100, "/zap/wrk/zap.json", {0, 1, 2})
    raise ValueError("Unsupported fixed scanner")


def _limits(tool):
    import resource
    # ZAP expands packaged networking/database libraries before scanning. Its
    # private tmpfs still bounds total disk; accepted reports remain capped at LIMIT.
    file_limit = 16*LIMIT if tool == "zap" else LIMIT
    resource.setrlimit(resource.RLIMIT_FSIZE, (file_limit, file_limit))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def read_report(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected a regular report file")
        raw = stream.read(LIMIT+1)
    if len(raw) > LIMIT:
        raise ValueError("Report exceeds output byte budget")
    return raw


def run(tool):
    argv, timeout, report, accepted_codes = invocation(tool)
    if os.name != "posix":
        raise RuntimeError("Scanner runtime requires Linux isolation")
    _limits(tool)
    server = start()
    try:
        if tool == "ffuf":
            # One baseline plus seven fixed paths fits the eight-request permit budget.
            connection = HTTPConnection("127.0.0.1", 8080, timeout=5)
            try:
                connection.request("GET", BASELINE)
                connection.getresponse().read(65537)
            finally:
                connection.close()
        environment = {"PATH": "/opt/onus/bin:/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp",
                       "LANG": "C.UTF-8", "PYTHONPATH": "/app/backend:/opt/onus-zap-deps" if tool == "zap" else "/app/backend",
                       "ZAP_HOME": "/tmp/zap"}
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            process = subprocess.Popen(argv, cwd="/tmp", env=environment, stdout=output, stderr=errors,
                                       start_new_session=True)
            timed_out = False
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
            finally:
                # A successful leader can still leave scanner descendants alive.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            output.seek(0)
            raw = output.read(LIMIT+1)
            if report:
                path = Path(report)
                raw = read_report(path) if path.exists() else b""
            successful = not timed_out and process.returncode in accepted_codes and len(raw) <= LIMIT
            if report and not raw:
                successful = False
            return {"tool": tool, "status": "timeout" if timed_out else "success" if successful else "failed",
                "exit_code": process.returncode, "output_b64": base64.b64encode(raw).decode() if successful else ""}
    finally:
        server.shutdown()
        server.server_close()


def main():
    try:
        if len(sys.argv) != 2:
            raise ValueError("One fixed scanner required")
        result = run(sys.argv[1])
    except Exception:
        result = {"status": "failed", "output_b64": "", "error": "Contained scanner failed"}
    print(json.dumps(result))
    return 0 if result.get("status") == "success" else 1


if __name__ == "__main__":
    raise SystemExit(main())
