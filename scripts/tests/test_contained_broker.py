"""Host-side refusal tests use local emitters, never a Docker daemon or scanner."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time

import pytest

spec = importlib.util.spec_from_file_location("onus_host_broker", Path(__file__).resolve().parents[1] / "run_contained_tools.py")
broker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(broker)


@pytest.mark.parametrize("stream", [1, 2])
def test_docker_transport_caps_stdout_and_stderr_before_timeout(monkeypatch, stream):
    real_popen = subprocess.Popen
    processes = []
    code = f"import os,time;os.write({stream}, b'x'*(2*1024*1024+8192));time.sleep(5)"
    def emitter(argv, **kwargs):
        child = real_popen([sys.executable, "-c", code], **kwargs)
        processes.append(child)
        return child
    monkeypatch.setattr(broker.subprocess, "Popen", emitter)
    started = time.monotonic()
    with pytest.raises(ValueError, match="budget"):
        broker.docker("start", "-a", "synthetic", timeout=1)
    assert time.monotonic()-started < 3
    assert processes[0].poll() is not None


def test_create_timeout_still_cleans_only_its_new_labelled_resources(monkeypatch):
    request_id = "12345678-1234-1234-1234-123456789abc"
    containers, volumes = {}, {}
    def fake_docker(*args, **kwargs):
        if args[:2] == ("volume", "create"):
            volumes[args[-1]] = {"Labels": {"io.onus.tool.request": request_id}}
            output = b"created"
        elif args[0] == "create":
            name = args[args.index("--name")+1]
            containers[name] = {"Config": {"Labels": {"io.onus.tool.request": request_id}}}
            raise subprocess.TimeoutExpired("synthetic-create", 1)
        elif args[0] == "inspect":
            output = json.dumps([containers[args[1]]] if args[1] in containers else []).encode()
        elif args[:2] == ("volume", "inspect"):
            output = json.dumps([volumes[args[2]]] if args[2] in volumes else []).encode()
        elif args[:2] == ("rm", "-f"):
            containers.pop(args[-1]); output = b"removed"
        elif args[:2] == ("volume", "rm"):
            volumes.pop(args[2]); output = b"removed"
        else:
            raise AssertionError("Unexpected Docker operation")
        return subprocess.CompletedProcess(args, 0, output, b"")
    monkeypatch.setattr(broker, "docker", fake_docker)
    with pytest.raises(subprocess.TimeoutExpired):
        broker.run_one_tool({"proxy_image": "sha256:"+"a"*64},
            {"request_id": request_id, "deadline": time.time()+60}, "b"*64, "nuclei")
    assert containers == {} and volumes == {}
