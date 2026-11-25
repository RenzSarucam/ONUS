"""Host-side refusal tests use local emitters, never a Docker daemon or scanner."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time
from concurrent.futures import Future, ThreadPoolExecutor
from threading import Event

import pytest

spec = importlib.util.spec_from_file_location("onus_host_broker", Path(__file__).resolve().parents[1] / "run_contained_tools.py")
broker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(broker)


@pytest.mark.parametrize('remote_env', [False, True])
def test_local_engine_preflight_refuses_remote_before_any_mutation(monkeypatch, remote_env):
    calls = []
    monkeypatch.delenv('DOCKER_HOST', raising=False)
    if remote_env:
        monkeypatch.setenv('DOCKER_HOST', 'tcp://remote.invalid:2376')
    def docker(*args):
        calls.append(args)
        if args == ('context', 'show'):
            output = b'remote'
        elif args == ('context', 'inspect', 'remote'):
            output = b'[{"Endpoints":{"docker":{"Host":"ssh://remote.invalid"}}}]'
        else:
            pytest.fail('Unexpected Docker mutation')
        return subprocess.CompletedProcess(args, 0, output, b'')
    monkeypatch.setattr(broker, 'docker', docker)
    with pytest.raises(ValueError):
        broker.verify_local_engine()
    if remote_env:
        assert calls == []


def test_long_webscan_does_not_block_new_pending_modules(monkeypatch):
    release, web_started, nuclei_started = Event(), Event(), Event()
    pending = [{"scan_id": "scan", "module": "webscan", "request_id": "web"}]
    calls = []

    def execute(config, request):
        calls.append(request["request_id"])
        if request["module"] == "webscan":
            web_started.set()
            assert release.wait(3)
        else:
            nuclei_started.set()
        return {"finished": True}

    monkeypatch.setattr(broker, "lease", lambda *args: list(pending))
    monkeypatch.setattr(broker, "execute", execute)
    active = {}
    with ThreadPoolExecutor(max_workers=3) as executor:
        try:
            broker.dispatch_pending({}, executor, active)
            assert web_started.wait(1)
            pending.append({"scan_id": "scan", "module": "nuclei", "request_id": "nuclei"})
            broker.dispatch_pending({}, executor, active)
            assert nuclei_started.wait(1), "Nuclei waited behind Web Scan"
            assert calls.count("web") == 1
        finally:
            release.set()


def test_broker_dispatch_is_bounded_and_reports_refused_results(monkeypatch):
    requests = [{"scan_id": "scan", "module": "nuclei", "request_id": str(i)} for i in range(4)]
    monkeypatch.setattr(broker, "lease", lambda *args: requests)
    class Executor:
        def submit(self, *args):
            return Future()
    active = {}
    broker.dispatch_pending({}, Executor(), active)
    assert len(active) == 3
    broker.dispatch_pending({}, Executor(), active)
    assert len(active) == 3
    requests[:] = requests[3:]
    active["0"][1].set_result({"finished": False})
    completed = broker.dispatch_pending({}, Executor(), active)
    assert completed == [{"scan_id": "scan", "module": "nuclei", "processed": False}]
    assert set(active) == {"1", "2", "3"}


def test_confirmed_csp_finding_records_the_upstream_login_path(monkeypatch):
    import hashlib
    request = {'scan_id':'scan', 'module':'nuclei', 'request_id':'request',
               'runtime': {'image':'sha256:'+'a'*64}}
    job = {**request, 'domain':'192.168.1.20', 'target_url':'http://192.168.1.20:99/rop/login?private=omit',
           'deadline':time.time()+60}
    completed = []
    def lease(config, action, body=None):
        if action == 'claim':
            return job
        completed.append(body['result'])
        return {'finished':True}
    monkeypatch.setattr(broker, 'lease', lease)
    raw = b'{"template-id":"onus-header-csp","matched-at":"http://127.0.0.1:8080/"}'
    observations = [{'path':'/', 'status':200, 'length':81920, 'sha256':hashlib.sha256(b'x').hexdigest(),
                     'headers':{'content-type':'text/html'}, 'truncated':False}]
    monkeypatch.setattr(broker, 'run_one_tool', lambda *args: (raw, observations))
    broker.execute({}, request)
    finding = completed[0]['findings'][0]
    assert finding['details']['path'] == '/rop/login'
    assert 'private=omit' not in json.dumps(finding)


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
