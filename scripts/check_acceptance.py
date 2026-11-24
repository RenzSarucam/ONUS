"""Read-only Docker Desktop acceptance checks. Never pulls, builds or starts an image."""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
IMAGES = ("APP", "PG", "REDIS", "FRONT", "MAIL", "LAB")
SECRET_NAMES = ("ADMIN_PASSWORD", "DB_PASSWORD", "REDIS_PASSWORD", "SIGNING_KEY")
PORTS = (23000, 23025)


def docker(*args, env=None):
    result = subprocess.run(["docker", *args], env=env, capture_output=True, encoding="utf-8")
    if result.returncode:
        raise RuntimeError("Docker read-only query failed: " + args[0])
    return result.stdout.strip()


def topology(config, project):
    services = config["services"]
    expected = {
        "ingress": {"edge", "dashboard", "mail"},
        "postgres": {"database"}, "redis": {"broker"}, "migrate": {"database"},
        "backend": {"database", "broker", "dashboard", "mail"}, "worker": {"database", "broker", "lab", "outbound"},
        "frontend": {"dashboard"}, "mail": {"mail"}, "juice-shop": {"lab"},
    }
    if {name: set(service["networks"]) for name, service in services.items()} != expected:
        raise ValueError("Unexpected service memberships")
    networks = config["networks"]
    if set(networks) != set.union(*expected.values()) or any(
        net.get("internal", False) != (key not in ("edge", "outbound")) or net.get("external") or net["name"] != f"{project}_{key}"
        for key, net in networks.items()
    ):
        raise ValueError("A network is external or outside the isolated project")
    for name in ("worker", "migrate", "backend", "ingress"):
        service = services[name]
        if (service.get("user") != "1000:1000" or not service.get("read_only")
                or "ALL" not in service.get("cap_drop", [])
                or "no-new-privileges:true" not in service.get("security_opt", [])):
            raise ValueError("Application service containment mismatch")
    if any(not all(float(service.get(key, 0)) > 0 for key in ("cpus", "pids_limit", "mem_limit"))
           for service in services.values()):
        raise ValueError("Missing resource limits")
    volumes = config["volumes"]
    if set(volumes) != {"pgdata"} or volumes["pgdata"]["name"] != f"{project}_pgdata" or volumes["pgdata"].get("external"):
        raise ValueError("Unexpected volume identity")
    mounts = [(name, mount["type"], mount.get("source"), mount["target"])
              for name, service in services.items() for mount in service.get("volumes", [])]
    if mounts != [("postgres", "volume", "pgdata", "/var/lib/postgresql/data")]:
        raise ValueError("Unexpected service mount")
    ports = [(name, port.get("host_ip"), int(port["published"]), int(port["target"]))
             for name, service in services.items() for port in service.get("ports", [])]
    if sorted(ports) != [("ingress", "127.0.0.1", 23000, 8080), ("ingress", "127.0.0.1", 23025, 8081)]:
        raise ValueError("Unexpected host port")
    if len({services[name]["image"] for name in ("backend", "migrate", "worker", "ingress")}) != 1:
        raise ValueError("Candidate backend images differ")
    if any(s.get("pull_policy") != "never" or s.get("privileged") for s in services.values()):
        raise ValueError("Unexpected service privileges or pull policy")
    if json.loads(Path(config["configs"]["registry"]["file"]).read_text(encoding="utf-8-sig")) != {"targets": []}:
        raise ValueError("Pre-approval registry must be empty")


def verify_candidate_image(image, role, revision):
    if (image.get("Os"), image.get("Architecture")) != ("linux", "amd64"):
        raise ValueError("Acceptance image must match linux/amd64")
    if role in ("APP", "FRONT"):
        labels = image["Config"].get("Labels") or {}
        component = "api" if role == "APP" else "frontend"
        if labels.get("org.opencontainers.image.revision") != revision or labels.get("io.onus.acceptance.component") != component:
            raise ValueError("Candidate image revision or component mismatch")


def check():
    env = os.environ.copy()
    issues = []
    project = env.get("ONUS_ACCEPTANCE_PROJECT")
    if not project:
        issues.append("Choose a fresh ONUS_ACCEPTANCE_PROJECT")
        project = "onus-acceptance-preview"
    if not re.fullmatch(r"onus-acceptance-[a-z0-9][a-z0-9-]{0,42}", project):
        raise ValueError("Use a fresh onus-acceptance- project name")
    env["ONUS_ACCEPTANCE_PROJECT"] = project
    credentials = []
    for key in SECRET_NAMES:
        name = "ONUS_ACCEPTANCE_" + key
        if not env.get(name):
            issues.append("Supply " + name)
            env[name] = secrets.token_hex(32)
        if not re.fullmatch(r"[a-fA-F0-9]{32,}", env[name]):
            raise ValueError("Acceptance credentials must be independently generated hex values")
        credentials.append(env[name])
    if len(set(credentials)) != len(credentials):
        raise ValueError("Reused acceptance credential")
    if not env.get("ONUS_ACCEPTANCE_EMAIL"):
        issues.append("Choose a synthetic operator email")
        env["ONUS_ACCEPTANCE_EMAIL"] = "operator@fixture.invalid"
    supplied = []
    for key in IMAGES:
        name = f"ONUS_ACCEPTANCE_{key}_IMAGE"
        if not env.get(name):
            issues.append("Select " + name)
            env[name] = f"fixture-{key.lower()}:render-only"
        else:
            supplied.append((name, env[name]))
    config = json.loads(docker("compose", "--env-file", os.devnull, "-p", project, "-f",
                               str(ROOT / "compose.acceptance.yaml"), "--profile", "lab",
                               "config", "--format", "json", env=env))
    topology(config, project)
    print("PASS: isolated Compose topology with empty registry")
    endpoint = os.environ.get("DOCKER_HOST")
    if not endpoint or os.environ.get("DOCKER_CONTEXT"):
        ctx = json.loads(docker("context", "inspect", docker("context", "show")))[0]
        endpoint = ctx["Endpoints"]["docker"]["Host"]
    if not endpoint.startswith(("unix:///", "npipe:////./pipe/")):
        raise ValueError("A local Docker endpoint is required")
    revision = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    for name, reference in supplied:
        if not re.search(r"(?:^|@)sha256:[0-9a-f]{64}$", reference):
            issues.append("Select an immutable local image for " + name)
        else:
            inspected = subprocess.run(["docker", "image", "inspect", reference], capture_output=True, encoding="utf-8")
            if inspected.returncode:
                issues.append("Selected image is missing for " + name)
            else:
                role = name.removeprefix("ONUS_ACCEPTANCE_").removesuffix("_IMAGE")
                verify_candidate_image(json.loads(inspected.stdout)[0], role, revision)
    label = "label=com.docker.compose.project=" + project
    if docker("ps", "-aq", "--filter", label):
        issues.append("Project already has containers")
    existing = set(docker("volume", "ls", "--format", "{{.Name}}").splitlines())
    if project + "_pgdata" in existing:
        issues.append("The proposed database volume already exists")
    existing = set(docker("network", "ls", "--format", "{{.Name}}").splitlines())
    if existing.intersection(net["name"] for net in config["networks"].values()):
        issues.append("One or more proposed networks already exist")
    for port in PORTS:
        try:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", port))
        except OSError:
            issues.append(f"Loopback port {port} is unavailable")
    roots = {ROOT.anchor, Path(os.environ.get("SystemRoot", ROOT)).anchor}
    for root in sorted(roots):
        print(f"Free space on {root} {shutil.disk_usage(root).free / 2**30:.2f} GiB")
    for item in issues:
        print("PENDING:", item)
    print("Confirm Docker disk capacity and image provenance before a separately approved startup.")
    return 1 if issues else 0


if __name__ == "__main__":
    try:
        sys.exit(check())
    except (KeyError, ValueError, RuntimeError, OSError) as exc:
        sys.exit(str(exc))
