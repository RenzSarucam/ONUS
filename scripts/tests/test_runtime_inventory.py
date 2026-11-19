from pathlib import Path
import sys
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify_acceptance_runtime import MEMBERS, verify


def fixture():
    project = "onus-acceptance-fixture"
    networks = [{"Name": project + "_" + name, "Internal": True,
                 "Containers": {peer: {} for peer in peers}} for name, peers in MEMBERS.items()]
    containers = [{"Id": name, "Config": {"Labels": {"com.docker.compose.service": name,
                   "com.docker.compose.project": project}}, "State": {"Running": name != "migrate",
                   "Status": "exited" if name == "migrate" else "running", "ExitCode": 0},
                   "NetworkSettings": {"Networks": {n["Name"]: {} for n in networks if name in n["Containers"]}},
                   "HostConfig": {"PortBindings": {}},
                   "Mounts": [{"Name": project + "_pgdata", "Destination": "/var/lib/postgresql/data"}]
                   if name == "postgres" else []} for name in sorted(set.union(*MEMBERS.values()) | {"migrate"})]
    for c in containers:
        service = c["Config"]["Labels"]["com.docker.compose.service"]
        if service in ("frontend", "mail"):
            target, published = (3000, 23000) if service == "frontend" else (8025, 23025)
            c["NetworkSettings"]["Ports"] = {str(target) + "/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(published)}]}
    return project, networks, containers


def test_isolated_runtime_inventory():
    verify(*fixture())


@pytest.mark.parametrize("broken", ["foreign peer", "added network", "foreign volume", "migration failure"])
def test_reject_foreign_resources(broken):
    project, nets, containers = fixture()
    by_id = {c["Id"]: c for c in containers}
    if broken == "foreign peer":
        nets[0]["Containers"]["foreign"] = {}
    elif broken == "added network":
        by_id["worker"]["NetworkSettings"]["Networks"]["foreign"] = {}
    elif broken == "foreign volume":
        by_id["postgres"]["Mounts"][0]["Name"] = "foreign"
    else:
        by_id["migrate"]["State"]["ExitCode"] = 1
    with pytest.raises(ValueError):
        verify(project, nets, containers)


def test_effective_host_binding_required():
    project, networks, containers = fixture()
    frontend = next(c for c in containers if c["Id"] == "frontend")
    frontend["NetworkSettings"]["Ports"]["3000/tcp"] = []
    with pytest.raises(ValueError):
        verify(project, networks, containers)
