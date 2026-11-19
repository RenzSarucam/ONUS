"""Read-only verification of an approved running acceptance project."""
import json
import os
import re
import sys

from check_acceptance import docker

MEMBERS = {"dashboard": {"frontend", "backend", "ingress"}, "database": {"postgres", "backend", "worker"},
           "broker": {"redis", "backend", "worker"}, "mail": {"mail", "backend", "ingress"},
           "lab": {"juice-shop", "worker"}, "edge": {"ingress"}}


def verify(project, networks, containers, tls_fixture=False):
    members = {key: set(items) for key, items in MEMBERS.items()}
    if tls_fixture:
        members["lab"].add("tls-fixture")
    expected = {project + "_" + key for key in members}
    if {n["Name"] for n in networks} != expected:
        raise ValueError("Unexpected project networks")
    by_id = {c["Id"]: c for c in containers}
    services = {}
    for c in containers:
        labels = c["Config"]["Labels"]
        service = labels["com.docker.compose.service"]
        if labels.get("com.docker.compose.project") != project or service in services:
            raise ValueError("Foreign or duplicate container")
        services[service] = c
        if service == "migrate":
            if c["State"]["Status"] != "exited" or c["State"]["ExitCode"] != 0:
                raise ValueError("Migration did not finish successfully")
            continue
        permitted = {project + "_" + key for key, peers in members.items() if service in peers}
        if not c["State"]["Running"] or set(c["NetworkSettings"]["Networks"]) != permitted:
            raise ValueError("Unexpected container connectivity")
    if set(services) != set.union(*members.values()) | {"migrate"}:
        raise ValueError("Incomplete acceptance stack")
    for service, target, published in (("ingress", 8080, 23000), ("ingress", 8081, 23025)):
        ports = services[service]["NetworkSettings"].get("Ports", {})
        if ports.get(str(target) + "/tcp") != [{"HostIp": "127.0.0.1", "HostPort": str(published)}]:
            raise ValueError("Effective loopback publishing unavailable for " + service)
    for n in networks:
        peers = set()
        for identity in n["Containers"]:
            if identity not in by_id:
                raise ValueError("Foreign peer on acceptance network")
            peers.add(by_id[identity]["Config"]["Labels"]["com.docker.compose.service"])
        if (n["Internal"] != (n["Name"] != project + "_edge")) or peers != members[n["Name"][len(project) + 1:]]:
            raise ValueError("Unexpected live network peers")
    mounts = [m for m in services["postgres"]["Mounts"] if m["Destination"] == "/var/lib/postgresql/data"]
    if len(mounts) != 1 or mounts[0].get("Name") != project + "_pgdata":
        raise ValueError("Unexpected PostgreSQL volume")


def main():
    project = os.environ.get("ONUS_ACCEPTANCE_PROJECT", "")
    if not re.fullmatch(r"onus-acceptance-[a-z0-9][a-z0-9-]{0,42}", project):
        raise ValueError("Set the approved isolated project")
    context = json.loads(docker("context", "inspect", docker("context", "show")))[0]
    if os.environ.get("DOCKER_HOST") or not context["Endpoints"]["docker"]["Host"].startswith(("unix:///", "npipe:////./pipe/")):
        raise ValueError("Use a local Docker context")
    label = "label=com.docker.compose.project=" + project
    ids = docker("ps", "-aq", "--filter", label).splitlines()
    nets = docker("network", "ls", "-q", "--filter", label).splitlines()
    tls_fixture = os.environ.get("ONUS_ACCEPTANCE_TLS_FIXTURE") == "1"
    if len(ids) != 9 + int(tls_fixture) or len(nets) != 6:
        raise ValueError("Expected nine project containers and six networks")
    verify(project, json.loads(docker("network", "inspect", *nets)), json.loads(docker("inspect", *ids)), tls_fixture=tls_fixture)
    print("PASS project identity, migration exit, network memberships and database mount")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, RuntimeError) as error:
        sys.exit(str(error))
