"""Compare an opt-in live_snapshot report to an independent CLI, printing counts.

    python3 tests/compare.py docker report.json docker
    python3 tests/compare.py podman report.json podman --remote --url unix:///...
    python3 tests/compare.py kube report.json kubectl
    python3 tests/compare.py cri report.json crictl --runtime-endpoint ... --image-endpoint ...

The CLI may be prefixed with 'docker exec CONTAINER'. No raw inspect object,
credential, or asset name is printed. A set difference makes the process fail.
"""
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

mode, filename, *command = sys.argv[1:]
report = json.loads(Path(filename).read_text())
kinds = defaultdict(list)
for record in report["records"]:
    assert record["evidence"] and all(
        e["source"] and e["captured_at_unix_ms"] > 0 for e in record["evidence"]
    )
    kinds[record["kind"]].append(record)
failures = []


def run(*args):
    return subprocess.check_output(command + list(args), text=True, timeout=90)


def compare(label, observed, expected):
    actual, reference = set(observed), set(expected)
    difference = len(actual ^ reference)
    print(f"{label}: {len(actual)}/{len(reference)}, diff={difference}")
    if difference:
        failures.append(label)


def image_id(value):
    return value.removeprefix("sha256:")


def binding_rows(key, ports):
    for destination, bindings in (ports or {}).items():
        port, proto = destination.split("/")
        for binding in bindings or []:
            yield (key, int(port), proto, binding["HostIp"], int(binding["HostPort"]))


def engine():
    containers = run("ps", "-aq", "--no-trunc").split()
    images = sorted(set(run("images", "-aq", "--no-trunc").split()))
    compare("container_ids", (r["container_id"] for r in kinds["container"]), containers)
    compare("image_ids", (image_id(r["id"]) for r in kinds["image"]), map(image_id, images))
    compare("volumes", (r["name"] for r in kinds["volume"]), run("volume", "ls", "-q").split())
    compare("networks", (r["name"] for r in kinds["network"]), run("network", "ls", "--format", "{{.Name}}").split())
    network_ids = run("network", "ls", "--no-trunc", "--format", "{{.ID}}").split()
    compare("network_ids", (r["id"] for r in kinds["network"]), network_ids)
    compare("engine_version", (r["version"] for r in kinds["engine"]), [run("version", "--format", "{{.Server.Version}}").strip()])
    refs, expected_digests, sizes = {}, [], []
    if images:
        id_key = "Id" if mode == "docker" else "ID"
        fmt = "{{json ." + id_key + "}}\t{{json .RepoDigests}}\t{{json .Size}}"
        for line in run("image", "inspect", "--format", fmt, *images).splitlines():
            image, digests, size = map(json.loads, line.split("\t"))
            sizes.append((image_id(image), size))
            refs[image_id(image)] = digests or []
            expected_digests.extend((image_id(image), d) for d in digests or [])
    compare("image_sizes", ((image_id(r["id"]), r["size_bytes"]) for r in kinds["image"]), sizes)
    compare("repo_digests", ((image_id(r["id"]), d) for r in kinds["image"] for d in r["repo_digests"]), expected_digests)
    fields = ["Id" if mode == "docker" else "ID", "State.Status", "State.Pid", "Image", "HostConfig.Privileged",
              "HostConfig.NetworkMode", "HostConfig.PidMode", "NetworkSettings.Ports"]
    fmt = "\t".join("{{json ." + f + "}}" for f in fields)
    states, flags, pids, ports, digest_ids = [], [], [], [], []
    if containers:
        for line in run("container", "inspect", "--format", fmt, *containers).splitlines():
            cid, state, pid, image, priv, network, pidmode, portmap = map(json.loads, line.split("\t"))
            states.append((cid, state, image_id(image)))
            if pid:
                pids.append((cid, pid))
            flags.append((cid, priv, network == "host", pidmode == "host"))
            ports.extend(binding_rows(cid, portmap))
            candidates = {d.partition("@")[2] for d in refs.get(image_id(image), []) if "@" in d}
            if len(candidates) == 1:
                digest_ids.append((cid, candidates.pop()))
    records = kinds["container"]
    compare("state_image", ((r["container_id"], r["state"], image_id(r["image_id"])) for r in records), states)
    compare("init_pids", ((r["container_id"], r["init_pid"]) for r in records if r["init_pid"]), pids)
    compare("security_flags", ((r["container_id"], r["privileged"], r["host_network"], r["host_pid"]) for r in records), flags)
    compare("port_bindings", ((r["container_id"], p["destination_port"], p["protocol"], p["host_ip"], p["published_port"])
                              for r in records for p in r["ports"] or []), ports)
    comparable = {cid for cid, _ in digest_ids}
    compare("container_digest_unique", ((r["container_id"], r["image_digest"]) for r in records if r["container_id"] in comparable), digest_ids)


def kube():
    for kind, resource in [("node", "nodes"), ("pod", "pods"), ("service", "services")]:
        items = json.loads(run("get", resource, "-A", "-o", "json"))["items"]
        compare(resource, ((r.get("namespace"), r["name"]) for r in kinds[kind]),
                ((i["metadata"].get("namespace"), i["metadata"]["name"]) for i in items))
        if kind == "pod":
            compare("pod_images", ((r["name"], c["name"], c["image_ref"]) for r in kinds["pod"] for c in r["containers"]),
                    ((i["metadata"]["name"], c["name"], c.get("image")) for i in items
                     for field in ("containers", "initContainers", "ephemeralContainers")
                     for c in i["spec"].get(field, [])))
        if kind == "node":
            compare("node_images", ((r["node"], n, r["size_bytes"]) for r in kinds["node_image"] for n in r["names"]),
                    ((i["metadata"]["name"], n, image.get("sizeBytes")) for i in items
                     for image in i.get("status", {}).get("images", []) for n in image["names"]))


def cri():
    for kind, args, key, id_field in [
        ("pod", ["pods"], "items", "id"), ("container", ["ps", "-a"], "containers", "container_id"),
        ("image", ["images"], "images", "id"),
    ]:
        rows = json.loads(run(*args, "-o", "json"))[key]
        compare(kind, (r[id_field] for r in kinds[kind]), (r["id"] for r in rows))
        if kind == "container":
            compare("sandbox_and_state", ((r[id_field], r["sandbox_id"], r["state"]) for r in kinds[kind]),
                    ((r["id"], r.get("podSandboxId"), r["state"]) for r in rows))
            expected = []
            for row in rows:
                if row["state"] == "CONTAINER_RUNNING":
                    info = json.loads(run("inspect", "-o", "json", row["id"]))
                    expected.append((row["id"], info["info"]["pid"]))
            compare("running_init_pids", ((r[id_field], r["init_pid"]) for r in kinds[kind]
                                           if r["state"] == "CONTAINER_RUNNING"), expected)


{"cri": cri, "kube": kube, "docker": engine, "podman": engine}[mode]()
sys.exit(bool(failures))
