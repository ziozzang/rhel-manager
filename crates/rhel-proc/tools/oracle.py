"""Compare procfs inventory with the independent systemd, RPM and ss tools."""
import collections
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import time


def output(*args):
    return subprocess.check_output(args, text=True)


def wait_file(name):
    for _ in range(150):
        if Path(name).is_file() and Path(name).stat().st_size:
            return Path(name).read_text().split()
        time.sleep(0.1)
    raise RuntimeError(f"fixture did not publish {name}")


def ss(rep):
    expected = {}
    for version in [4, 6]:
        raw = output("nsenter", "-t", rep, "-n", "ss", "-H", "-lntupe", f"-{version}")
        for line in raw.splitlines():
            proto, _, _, _, addr, _, *extra = line.split()
            address, port = addr.rsplit(":", 1)
            address = address.strip("[]").split("%")[0]
            if address == "*":
                address = "::" if version == 6 else "0.0.0.0"
            inode = re.search(r'\bino:(\d+)', " ".join(extra)).group(1)
            key = (proto + ("6" if version == 6 else ""), str(ipaddress.ip_address(address)), port, inode)
            expected[key] = set(re.findall(r'\bpid=(\d+)', " ".join(extra)))
        raw = output("nsenter", "-t", rep, "-n", "ss", "-H", "-awnpe", f"-{version}")
        for line in raw.splitlines():
            addr = line.split()[3]
            ip, proto = addr.rsplit(":", 1)
            ip = ip.strip("[]").split("%")[0]
            if ip == "*":
                ip = "::" if version == 6 else "0.0.0.0"
            inode = re.search(r"\bino:(\d+)", line).group(1)
            expected["raw6" if version == 6 else "raw", ip, proto, inode] = set(re.findall(r"\bpid=(\d+)", line))
    for line in output("nsenter", "-t", rep, "-n", "ss", "-H", "-axnpe").splitlines():
        match = re.match(r"(\S+)\s+(\S+)\s+\d+\s+\d+\s+(.+?)\s+(\d+)\s+", line)
        assert match, ("unexpected ss Unix socket row", line)
        kind, state, path, inode = match.groups()
        if state == "LISTEN" or (kind == "u_dgr" and state == "UNCONN" and path != "*"):
            expected["unix", path, "0", inode] = set(re.findall(r"\bpid=(\d+)", line))
    return expected


def dnf_only_reason(maps, pid):
    stale_code = [row for row in maps.splitlines()
                  if "x" in row.split()[1] and row.endswith(" (deleted)")]
    assert not stale_code, ("missed deleted executable mapping", pid, stale_code)
    zlib_maps = [row for row in maps.splitlines() if "/libz.so." in row]
    if not zlib_maps:
        reason = "other package mapping"
    elif all("x" not in row.split()[1] for row in zlib_maps):
        reason = "data mapping"
    elif all(" (deleted)" not in row for row in zlib_maps):
        reason = "library loaded after replacement"
    else:
        raise AssertionError(("unclassified executable mapping", pid))
    return reason


def restart_oracle(pids, packages):
    # PROC-06, PROC-07. Replace a distribution-owned shared library only in
    # this disposable rootfs. RPM and process timestamps have second resolution.
    time.sleep(1.1)
    rpm, = Path("/opt/oracle-rpms").glob("zlib-*.rpm")
    subprocess.run(["rpm", "-U", "--replacepkgs", str(rpm)], check=True)
    report = output("/tmp/proc-oracle", "/proc", packages)
    detected = {line.split()[1] for line in report.splitlines() if line.startswith("R\t")}
    assert set(pids) <= detected, ("missed prefork workers", set(pids) - detected)
    rows = output("dnf", "-q", "--disablerepo=*", "needs-restarting")
    expected = set(re.findall(r"^(\d+) :", rows, re.MULTILINE))
    assert detected <= expected, ("not reported by dnf", detected - expected)
    for pid in sorted(expected - detected):
        # All other packages predate fixture startup.
        maps = Path(f"/proc/{pid}/maps").read_text()
        reason = dnf_only_reason(maps, pid)
        print(f"dnf-only PID {pid}: {reason}")
    print(f"restart subset matched: {len(detected)} detected, {len(expected)} reported by dnf")


def permission_oracle():
    # PRIV-03, PRIV-04, PROC-T14. Exercise the kernel checks using one normal
    # peer, one non-dumpable peer of the same UID and one different UID.
    ready_code = """
import ctypes, os, signal, sys
if sys.argv[1] == 'nodump':
    assert ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) == 0
print(os.getpid(), flush=True)
signal.pause()
"""
    children = []
    try:
        for uid, mode in [(12001, "normal"), (12001, "nodump"), (12002, "normal")]:
            child = subprocess.Popen(["python3", "-c", ready_code, mode], user=uid, group=uid,
                                     extra_groups=[], stdout=subprocess.PIPE, text=True)
            children.append(child)
            assert child.stdout.readline().strip() == str(child.pid)
        report = subprocess.check_output(["/tmp/proc-oracle"], user=12001, group=12001,
                                         extra_groups=[], text=True)
        access = {}
        for line in report.splitlines():
            kind, *fields = line.split("\t")
            if kind == "A":
                pid, exe, maps = fields
                access[int(pid)] = (exe, maps)
            if kind == "C":
                status, exe_denied, maps_denied = map(int, fields)
                assert status == 3 and exe_denied >= 2 and maps_denied >= 2
        assert [access[p.pid] for p in children] == [
            ("true", "true"), ("false", "false"), ("false", "false")]
        print("NonRoot: dumpable peer visible, both restricted peers counted, snapshot status 3")
    finally:
        for child in children:
            child.terminate()
            child.wait()


def main():
    subprocess.run(["systemd-run", "--unit=rhm-oracle", "/usr/bin/python3", "/tmp/listen.py"], check=True)
    pids = wait_file("/run/rhm-pids")
    reps = [pids[0]]
    for i in range(3):
        ready = f"/run/rhm-net-{i}"
        subprocess.Popen(["unshare", "-n", "python3", "/tmp/listen.py", ready],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        reps.extend(wait_file(ready))
    packages = "/tmp/rhm-packages.tsv"
    with open(packages, "w") as stream:
        subprocess.run(["rpm", "-qa", "--qf", "[%{FILENAMES}\\t%{=NAME}\\n]"], stdout=stream, check=True)
    # PROC-01. Both surrounding enumerations must describe a stable population.
    def proc_pids():
        return {p.name for p in Path("/proc").iterdir() if p.name.isdigit()}
    for _ in range(5):
        before = proc_pids()
        child = subprocess.Popen(["/tmp/proc-oracle", "/proc", packages], stdout=subprocess.PIPE, text=True)
        stdout, _ = child.communicate()
        assert child.returncode == 0
        after = proc_pids()
        if before == after:
            break
    else:
        raise AssertionError("no stable process population")
    lines = stdout.splitlines()
    assert [line.split("\t")[1] for line in lines if line.startswith("C\t")] == ["3"]  # private cgroup namespace
    kernel = int(output("awk", "$1 == \"btime\" {print $2}", "/proc/stat"))
    pid1 = int(output("stat", "-c", "%Y", "/proc/1"))
    assert [line for line in lines if line.startswith("B\t")] == [f"B\t{max(kernel, pid1)}"]
    actual = collections.defaultdict(dict)
    units, owners = {}, {}
    for line in lines:
        kind, *fields = line.split("\t")
        if kind == "S":
            ns, proto, ip, port, inode, holders = fields
            actual[ns][proto, ip, port, inode] = set(filter(None, holders.split(",")))
        if kind == "P":
            pid, _, unit = fields
            units[pid] = unit
        if kind == "O":
            pid, name = fields
            owners[pid] = name
    assert set(units) == before | {str(child.pid)}
    print(f"all {len(units)} numeric proc directories matched, including collector")
    for pid in pids:
        status = output("systemctl", "status", pid, "--no-pager")
        assert status.splitlines()[0].split()[1] == units[pid] == "rhm-oracle.service"
        exe = os.readlink(f"/proc/{pid}/exe")
        assert output("rpm", "-qf", "--qf", "%{NAME}", exe) == owners[pid]
    count = 0
    for rep in reps:
        ns = str(os.stat(f"/proc/{rep}/ns/net").st_ino)
        expected = ss(rep)
        if rep == reps[0]:
            for proto in ["unix", "raw", "raw6"]:
                assert any(k[0] == proto and set(pids) <= holders for k, holders in expected.items()), proto
        assert actual[ns] == expected, ({k: (actual[ns].get(k), expected.get(k)) for k in actual[ns].keys() | expected.keys()
             if actual[ns].get(k) != expected.get(k)})
        count += len(expected)
    print(f"ss matched {count} sockets and all owners across {len(reps)} namespaces")
    print(f"systemctl status and rpm -qf matched all {len(pids)} prefork processes")
    restart_oracle(pids, packages)
    permission_oracle()


if __name__ == "__main__":
    main()
