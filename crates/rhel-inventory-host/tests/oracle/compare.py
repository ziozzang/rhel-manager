"""Compare a private capture directory. Only counts leave the test host."""
import collections
import ipaddress
import json
import re
import sys
from pathlib import Path


def compare(directory):
    sections = json.loads((directory / "report.json").read_text())["sections"]
    print(directory.name)

    def records(key):
        return [r["value"] for r in sections[key]["records"]]

    def lines(name):
        return (directory / name).read_text().splitlines()

    def available(name):
        return (directory / name).is_file() and not (directory / (name + ".unavailable")).exists()

    failures = 0

    def check(key, got, expected):
        nonlocal failures
        a, b = collections.Counter(got), collections.Counter(expected)
        failures += a != b
        print(f"{key:20}  {a.total():6} {b.total():6}  missing={sum((b-a).values())} extra={sum((a-b).values())}")

    block = {}
    for row in records("block"):
        block.setdefault(row["device"], {}).update(row)
    # CentOS 7 lsblk leaves SIZE blank on zero-sized loop devices.
    devices = [re.fullmatch(r"(\S+) (\S+) (\d*) (\S+)", line) for line in lines("block")]
    check("block IDs", [(n,v["major_minor"]) for n,v in block.items()], {(m[1],m[2]) for m in devices})
    sized = {m[1]:int(m[3]) for m in devices if m[3]}
    check("block sizes", [(n,block[n]["size_bytes"]) for n in sized if n in block], sized.items())
    check("partitions", [k for k, v in block.items() if "partition_number" in v],
          {m[1] for m in devices if m[4] == "part"})
    check("mounts", [v["id"] for v in records("mounts")], map(int, lines("mounts")))
    check("cpu", [v["logical_cpu"] for v in records("cpu")], [int(l) for l in lines("cpu") if not l.startswith("#")])
    check("numa", {v["node"] for v in records("numa")}, {int(l) for l in lines("numa") if l.isdigit()})
    check("MemTotal KiB", [v["kib"] for v in records("memory") if v["name"] == "MemTotal"], map(int, lines("memtotal")))
    links = {}
    for v in records("interfaces"):
        links.setdefault(v["interface"], {}).update(v)
    split_links = [re.match(r'^(\d+): ([^:@]+)(?:@[^:]+)?:', l) for l in lines("links")]
    check("links", [(k, int(v["ifindex"])) for k, v in links.items()], [(m[2], int(m[1])) for m in split_links])
    check("MAC", {(k, v["address"]) for k, v in links.items() if v["address"]},
          {(m[2], a[1]) for m, l in zip(split_links, lines("links"))
           if (a := re.search(r'link/\S+\s+([0-9a-f]{2}(?::[0-9a-f]{2})+)\b', l))})
    check("addresses", [(v["interface"], v["address"], v["prefix_len"]) for v in records("addresses")],
          [(f[1].split("@")[0], str(ipaddress.ip_interface(f[3]).ip), ipaddress.ip_interface(f[3]).network.prefixlen)
           for f in map(str.split, lines("addresses")) if f[2] in ("inet", "inet6")])
    for family in (4, 6):
        routes = []
        for line in lines("routes"+str(family)):
            words = line.split()
            if words[0] in ("local", "broadcast", "anycast", "multicast", "unreachable", "blackhole",
                            "prohibit", "throw", "nat", "unicast"):
                words.pop(0)
            dest = words[0]
            dest = dest if dest == "default" else str(ipaddress.ip_network(dest, strict=False))
            table = words[words.index("table")+1] if "table" in words else "main"
            table = {"main": "254", "local": "255", "default": "253"}.get(table, table)
            dev = words[words.index("dev")+1] if "dev" in words else ""
            gateway = words[words.index("via")+1] if "via" in words else ""
            routes.append((dest, table, dev, gateway))
        seen = []
        indices = {int(v["ifindex"]): k for k, v in links.items()}
        for v in records("routes"):
            if v["family"] != {4: 2, 6: 10}[family]:
                continue
            dest = v["destination"]
            if dest != "default":
                dest = str(ipaddress.ip_network(f"{dest}/{v['prefix_len']}", strict=False))
            seen.append((dest, str(v["table"]), indices.get(v.get("ifindex"), ""), v.get("gateway", "")))
        check("routes IPv"+str(family), seen, routes)

    check("modules", [(v["name"], v["size_bytes"]) for v in records("modules")],
          [(f[0], int(f[1])) for f in map(str.split, lines("modules")[1:])])
    check("filesystems", [v["name"] for v in records("filesystems")], [l.split()[-1] for l in lines("filesystems")])
    check("users", [(r["name"], str(r["uid"]), str(r["gid"])) for r in records("users")], map(tuple, map(str.split, lines("passwd"))))
    check("groups", [(r["name"], str(r["gid"])) for r in records("groups")], map(tuple, map(str.split, lines("group"))))
    check("sudoers presence", [r["source"] for r in sections["sudoers"]["records"] if r["value"]["present"]], lines("sudo_present"))
    check("runtimes", [v["path"] for v in records("runtime_paths")],
          [l for l in lines("runtime") if re.fullmatch(r'(?:python|pip)(?:\d+(?:\.\d+)*)?|node(?:js)?|.+\.jar', Path(l).name)])
    if available("rpm-query"):
        expected = [l.split(" ",1) for l in lines("rpm-query")]
        candidates = {v["path"] for v in records("runtime_paths")}
        check("RPM path ownership", [(v["rpm_ownership"],v["path"]) for v in records("runtime_paths")],
              [(owner,path) for owner,path in expected if path in candidates])
    sysctl = dict(map(str.split, lines("sysctl")))
    if "crypto.fips_enabled" in sysctl:
        check("FIPS", [v["enabled"] for v in records("fips")], [sysctl.pop("crypto.fips_enabled")])
    check("sysctl", [(v["name"], v["value"]) for v in records("sysctl")], sysctl.items())
    check("kernel", [v["release"] for v in records("kernel") if "release" in v], lines("kernel"))
    os = dict(l.split("=", 1) for l in lines("os") if "=" in l)
    keys = "ID VERSION_ID CPE_NAME PRETTY_NAME ID_LIKE VERSION NAME PLATFORM_ID".split()
    check("os-release", [(v["name"], v["value"]) for v in records("os_release")], [(k, os[k].strip('"\'')) for k in keys if k in os])
    if available("dns"):
        check("DNS servers", [v["server"] for v in records("dns") if "server" in v],
              [f[1] for f in map(str.split, lines("dns")) if f and f[0] == "nameserver"])
    if available("cron_jobs"):
        print("system crontab jobs  ", sum(r["source"] == "/etc/crontab" for r in sections["cron"]["records"]), lines("cron_jobs")[0])
    if available("unit_files"):
        check("unit files", [(v["unit"], v["state"]) for v in records("unit_files")],
              [tuple(l.split()[:2]) for l in lines("unit_files") if l.strip()])
    if available("units"):
        check("units", [(v["unit"], v["load"], v["active"], v["sub"]) for v in records("units")],
              [tuple(re.sub(r"^\s*[*×○●]\s+", "", l).split()[:4]) for l in lines("units") if l.strip()])
    if available("timers"):
        check("timers", [v["unit"] for v in records("timers")],
              [m[1] for l in lines("timers") if (m := re.search(r'(\S+\.timer)\s', l))])
    def sockets(key):
        result = {}
        for line in lines(key):
            if match := re.search(r'\bino:(\d+)', line):
                result[int(match[1])] = set(map(int, re.findall(r'pid=(\d+)', line)))
        return result
    before, after = sockets("sockets_before"), sockets("sockets")
    stable = before.keys() & after.keys()
    ns = int(re.search(r'\d+', lines("netns")[0])[0])
    local = [v for v in records("listeners") if v["netns_inode"] == ns]
    check("listener inodes", {v["inode"] for v in local}, stable)
    check("owner pairs", {(v["inode"], v["pid"]) for v in local if v["pid"] is not None},
          {(i, p) for i in stable for p in before[i] & after[i]})
    print("owned rows with unit", sum(v["systemd_unit"] is not None for v in local))

    return failures


if __name__ == "__main__":
    sys.exit(any([compare(Path(arg)) for arg in sys.argv[1:]]))
