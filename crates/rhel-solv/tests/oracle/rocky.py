"""Build an offline fixture and observe the real Rocky 9 DNF 4 CLI under --assumeno.

Run inside a disposable Rocky 9 container with rpm-build, rpm-sign, gnupg2, createrepo_c, python3-pyyaml.
The argument is a NEW empty test directory. No mirrors or host database are used.
"""
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

import yaml

work = Path(sys.argv[1]).resolve()
work.mkdir()
repo = work / "repo"
repo.mkdir()
env = dict(os.environ, LC_ALL="C", PYTHONDONTWRITEBYTECODE="1")
env["GNUPGHOME"] = str(work / "keys")
Path(env["GNUPGHOME"]).mkdir(mode=0o700)
top = work / "build"
modules = []
fixture_streams = {"stable": [1, 2], "next": [9]}


def run(args, **kwargs):
    return subprocess.run(args, check=True, env=env, **kwargs)


run(["gpg", "--batch", "--passphrase", "", "--quick-gen-key", "RHM Fixture", "rsa2048", "sign", "1d"])
pubkey = work / "key.asc"
pubkey.write_bytes(run(["gpg", "--armor", "--export", "RHM Fixture"], capture_output=True).stdout)


def rpm(name, version, fields="", stream=None):
    name = "rhm-" + name
    spec = work / "fixture.spec"
    label = f"Modularitylabel: demo:{stream}:1:cafe\n" if stream else ""
    spec.write_text(f"""Name: {name}
Version: {version}
Release: 1
Summary: Offline dependency solver test
License: MIT
BuildArch: noarch
{label}{fields}
%description
Local test fixture.
%files
""")
    run(["rpmbuild", "--define", f"_topdir {top}", "-bb", spec],
        stdout=subprocess.DEVNULL)
    shutil.copy(top / "RPMS/noarch" / f"{name}-{version}-1.noarch.rpm", repo)


for name in ("security", "ordinary", "tool", "breaker"):
    rpm(name, 1)
rpm("security", 2)
rpm("ordinary", 2)
rpm("tool", 2, "Requires: rhm-helper >= 1")
rpm("helper", 1, "Requires: rhm-leaf")
rpm("leaf", 1)
rpm("breaker", 2, "Conflicts: rhm-blocker")
rpm("blocker", 1)
for stream, versions in fixture_streams.items():
    for version in versions:
        rpm("mod", version, stream=stream)
    modules.append(dict(document="modulemd", version=2, data=dict(
        name="demo", stream=stream, version=1, context="cafe", arch="x86_64",
        summary="Fixture", description="Fixture for stream filtering",
        license=dict(module=["MIT"]), dependencies=[{"requires": {"platform": ["el9"]}}],
        artifacts={"rpms": [f"rhm-mod-0:{v}-1.noarch" for v in versions]})))
# A newer non-modular package with the same name must also be masked.
rpm("mod", 10)
run(["rpmsign", "--define", "_gpg_name RHM Fixture", "--define", "__gpg /usr/bin/gpg",
     "--addsign", *sorted(repo.glob("*.rpm"))])
run(["createrepo_c", repo], stdout=subprocess.DEVNULL)
module_file = work / "modules.yaml"
module_file.write_text(yaml.safe_dump_all(modules, explicit_start=True))
updateinfo = work / "updateinfo.xml"
updates = ET.Element("updates")
for name, kind in [("security", "security"), ("ordinary", "bugfix")]:
    item = ET.SubElement(updates, "update", {"from": "fixture", "type": kind,
                                             "status": "stable", "version": "1"})
    for k, v in [("id", "TEST-" + name), ("title", name), ("severity", "Important"),
                 ("description", "local"), ("release", "1")]:
        ET.SubElement(item, k).text = v
    ET.SubElement(item, "issued", date="2025-01-01 00:00:00")
    collection = ET.SubElement(ET.SubElement(item, "pkglist"), "collection")
    ET.SubElement(collection, "package", name="rhm-" + name, epoch="0", version="2",
                  release="1", arch="noarch")
ET.ElementTree(updates).write(updateinfo)
for kind, path in [("modules", module_file), ("updateinfo", updateinfo)]:
    run(["modifyrepo_c", "--mdtype", kind, path, repo / "repodata"])

for kind in ("primary", "filelists"):
    source, = (repo / "repodata").glob(f"*-{kind}.xml.gz")
    (work / f"{kind}.xml").write_bytes(gzip.decompress(source.read_bytes()))

# Export the normalized contract arguments independently of DNF's sack or solution.
with (work / "modules.tsv").open("w") as f:
    for doc in yaml.safe_load_all(module_file.read_text()):
        d = doc["data"]
        for artifact in d["artifacts"]["rpms"]:
            print(f"{d['name']}:{d['stream']}:{d['version']}:{d['context']}:{d['arch']}",
                  artifact, sep="\t", file=f)
with (work / "security.txt").open("w") as f:
    for p in ET.parse(updateinfo).findall(".//update[@type='security']/pkglist/collection/package"):
        print("{name}-{epoch}:{version}-{release}.{arch}".format(**p.attrib), file=f)

plugin = Path(__file__).resolve().parent / "plugins"
cases = [
    ("security", ["security", "ordinary"], ["--security", "upgrade"], 2),
    ("package", ["tool", "ordinary"], ["upgrade", "rhm-tool"], 4),
    ("module", ["mod"], ["upgrade", "rhm-mod"], 2),
    ("conflict", ["breaker", "blocker"], ["upgrade", "rhm-breaker"], 0),
    ("erase", ["breaker", "blocker"], ["--allowerasing", "upgrade", "rhm-breaker"], 3),
]
for case, seeds, args, count in cases:
    directory = work / case
    directory.mkdir()
    root = directory / "root"
    root.mkdir()
    run(["rpm", "--root", root, "--initdb"])
    run(["rpm", "--root", root, "--import", pubkey])
    run(["rpm", "--root", root, "-i", "--nodeps", "--noscripts",
         *[repo / f"rhm-{s}-1-1.noarch.rpm" for s in seeds]])
    def installed():
        return run(["rpm", "--root", root, "-qa", "--qf",
                    "%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n"],
                   capture_output=True, text=True).stdout
    before = installed()
    (directory / "installed.txt").write_text("".join(row + "\n" for row in before.splitlines()
                                                  if not row.startswith("gpg-pubkey-")))
    flags = ["dnf", "-C", "--releasever=9", f"--installroot={root}",
             "--disablerepo=*", f"--repofrompath=fixture,{repo.as_uri()}",
             "--enablerepo=fixture", "--setopt=module_platform_id=platform:el9",
             "--setopt=best=True", "--setopt=metadata_expire=never",
             "--setopt=reposdir=/dev/null"]
    # Warm from file://; the measured run reuses the pinned cache.
    run([a for a in flags if a != "-C"] + ["--noplugins", "makecache"],
        stdout=subprocess.DEVNULL)
    if case == "module":
        run(flags + ["--noplugins", "-y", "module", "enable", "demo:stable"])
    rows = directory / "rows.tsv"
    result = subprocess.run(flags + [f"--setopt=pluginpath={plugin}", "--assumeno", *args],
                            env=dict(env, RHM_ORACLE_ROWS=str(rows)), capture_output=True, text=True)
    output = result.stdout + result.stderr
    (directory / "dnf.log").write_text(output)
    assert installed() == before, (case, "rpmdb changed")
    assert result.returncode == 1, (case, output)
    if case == "conflict":
        assert "conflicts with" in output and "rhm-blocker" in output and not rows.exists(), output
    else:
        assert "Operation aborted." in output and rows.exists(), (case, output)
        records = sorted(rows.read_bytes().splitlines(keepends=True))
        assert len(records) == count, (case, rows.read_text())
        (directory / "sha256").write_text(hashlib.sha256(b"".join(records)).hexdigest())
    print(case, "DNF conflict" if not count else f"{count} DNF rows", flush=True)
