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


def rpm(name, version, fields="", stream=None, arch="noarch", path=None):
    name = "rhm-" + name
    spec = work / "fixture.spec"
    label = f"Modularitylabel: demo:{stream}:1:cafe\n" if stream else ""
    spec.write_text(f"""Name: {name}
Version: {version}
Release: 1
Summary: Offline dependency solver test
License: MIT
{("BuildArch: noarch" if arch == "noarch" else "")}
{label}{fields}
%description
Local test fixture.
%install
{("mkdir -p %{buildroot}" + str(Path(path).parent) + " && touch %{buildroot}" + path) if path else ""}
%files
{path or ""}
""")
    run(["rpmbuild", "--define", f"_topdir {top}", "--target", arch, "-bb", spec],
        stdout=subprocess.DEVNULL)
    shutil.copy(top / "RPMS" / arch / f"{name}-{version}-1.{arch}.rpm", repo)


for name in ("security", "ordinary", "tool", "breaker"):
    rpm(name, 1)
rpm("security", 2)
rpm("ordinary", 2)
rpm("tool", 2, "Requires: rhm-helper >= 1")
rpm("helper", 1, "Requires: (/opt/rhm/data or rhm-absent)")
rpm("leaf", 1, path="/opt/rhm/data")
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
rpm("demod", 1, stream="stable")
rpm("demod", 3)
rpm("provider", 1)
rpm("provider", 2)
rpm("provider", 3, "Provides: rhm-mod")
modules[0]["data"]["artifacts"]["rpms"].append("rhm-demod-0:1-1.noarch")
modules[0]["data"]["demodularized"] = {"rpms": ["rhm-demod"]}
for arch in ("i686", "x86_64"):
    for version in (1, 2, 3):
        rpm("arch", version, "Epoch: 1", arch=arch)
rpm("kept", 1)
rpm("replacement", 1, "Obsoletes: rhm-kept < 2")
rpm("client", 1)
rpm("client", 2, "Requires: rhm-replacement")
run(["rpmsign", "--define", "_gpg_name RHM Fixture", "--define", "__gpg /usr/bin/gpg",
     "--addsign", *sorted(repo.glob("*.rpm"))])
installed_repo = work / "installed-repo"
installed_repo.mkdir()
shutil.copy(repo / "rhm-arch-1-1.x86_64.rpm", installed_repo)
shutil.copy(repo / "rhm-arch-1-1.i686.rpm", installed_repo)
run(["createrepo_c", installed_repo], stdout=subprocess.DEVNULL)
for kind in ("primary", "filelists"):
    archive, = (installed_repo / "repodata").glob(f"*-{kind}.xml.gz")
    (work / f"installed-{kind}.xml").write_bytes(gzip.decompress(archive.read_bytes()))
for path in installed_repo.glob("*.rpm"):
    (repo / path.name).unlink()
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
    ("demod", ["demod"], ["upgrade", "rhm-demod"], 2),
    ("provider", ["provider"], ["upgrade", "rhm-provider"], 2),
    ("exact", [], ["upgrade", "rhm-arch-1:2-1.x86_64"], 4),
    ("obsolete", ["kept", "client"], ["upgrade", "rhm-client"], 4),
    ("locked", ["kept", "client"], ["upgrade", "rhm-client"], 0),
    ("strict-lock", ["kept", "client"], ["--exclude=rhm-replacement", "upgrade", "rhm-client"], 0),
    ("double-lock", ["kept", "client"], ["upgrade", "rhm-client"], 4),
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
    if case == "security":
        run(["rpmkeys", "--root", root, "--checksig", *sorted(repo.glob("*.rpm")), *sorted(installed_repo.glob("*.rpm"))])
    run(["rpm", "--root", root, "-i", "--nodeps", "--noscripts",
         *([repo / f"rhm-{s}-1-1.noarch.rpm" for s in seeds] or sorted(installed_repo.glob("*.rpm")))])
    def installed():
        return run(["rpm", "--root", root, "-qa", "--qf",
                    "%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n"],
                   capture_output=True, text=True).stdout
    before = installed()
    (directory / "installed.txt").write_text("".join(row + "\n" for row in before.splitlines()
                                                  if not row.startswith("gpg-pubkey-")))
    flags = ["dnf", "-C", "--releasever=9", f"--installroot={root}",
             "--disablerepo=*", f"--repofrompath=fixture,{repo.as_uri()}",
             "--enablerepo=fixture", "--setopt=fixture.gpgcheck=1", f"--setopt=fixture.gpgkey={pubkey.as_uri()}", "--setopt=module_platform_id=platform:el9",
             "--setopt=best=True", "--setopt=metadata_expire=never",
             "--setopt=reposdir=/dev/null"]
    # Warm from file://; the measured run reuses the pinned cache.
    run([a for a in flags if a != "-C"] + ["--noplugins", "makecache"],
        stdout=subprocess.DEVNULL)
    if case in ("module", "demod", "provider"):
        run(flags + ["--noplugins", "-y", "module", "enable", "demo:stable"])
    rows = directory / "rows.tsv"
    plugin_path = str(plugin)
    if case in ("locked", "double-lock", "strict-lock"):
        plugin_dir = directory / "plugins"
        shutil.copytree(plugin, plugin_dir)
        versionlock, = Path("/usr/lib").glob("python*/site-packages/dnf-plugins/versionlock.py")
        shutil.copy(versionlock, plugin_dir)
        plugin_path = str(plugin_dir)
        locks = directory / "locks"
        locks.write_text("rhm-kept-0:1-1.noarch\n" +
                         ("rhm-replacement-0:1-1.noarch\n" if case != "locked" else ""))
        (plugin_dir / "versionlock.conf").write_text(f"[main]\nenabled=1\nlocklist={locks}\n")
        flags.append(f"--setopt=pluginconfpath={plugin_dir}")
    result = subprocess.run(flags + [f"--setopt=pluginpath={plugin_path}", "--assumeno", *args],
                            env=dict(env, RHM_ORACLE_ROWS=str(rows)), capture_output=True, text=True)
    output = result.stdout + result.stderr
    (directory / "dnf.log").write_text(output)
    assert installed() == before, (case, "rpmdb changed")
    assert result.returncode == 1, (case, output)
    if case == "conflict":
        assert "conflicts with" in output and "rhm-blocker" in output and not rows.exists(), output
    elif case in ("strict-lock", "locked"):
        assert "filtered out" in output and not rows.exists(), output
    else:
        assert "Operation aborted." in output and rows.exists(), (case, output)
        records = sorted(rows.read_bytes().splitlines(keepends=True))
        assert len(records) == count, (case, rows.read_text())
        (directory / "sha256").write_text(hashlib.sha256(b"".join(records)).hexdigest())
    print(case, "DNF conflict" if not count else f"{count} DNF rows", flush=True)
