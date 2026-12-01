"""Compare emitted Rust plans with DNF 4, against the same frozen primary-only repos.

Usage inside a Rocky 9 container: python3 tests/oracle.py DIRECTORY_OF_PLAN_JSON
"""
import gzip
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

import dnf


def key(repo, name, evr, arch):
    return f"{repo}/{name}-{evr}.{arch}"


def pkg_key(pkg):
    return key(pkg.reponame, pkg.name, f"{pkg.epoch}:{pkg.version}-{pkg.release}", pkg.arch)


def query(args, spec, latest=False):
    cmd = [*args, "repoquery", "--qf", "%{reponame}/%{name}-%{epoch}:%{version}-%{release}.%{arch}"]
    if latest:
        cmd.extend(["--latest-limit", "1"])
    return set(subprocess.check_output([*cmd, spec], text=True).splitlines())


def subset(plan, repos, directory):
    """Build a metadata-only mirror of the proposed download list, using exact artifacts."""
    wanted = {(s["package"]["repository"], s["package"]["checksum"]) for s in plan["selected"].values()}
    ET.register_namespace("", "http://linux.duke.edu/metadata/common")
    ET.register_namespace("rpm", "http://linux.duke.edu/metadata/rpm")
    filtered = {}
    for name, path in repos.items():
        repomd = ET.parse(path / "repodata/repomd.xml")
        primary = repomd.find("{*}data[@type='primary']")
        with gzip.open(path / primary.find("{*}location").get("href")) as fp:
            root = ET.parse(fp).getroot()
        keep = [p for p in root if (name, "sha256:" + p.findtext("{*}checksum")) in wanted]
        root[:] = keep
        root.set("packages", str(len(keep)))
        raw = ET.tostring(root, encoding="utf-8")
        gz = gzip.compress(raw, mtime=0)
        dst = directory / name / "repodata"
        dst.mkdir(parents=True)
        (dst / "primary.xml.gz").write_bytes(gz)
        primary.find("{*}location").set("href", "repodata/primary.xml.gz")
        for tag, value in [("checksum", hashlib.sha256(gz).hexdigest()),
                           ("open-checksum", hashlib.sha256(raw).hexdigest()),
                           ("size", str(len(gz))), ("open-size", str(len(raw)))]:
            primary.find("{*}" + tag).text = value
        # Register repomd's default namespace for libdnf's XML parser.
        ET.register_namespace("", "http://linux.duke.edu/metadata/repo")
        repomd.write(dst / "repomd.xml", encoding="utf-8")
        ET.register_namespace("", "http://linux.duke.edu/metadata/common")
        filtered[name] = dst.parent
    return filtered


def compare(rootdir, repos, plans, components_only=False):
    conf = ["--setopt=module_platform_id=platform:el9", "--setopt=install_weak_deps=0"]
    cli = ["dnf", "-q", "--noplugins", f"--installroot={rootdir}", "--releasever=9",
           "--setopt=reposdir=/dev/null", "--disablerepo=*", *conf]
    with dnf.Base() as base:
        base.conf.installroot = rootdir
        base.conf.cachedir = rootdir + "/cache"
        base.conf.persistdir = rootdir + "/persist"
        base.conf.logdir = rootdir
        base.conf.module_platform_id = "platform:el9"
        base.conf.install_weak_deps = False
        for repo, path in repos.items():
            base.repos.add_new_repo(repo, base.conf, baseurl=[path.as_uri()])
            cli.append(f"--repofrompath={repo},{path.as_uri()}")
        base.fill_sack(load_system_repo=False)
        available = {pkg_key(p): p for p in base.sack.query().available()}
        expected = {
            "cuda": query(cli, "cuda-12.9.*") | query(cli, "cuda-13.2.*") | query(cli, "cuda-13.*", True),
            "components": query(cli, "cuda-cudart-12-9", True) | query(cli, "cuda-nvcc-13-2", True),
        }
        for case, roots in expected.items():
            if components_only and case != "components":
                continue
            plan = json.loads((plans / (case + ".json")).read_text())
            def identify(i):
                p = plan["selected"][str(i)]["package"]
                return key(p["repository"], p["name"], p["evr"], p["arch"])
            selected_roots = {identify(tx["root"]) for tx in plan["transactions"]}
            assert roots == selected_roots, (roots - selected_roots, selected_roots - roots)
            union = set(roots)
            for tx in plan["transactions"]:
                root = identify(tx["root"])
                base.reset(goal=True)
                base.package_install(available[root], strict=True)
                try:
                    base.resolve()
                except dnf.exceptions.DepsolveError as e:
                    assert tx["status"] == "unresolved", (root, str(e))
                    print(root, "unresolved (both)")
                    continue
                assert tx["status"] == "solved", root
                oracle = {pkg_key(p) for p in base.transaction.install_set}
                actual = {identify(d["package"]) for d in tx["decisions"]}
                print(root, "DNF", len(oracle), "Rust", len(actual),
                      "only DNF", sorted(oracle-actual), "only Rust", sorted(actual-oracle))
                assert actual == oracle, root
                union.update(oracle)
            assert union == {identify(i) for i in plan["selected"]}, case
            print(case, "roots", len(roots), "unique packages", len(union))


if __name__ == "__main__":
    fixtures = pathlib.Path(__file__).resolve().parent / "fixtures"
    repos = {name: fixtures / name for name in ["cuda", "baseos", "appstream"]}
    for name, path in repos.items():
        node = ET.parse(path / "repodata/repomd.xml").find("{*}data[@type='primary']")
        data = (path / node.find("{*}location").get("href")).read_bytes()
        assert hashlib.sha256(data).hexdigest() == node.findtext("{*}checksum"), name
    with tempfile.TemporaryDirectory() as temp:
        plans = pathlib.Path(sys.argv[1])
        compare(temp, repos, plans)
        compact = subset(json.loads((plans / "components.json").read_text()), repos, pathlib.Path(temp) / "mirror")
        with tempfile.TemporaryDirectory() as fresh:
            print("Resolving again using only mirrored packages")
            compare(fresh, compact, plans, components_only=True)
