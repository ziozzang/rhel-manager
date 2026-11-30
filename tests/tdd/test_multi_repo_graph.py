"""Python stdlib TDD tests for multi-repo repodata merging, cross-repo dependency graph,
rpmdb.sqlite binary headers, and rhel-secdb-core SQLite schema contracts.

Run:
    python3 -m unittest discover -s tests/tdd -v
"""

import gzip
import hashlib
import sqlite3
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Set, Tuple

from fixtures import create_sample_rpmdb_sqlite, create_secdb_core_sqlite

NS_COMMON = "{http://linux.duke.edu/metadata/common}"
NS_RPM = "{http://linux.duke.edu/metadata/rpm}"
NS_REPO = "{http://linux.duke.edu/metadata/repo}"


def write_mock_repo(repo_dir: Path, packages_xml: str, compress_primary: bool = True) -> Path:
    """Creates a realistic YUM/DNF repo with repodata/repomd.xml + primary.xml(.gz)."""
    repodata = repo_dir / "repodata"
    repodata.mkdir(parents=True, exist_ok=True)

    primary_bytes = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<metadata xmlns="http://linux.duke.edu/metadata/common" '
        'xmlns:rpm="http://linux.duke.edu/metadata/rpm">\n'
        f"{packages_xml}\n"
        "</metadata>\n"
    ).encode("utf-8")

    if compress_primary:
        raw_gz = gzip.compress(primary_bytes)
        digest = hashlib.sha256(raw_gz).hexdigest()
        fname = f"{digest[:16]}-primary.xml.gz"
        (repodata / fname).write_bytes(raw_gz)
    else:
        digest = hashlib.sha256(primary_bytes).hexdigest()
        fname = f"{digest[:16]}-primary.xml"
        (repodata / fname).write_bytes(primary_bytes)

    repomd = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<repomd xmlns="http://linux.duke.edu/metadata/repo">\n'
        '  <data type="primary">\n'
        f'    <checksum type="sha256">{digest}</checksum>\n'
        f'    <location href="repodata/{fname}"/>\n'
        "  </data>\n"
        "</repomd>\n"
    )
    (repodata / "repomd.xml").write_text(repomd, encoding="utf-8")
    return repo_dir


def load_merged_repodata(repo_dirs: List[Tuple[str, Path]]):
    """Reference TDD implementation of multi-repo repomd.xml -> primary.xml(.gz) merger."""
    packages: Dict[str, dict] = {}
    providers: Dict[str, List[str]] = {}

    for repo_id, repo_dir in repo_dirs:
        repomd_path = repo_dir / "repodata" / "repomd.xml"
        tree = ET.parse(repomd_path)
        root = tree.getroot()

        primary_href = None
        expected_sha = None
        for data_el in root.findall(f"{NS_REPO}data"):
            if data_el.attrib.get("type") == "primary":
                loc = data_el.find(f"{NS_REPO}location")
                chk = data_el.find(f"{NS_REPO}checksum")
                if loc is not None:
                    primary_href = loc.attrib.get("href")
                if chk is not None and chk.text:
                    expected_sha = chk.text.strip()
                break

        assert primary_href is not None, f"missing primary in {repomd_path}"
        primary_path = repo_dir / primary_href
        raw = primary_path.read_bytes()
        if expected_sha:
            assert hashlib.sha256(raw).hexdigest() == expected_sha, "repomd checksum mismatch"

        xml_bytes = gzip.decompress(raw) if primary_href.endswith(".gz") else raw
        proot = ET.fromstring(xml_bytes)

        for pkg_el in proot.findall(f"{NS_COMMON}package"):
            name = pkg_el.findtext(f"{NS_COMMON}name", "")
            arch = pkg_el.findtext(f"{NS_COMMON}arch", "")
            ver_el = pkg_el.find(f"{NS_COMMON}version")
            evr = f"{ver_el.attrib.get('epoch','0')}:{ver_el.attrib.get('ver','')}-{ver_el.attrib.get('rel','')}"
            fmt = pkg_el.find(f"{NS_COMMON}format")

            provs = [name]
            reqs = []
            if fmt is not None:
                p_el = fmt.find(f"{NS_RPM}provides")
                if p_el is not None:
                    for e in p_el.findall(f"{NS_RPM}entry"):
                        provs.append(e.attrib["name"])
                r_el = fmt.find(f"{NS_RPM}requires")
                if r_el is not None:
                    for e in r_el.findall(f"{NS_RPM}entry"):
                        reqs.append(e.attrib["name"])

            packages[name] = {
                "name": name,
                "repo_id": repo_id,
                "evr": evr,
                "arch": arch,
                "provides": provs,
                "requires": reqs,
            }
            for cap in provs:
                providers.setdefault(cap, []).append(name)

    # Resolve cross-repo dependency edges & missing providers
    edges: List[Tuple[str, str, str]] = []
    missing: List[Tuple[str, str]] = []
    reverse_deps: Dict[str, Set[str]] = {p: set() for p in packages}

    for pkg_name, info in packages.items():
        for req in info["requires"]:
            cands = providers.get(req, [])
            if not cands:
                missing.append((pkg_name, req))
            else:
                target = cands[0]
                if target != pkg_name:
                    edges.append((pkg_name, target, req))
                    reverse_deps[target].add(pkg_name)

    return packages, edges, reverse_deps, missing


class TestMultiRepoAndSecDbContracts(unittest.TestCase):
    def test_01_rpmdb_sqlite_fixture_valid(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = create_sample_rpmdb_sqlite(Path(td) / "rpmdb.sqlite")
            conn = sqlite3.connect(str(db_path))
            rows = conn.execute("SELECT hnum, length(blob) FROM Packages ORDER BY hnum").fetchall()
            conn.close()
            self.assertEqual(len(rows), 7)

    def test_02_secdb_core_sqlite_schema_contract(self):
        with tempfile.TemporaryDirectory() as td:
            db_path, digest = create_secdb_core_sqlite(Path(td) / "secdb.sqlite")
            self.assertEqual(len(digest), 64)
            conn = sqlite3.connect(str(db_path))
            rows = conn.execute(
                "SELECT v.cve_id, v.pkg_name, v.status, v.rhsa_id, c.severity "
                "FROM vuln_status v JOIN cves c ON c.cve_id = v.cve_id ORDER BY v.cve_id"
            ).fetchall()
            conn.close()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0][1], "curl")
            self.assertEqual(rows[1][1], "openssh-server")

    def test_03_multi_repo_repomd_merge_and_cross_repo_blast_radius(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Repo 1: BaseOS (gzipped primary.xml.gz)
            baseos = write_mock_repo(
                root / "BaseOS",
                """
                <package type="rpm">
                  <name>openssl-libs</name><arch>x86_64</arch>
                  <version epoch="1" ver="3.0.7" rel="27.el9_4"/>
                  <format>
                    <rpm:provides><rpm:entry name="libssl.so.3()(64bit)"/></rpm:provides>
                    <rpm:requires/>
                  </format>
                </package>
                """,
                compress_primary=True,
            )
            # Repo 2: AppStream (depends on BaseOS libssl.so.3)
            appstream = write_mock_repo(
                root / "AppStream",
                """
                <package type="rpm">
                  <name>nginx</name><arch>x86_64</arch>
                  <version epoch="1" ver="1.22.1" rel="5.el9_4"/>
                  <format>
                    <rpm:provides><rpm:entry name="nginx"/></rpm:provides>
                    <rpm:requires><rpm:entry name="libssl.so.3()(64bit)"/></rpm:requires>
                  </format>
                </package>
                """,
                compress_primary=True,
            )
            # Repo 3: EPEL (depends on BaseOS libssl.so.3 + missing CRB lib)
            epel = write_mock_repo(
                root / "EPEL",
                """
                <package type="rpm">
                  <name>custom-exporter</name><arch>x86_64</arch>
                  <version epoch="0" ver="1.4.0" rel="1.el9"/>
                  <format>
                    <rpm:provides><rpm:entry name="custom-exporter"/></rpm:provides>
                    <rpm:requires>
                      <rpm:entry name="libssl.so.3()(64bit)"/>
                      <rpm:entry name="libcrb-missing.so.1()(64bit)"/>
                    </rpm:requires>
                  </format>
                </package>
                """,
                compress_primary=False,
            )

            pkgs, edges, rev_deps, missing = load_merged_repodata(
                [("BaseOS", baseos), ("AppStream", appstream), ("EPEL", epel)]
            )

            # All 3 repos merged cleanly
            self.assertEqual(set(pkgs.keys()), {"openssl-libs", "nginx", "custom-exporter"})
            # Cross-repo blast radius of BaseOS openssl-libs hits BOTH AppStream(nginx) and EPEL(custom-exporter)
            self.assertEqual(rev_deps["openssl-libs"], {"nginx", "custom-exporter"})
            # Missing provider from unmirrored CRB repo is detected before patching
            self.assertEqual(missing, [("custom-exporter", "libcrb-missing.so.1()(64bit)")])


if __name__ == "__main__":
    unittest.main()
