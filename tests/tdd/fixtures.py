"""Pure Python stdlib fixtures for RHEL Manager TDD contract tests.

Generates:
1. Authentic RHEL 9+ `rpmdb.sqlite` (Packages(hnum, blob) with real Big-Endian binary RPM headers)
2. Authentic `rhel-secdb-core` SQLite3 database matching `crates/rhel-secdb-core/src/db.rs` SCHEMA_SQL
3. Sec-DB JSON fixture + local BaseOS/AppStream offline repo fixtures
"""

import hashlib
import os
import sqlite3
import struct
from pathlib import Path
from typing import Dict, List, Tuple

# Standard RPM Header Tags (rpmtag.h)
RPMTAG_NAME = 1000
RPMTAG_VERSION = 1001
RPMTAG_RELEASE = 1002
RPMTAG_EPOCH = 1003
RPMTAG_ARCH = 1022
RPMTAG_PROVIDENAME = 1047
RPMTAG_REQUIRENAME = 1049

RPM_INT32_TYPE = 4
RPM_STRING_TYPE = 6
RPM_STRING_ARRAY_TYPE = 8


def build_rpm_header_blob(
    name: str,
    version: str,
    release: str,
    epoch: int = 0,
    arch: str = "x86_64",
    provides: List[str] = None,
    requires: List[str] = None,
) -> bytes:
    """Builds a binary RPM header blob matching RHEL 9 rpmdb.sqlite `Packages.blob`."""
    provides = provides or [name]
    requires = requires or []
    entries: List[Tuple[int, int, int, int]] = []
    store = bytearray()

    def push_str(tag: int, val: str):
        off = len(store)
        store.extend(val.encode("utf-8") + b"\x00")
        entries.append((tag, RPM_STRING_TYPE, off, 1))

    def push_u32(tag: int, val: int):
        while len(store) % 4 != 0:
            store.append(0)
        off = len(store)
        store.extend(struct.pack(">I", val))
        entries.append((tag, RPM_INT32_TYPE, off, 1))

    def push_str_array(tag: int, vals: List[str]):
        if not vals:
            return
        off = len(store)
        for v in vals:
            store.extend(v.encode("utf-8") + b"\x00")
        entries.append((tag, RPM_STRING_ARRAY_TYPE, off, len(vals)))

    push_str(RPMTAG_NAME, name)
    push_str(RPMTAG_VERSION, version)
    push_str(RPMTAG_RELEASE, release)
    push_u32(RPMTAG_EPOCH, epoch)
    push_str(RPMTAG_ARCH, arch)
    push_str_array(RPMTAG_PROVIDENAME, provides)
    push_str_array(RPMTAG_REQUIRENAME, requires)

    out = bytearray()
    out.extend(struct.pack(">II", len(entries), len(store)))
    for tag, rtype, off, cnt in entries:
        out.extend(struct.pack(">IIII", tag, rtype, off, cnt))
    out.extend(store)
    return bytes(out)


def create_sample_rpmdb_sqlite(path: Path) -> Path:
    """Creates an authentic RHEL 9 rpmdb.sqlite file with Packages(hnum, blob)."""
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)")

    pkgs = [
        ("glibc", "2.34", "83.el9_3.7", 0, "x86_64", ["glibc", "libc.so.6()(64bit)"], []),
        ("zlib", "1.2.11", "34.el9", 0, "x86_64", ["zlib", "libz.so.1()(64bit)"], ["libc.so.6()(64bit)"]),
        (
            "openssl-libs",
            "3.0.7",
            "17.el9_2",
            1,
            "x86_64",
            ["openssl-libs", "libcrypto.so.3()(64bit)", "libssl.so.3()(64bit)"],
            ["libc.so.6()(64bit)", "libz.so.1()(64bit)"],
        ),
        (
            "openssh",
            "8.7p1",
            "34.el9",
            0,
            "x86_64",
            ["openssh"],
            ["libcrypto.so.3()(64bit)", "libz.so.1()(64bit)", "libc.so.6()(64bit)"],
        ),
        (
            "openssh-server",
            "8.7p1",
            "34.el9",
            0,
            "x86_64",
            ["openssh-server"],
            ["openssh", "libcrypto.so.3()(64bit)"],
        ),
        (
            "libcurl",
            "7.76.1",
            "26.el9_3",
            0,
            "x86_64",
            ["libcurl", "libcurl.so.4()(64bit)"],
            ["libssl.so.3()(64bit)", "libz.so.1()(64bit)", "libc.so.6()(64bit)"],
        ),
        ("curl", "7.76.1", "26.el9_3", 0, "x86_64", ["curl"], ["libcurl", "libc.so.6()(64bit)"]),
    ]
    for idx, (name, ver, rel, ep, arch, prov, req) in enumerate(pkgs, start=1):
        blob = build_rpm_header_blob(name, ver, rel, ep, arch, prov, req)
        conn.execute("INSERT INTO Packages (hnum, blob) VALUES (?, ?)", (idx, blob))
    conn.commit()
    conn.close()
    return path


def create_secdb_core_sqlite(path: Path) -> Tuple[Path, str]:
    """Creates a SQLite Sec-DB using the EXACT schema from crates/rhel-secdb-core/src/db.rs."""
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    conn.executescript(
        """
        CREATE TABLE packages (
            pkg_id INTEGER PRIMARY KEY AUTOINCREMENT,
            nevra TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            epoch TEXT NOT NULL DEFAULT '0',
            version TEXT NOT NULL,
            release TEXT NOT NULL,
            arch TEXT NOT NULL,
            srpm_name TEXT NOT NULL DEFAULT '',
            repo_id TEXT NOT NULL DEFAULT '',
            module_stream TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE pkg_dependencies (
            src_pkg_id INTEGER NOT NULL,
            dst_pkg_id INTEGER NOT NULL,
            via_cap_name TEXT NOT NULL,
            PRIMARY KEY (src_pkg_id, dst_pkg_id, via_cap_name)
        );
        CREATE TABLE cves (
            cve_id TEXT PRIMARY KEY,
            cvss_v3_score REAL,
            cvss_v3_vector TEXT NOT NULL DEFAULT '',
            cwe TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT '',
            published_date TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE vuln_status (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT NOT NULL,
            cpe TEXT NOT NULL,
            pkg_name TEXT NOT NULL,
            module_stream TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL,
            fixed_nevra TEXT NOT NULL DEFAULT '',
            rhsa_id TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE repo_cpe (
            repo_id TEXT NOT NULL,
            cpe TEXT NOT NULL,
            PRIMARY KEY (repo_id, cpe)
        );
        CREATE TABLE sync_meta (
            source_name TEXT PRIMARY KEY,
            last_sync_timestamp TEXT NOT NULL,
            last_file TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        );

        INSERT INTO cves VALUES
          ('CVE-2024-6387', 8.1, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', 'CWE-362', 'Critical', '2024-07-02'),
          ('CVE-2023-38545', 9.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'CWE-787', 'Critical', '2023-10-12');

        INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id) VALUES
          ('CVE-2024-6387', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'openssh-server', '', 'fixed', 'openssh-server-0:8.7p1-38.el9_4.1.x86_64', 'RHSA-2024:4312'),
          ('CVE-2023-38545', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'curl', '', 'fixed', 'curl-0:7.76.1-29.el9_4.x86_64', 'RHSA-2023:7021');

        INSERT INTO sync_meta VALUES ('csaf', '2026-11-30T07:00:00Z', 'cve-2024-6387.json', '2026-11-30T07:00:00Z');
        """
    )
    conn.commit()
    conn.close()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return path, digest
