"""Python stdlib TDD contract tests for normalized `repocache.sqlite` v2 (Capability Dictionary + WITHOUT ROWID + Index Plan)."""

import sqlite3
import tempfile
import unittest
from pathlib import Path


class TestRepoCacheSqliteCatalogContract(unittest.TestCase):
    def test_repocache_v2_normalized_schema_dedup_and_covering_index_plan(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "repocache.sqlite"
            conn = sqlite3.connect(str(db_path))
            conn.executescript(
                """
                PRAGMA foreign_keys = ON;
                CREATE TABLE repo_sources (
                    repo_id        TEXT PRIMARY KEY,
                    source_url     TEXT NOT NULL,
                    kind           TEXT NOT NULL CHECK (kind IN ('http', 'local')),
                    priority       INTEGER NOT NULL DEFAULT 50,
                    enabled        INTEGER NOT NULL DEFAULT 1,
                    primary_sha256 TEXT NOT NULL DEFAULT '',
                    pkg_count      INTEGER NOT NULL DEFAULT 0,
                    synced_at      TEXT NOT NULL DEFAULT ''
                ) WITHOUT ROWID;

                CREATE TABLE repo_packages (
                    pkg_id        INTEGER PRIMARY KEY,
                    repo_id       TEXT NOT NULL,
                    nevra         TEXT NOT NULL,
                    name          TEXT NOT NULL,
                    epoch         TEXT NOT NULL DEFAULT '0',
                    version       TEXT NOT NULL,
                    release       TEXT NOT NULL,
                    arch          TEXT NOT NULL,
                    srpm_name     TEXT NOT NULL DEFAULT '',
                    location_href TEXT NOT NULL DEFAULT '',
                    pkg_sha256    TEXT NOT NULL DEFAULT '',
                    size_bytes    INTEGER NOT NULL DEFAULT 0,
                    summary       TEXT NOT NULL DEFAULT '',
                    UNIQUE (repo_id, nevra),
                    FOREIGN KEY (repo_id) REFERENCES repo_sources (repo_id) ON DELETE CASCADE
                );

                CREATE TABLE repo_capabilities (
                    cap_id INTEGER PRIMARY KEY,
                    name   TEXT NOT NULL,
                    flag   TEXT NOT NULL DEFAULT '',
                    evr    TEXT NOT NULL DEFAULT '',
                    UNIQUE (name, flag, evr)
                );

                CREATE TABLE repo_pkg_provides (
                    pkg_id INTEGER NOT NULL,
                    cap_id INTEGER NOT NULL,
                    PRIMARY KEY (pkg_id, cap_id),
                    FOREIGN KEY (pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE,
                    FOREIGN KEY (cap_id) REFERENCES repo_capabilities (cap_id) ON DELETE CASCADE
                ) WITHOUT ROWID;

                CREATE TABLE repo_pkg_requires (
                    pkg_id INTEGER NOT NULL,
                    cap_id INTEGER NOT NULL,
                    PRIMARY KEY (pkg_id, cap_id),
                    FOREIGN KEY (pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE,
                    FOREIGN KEY (cap_id) REFERENCES repo_capabilities (cap_id) ON DELETE CASCADE
                ) WITHOUT ROWID;

                CREATE TABLE repo_resolved_deps (
                    src_pkg_id INTEGER NOT NULL,
                    dst_pkg_id INTEGER NOT NULL,
                    via_cap    TEXT NOT NULL,
                    PRIMARY KEY (src_pkg_id, dst_pkg_id, via_cap),
                    FOREIGN KEY (src_pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE,
                    FOREIGN KEY (dst_pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE
                ) WITHOUT ROWID;

                CREATE TABLE repo_missing_deps (
                    src_pkg_id  INTEGER NOT NULL,
                    missing_cap TEXT NOT NULL,
                    req_flag    TEXT NOT NULL DEFAULT '',
                    req_evr     TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (src_pkg_id, missing_cap, req_flag, req_evr),
                    FOREIGN KEY (src_pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE
                ) WITHOUT ROWID;

                CREATE INDEX idx_rp_name_arch_repo ON repo_packages (name, arch, repo_id);
                CREATE INDEX idx_rcap_name         ON repo_capabilities (name);
                CREATE INDEX idx_rpp_cap_pkg       ON repo_pkg_provides (cap_id, pkg_id);
                CREATE INDEX idx_rpr_cap_pkg       ON repo_pkg_requires (cap_id, pkg_id);
                CREATE INDEX idx_rdep_dst_src      ON repo_resolved_deps (dst_pkg_id, src_pkg_id);

                INSERT INTO repo_sources VALUES
                  ('BaseOS', 'https://mirror.internal/rhel9/BaseOS', 'http', 10, 1, 'sha_base', 1, '2026-11-30T08:30:00Z'),
                  ('AppStream', 'https://mirror.internal/rhel9/AppStream', 'http', 20, 1, 'sha_app', 1, '2026-11-30T08:30:00Z'),
                  ('EPEL', 'https://mirror.internal/epel9', 'http', 50, 1, 'sha_epel', 1, '2026-11-30T08:30:00Z');

                INSERT INTO repo_packages (pkg_id, repo_id, nevra, name, epoch, version, release, arch, srpm_name, location_href, pkg_sha256, size_bytes) VALUES
                  (1, 'BaseOS', 'openssl-libs-1:3.0.7-27.el9_4.x86_64', 'openssl-libs', '1', '3.0.7', '27.el9_4', 'x86_64', 'openssl', 'Packages/openssl-libs-3.0.7-27.el9_4.x86_64.rpm', 'aa11', 2200000),
                  (2, 'AppStream', 'nginx-1:1.22.1-5.el9_4.x86_64', 'nginx', '1', '1.22.1', '5.el9_4', 'x86_64', 'nginx', 'Packages/nginx-1.22.1-5.el9_4.x86_64.rpm', 'bb22', 980000),
                  (3, 'EPEL', 'prom-exporter-0:1.8.0-1.el9.x86_64', 'prom-exporter', '0', '1.8.0', '1.el9', 'x86_64', 'prom-exporter', 'Packages/prom-exporter-1.8.0-1.el9.x86_64.rpm', 'cc33', 510000);

                -- Single deduplicated capability entry shared across 1 provider and 2 requirers!
                INSERT INTO repo_capabilities (cap_id, name, flag, evr) VALUES
                  (10, 'libssl.so.3()(64bit)', '', '');
                INSERT INTO repo_pkg_provides VALUES (1, 10);
                INSERT INTO repo_pkg_requires VALUES (2, 10), (3, 10);

                INSERT INTO repo_resolved_deps VALUES (2, 1, 'libssl.so.3()(64bit)'), (3, 1, 'libssl.so.3()(64bit)');
                INSERT INTO repo_missing_deps VALUES (3, 'libcrb-unmirrored.so.2()(64bit)', '', '');
                ANALYZE;
                """
            )
            conn.commit()

            # 1. Verify capability lookup uses idx_rcap_name + idx_rpp_cap_pkg (no full table scan!)
            eqp = conn.execute(
                """
                EXPLAIN QUERY PLAN
                SELECT p.name FROM repo_capabilities c
                JOIN repo_pkg_provides pp ON pp.cap_id = c.cap_id
                JOIN repo_packages p ON p.pkg_id = pp.pkg_id
                WHERE c.name = 'libssl.so.3()(64bit)'
                """
            ).fetchall()
            plan_text = " | ".join(str(r) for r in eqp)
            self.assertIn("idx_rcap_name", plan_text)
            self.assertIn("idx_rpp_cap_pkg", plan_text)

            # 2. Verify exact RPM download URL synthesis via SQL join
            rows = conn.execute(
                """
                SELECT p.name, p.srpm_name, s.source_url || '/' || p.location_href AS download_url, p.pkg_sha256
                FROM repo_packages p JOIN repo_sources s ON s.repo_id = p.repo_id
                ORDER BY s.priority ASC
                """
            ).fetchall()
            self.assertEqual(len(rows), 3)
            self.assertEqual(
                rows[0],
                (
                    "openssl-libs",
                    "openssl",
                    "https://mirror.internal/rhel9/BaseOS/Packages/openssl-libs-3.0.7-27.el9_4.x86_64.rpm",
                    "aa11",
                ),
            )

            # 3. Verify CASCADE cleanup removes packages, junctions, and edges cleanly
            conn.execute("DELETE FROM repo_sources WHERE repo_id = 'EPEL'")
            rem_pkg = conn.execute("SELECT COUNT(*) FROM repo_packages WHERE repo_id = 'EPEL'").fetchone()[0]
            rem_req = conn.execute("SELECT COUNT(*) FROM repo_pkg_requires WHERE pkg_id = 3").fetchone()[0]
            self.assertEqual(rem_pkg, 0)
            self.assertEqual(rem_req, 0)
            conn.close()


if __name__ == "__main__":
    unittest.main()
