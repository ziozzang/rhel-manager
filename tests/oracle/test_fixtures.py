"""Offline integrity checks for the committed reference data."""
import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]
FIXTURES = TESTS / 'fixtures' / 'rpmdb'
IMAGES = ('ubi8', 'ubi9', 'ubi10', 'rockylinux8', 'rockylinux9', 'almalinux9')


class Oracles(unittest.TestCase):
    def test_image_oracles(self):
        # RPMDB-T01, RPMDB-06, RPMDB-07, RPMDB-13, SBOM-04 (fixture contracts).
        for name in IMAGES:
            with self.subTest(image=name):
                directory = FIXTURES / name
                measured = json.loads((directory / 'measurement.json').read_text())
                db = directory / measured['database']
                self.assertEqual(db.stat().st_size, measured['database_bytes'])
                packages = (directory / 'packages.txt').read_text().splitlines()
                tags = (directory / 'tags.txt').read_text().splitlines()
                self.assertEqual(packages, ['|'.join(row.split('|')[:6]) for row in tags])
                if db.name == 'rpmdb.sqlite':
                    with closing(sqlite3.connect(db.as_uri() + '?immutable=1', uri=True)) as con:
                        self.assertEqual(con.execute('select count(*) from Packages').fetchone()[0],
                                         len(packages))
                else:
                    self.assertEqual(db.read_bytes()[12:16], bytes.fromhex('61150600'))
                owners = list(map(json.loads, (directory / 'owners.jsonl').read_text().splitlines()))
                self.assertEqual(len(owners), 5000)
                self.assertEqual(len({path for path, _ in owners}), 5000)
                self.assertIn(['/tmp/ready', []], owners)
                self.assertTrue(all(set(found).issubset(packages) for _, found in owners))
                sockets = (directory / 'ss.txt').read_text()
                for port in (13001, 13002):
                    self.assertIn('127.0.0.1:' + str(port), sockets)
                doc = json.loads((TESTS / 'golden' / (name + '.spdx.json')).read_text())
                self.assertIn('Tool: syft-1.38.0', doc['creationInfo']['creators'])
                rpms = [pkg for pkg in doc['packages'] if any(
                    ref['referenceLocator'].startswith('pkg:rpm/')
                    for ref in pkg.get('externalRefs', []))]
                self.assertCountEqual([p['name'] for p in rpms],
                                      [p.split('|')[0] for p in packages])

    def test_wal_snapshots(self):
        # RPMDB-T02 through RPMDB-T06: SQLite replays each copy in isolation.
        source = FIXTURES / 'ubi9' / 'wal'
        expected = json.loads((source / 'expected.json').read_text())
        self.assertEqual(expected, dict(T02='after.txt', T03='after.txt', T04='before.txt',
                                        T05='before.txt', T06='before.txt'))
        for case, answer in expected.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / 'rpmdb.sqlite'
                shutil.copyfile(source / db.name, db)
                shutil.copyfile(source / (case + '.wal'), str(db) + '-wal')
                with closing(sqlite3.connect(db)) as con:
                    count = con.execute('select count(*) from Packages').fetchone()[0]
                    self.assertEqual(count, len((source / answer).read_text().splitlines()))
                    self.assertEqual(con.execute('pragma integrity_check').fetchone(), ('ok',))


if __name__ == '__main__':
    unittest.main()
