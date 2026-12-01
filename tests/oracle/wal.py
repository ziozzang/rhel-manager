"""RPMDB-T02..T06. Run inside the locked UBI 9 container."""
import hashlib
import json
import sqlite3
import struct
import subprocess
import tempfile
from pathlib import Path

out = Path('/tmp/wal')
out.mkdir()
db = Path('/var/lib/rpm/rpmdb.sqlite')
package = Path('/capture/rpms/info-6.7-15.el9.x86_64.rpm')
assert hashlib.sha256(package.read_bytes()).hexdigest() == '3643f98b45cc973073096608aaa45976d722fe284590ff7c1d5f93ad77ba0f8b'
fmt = r'%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}\n'


def inventory(directory):
    data = subprocess.check_output(['rpm', '--dbpath', str(directory), '-qa', '--qf', fmt])
    return b''.join(sorted(data.splitlines(keepends=True)))


before = inventory(db.parent)
reader = sqlite3.connect(str(db))
reader.execute('pragma wal_checkpoint(truncate)')
empty = Path(str(db) + '-wal').read_bytes()
assert not empty
reader.execute('begin')
reader.execute('select count(*) from Packages').fetchone()
# Read via a child: closing another descriptor in this process releases POSIX locks.
original = subprocess.check_output(['cat', str(db)])
subprocess.run(['dnf', '-y', '--disablerepo=*', '--setopt=localpkg_gpgcheck=1',
                'install', str(package)], check=True)
assert subprocess.check_output(['cat', str(db)]) == original
wal = Path(str(db) + '-wal').read_bytes()
(out / 'rpmdb.sqlite').write_bytes(original)
after = inventory(db.parent)
# Capture a second real transaction that would visibly undo the installation.
subprocess.run(['dnf', '-y', '--disablerepo=*', 'remove', 'info'], check=True)
undo = Path(str(db) + '-wal').read_bytes()
assert undo.startswith(wal) and len(undo) > len(wal)
assert inventory(db.parent) == before
reader.close()
assert len(set(after.splitlines()) - set(before.splitlines())) == 1
assert any(p.startswith(b'info|') for p in set(after.splitlines()) - set(before.splitlines()))
(out / 'before.txt').write_bytes(before)
(out / 'after.txt').write_bytes(after)

size = struct.unpack_from('>I', wal, 8)[0] + 24
assert (len(wal) - 32) % size == 0
commits = [i for i in range(32, len(wal), size) if struct.unpack_from('>I', wal, i+4)[0]]
assert commits and commits[-1] + size == len(wal)
stale = bytearray(undo[len(wal):])
assert len(stale) % size == 0
for offset in range(0, len(stale), size):
    stale[offset + 8] ^= 1
# T03: append frames from a different salt generation.
# T04/T05: discard or damage the final commit frame.
damaged = bytearray(wal)
damaged[-1] ^= 1
variants = {'T02': wal, 'T03': wal + stale, 'T04': wal[:-size],
            'T05': damaged, 'T06': empty}
expected = {}
for key, frames in variants.items():
    (out / (key + '.wal')).write_bytes(frames)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / db.name
        path.write_bytes(original)
        Path(str(path) + '-wal').write_bytes(frames)
        actual = inventory(path.parent)
    assert actual in (before, after)
    expected[key] = 'after.txt' if actual == after else 'before.txt'
assert expected == dict(T02='after.txt', T03='after.txt', T04='before.txt',
                        T05='before.txt', T06='before.txt'), expected
(out / 'expected.json').write_text(json.dumps(expected, indent=2) + '\n')
