"""Collect reference answers inside the pinned target, using its own RPM."""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time


def run(*cmd):
    return subprocess.check_output(cmd, universal_newlines=True)


def save(name, value):
    with open('/tmp/oracle/' + name, 'w') as f:
        f.write(value)


if sys.argv[1] == 'listen':
    tcp = socket.socket()
    tcp.bind(('127.0.0.1', 13001))
    tcp.listen(1)
    udp = socket.socket(type=socket.SOCK_DGRAM)
    udp.bind(('127.0.0.1', 13002))
    open('/tmp/ready', 'w').close()
    while True:
        time.sleep(3600)

os.mkdir('/tmp/oracle')
dbdir = run('rpm', '-E', '%{_dbpath}').strip()
db = next(n for n in ('Packages', 'rpmdb.sqlite') if os.path.isfile(os.path.join(dbdir, n)))
# RPMDB-13: Copy before the first inventory query opens the database.
for name in os.listdir(dbdir):
    if name == db or (db == 'rpmdb.sqlite' and name == db + '-wal'):
        shutil.copyfile(os.path.join(dbdir, name), '/tmp/oracle/' + name)

coords = '%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}'
tags = coords + '|%{EPOCH}|%{LICENSE}|%{VENDOR}|%{INSTALLTIME}|%{RSAHEADER:pgpsig}|%{DSAHEADER:pgpsig}|%{MODULARITYLABEL}'
for filename, fmt in [('packages.txt', coords), ('tags.txt', tags)]:
    rows = run('rpm', '-qa', '--qf', fmt + r'\n').splitlines()
    save(filename, ''.join(row + '\n' for row in sorted(rows)))

link = '/var/lib/rpm'
measure = dict(dbpath=dbdir, realpath=os.path.realpath(link),
               link_target=os.readlink(link) if os.path.islink(link) else None,
               database=db, database_bytes=os.path.getsize('/tmp/oracle/' + db),
               keyring=run('rpm', '-E', '%{_keyring}').strip(),
               gpg_pubkeys=sorted(row for row in rows if row.startswith('gpg-pubkey|')),
               rpm_version=run('rpm', '--version').strip())
save('measurement.json', json.dumps(measure, indent=2) + '\n')

# RPMDB-06: Stable pseudo-random sample, with an existing unowned file.
paths = set(run('rpm', '-qal').splitlines())
paths = (p for p in paths if p.startswith('/') and os.path.lexists(p))
sample = sorted(paths, key=lambda p: hashlib.sha256(p.encode()).digest())[:4999]
if len(sample) != 4999:
    raise ValueError('not enough paths')
with open('/tmp/oracle/owners.jsonl', 'w') as out:
    for path in sample + ['/tmp/ready']:
        p = subprocess.run(['rpm', '-qf', '--qf', coords + r'\n', '--', path],
                           stdout=subprocess.PIPE, universal_newlines=True)
        if p.returncode == 1 and 'is not owned by any package' in p.stdout:
            owners = []
        else:
            p.check_returncode()
            owners = sorted(p.stdout.splitlines())
        out.write(json.dumps([path, owners], separators=(',', ':')) + '\n')
