"""Refresh per-package rpm query results from pinned, disposable image containers."""
import hashlib
import json
from pathlib import Path
import subprocess

here = Path(__file__).resolve().parent
images = dict(line.split() for line in (here / "../../../tests/oracle/images.lock").read_text().splitlines())
images.pop("syft")
images["centos7"] = (here / "data/centos7/image.txt").read_text().strip()
for label, ref in sorted(images.items()):
    # Keep the field separators out of RPM's query-format escape processing.
    run = ["docker", "run", "--rm", "--network", "none", ref]
    if label == "centos7":
        with (here / "data/centos7/Packages").open("wb") as out:
            subprocess.run(run + ["cat", "/var/lib/rpm/Packages"], stdout=out, check=True)
        tags, owners = json.loads(subprocess.check_output(run + ["python", "-c", (here / "centos7-oracle.py").read_text()]))
        (here / "data/centos7/tags.txt").write_text("\n".join(tags) + "\n")
        (here / "data/centos7/owners.jsonl").write_text("".join(json.dumps(row, separators=(",", ":")) + "\n" for row in owners))
    fmt = ("%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}"
           "|%{BASENAMES:arraysize}\x1e"
           "[%{FILENAMES}\x1f%{FILEDIGESTS}\\n]\x1e"
           "[%{PROVIDENAME}\x1f%{PROVIDEFLAGS}\x1f%{PROVIDEVERSION}\\n]\x1e"
           "[%{REQUIRENAME}\x1f%{REQUIREFLAGS}\x1f%{REQUIREVERSION}\\n]\x1d")
    raw = subprocess.check_output(run + ["rpm", "-qa", "--qf", fmt])
    rows = []
    for row in raw.split(b"\x1d")[:-1]:
        key, files, provides, requires = row.split(b"\x1e")
        key = key.removesuffix(b"|(none)") + b"|0" if key.endswith(b"|(none)") else key
        hashes = [hashlib.sha256(data).hexdigest() for data in (files, provides, requires)]
        rows.append(key.decode() + "|" + "|".join(hashes))
    (here / f"data/{label}.txt").write_text("\n".join(sorted(rows)) + "\n")
    print(label, len(rows), sum(int(row.split("|")[6]) for row in rows), flush=True)

# Retain the three libdnf4 tables used for origin lookup. Preserve row IDs, including
# INTEGER PRIMARY KEY aliases, but omit console output and unrelated transaction data.
run = ["docker", "run", "--rm", "--network", "none", images["ubi9"]]
extract = """
import sqlite3, sys
out = sqlite3.connect('/tmp/fixture')
out.execute("attach database '/var/lib/dnf/history.sqlite' as h")
for table in ['rpm','repo','trans_item']:
    sql, = out.execute("select sql from h.sqlite_master where name=?", (table,)).fetchone()
    out.execute(sql)
    out.execute('insert into main.'+table+' select * from h.'+table)
out.commit()
out.close()
sys.stdout.buffer.write(open('/tmp/fixture', 'rb').read())
"""
(here / "data/ubi9-history").write_bytes(subprocess.check_output(run + ["python3", "-c", extract]))
fmt = "%{name}|%{epoch}|%{version}|%{release}|%{arch}|%{from_repo}"
origins = subprocess.check_output(run + ["dnf","-q","--disablerepo=*","repoquery","--installed","--qf",fmt])
(here / "data/ubi9-origins.txt").write_bytes(b"".join(sorted(origins.splitlines(keepends=True))))
