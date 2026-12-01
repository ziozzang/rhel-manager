"""Measure SPDX RPM identifiers with the project's pinned Syft (SBOM-03/06)."""
import collections
import json
import pathlib
import sqlite3
import subprocess
import tempfile
from urllib.parse import parse_qsl, urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[2]


def rpms(document):
    for pkg in document["packages"]:
        for ref in pkg.get("externalRefs", []):
            url = ref["referenceLocator"]
            if ref["referenceType"] == "purl" and url.startswith("pkg:rpm/"):
                yield pkg, url


for golden in sorted((ROOT / "tests/golden").glob("*.spdx.json")):
    rows = list(rpms(json.loads(golden.read_text())))
    orders = collections.Counter(tuple(k for k, _ in parse_qsl(urlsplit(url).query))
                                 for _, url in rows)
    print(golden.name, len(rows), dict(orders))

# The matrix has no package version containing all three characters. Give Syft
# one real RPM header with a same-width synthetic version in a private database.
with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    dbdir = root / "var/lib/rpm"
    dbdir.mkdir(parents=True)
    (root / "etc").mkdir()
    (root / "etc/os-release").write_text('ID=rhel\nVERSION_ID="9.9"\n')
    source = ROOT / "tests/fixtures/rpmdb/ubi9/rpmdb.sqlite"
    with sqlite3.connect(source.as_uri() + "?immutable=1", uri=True) as db:
        blobs = [blob for blob, in db.execute("SELECT blob FROM Packages")
                 if b"libstdc++\x0011.5.0\x00" in blob]
    blob, = blobs
    with sqlite3.connect(dbdir / "rpmdb.sqlite") as db:
        db.execute("CREATE TABLE Packages(hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)")
        db.execute("INSERT INTO Packages VALUES(1,?)", (blob.replace(b"11.5.0\0", b"1~2^3+\0"),))
    images = dict(line.split() for line in (ROOT / "tests/oracle/images.lock").read_text().splitlines())
    command = ["docker", "run", "--rm", "--network", "none", "-e", "SYFT_CHECK_FOR_APP_UPDATE=false",
               "-v", f"{root}:/input:ro", images["syft"], "dir:/input", "-o", "spdx-json"]
    if subprocess.run(["docker", "info"], capture_output=True).returncode:
        command = ["sudo", "-n", *command]
    (row, purl), = rpms(json.loads(subprocess.check_output(command)))
    print(row["name"], row["versionInfo"], purl)
