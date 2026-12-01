"""Capture SQLite's own page writes during an interrupted checkpoint (Linux)."""
import resource
import signal
import sqlite3
import tempfile
from pathlib import Path

data = Path(__file__).resolve().parent / "data"
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "rpmdb.sqlite"
    path.write_bytes((data / "tiny-main").read_bytes())
    db = sqlite3.connect(path)
    db.execute("pragma wal_autocheckpoint=0")
    blob, = db.execute("select blob from Packages").fetchone()
    db.executemany("insert into Packages(blob) values (?)", [(blob,)] * 20 + [(b"bad",)])
    db.commit()

    # Page 1 and the original leaf fit. The first write extending the main file fails.
    old_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (path.stat().st_size, old_limit[1]))
    try:
        try:
            db.execute("pragma wal_checkpoint(full)").fetchall()
        except sqlite3.DatabaseError:
            pass
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, old_limit)
    main = path.read_bytes()
    assert int.from_bytes(main[28:32], "big") * 512 > len(main)
    # Reopen an independent copy. Do not rely on the writer's cached pages.
    copy = Path(tmp) / "copy"
    copy.write_bytes(main)
    wal = Path(str(path) + "-wal").read_bytes()
    Path(str(copy) + "-wal").write_bytes(wal)
    oracle = sqlite3.connect(copy)
    assert oracle.execute("pragma integrity_check").fetchone() == ("ok",)
    assert oracle.execute("select count(*) from Packages where blob=?", (blob,)).fetchone() == (21,)
    assert oracle.execute("select count(*) from Packages where blob=x'626164'").fetchone() == (1,)
    (data / "partial-main").write_bytes(main)
    (data / "partial-wal").write_bytes(wal)
    oracle.close()
    db.close()
