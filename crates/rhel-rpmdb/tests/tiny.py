"""Create two small, valid SQLite seeds for the deterministic mutation suite."""
from pathlib import Path
import sqlite3
import struct
import tempfile

dest = Path(__file__).resolve().parent / "data"
def blob(name):
    strings = [name, b"1", b"1"]
    store = bytearray()
    entries = bytearray()
    for tag, s in enumerate(strings, 1000):
        entries.extend(struct.pack(">4I", tag, 6, len(store), 1))
        store.extend(s + b"\0")
    return struct.pack(">2I", len(strings), len(store)) + entries + store

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "seed"
    db = sqlite3.connect(path)
    db.execute("pragma page_size=512")
    db.execute("pragma journal_mode=wal")
    db.execute("create table Packages(hnum integer primary key, blob blob not null)")
    db.execute("insert into Packages(blob) values (?)", (blob(b"base"),))
    db.commit()
    db.execute("pragma wal_checkpoint(truncate)")
    db.execute("insert into Packages(blob) values (?)", (blob(b"added"),))
    db.commit()
    (dest / "tiny-main").write_bytes(path.read_bytes())
    (dest / "tiny-wal").write_bytes(Path(str(path)+"-wal").read_bytes())
    db.close()
