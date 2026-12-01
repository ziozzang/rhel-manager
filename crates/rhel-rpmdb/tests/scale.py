"""Build deterministic large SQLite inputs for the ignored streaming measurements."""
import argparse
from pathlib import Path
import sqlite3
import struct

parser = argparse.ArgumentParser()
parser.add_argument("new_directory", type=Path)
args = parser.parse_args()
args.new_directory.mkdir()
real = Path(__file__).resolve().parent / "../../../tests/fixtures/rpmdb/ubi9/rpmdb.sqlite"
source = sqlite3.connect(real.resolve().as_uri() + "?immutable=1", uri=True)
blobs = [row[0] for row in source.execute("select blob from Packages order by hnum")]
source.close()

def database(name, records):
    db = sqlite3.connect(args.new_directory / name)
    db.execute("create table Packages(hnum integer primary key, blob blob not null)")
    db.executemany("insert into Packages(blob) values (?)", ((b,) for b in records))
    db.commit()
    return db

database("1000", (blobs[i % len(blobs)] for i in range(1000))).close()

def large_header(n):
    index, store = bytearray(), bytearray()
    def add(tag, kind, count, value):
        if kind == 4:
            store.extend(bytes((-len(store)) % 4))
        index.extend(struct.pack(">4I",tag,kind,len(store),count))
        store.extend(value)
    add(1000,6,1, f"p{n}\0".encode())
    add(1001,6,1,b"1\x00")
    add(1002,6,1,b"1\x00")
    add(1029,1,200,bytes(200))
    add(1035,8,200,(b"a"*64 + b"\x00")*200)
    add(1116,4,200,bytes(800))
    add(1117,8,200,b"".join(f"file{i}\0".encode() for i in range(200)))
    add(1118,8,1,f"/usr/share/p{n}/\0".encode())
    add(5011,4,1,struct.pack(">I",8))
    return struct.pack(">II",len(index)//16,len(store))+index+store

db = database("5000", (large_header(i) for i in range(5000)))
# SQLite grows the same file with an unrelated table. The parser must only visit Packages.
db.execute("create table padding(payload blob)")
pages, = db.execute("pragma page_count").fetchone()
size, = db.execute("pragma page_size").fetchone()
db.execute("insert into padding values (zeroblob(?))", (max(0, 500*1024*1024-pages*size),))
db.commit()
db.close()
