"""Inside UBI 8, build hash databases using actual RPM headers and Berkeley DB utilities."""
import os
import struct
import subprocess
import sys
import tempfile

# Use only immutable image bytes as input. Berkeley DB and rpm may create environment
# files, so both commands operate on disposable copies of the image DB.
import shutil
with tempfile.TemporaryDirectory() as tmp:
    shutil.copyfile("/var/lib/rpm/Packages",tmp+"/original")
    dump = subprocess.check_output(["db_dump", tmp+"/original"])
    _, content = dump.split(b"HEADER=END\n")
    rows = content.split(b"DATA=END")[0].splitlines()
    blobs = [v for k,v in zip(rows[::2],rows[1::2]) if bytes.fromhex(k.decode()) != bytes(4)]
    blobs.sort(key=len,reverse=True)
    for count in [200,1500]:
        path = os.path.join(tmp,str(count))
        os.mkdir(path)
        db = os.path.join(path,"Packages")
        with subprocess.Popen(["db_load",db], stdin=subprocess.PIPE) as load:
            load.stdin.write(b"VERSION=3\nformat=bytevalue\ntype=hash\ndb_pagesize=4096\nHEADER=END\n")
            for i in range(count):
                load.stdin.write(b" "+struct.pack("<I",i+1).hex().encode()+b"\n"+blobs[i%len(blobs)]+b"\n")
            load.stdin.write(b"DATA=END\n")
            load.stdin.close()
            if load.wait(): raise RuntimeError("db_load failed")
        fmt = r"%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}\n"
        oracle = subprocess.check_output(["rpm","--dbpath",path,"-qa","--qf",fmt])
        with open(path+"/expected","wb") as out: out.writelines(sorted(oracle.splitlines(keepends=True)))
        assert len(oracle.splitlines()) == count
        subprocess.run(["/test","--ignored","--exact","large_hash_buckets","--nocapture"],
                       env=dict(os.environ,RPMDB_BDB_DIR=path),check=True)
