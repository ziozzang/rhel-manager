"""Run from anywhere on an amd64 Docker host with Python 3 and a Rust musl target.

python3 tests/differential.py [directory containing debian/Packages and ubuntu/Packages]
Optional inputs are decompressed main/binary-amd64/Packages, one per suite.
"""
from pathlib import Path
import concurrent.futures
import hashlib
import itertools
import os
import random
import subprocess
import sys

CRATE = Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-linux-musl"
SEED = 5612
FORMAT = "\\t".join("${" + f + "}" for f in (
    "Package", "Architecture", "Version", "Status", "Source",
    "source:Package", "source:Version", "Multi-Arch")) + "\\n"


def run(*args, **kw):
    return subprocess.run(args, check=True, **kw)


def pairs(versions):
    rng = random.Random(SEED)
    versions = sorted(set(versions))
    edges = ["0", "00", "0:0", "1", "1-0", "1-00", "1~", "1~~", "1~~a",
             "1a", "1A", "1+", "1.", "1.0-1+b1", "1.0-1~bpo12+1",
             "1-2-3", "1:2:3", "2147483647:0", "0001:1", "2:0", "1." + "9" * 64, "1.1" + "0" * 64]
    unique = set(tuple(sorted(pair)) for pair in itertools.combinations_with_replacement(edges, 2))
    suffixes = ["~rc1", "~", "~~", "+deb12u1", "+b01", "ubuntu2", ".01", ".10", "A", "a"]
    while len(unique) < 25000:
        a = rng.choice(versions)
        mode = rng.randrange(4)
        if mode == 0:
            b = rng.choice(versions)
        elif mode == 1:
            b = a + rng.choice(suffixes)
        elif mode == 2:
            common = a + "." + str(rng.randrange(10000))
            a, b = common + rng.choice(suffixes), common + rng.choice(suffixes)
        else:
            # Force equal values with different numeric spellings.
            digits = str(rng.randrange(10000))
            a, b = a + "." + digits, a + ".0" + digits
        unique.add(tuple(sorted((a, b))))
    return "".join(f"{a}\t{b}\n{b}\t{a}\n" for a, b in sorted(unique)).encode()


def check(image, suite, probe, index_root):
    digest = run("docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}",
                 image, capture_output=True, text=True).stdout.strip()
    docker = ["docker", "run", "--rm", "-i", "--platform", "linux/amd64",
              "--network", "none", "-e", "LC_ALL=C", "-v", f"{probe}:/probe:ro", digest]
    print(image, digest, run(*docker, "dpkg-query", "-W", "-f", "${Version}", "dpkg",
                             capture_output=True, text=True).stdout, flush=True)
    expected = run(*docker, "dpkg-query", "-W", "-f", FORMAT, capture_output=True).stdout.splitlines()
    actual = run(*docker, "/probe", "status", capture_output=True).stdout.splitlines()
    if not expected or sorted(expected) != sorted(actual):
        raise ValueError(f"status mismatch: missing={set(expected)-set(actual)}, extra={set(actual)-set(expected)}")
    versions = [row.decode().split("\t")[2] for row in expected]
    if index_root:
        with (index_root / suite / "Packages").open("rb") as records:
            versions.extend(line[9:].strip().decode() for line in records if line.startswith(b"Version: "))
    sample = pairs(versions)
    print(f"{len(actual)} status rows, 8 fields each; {len(set(versions))} distinct corpus versions; "
          f"seed={SEED}; pairs=50000; sha256={hashlib.sha256(sample).hexdigest()}", flush=True)
    result = run(*docker, "/probe", "versions", input=sample, stdout=subprocess.PIPE)
    print(image, result.stdout.decode().strip(), flush=True)


if __name__ == "__main__":
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", CRATE / "target")).resolve()
    run("cargo", "build", "--locked", "--release", "--target", TARGET, "--target-dir", target_dir,
        "--example", "probe", cwd=CRATE)
    index_root = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        runs = [pool.submit(check, image, suite, target_dir / TARGET / "release/examples/probe", index_root)
                for image, suite in [("debian:12", "debian"), ("ubuntu:24.04", "ubuntu")]]
        for task in runs:
            task.result()
