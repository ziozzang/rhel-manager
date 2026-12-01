"""VER-02: write deterministic pairs to stdout (two UTF-8 fields per line)."""
import argparse
import itertools
import random
import string
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--random-count", type=int, default=50_000)
parser.add_argument("--random-only", action="store_true")
parser.add_argument("--verify-overlap", action="store_true")
args = parser.parse_args()
if args.verify_overlap:
    import ctypes as c
    import sys

    rpm = c.CDLL("librpmio.so.9")
    rpm.rpmverParse.argtypes = [c.c_char_p]
    rpm.rpmverParse.restype = c.c_void_p
    rpm.rpmverOverlap.argtypes = [c.c_void_p, c.c_int, c.c_void_p, c.c_int]
    rpm.rpmverFree.argtypes = [c.c_void_p]
    rpm.rpmverFree.restype = c.c_void_p
    count = 0
    for line in sys.stdin:
        a, af, b, bf, result = line.split()
        left, right = (rpm.rpmverParse(v.encode()) for v in (a, b))
        if not left or not right:
            sys.exit("oracle failed to parse " + line)
        expected = rpm.rpmverOverlap(left, int(af), right, int(bf))
        rpm.rpmverFree(left)
        rpm.rpmverFree(right)
        if int(result) != expected:
            sys.exit(f"overlap mismatch: {line.strip()}, librpm={expected}")
        count += 1
    if count != 9 * 9 * 5 * 5:
        sys.exit(f"incomplete range matrix: {count}")
    print(f"{count} range comparisons matched librpm")
    sys.exit(0)

rng = random.Random(0x52504D)
alphabet = string.ascii_letters + string.digits + ".-_+~^"


def version():
    return "".join(rng.choices(alphabet, k=rng.randrange(1, 25)))


if not args.random_only:
    fixture = Path(__file__).resolve().parents[2] / "crates/rhel-core/tests/fixtures/rpmvercmp.tsv"
    edges = [(left, right) for left, right, _ in
             (row.split("\t") for row in fixture.read_text().splitlines())]
    special = ["", "1.^~", "0" * 48, "1" * 45, "+", "._-", "~~", "1.0", "α", "a", "A", "00", "1", "^"]
    edges = list(dict.fromkeys(edges + list(itertools.product(special, repeat=2))))
    assert len(edges) >= 200
    for pair in edges:
        print(*pair, sep="\t")
for _ in range(args.random_count):
    print(version(), version(), sep="\t")
