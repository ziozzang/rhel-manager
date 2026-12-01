"""VER-02: write deterministic pairs to stdout (two UTF-8 fields per line)."""
import argparse
import itertools
import random
import string
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--random-count", type=int, default=50_000)
parser.add_argument("--random-only", action="store_true")
args = parser.parse_args()
rng = random.Random(0x52504D)
alphabet = string.ascii_letters + string.digits + ".-_+~^"


def version():
    return "".join(rng.choices(alphabet, k=rng.randrange(1, 25)))


if not args.random_only:
    fixture = Path(__file__).resolve().parents[2] / "crates/rhel-core/tests/fixtures/rpmvercmp.tsv"
    edges = [(left, right) for left, right, _ in
             (row.split("\t") for row in fixture.read_text().splitlines())]
    special = ["", "1.^~", "0" * 48, "1" * 45, "+", "._-", "~~", "1.0", "α", "a", "A", "00", "1", "^"]
    edges = list(dict.fromkeys(edges + list(itertools.product(special, repeat=2))))[:200]
    assert len(edges) == 200
    for pair in edges:
        print(*pair, sep="\t")
for _ in range(args.random_count):
    print(version(), version(), sep="\t")
