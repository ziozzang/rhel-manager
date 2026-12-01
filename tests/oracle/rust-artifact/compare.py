"""ART-06, ART-08. Compare every package that cargo-audit's decoder sees."""
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path


def run(*args):
    return subprocess.check_output(args, text=True)


def compare(scanner, oracle, directory):
    root = Path(directory)
    for name in ("pie", "shared.so", "stripped", "static", "baseline-scanner"):
        path = root / name
        raw = run(scanner, "--rust-artifact", path)
        # Q-05: the same file must produce byte-identical inventory JSON.
        if raw != run(scanner, "--rust-artifact", path):
            raise ValueError(f"{name}: output changed on repeat inspection")
        report = json.loads(raw)
        if report["schema_version"] != 1 or report["status"] != "known":
            raise ValueError(f"{name}: missing metadata")
        packages = report["metadata"]["packages"]
        actual = Counter((p["name"], p["version"]) for p in packages)
        expected = Counter(tuple(line.split("\t")) for line in run(oracle, path).splitlines())
        if not expected or actual != expected:
            raise ValueError(f"{name}: missing {expected - actual}, extra {actual - expected}")
        if name != "baseline-scanner" and not any(p.get("kind") == "build" and p["name"] == "itoa" for p in packages):
            raise ValueError(f"{name}: lost build-only dependency")
        print(f"{name}: {sum(actual.values())} package coordinates, 0 differences")
    plain = json.loads(run(scanner, "--rust-artifact", root / "plain"))
    if plain != {"schema_version": 1, "status": "unknown"}:
        raise ValueError("plain: expected unknown components")
    print("plain: unknown components")


if __name__ == "__main__":
    compare(*sys.argv[1:])
