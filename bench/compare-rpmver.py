#!/usr/bin/env python3
"""Measure both RPM comparators with identical inputs, compiler, CPU and harness."""
import argparse
import json
from pathlib import Path
import re
import statistics
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("baseline", help="comparable release or pull request base commit")
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
source = Path("crates/rhel-core/src/rpmver.rs")
harness = root / "crates/rhel-core/benches/rpmver.rs"
ref = subprocess.check_output(
    ["git", "rev-parse", "--verify", "--end-of-options", args.baseline + "^{commit}"],
    cwd=root, text=True
).strip()


def compile_case(directory, code):
    directory.mkdir()
    (directory / "rpmver.rs").write_bytes(code)
    (directory / "lib.rs").write_text("pub mod rpmver;\n")
    subprocess.run(["rustc", "--edition=2021", "-O", "--crate-name", "rhel_core",
                    "--crate-type", "rlib", "lib.rs"], cwd=directory, check=True)
    binary = directory / "compare"
    subprocess.run(["rustc", "--edition=2021", "-O", "--extern", "rhel_core=librhel_core.rlib",
                    harness, "-o", binary], cwd=directory, check=True)
    return binary


def measure(binary):
    stdout = subprocess.check_output([binary, "--samples-only"], text=True)
    rows = {}
    for size, value, unit in re.findall(r"(\d+) bytes per input: median (\d+(?:\.\d+)?)(ns|µs|ms)", stdout):
        rows[int(size)] = float(value) * {"ns": 0.001, "µs": 1, "ms": 1000}[unit]
    if rows.keys() != {4096, 16384, 65536}:
        raise ValueError(f"unexpected benchmark output from {binary}")
    return rows


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    baseline = subprocess.check_output(["git", "show", ref + ":" + str(source)], cwd=root)
    binaries = [compile_case(work / "base", baseline),
                compile_case(work / "candidate", (root / source).read_bytes())]
    samples = [[], []]
    for index in range(7):
        for case in ([0, 1] if index % 2 == 0 else [1, 0]):
            samples[case].append(measure(binaries[case]))
    ratios = {}
    for size in samples[0][0]:
        ratios[size] = statistics.median(b[size] / a[size] for a, b in zip(*samples))
    print(json.dumps({"base": ref, "unit": "microseconds", "samples": samples, "ratios": ratios}))
    if statistics.median(row[65536] for row in samples[1]) > 1000:
        raise SystemExit("64 KiB comparison exceeded one millisecond")
    if any(ratio > 1.10 for ratio in ratios.values()):
        raise SystemExit("RPM comparison regressed by more than 10 percent")
