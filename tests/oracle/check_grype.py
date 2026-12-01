"""SBOM-05/T09. Compare Grype's installed RPM matches with the Syft oracle.

Set SBOM_TEST_OUTPUT_DIR when running cargo test -p rhel-sbom, then pass that
directory here. Install Grype and its database first. Both sides use the same
database and the comparison never updates it.
"""
import json
import os
from pathlib import Path
import subprocess
import sys


def matches(path):
    env = {**os.environ, "GRYPE_CHECK_FOR_APP_UPDATE": "false", "GRYPE_DB_AUTO_UPDATE": "false"}
    raw = subprocess.check_output(["grype", f"sbom:{path}", "-o", "json"], env=env)
    return {(m["vulnerability"]["id"], m["artifact"]["name"], m["artifact"]["version"])
            for m in json.loads(raw)["matches"] if m["artifact"]["type"] == "rpm"}


def main(output):
    golden = Path(__file__).resolve().parents[1] / "golden"
    for path in sorted(golden.glob("*.spdx.json")):
        image = path.name.removesuffix(".spdx.json")
        oracle = matches(path)
        for fmt in ("spdx", "cdx"):
            actual = matches(output / f"{image}.{fmt}.json")
            if oracle != actual:
                raise ValueError(f"{image}.{fmt}: missing {sorted(oracle - actual)}, extra {sorted(actual - oracle)}")
            print(f"{image}.{fmt}: {len(actual)} matching RPM findings", flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
