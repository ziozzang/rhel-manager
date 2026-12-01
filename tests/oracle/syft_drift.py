"""Compare RPM coordinates from two Syft SPDX documents (SBOM-04)."""
import difflib
import json
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


def coordinates(path):
    rows = set()
    for package in json.loads(Path(path).read_bytes())["packages"]:
        for ref in package.get("externalRefs", []):
            url = ref["referenceLocator"]
            if ref["referenceType"] != "purl" or not url.startswith("pkg:rpm/"):
                continue
            qualifiers = dict(parse_qsl(urlsplit(url).query))
            rows.add((package["name"], package["versionInfo"], qualifiers.get("arch", ""), url))
    if not rows:
        raise ValueError(f"{path} contains no RPM package URLs")
    return sorted("\t".join(row) for row in rows)


if __name__ == "__main__":
    golden, candidate = sys.argv[1:]
    for line in difflib.unified_diff(coordinates(golden), coordinates(candidate),
                                     fromfile=Path(golden).name, tofile=Path(candidate).name,
                                     lineterm=""):
        print(line)
