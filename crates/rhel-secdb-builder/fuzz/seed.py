"""Build a libFuzzer corpus from the offline regression inputs (python3 seed.py DEST)."""
import gzip
import io
import json
from pathlib import Path
import sys
import zipfile

fixtures = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
output = Path(sys.argv[1])
output.mkdir(exist_ok=True, parents=True)


def seed(name, tag, body):
    (output / name).write_bytes(bytes([tag]) + body)


def dump(value):
    return json.dumps(value, separators=(",", ":")).encode()


for name, tag in [("osv", 1), ("pypi", 1), ("maven", 1), ("go", 1), ("rustsec", 1), ("ghsa", 2)]:
    seed(name, tag, (fixtures / (name + ".json")).read_bytes())
doc = json.loads((fixtures / "cve-2024-3094.json").read_bytes())
tree = doc["product_tree"]
rel = next(r for r in tree["relationships"] if r["full_product_name"]["product_id"] == "red_hat_enterprise_linux_9:xz-libs")
wanted = {rel["product_reference"], rel["relates_to_product_reference"]}


def products(branches):
    for branch in branches:
        if branch.get("product", {}).get("product_id") in wanted:
            yield branch
        yield from products(branch.get("branches", []))


seed("csaf", 0, dump({
    "document": {"tracking": doc["document"]["tracking"]},
    "product_tree": {"branches": list(products(tree["branches"])), "relationships": [rel]},
    "vulnerabilities": [{"cve": "CVE-2024-3094", "product_status": {"known_not_affected": [rel["full_product_name"]["product_id"]]}}],
}))
kev = json.loads((fixtures / "kev-six.json").read_bytes())
kev["count"] = len(kev["vulnerabilities"])
seed("kev", 5, dump(kev))
seed("epss", 6, gzip.compress((fixtures / "epss.csv").read_bytes(), mtime=0))
nvd = json.loads((fixtures / "nvd.json").read_bytes())["vulnerabilities"][0]
seed("nvd", 3, dump({"cve": {k: nvd["cve"][k] for k in ["id", "lastModified", "metrics", "configurations"]}}))
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as archive:
    info = zipfile.ZipInfo("GHSA-35jh-r3h4-6jhm.json", (2021, 5, 6, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    archive.writestr(info, (fixtures / "osv.json").read_bytes())
seed("zip", 4, buf.getvalue())
seed("link", 7, b'<https://api.github.com/advisories?after=abc>; rel="next"')
