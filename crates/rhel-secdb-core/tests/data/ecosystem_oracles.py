"""Regenerate ecosystem.tsv with native tools. Run with Python 3 from any folder."""
from pathlib import Path
import argparse
import difflib
import os
import subprocess
import tempfile

from packaging.version import Version

def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()

def check_cargo(root, installed, limit):
    # Cargo itself resolves a path dependency against each comparator offline.
    for folder, name, version in [(root, "consumer", "0.1.0"), (root/"dep", "subject", installed)]:
        (folder/"src").mkdir(parents=True, exist_ok=True)
        (folder/"src/lib.rs").touch()
        (folder/"Cargo.toml").write_text(f'[package]\nname="{name}"\nversion="{version}"\nedition="2021"\n')
    for sign, ordering in [("=", 0), ("<", -1), (">", 1)]:
        manifest = root/"Cargo.toml"
        base = manifest.read_text()
        manifest.write_text(base + f'[dependencies]\nsubject={{path="dep",version="{sign}{limit}"}}\n')
        result = subprocess.run(["cargo","metadata","--offline","--format-version=1"], cwd=root, capture_output=True)
        manifest.write_text(base)
        if result.returncode == 0:
            return ordering
        if b"failed to select a version" not in result.stderr:
            raise RuntimeError(result.stderr.decode())
    raise ValueError((installed, limit))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail on drift from ecosystem.tsv")
    args = parser.parse_args()
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        npm = Path(run("npm","root","-g"))/"npm/node_modules/semver"
        # Use the official Go toolchain's vendored x/mod source, without a download.
        mod = Path(run("go","env","GOROOT"))/"src/cmd/vendor/golang.org/x/mod/semver/semver.go"
        (root/"semver").mkdir()
        (root/"semver/semver.go").write_bytes(mod.read_bytes())
        (root/"go.mod").write_text("module oracle\n\ngo 1.18\n")
        (root/"main.go").write_text('package main\nimport ("oracle/semver";"os";"fmt")\nfunc main(){a,b:=os.Args[1],os.Args[2];if !semver.IsValid(a)||!semver.IsValid(b){panic("invalid oracle input")};fmt.Print(semver.Compare(a,b))}')
        run("go","build","-o","compare",".",cwd=root)
        jar = os.environ.get("MAVEN_ARTIFACT_JAR","/usr/share/java/maven3-artifact.jar")
        (root/"Compare.java").write_text('import org.apache.maven.artifact.versioning.ComparableVersion; class Compare {public static void main(String[] a){System.out.print(Integer.signum(new ComparableVersion(a[0]).compareTo(new ComparableVersion(a[1]))));}}')
        run("javac","-cp",jar,"Compare.java",cwd=root)
        for eco, pairs in {
            "npm":[("v1.2.3","1.2.3+local"),("1.2.3-alpha.10","1.2.3-alpha.2"),("2.0.0-rc.1","2.0.0")],
            "Cargo":[("1.2.3","1.2.3"),("1.10.0","1.2.0"),("1.0.0-alpha.2","1.0.0-alpha.10")],
            "Go":[("v1","v1.0.0"),("v1.2","v1.10.0"),("v2.0.0+incompatible","v2.0.0"),("v1.2.3-rc.2","v1.2.3-rc.1")],
            "PyPI":[("1!1","9.9"),("1.0.dev1","1.0a1"),("1.0.post0","1.0"),("1.0","1.0.0")],
            "Maven":[("1.0-rc1","1"),("1.0","1.0-final"),("1-sp","1"),("1.0-alpha-2","1.0-alpha-10")],
        }.items():
            for a,b in pairs:
                if eco=="npm":
                    order=int(run("node","-e","console.log(require(process.argv[1]).compare(process.argv[2],process.argv[3]))",str(npm),a,b))
                elif eco=="Cargo":
                    order=check_cargo(root/"cargo",a,b)
                elif eco=="Go":
                    order=int(run(root/"compare",a,b))
                elif eco=="Maven":
                    order=int(run("java","-cp",os.pathsep.join([str(root),jar]),"Compare",a,b))
                else:
                    order=(Version(a)>Version(b))-(Version(a)<Version(b))
                rows.append(f"{eco}\t{a}\t{b}\t{order}\n")
    if args.check:
        fixture = Path(__file__).with_name("ecosystem.tsv")
        diff = list(difflib.unified_diff(fixture.read_text().splitlines(True), rows,
                                         fromfile=str(fixture), tofile="native tools"))
        if diff:
            raise SystemExit("".join(diff))
        print(f"{len(rows)} native tool comparisons match {fixture.name}")
    else:
        print("".join(rows), end="")

if __name__ == "__main__":
    main()
