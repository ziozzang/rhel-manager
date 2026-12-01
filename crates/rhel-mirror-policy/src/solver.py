"""Private line-oriented adapter to the distribution's libsolv RPM backend."""
import signal
import tempfile
import resource
import gzip
import os
from contextlib import contextmanager
import json
import xml.etree.ElementTree as ET
import sys


def emit(**reply):
    print(json.dumps(reply, separators=(",", ":")), flush=True)


def primary_count(path):
    # libsolv accepts several XML dialects. Reject a wrong document even when
    # another repository could satisfy all the requested rules by itself.
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as stream:
        _, root = next(ET.iterparse(stream, events=("start",)))
        if root.tag != "{http://linux.duke.edu/metadata/common}metadata":
            raise ValueError(f"expected RPM-MD primary XML in {path}")
        return int(root.attrib["packages"])


def solve_root(pool, solv, root, weak):
    solver = pool.Solver()
    solver.set_flag(solv.Solver.SOLVER_FLAG_IGNORE_RECOMMENDED, not weak)
    job = pool.Job(solv.Job.SOLVER_INSTALL | solv.Job.SOLVER_SOLVABLE, root)
    problems = solver.solve([job])
    if problems:
        details = {str(problem) for problem in problems}
        for problem in problems:
            for rule in problem.findallproblemrules():
                details.update(info.problemstr() for info in rule.allinfos())
        return dict(status="unresolved", root=root, problems=sorted(details))

    chosen = solver.transaction().newsolvables()
    members = {p.id for p in chosen}
    decisions = []
    for pkg in sorted(chosen, key=lambda p: p.id):
        decision = solver.get_decision(pkg)
        info = decision.info()
        source = info.solvable if info else None
        # Supplements point in the opposite direction to Requires/Recommends.
        if source and source.id == pkg.id and info.othersolvable:
            source = info.othersolvable
        parent = source.id if source and source.id in members and source.id != pkg.id else None
        decisions.append(dict(package=pkg.id, parent=parent, reason=decision.reasonstr()))
    return dict(status="solved", root=root, decisions=decisions)


@contextmanager
def decoded_file(path, limit=256 << 20):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as source, tempfile.NamedTemporaryFile() as decoded:
        total = 0
        while True:
            chunk = source.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError("repository XML exceeds decompression limit")
            decoded.write(chunk)
        decoded.flush()
        yield decoded.name


def main():
    signal.alarm(120)
    resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (90, 100))
    import solv

    sources = json.loads(sys.stdin.readline())
    pool = solv.Pool()
    pool.setdisttype(pool.DISTTYPE_RPM)
    pool.setarch(sources["architecture"])
    catalog = {}
    for src in sorted(sources["repositories"], key=lambda r: r["id"]):
        repo = pool.add_repo(src["id"])
        # Parse exactly the bytes counted here; the native reader never opens
        # the compressed input or a path that might be replaced after checking.
        extra = sources["metadata"].get(src["id"], {})
        mask = extra.get("visible_checksums")
        if mask is not None:
            mask = set(mask)
        repomd = os.path.join(os.path.dirname(src["primary"]), "repomd.xml")
        if os.path.isfile(repomd):
            with open(repomd, "rb") as index:
                raw = index.read((4 << 20) + 1)
            if len(raw) > 4 << 20:
                raise ValueError("repomd exceeds size limit")
            types = {item.get("type") for item in ET.fromstring(raw) if item.tag.rsplit("}", 1)[-1] == "data"}
            if "modules" in types and mask is None:
                raise ValueError("modular repository requires target DNF visibility")
            if "filelists" in types and not extra.get("filelists"):
                raise ValueError("authenticated filelists required")
        with decoded_file(src["primary"]) as primary:
            count = primary_count(primary)
            fp = solv.xfopen(primary)
            if not fp or not repo.add_rpmmd(fp, None):
                raise ValueError(f"cannot load {repo.name}: {pool.errstr}")
        if extra.get("filelists"):
            with decoded_file(extra["filelists"]) as path:
                fp = solv.xfopen(path)
                if not fp or not repo.add_rpmmd(fp, None, solv.Repo.REPO_EXTEND_SOLVABLES):
                    raise ValueError(f"cannot extend filelists for {repo.name}")
        if repo.nsolvables != count:
            raise ValueError(f"incomplete primary metadata for {repo.name}")
        for pkg in repo.solvables_iter():
            location = pkg.lookup_location()
            checksum = pkg.lookup_checksum(solv.SOLVABLE_CHECKSUM)
            if not all((pkg.name, pkg.evr, pkg.arch, location and location[0], checksum)):
                raise ValueError(f"incomplete package identity in {repo.name}: {pkg}")
            if mask is None and not os.path.isfile(repomd) and ".module" in pkg.evr:
                raise ValueError("modular RPM requires target DNF visibility")
            if mask is not None and str(checksum) not in mask:
                continue
            catalog[pkg.id] = dict(repository=repo.name, name=pkg.name, arch=pkg.arch,
                                   evr=pkg.evr, location=location[0], checksum=str(checksum))
    emit(value=catalog)
    del catalog
    jobs = json.loads(sys.stdin.readline())
    # Policy selects from the visible catalog. Use its final IDs for dependency
    # providers as well as roots before building the solver indexes.
    pool.set_considered_list(jobs["allowed"])
    pool.addfileprovides()
    pool.createwhatprovides()
    for root in jobs["roots"]:
        emit(value=solve_root(pool, solv, root, jobs["weak"]))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        emit(error=str(exc))
        sys.exit(1)
