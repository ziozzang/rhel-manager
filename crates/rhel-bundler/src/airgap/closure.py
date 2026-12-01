# Use the EL package manager's own versioned/file capability matching, like
# dnf repoclosure. Only the already authenticated local RPMs enter this sack.
import glob
import json
import os
import sys
import tempfile

import dnf

with tempfile.TemporaryDirectory() as cache, dnf.Base() as base:
    base.conf.cachedir = cache
    base.conf.persistdir = cache
    base.conf.logdir = cache
    base.conf.reposdir = []
    base.fill_sack(load_system_repo=False, load_available_repos=False)
    packages = base.add_remote_rpms(sorted(glob.glob(os.path.join(sys.argv[1], "Packages", "*.rpm"))), strict=True)
    available = base.sack.query()
    warnings = []
    for package in sorted(packages):
        for dep in sorted(package.requires, key=str):
            name = str(dep)
            if not name.startswith(("rpmlib(", "solvable:")) and not available.filter(provides=dep):
                if len(warnings) >= 16384:
                    raise ValueError("dependency report exceeds 16384 entries")
                warnings.append({"package": str(package), "requirement": name})
    print(json.dumps(warnings))
