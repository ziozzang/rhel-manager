# Use the EL package manager's own versioned/file capability matching, like
# dnf repoclosure. Only the already authenticated local RPMs enter this sack.
import glob
import json
import os
import sys
import tempfile

import dnf
import hawkey

with tempfile.TemporaryDirectory() as cache, dnf.Base() as base:
    base.conf.cachedir = cache
    base.conf.persistdir = cache
    base.conf.logdir = cache
    base.conf.reposdir = []
    base.fill_sack(load_system_repo=False, load_available_repos=False)
    packages = base.add_remote_rpms(sorted(glob.glob(os.path.join(sys.argv[1], "Packages", "*.rpm"))), strict=True)
    warnings = []
    for package in sorted(packages):
        goal = hawkey.Goal(base.sack)
        goal.install(package)
        if not goal.run():
            for reason in sorted({rule for problem in goal.problem_rules() for rule in problem}):
                if len(warnings) >= 16384:
                    raise ValueError("dependency report exceeds 16384 entries")
                warnings.append({"package": str(package), "requirement": reason})
    print(json.dumps(warnings))
