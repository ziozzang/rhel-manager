"""DNF 4 plugin for tests. Observe the resolved transaction before --assumeno."""
import os

import dnf
import dnf.transaction as tx


class Capture(dnf.Plugin):
    name = "capture"

    def resolved(self):
        actions = {getattr(tx, "PKG_" + label.upper()): label for label in (
            "install", "upgrade", "upgraded", "downgrade", "downgraded", "remove",
            "obsolete", "obsoleted", "reinstall", "reinstalled")}
        with open(os.environ["RHM_ORACLE_ROWS"], "x") as rows:
            for item in self.base.transaction:
                pkg = item.pkg
                print(f"{actions[item.action]}\t{pkg.name}-{int(pkg.epoch or 0)}:"
                      f"{pkg.version}-{pkg.release}.{pkg.arch}", file=rows)
