"""Bundled adapter for the system DNF 4 CLI (EL8/9 platform-python).

The CLI's transaction object is available before confirmation. Reading that
object also covers cleanup/dependency rows omitted or wrapped in terminal output.
"""
import json
import os
import sys
import time

import dnf
import dnf.cli.cli
import dnf.cli.main
import dnf.transaction as tx


def package(item):
    return dict(name=item.name, epoch=int(item.epoch or 0), version=item.version,
                release=item.release, arch=item.arch)


def save(name, value):
    with open(os.path.join(directory, name), "x") as output:
        json.dump(value, output)


directory, mode = sys.argv[1:3]
with open(os.path.join(directory, "request")) as request:
    policy = json.load(request)

if mode in ("before", "after"):
    with dnf.Base() as db:
        db.fill_sack(load_system_repo=True, load_available_repos=False)
        names = {row["package"]["name"] for row in policy["changes"]}
        save(mode, [package(p) for p in db.sack.query().installed().filter(name=list(names))])
    sys.exit(0)

actions = {getattr(tx, "PKG_" + k.upper()): k for k in
           ("install", "upgrade", "upgraded", "downgrade", "downgraded", "remove",
            "obsolete", "obsoleted", "reinstall", "reinstalled")}


class GuardedBase(dnf.cli.cli.BaseCli):
    def do_transaction(self, display=()):
        if not self.conf.assumeno or not self.conf.gpgcheck or not self.conf.history_record:
            raise dnf.exceptions.Error("required transaction safeguards unavailable")
        repos = list(self.repos.iter_enabled())
        if (len(repos) != 1 or repos[0].id != "rhelmgr-snapshot" or not repos[0].gpgcheck
                or list(repos[0].baseurl) != [policy["baseurl"]] or repos[0].gpgkey):
            raise dnf.exceptions.Error("unexpected repository or trust configuration")
        rows = []
        for item in self.transaction:
            kind = actions.get(item.action)
            if kind is None:
                raise dnf.exceptions.Error("unsupported DNF transaction action: %s" % item.action)
            if item.action in tx.FORWARD_ACTIONS and item.pkg.reponame != repos[0].id:
                raise dnf.exceptions.Error("unexpected package source")
            rows.append(dict(kind=kind, package=package(item)))
        save(mode + "-rows", rows)
        if mode == "preview":
            if not rows:
                save("empty", True)
                return
            try:
                super(GuardedBase, self).do_transaction(display)
            except dnf.cli.CliError as err:
                if str(err) != "Operation aborted.":
                    raise
                save("aborted", True)
                raise
            raise dnf.exceptions.Error("DNF failed to decline preview")

        # Compare the complete signed set again on the SAME solver object DNF
        # will commit. No unguarded '-y' invocation follows the dry run.
        def row_key(row):
            return json.dumps(row, sort_keys=True)

        if sorted(rows, key=row_key) != sorted(policy["changes"], key=row_key):
            save("guard-failure", "preflight_mismatch")
            raise dnf.exceptions.Error("resolved transaction changed after preview")
        if time.time() >= policy["expires_at"]:
            save("guard-failure", "expired")
            raise dnf.exceptions.Error("plan expired before transaction")
        self.conf.assumeno = False
        self.conf.assumeyes = True
        if self.conf.assumeno or not self.conf.assumeyes:
            raise dnf.exceptions.Error("unable to confirm guarded transaction")
        tid = super(GuardedBase, self).do_transaction(display)
        if not isinstance(tid, int) or tid <= 0:
            raise dnf.exceptions.Error("missing DNF history id")
        save("history-id", tid)
        return tid


with GuardedBase() as base:
    sys.exit(dnf.cli.main._main(base, sys.argv[3:], dnf.cli.cli.Cli,
                                dnf.cli.main.OptionParser))
