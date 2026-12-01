"""Run with CentOS 7's system Python and RPM inside the pinned image."""
from __future__ import print_function
import hashlib
import json
import os
import subprocess

coords = "%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}"
# rpm 4.11 predates module streams. Keep the column explicit in the common fixture.
fmt = coords + "|%{EPOCH}|%{LICENSE}|%{VENDOR}|%{INSTALLTIME}|%{RSAHEADER:pgpsig}|%{DSAHEADER:pgpsig}|(none)\\n"
tags = sorted(subprocess.check_output(["rpm", "-qa", "--qf", fmt]).splitlines())
paths = set(subprocess.check_output(["rpm", "-qal"]).splitlines())
paths = sorted((p for p in paths if p.startswith("/") and os.path.lexists(p)),
               key=lambda p: hashlib.sha256(p).digest())[:256]
paths.append("/tmp/rhm-oracle-unowned")
open(paths[-1], "w").close()
owners = []
for path in paths:
    query = subprocess.Popen(["rpm", "-qf", "--qf", coords + "\\n", "--", path], stdout=subprocess.PIPE)
    data = query.communicate()[0]
    if query.returncode == 1 and "not owned" in data:
        owners.append([path, []])
    elif query.returncode == 0:
        owners.append([path, sorted(data.splitlines())])
    else:
        raise ValueError("RPM owner query failed")
print(json.dumps([tags, owners]))
