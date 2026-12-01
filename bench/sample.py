#!/usr/bin/env python3
"""Q-16. Measure a local command after warm-up using GNU time on Linux."""
import argparse
import json
import os
import platform
import statistics
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--runs', type=int, default=7)
parser.add_argument('--case', required=True, help='criterion and workload identifier')
parser.add_argument('--baseline', type=Path, help='previous release sample for the same workload')
parser.add_argument('command', nargs=argparse.REMAINDER)
args = parser.parse_args()
cmd = args.command[1:] if args.command[:1] == ['--'] else args.command
if not cmd or args.runs < 1:
    parser.error('provide a command and at least one measured run')
subprocess.run(cmd, stdout=subprocess.DEVNULL, check=True)
points = []
with tempfile.TemporaryDirectory() as folder:
    result = Path(folder) / 'rss'
    for _ in range(args.runs):
        start = time.perf_counter_ns()
        subprocess.run(['/usr/bin/time', '-o', str(result), '-f', '%M', '--', *cmd],
                       stdout=subprocess.DEVNULL, check=True)
        points.append([(time.perf_counter_ns() - start) / 1e6, int(result.read_text())])
record = dict(case=args.case, date=datetime.now(timezone.utc).isoformat(),
              commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
              host=platform.node(), kernel=platform.release(), arch=platform.machine(),
              cpus=len(os.sched_getaffinity(0)), command=cmd, samples_ms_KiB=points,
              median_ms=statistics.median(p[0] for p in points),
              median_peak_KiB=statistics.median(p[1] for p in points))
print(json.dumps(record, indent=2))
if args.baseline:
    previous = json.loads(args.baseline.read_text())
    for field in ('case', 'host', 'arch', 'cpus', 'command'):
        if previous[field] != record[field]:
            parser.error('incomparable baseline: ' + field)
    if any(record[k] > 1.10 * previous[k] for k in ('median_ms', 'median_peak_KiB')):
        raise SystemExit('Q-16: median time or peak RSS regressed by more than 10%')
