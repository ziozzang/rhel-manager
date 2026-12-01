#!/usr/bin/env bash
# Run only against the RPM DB inside a fresh, offline UBI container.
set -euo pipefail
crate=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$crate/../.." && pwd)
image=$(cat "$root/tests/fixtures/rpmdb/ubi9/image.txt")
testbin=$(cargo test --locked -p rhel-rpmdb --target x86_64-unknown-linux-musl --release --test live --no-run --message-format=json | python3 -c 'import json,sys; print(next(x["executable"] for x in map(json.loads,sys.stdin) if x.get("executable")))')
docker run --rm --network none \
  -v "$testbin:/test:ro" -v "$root/tests/oracle/rpms:/rpms:ro" \
  -v "$root/tests/fixtures/rpmdb/ubi9/wal:/oracle:ro" "$image" sh -ec '
    /test --ignored --exact read_only_capture --nocapture
    (for i in 1 2 3 4 5 6; do
       dnf -qy --disablerepo="*" install /rpms/info-*.rpm
       dnf -qy --disablerepo="*" remove info
     done) &
    writer=$!
    /test --ignored --exact concurrent_capture --nocapture
    wait "$writer"
  '
image=$(cat "$root/tests/fixtures/rpmdb/ubi8/image.txt")
docker run --rm --network none -v "$testbin:/test:ro" \
  -v "$crate/tests/bdb-scale.py:/capture.py:ro" "$image" /usr/libexec/platform-python /capture.py
