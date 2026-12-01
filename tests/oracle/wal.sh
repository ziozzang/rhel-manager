#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
d=(docker)
if ! docker info >/dev/null 2>&1; then d=(sudo -n docker); fi
image=$(awk '$1=="ubi9"{print $2}' tests/oracle/images.lock)
cid=$("${d[@]}" create --platform linux/amd64 --network none -e LC_ALL=C \
    -v "$PWD/tests/oracle:/capture:ro" "$image" python3 /capture/wal.py)
trap '"${d[@]}" rm -f "$cid" >/dev/null' EXIT
"${d[@]}" start -a "$cid"
[[ $("${d[@]}" inspect -f '{{.State.ExitCode}}' "$cid") == 0 ]]
dest=tests/fixtures/rpmdb/ubi9
mkdir -p "$dest"
"${d[@]}" cp "$cid:/tmp/wal" - | tar -x --no-same-owner -C "$dest"
