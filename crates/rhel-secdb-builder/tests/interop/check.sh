#!/usr/bin/env bash
# Check against a separately checked out source-aware rhel-secdb-core.
set -eu
builder=$(cd "$(dirname "$0")/../.." && pwd)
root=$(cd "$builder/../.." && pwd)
test -f "$1/src/evidence.rs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$root/crates" "$root/Cargo.toml" "$root/Cargo.lock" "$work/"
rm -r "$work/crates/rhel-secdb-core"
cp -r "$1" "$work/crates/rhel-secdb-core"
impl="$work/crates/rhel-secdb-builder/src/sources/fetch_tests.rs"
echo '#[path="../../tests/interop/core_revisions.rs"] mod interop;' >> "$impl"
(cd "$work" && cargo test -p rhel-secdb-builder --lib interop::)
