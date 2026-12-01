#!/bin/sh
# Build the test probe outside both workspaces. Arguments: PR #4 checkout, output file.
set -eu
[ "$#" = 2 ] || { echo 'usage: build.sh PROC_CHECKOUT OUTPUT' >&2; exit 2; }
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
upstream=$(CDPATH='' cd -- "$1" && pwd)
test -f "$upstream/crates/rhel-proc/Cargo.toml"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/src"
cp "$here/probe.rs" "$work/src/main.rs"
# Cargo resolves workspace-inherited fields relative to the real proc checkout.
python3 - "$here/../.." "$upstream/crates/rhel-proc" "$work/Cargo.toml" <<'PY'
import json
import sys
from pathlib import Path
host, proc, dest = map(Path, sys.argv[1:])
dest.write_text(
    '[package]\nname="inventory-verification"\nversion="0.1.0"\nedition="2021"\n'
    '[dependencies]\nserde_json="1"\n'
    + 'rhel-inventory-host={path=' + json.dumps(str(host.resolve())) + '}\n'
    + 'rhel-proc={path=' + json.dumps(str(proc.resolve())) + '}\n'
)
PY
target=$(rustc -vV | awk '/^host:/ {print $2}' | sed 's/-gnu$/-musl/')
cargo build --manifest-path "$work/Cargo.toml" --target-dir "$work/target" --release --target "$target"
cp "$work/target/$target/release/inventory-verification" "$2"
