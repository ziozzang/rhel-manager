#!/bin/sh
# Run from the crate directory in an EL build container.
set -eu
python=$(command -v python3 || echo /usr/libexec/platform-python)
"$python" tests/vectors/gen.py --check
cargo metadata --locked --no-deps --format-version 1 | "$python" -c '
import json, os, sys
data = json.load(sys.stdin)
assert os.path.realpath(data["workspace_root"]) == os.path.realpath(".")
assert {p["name"] for p in data["packages"]} == {"rhel-crypto", "rhel-crypto-fuzz"}
'
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --release --locked
# Public RFC-independent fixture key, used only by this test invocation.
RHEL_CRYPTO_ROOT_PUBLIC_KEY=8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c \
    cargo test --release --locked --features embedded-root
# A distribution build without its root must fail specifically at the trust anchor.
log=$(mktemp)
trap 'rm -f "$log"' EXIT
if env -u RHEL_CRYPTO_ROOT_PUBLIC_KEY cargo check --locked --features embedded-root >"$log" 2>&1; then
    echo 'build unexpectedly accepted a missing root' >&2
    exit 1
fi
grep -q 'environment variable `RHEL_CRYPTO_ROOT_PUBLIC_KEY` not defined' "$log"
