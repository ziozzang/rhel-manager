#!/bin/sh
# Run with nightly rustc and cargo on PATH. Keep corpus and build outside the checkout.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/corpus"
cp tests/vectors/*.json "$work/corpus/"
export RUSTFLAGS="-Zsanitizer=address -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table -Cllvm-args=-sanitizer-coverage-trace-compares --cfg fuzzing"
target=$(rustc -vV | sed -n 's/^host: //p')
cargo build --release --locked -p rhel-crypto-fuzz --bin wire --target "$target" --target-dir "$work/target"
"$work/target/$target/release/wire" -runs="${1:-10000}" -seed=20261201 -max_len=8192 -timeout=5 -rss_limit_mb=1024 "$work/corpus"
