#!/usr/bin/env bash
# Compare production Rust functions with the UBI 9 RPM shared library.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rustc --edition 2021 -O --target x86_64-unknown-linux-musl scripts/dev/version-driver.rs -o "$tmp/compare"
# Reuse the same production module without linking the scanner to librpm.
cat > "$tmp/overlap.rs" <<RS
#[allow(dead_code, unused_imports)]
#[path = "$PWD/crates/rhel-core/src/rpmver.rs"]
mod rpmver;
use rpmver::{ranges_overlap, Sense::*};
fn main() {
    let versions = ["1", "1-1", "1-~", "1-2", "1~rc", "1^git", "0:1", "1:1", "2:1-1"];
    for a in versions { for b in versions {
        for (i, x) in [(2, Less), (10, LessEqual), (8, Equal), (12, GreaterEqual), (4, Greater)] {
            for (j, y) in [(2, Less), (10, LessEqual), (8, Equal), (12, GreaterEqual), (4, Greater)] {
                println!("{a} {i} {b} {j} {}", u8::from(ranges_overlap(a,x,b,y).unwrap()));
            }
        }
    }}
}
RS
rustc --edition 2021 -O --target x86_64-unknown-linux-musl "$tmp/overlap.rs" -o "$tmp/overlap"
python3 scripts/dev/version-corpus.py > "$tmp/pairs"
cp scripts/dev/version-corpus.py "$tmp/oracle.py"
verify='
  "$1/compare" < "$1/pairs" > "$2/actual"
  rpm-oracle < "$1/pairs" > "$2/expected"
  diff -u "$2/expected" "$2/actual"
  count=$(wc -l < "$2/actual")
  test "$count" -ge 50200
  echo "$count version comparisons matched librpm"
  "$1/overlap" > "$2/ranges"
  python3 "$1/oracle.py" --verify-overlap < "$2/ranges"
'
if [[ ${1:-} == --inside-ubi ]]; then
    bash -ec "$verify" -- "$tmp" "$tmp"
else
    docker build -t rhm-step1-rpm-oracle -f scripts/dev/Oracle.Dockerfile scripts/dev
    docker run --rm -v "$tmp:/inputs:ro" rhm-step1-rpm-oracle bash -ec "$verify" -- /inputs /tmp
fi
