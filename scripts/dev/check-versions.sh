#!/usr/bin/env bash
# VER-02 / VER-03. The production comparator runs in the same UBI as the oracle.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rustc --edition 2021 -O --target x86_64-unknown-linux-musl scripts/dev/version-driver.rs -o "$tmp/compare"
python3 scripts/dev/version-corpus.py > "$tmp/pairs"
docker build -t rhm-step1-rpm-oracle -f scripts/dev/Oracle.Dockerfile scripts/dev
docker run --rm -i -v "$tmp:/inputs:ro" rhm-step1-rpm-oracle sh -ec '
  /inputs/compare < /inputs/pairs > /tmp/actual
  rpm-oracle < /inputs/pairs > /tmp/expected
  diff -u /tmp/expected /tmp/actual
  test "$(wc -l < /tmp/actual)" -eq 50200
  echo "VER-02: 50000 random + 200 fixed pairs, 0 mismatches"
'
