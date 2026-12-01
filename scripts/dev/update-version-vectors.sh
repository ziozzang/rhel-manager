#!/usr/bin/env bash
# VER-T01. Extract active and documented (dnl) vectors from the reference revision.
set -euo pipefail
cd "$(dirname "$0")/../.."
ref=7c4768a92e349c03d65eabc8ebde97faa83a756c
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
curl -fsSL "https://raw.githubusercontent.com/rpm-software-management/rpm/$ref/tests/rpmvercmp.at" |
  sed -nE 's/^(dnl )?RPMVERCMP\(([^,]*), ([^,]*), (-?[01])\)$/\2\t\3\t\4/p' > "$tmp"
test "$(wc -l < "$tmp")" -eq 103
cp "$tmp" crates/rhel-core/tests/fixtures/rpmvercmp.tsv
