#!/usr/bin/env bash
# Measure branches in the segment comparator and tokenizer with nightly LLVM tools.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
llvm="$(rustc +nightly --print sysroot)/lib/rustlib/$(rustc +nightly -vV | awk '/host:/ {print $2}')/bin"
rustc +nightly --edition 2021 -Cinstrument-coverage -Zcoverage-options=branch scripts/dev/version-driver.rs -o "$tmp/driver"
python3 scripts/dev/version-corpus.py --random-only > "$tmp/random"
measure() {
  local count=$1
  head -n "$count" "$tmp/random" | LLVM_PROFILE_FILE="$tmp/current.profraw" "$tmp/driver" > /dev/null
  "$llvm/llvm-profdata" merge "$tmp/current.profraw" -o "$tmp/merged"
  "$llvm/llvm-cov" export "$tmp/driver" -instr-profile="$tmp/merged" > "$tmp/coverage.json"
  python3 - "$count" "$tmp/coverage.json" <<'PY'
import json, sys
functions = json.load(open(sys.argv[2]))["data"][0]["functions"]
branches = [b for f in functions if "next_segment" in f["name"] or "9rpmvercmp" in f["name"] for b in f["branches"]]
assert branches
print(sum(x > 0 for b in branches for x in b[4:6]), 2*len(branches))
PY
  rm "$tmp/current.profraw"
}
for count in 100 1000 10000 50000; do
  stats=$(measure "$count")
  read -r covered total <<< "$stats"
  echo "$count random pairs: $covered/$total branch outcomes"
done
test "$covered" -eq "$total"
low=1
high=50000
while (( low < high )); do
  mid=$(( (low + high) / 2 ))
  stats=$(measure "$mid")
  read -r covered total <<< "$stats"
  if (( covered == total )); then high=$mid; else low=$((mid+1)); fi
done
echo "First prefix with full measured branch coverage: $low random pairs"
