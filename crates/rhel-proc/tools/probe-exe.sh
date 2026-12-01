#!/bin/sh
# Run inside a disposable Linux container.
set -eu
dir=$(mktemp -d)
cp -L /usr/bin/python3 "$dir/live (deleted)"
"$dir/live (deleted)" -c 'import time; time.sleep(60)' &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; rm -rf "$dir"' EXIT
attempt=0
while [ "$(readlink "/proc/$pid/exe")" != "$dir/live (deleted)" ]; do attempt=$((attempt+1)); [ "$attempt" -lt 200 ]; sleep 0.01; done
test "$(stat -Lc %h "/proc/$pid/exe")" = 1
printf 'kernel=%s linked=%s\n' "$(uname -r)" "$(stat -Lc %h "/proc/$pid/exe")"
rm "$dir/live (deleted)"
test "$(stat -Lc %h "/proc/$pid/exe")" = 0
printf 'unlinked=%s suffix=%s\n' "$(stat -Lc %h "/proc/$pid/exe")" "$(basename "$(readlink "/proc/$pid/exe")")"
