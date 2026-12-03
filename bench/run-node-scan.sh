#!/usr/bin/env bash
# Run on x86_64 glibc Linux from a release build. Only the isolated container sees its RPM DB.
set -euo pipefail
if (( $# == 0 )); then echo "usage: $0 IMAGE[@DIGEST] ..." >&2; exit 2; fi
root=$(cd "$(dirname "$0")/.." && pwd)
release=${CARGO_TARGET_DIR:-"$root/target"}/release
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/lib"
# Carry the builder's glibc privately so an older EL image can run the exact measured binaries.
# Shared libraries of the target's own commands (uname, rpm, etc.) remain image-native.
for binary in "$release/examples/scan_baseline" "$release/rhel-sec-scanner" "$release/rhel-node-server" /usr/bin/time; do
    name=$(basename "$binary")
    cp "$binary" "$stage/$name"
    ldd "$binary" | awk '/=> \// {print $3}' |
        while read -r lib; do cp -L "$lib" "$stage/lib/"; done
    loader=$(patchelf --print-interpreter "$binary")
    cp -L "$loader" "$stage/lib/"
    patchelf --set-interpreter "/measure/lib/$(basename "$loader")" --force-rpath --set-rpath /measure/lib "$stage/$name"
done
chmod 755 "$stage"
for image in "$@"; do
    docker run --rm --network none --read-only --cap-drop ALL --user 65534:65534 \
        --cpuset-cpus "${BENCH_CPU:-0}" --memory 1g -e BASELINE_IMAGE="$image" --tmpfs /tmp:rw,nosuid,nodev,size=256m \
        -v "$stage:/measure:ro" -v "$root/data/sec-db/rhel9-sec-db.json:/feed.json:ro" \
        --entrypoint /measure/scan_baseline "$image" /measure/rhel-sec-scanner \
        /measure/rhel-node-server /var/lib/rpm/rpmdb.sqlite /feed.json /measure/time
done
