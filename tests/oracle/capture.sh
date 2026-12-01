#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
name=${1:?supply an image name from tests/oracle/images.lock}
ref() { awk -v n="$1" '$1 == n {print $2}' tests/oracle/images.lock; }
image=$(ref "$name")
[[ -n $image && $name != syft ]]
d=(docker)
if ! docker info >/dev/null 2>&1; then d=(sudo -n docker); fi
tmp=$(mktemp -d)
cid=
cleanup() {
    if [[ -n $cid ]]; then "${d[@]}" rm -f "$cid" >/dev/null; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
"${d[@]}" pull --platform linux/amd64 "$image" >/dev/null
cid=$("${d[@]}" run --platform linux/amd64 --network none -d -e LC_ALL=C \
    -v "$PWD/tests/oracle/container.py:/capture.py:ro" "$image" sh -ec \
    'p=$(command -v python3 || echo /usr/libexec/platform-python); exec "$p" /capture.py listen')
for ((i=0; i<60; i++)); do
    if "${d[@]}" exec "$cid" test -f /tmp/ready; then break; fi
    sleep 1
done
"${d[@]}" exec "$cid" test -f /tmp/ready
# PROC socket oracle: use the same PID and network namespaces even on minimal images.
"${d[@]}" run --rm --platform linux/amd64 --network "container:$cid" --pid "container:$cid" \
    --entrypoint /usr/sbin/ss "$(ref ubi9)" -lntupH > "$tmp/ss.txt"
"${d[@]}" exec "$cid" sh -ec 'p=$(command -v python3 || echo /usr/libexec/platform-python); exec "$p" /capture.py collect'
"${d[@]}" cp "$cid:/tmp/oracle" - | tar -x --no-same-owner -C "$tmp"
mv "$tmp/ss.txt" "$tmp/oracle/"
# SBOM-04: scan the original image layers, without the runtime probe.
"${d[@]}" save "$image" > "$tmp/image.tar"
"${d[@]}" run --rm --platform linux/amd64 --network none -e SYFT_CHECK_FOR_APP_UPDATE=false \
    -v "$tmp/image.tar:/image.tar:ro" "$(ref syft)" docker-archive:/image.tar -o spdx-json > "$tmp/spdx.json"
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["packages"]' "$tmp/spdx.json"
dest=tests/fixtures/rpmdb/"$name"
mkdir -p "$dest" tests/golden
cp "$tmp/oracle/"* "$dest/"
mv "$tmp/spdx.json" "tests/golden/$name.spdx.json"
