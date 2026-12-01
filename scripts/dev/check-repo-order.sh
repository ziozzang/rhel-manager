#!/usr/bin/env bash
# VER-T11 / VER-04. For subscribed RHEL, pass an entitled image and its two repo IDs.
set -euo pipefail
cd "$(dirname "$0")/../.."
major=${1:?usage: check-repo-order.sh MAJOR [IMAGE BASEOS APPSTREAM]}
image=${2:-$(cat "tests/fixtures/rpmdb/ubi$major/image.txt")}
prefix=ubi-$major
if [[ $major == 10 ]]; then prefix=ubi-10-for-x86_64; fi
base=${3:-$prefix-baseos-rpms}
apps=${4:-$prefix-appstream-rpms}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rustc --edition 2021 -O scripts/dev/repo-order.rs -o "$tmp/order"
docker run --rm "$image" dnf -q --disablerepo='*' --enablerepo="$base,$apps" repoquery --available --disable-modular-filtering --qf '%{name}|%{epoch}|%{version}|%{release}' > "$tmp/pkgs"
test -s "$tmp/pkgs"
docker run --rm -i -v "$PWD/scripts/dev/repo-order.py:/sort.py:ro" "$image" sh -ec '
  if command -v python3 >/dev/null; then exec python3 /sort.py; else exec /usr/libexec/platform-python /sort.py; fi
' < "$tmp/pkgs" > "$tmp/expected"
"$tmp/order" < "$tmp/pkgs" > "$tmp/actual"
diff -u "$tmp/expected" "$tmp/actual"
echo "VER-T11: $base + $apps, $(wc -l < "$tmp/pkgs") rows, 0 order differences"
