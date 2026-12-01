#!/usr/bin/env bash
# RPMDB-13. Each database and query come from the same pinned image.
set -euo pipefail
cd "$(dirname "$0")/../.."
for major in 8 9 10; do
  dir="tests/fixtures/rpmdb/ubi$major"
  ref=$(cat "$dir/image.txt")
  docker run --rm "$ref" sh -ec '
    db=$(rpm --eval "%{_dbpath}")
    mkdir /tmp/fixture
    rpm -qa --qf "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}\n" | LC_ALL=C sort > /tmp/fixture/packages-raw-epoch.txt
    if test -f "$db/Packages"; then
      cp "$db/Packages" /tmp/fixture/
    else
      test ! -s "$db/rpmdb.sqlite-wal"
      cp "$db/rpmdb.sqlite" /tmp/fixture/
    fi
    tar -C /tmp/fixture -cf - .
  ' | tar --no-same-owner -C "$dir" -xf -
done
