#!/bin/sh
# Export observations only. The temporary RPM signing key stays in the container.
set -eu
output=$1
oracle=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
container=$(docker create --platform linux/amd64 -v "$oracle:/oracle:ro" quay.io/rockylinux/rockylinux:9 sh -ec '
  dnf -y install rpm-build rpm-sign gnupg2 createrepo_c python3-pyyaml python3-dnf-plugin-versionlock >/dev/null
  python3 /oracle/rocky.py /tmp/run
  cd /tmp/run
  mkdir /tmp/results
  cp *.xml security.txt modules.tsv /tmp/results/
  for dir in */; do
    [ -f "$dir/dnf.log" ] || continue
    mkdir "/tmp/results/$dir"
    cp "$dir/dnf.log" "$dir/installed.txt" "/tmp/results/$dir"
    if [ -f "$dir/rows.tsv" ]; then cp "$dir/rows.tsv" "$dir/sha256" "/tmp/results/$dir"; fi
  done')
trap 'docker rm -f "$container" >/dev/null' EXIT
docker start -a "$container"
test "$(docker inspect -f '{{.State.ExitCode}}' "$container")" = 0
docker cp "$container:/tmp/results/." "$output"
