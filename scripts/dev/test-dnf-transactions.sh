#!/usr/bin/env bash
# Three fresh, offline machines. All RPM transactions occur inside the containers.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if (( $# == 0 )); then
    bin=$(cargo test --target x86_64-unknown-linux-musl --locked -p rhel-agent-exec \
        --test scenarios --no-run --message-format=json | python3 -c '
import json, sys
print(next(row["executable"] for row in map(json.loads, sys.stdin)
           if row.get("executable") and row["target"]["name"] == "scenarios"))')
    # Only the signed/unsigned RPM fixtures leave the build container.
    docker run --rm -v "$root:/src:ro" quay.io/rockylinux/rockylinux:9 bash -ec '
        dnf -y install rpm-build rpm-sign gnupg2 createrepo_c >&2
        bash /src/crates/rhel-agent-exec/tests/make-repo.sh /fixture >&2
        tar -C / -cf - fixture fixture-unsigned' | tar -C "$work" -xf -
    signed=$work/fixture
    unsigned=$work/fixture-unsigned
elif (( $# == 3 )); then
    bin=$(realpath "$1")
    signed=$(realpath "$2")
    unsigned=$(realpath "$3")
else
    echo "usage: $0 [EL-compatible-scenarios signed-fixture unsigned-fixture]" >&2
    exit 2
fi
for image in registry.access.redhat.com/ubi8/ubi:latest registry.access.redhat.com/ubi9/ubi:latest quay.io/rockylinux/rockylinux:9; do
    echo "$image"
    docker run --rm --network none -v "$bin:/scenarios:ro" -v "$signed:/signed:ro" \
        -v "$unsigned:/unsigned:ro" "$image" bash -ec '
        set -o pipefail
        cp -r /signed /fixture
        cp -r /unsigned /fixture-unsigned
        chmod -R go-w /fixture /fixture-unsigned
        rpmkeys --import /fixture/test-key.asc
        for name in real_dnf interrupted_transaction insufficient_privilege; do
            runner=()
            if [[ $name == insufficient_privilege ]]; then
                runner=(setpriv --reuid 65534 --regid 65534 --clear-groups)
            fi
            "${runner[@]}" /scenarios --exact "$name" --ignored | tee /tmp/test-result
            grep -Fq "test result: ok. 1 passed;" /tmp/test-result
        done'
done
