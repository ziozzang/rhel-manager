#!/bin/bash
# Workspace tests using real Rocky RPM, DNF, createrepo and Python solver bindings.
set -euo pipefail
if [[ -n "${RHM_TEST_CONTAINER:-}" ]]; then
    case $(basename "$1") in
        roundtrip-*|versions-*)
            case "$1" in
              *rhel-airgap-interop-test*|*rhel-mirror-policy*|*/deps/roundtrip-*|*/deps/versions-*)
                exec docker exec -w "$PWD" -e RHM_RPM_FIXTURES=/tmp/pkgs "$RHM_TEST_CONTAINER" "$@" ;;
            esac ;;
    esac
    exec "$@"
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
export RHM_TEST_CONTAINER
RHM_TEST_CONTAINER=$(docker run -d -v "$root:$root:ro" quay.io/rockylinux/rockylinux:9 sleep infinity)
trap 'docker rm -f "$RHM_TEST_CONTAINER" >/dev/null' EXIT
docker exec "$RHM_TEST_CONTAINER" sh -ec 'dnf -y --enablerepo=crb install dnf-plugins-core python3-solv createrepo_c rpm-sign gnupg2 && mkdir /tmp/pkgs && dnf download --destdir /tmp/pkgs which tzdata'
cd "$root"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="$root/scripts/dev/test-workspace-el.sh"
cargo test --workspace --locked "$@"
