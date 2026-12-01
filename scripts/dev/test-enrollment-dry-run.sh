#!/bin/bash
# Use isolated, offline EL nodes. Only fixture setup installs a package.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
work=$(mktemp -d)
containers=()
cleanup() {
    for c in "${containers[@]}"; do docker rm -f "$c" >/dev/null; done
    rm -rf "$work"
}
trap cleanup EXIT
builder=$(docker run -d -v "$root:/src:ro" quay.io/rockylinux/rockylinux:9 sleep infinity)
containers+=("$builder")
docker exec "$builder" sh -ec 'dnf -y install rpm-build rpm-sign gnupg2 createrepo_c && bash /src/crates/rhel-agent-exec/tests/make-repo.sh /fixture'
docker cp "$builder:/fixture" "$work/"
target=x86_64-unknown-linux-musl
# The EL-side control test includes SQLite. Supply musl toolchain and a musl LIBSOLV_PREFIX.
cargo build --locked --release --target "$target" -p rhel-scanner -p rhel-server -p rhel-agent-exec --bin rhel-agent-exec --bin rhel-sec-scanner --bin rhel-node-server
bin=$(cargo test --locked --target "$target" -p rhel-secdb-builder --test el_delivery --no-run --message-format=json |
    python3 -c 'import json,sys; print(next(t["executable"] for t in map(json.loads,sys.stdin) if t.get("executable") and t["target"]["name"]=="el_delivery"))')
target_dir=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')
for image in registry.access.redhat.com/ubi8/ubi registry.access.redhat.com/ubi9/ubi quay.io/rockylinux/rockylinux:9; do
    c=$(docker run -d --network none -v "$bin:/test:ro" -v "$target_dir/$target/release:/dist:ro" -v "$work/fixture:/fixture:ro" "$image" sleep infinity)
    containers+=("$c")
    docker exec -e RHM_EXECUTOR=/dist/rhel-agent-exec -e RHM_NODE_SERVER=/dist/rhel-node-server -e RHM_SCANNER=/dist/rhel-sec-scanner "$c" sh -ec '
        mkdir -m 755 /verified-repo
        cp -R /fixture/. /verified-repo/
        chmod -R go-w /verified-repo
        rpmkeys --import /verified-repo/test-key.asc
        rpm -Uvh /verified-repo/rhm-exec-probe-1-1.noarch.rpm
        /test --ignored --nocapture
    '
done
