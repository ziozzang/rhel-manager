#!/usr/bin/env bash
# PROC-04, PROC-05, PROC-08, PROC-09, PROC-T09, PROC-T10, PROC-T11, PROC-T12.
# Requires Docker, sudo, and the native x86_64/aarch64 Linux musl Rust target.
set -euo pipefail
cd "$(dirname "$0")"
tools_dir=$PWD
cd ../../..
target="$(uname -m)-unknown-linux-musl"
cargo build -j 8 -p rhel-proc --example proc-oracle --target "$target" --release
target_dir=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')
docker_cmd=(sudo -n docker)
image=rhm-proc-oracle:test
"${docker_cmd[@]}" build -t "$image" "$tools_dir"
# Rocky 9 dnf skips smaps device numbers beginning with "00:", including
# overlayfs. Put fixture libraries on a Docker-managed filesystem volume.
cid=$("${docker_cmd[@]}" run -d --network none --cgroupns private --cap-add SYS_ADMIN --cap-add SYS_PTRACE --mount type=volume,dst=/usr/lib64 --tmpfs /run --tmpfs /run/lock --tmpfs /sys/fs/cgroup --security-opt apparmor=unconfined "$image" sh -ec 'mount -t cgroup2 none /sys/fs/cgroup; exec /sbin/init')
trap '"${docker_cmd[@]}" rm -fv "$cid" >/dev/null' EXIT
"${docker_cmd[@]}" cp "$target_dir/$target/release/examples/proc-oracle" "$cid:/tmp/proc-oracle"
for file in oracle.py listen.py; do "${docker_cmd[@]}" cp "$tools_dir/$file" "$cid:/tmp/$file"; done
"${docker_cmd[@]}" exec "$cid" timeout 30 systemctl is-system-running --wait || "${docker_cmd[@]}" exec "$cid" systemctl is-active basic.target
"${docker_cmd[@]}" exec -i "$cid" sh < "$tools_dir/probe-exe.sh"
"${docker_cmd[@]}" exec -i "$cid" sh < "$tools_dir/probe-systemd.sh"
"${docker_cmd[@]}" exec "$cid" python3 /tmp/oracle.py
