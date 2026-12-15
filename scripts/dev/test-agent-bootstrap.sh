#!/bin/bash
# Real end-to-end K3s-style 1-line bootstrap verification in a Rocky Linux 9 container:
#   1. Builds static musl `rhel-sec-scanner` and release `rhel-sec-server`
#   2. Launches temporary `rhel-sec-server` on an ephemeral local port
#   3. Runs `curl -fsSL .../install.sh | RHEL_TOKEN=... sh -s - --server ... --tags test,container --owner qa --interval 30 --jitter 2`
#   4. Verifies download, SHA-256 check, enrollment, initial scan + raw rpmdb blob, and auto-daemonization
#   5. Restarts `rhel-sec-server` and verifies SQLite + disk persistence
#   6. Waits for automatic 2nd periodic scan cycle and verifies `uninstall` cleanup
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
export LIBSOLV_PREFIX="${LIBSOLV_PREFIX:-/data/scratch/rhel-manager/target/native-solv}"

WORK=$(mktemp -d)
CONTAINER_ID=""
SERVER_PID=""

cleanup() {
    local rc=$?
    if [ -n "$CONTAINER_ID" ]; then
        docker rm -f "$CONTAINER_ID" >/dev/null 2>&1 || true
    fi
    if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
    exit "$rc"
}
trap cleanup EXIT INT TERM

echo "[e2e] 1/7 Building static musl rhel-sec-scanner and release rhel-sec-server..."
cargo build --release --target x86_64-unknown-linux-musl -p rhel-scanner --bin rhel-sec-scanner
cargo build --release -p rhel-server --bin rhel-sec-server

TARGET_DIR=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
SCANNER_BIN="$TARGET_DIR/x86_64-unknown-linux-musl/release/rhel-sec-scanner"
SERVER_BIN="$TARGET_DIR/release/rhel-sec-server"

mkdir -p "$WORK/bin" "$WORK/repos" "$WORK/config" "$WORK/repocache" "$WORK/uploads" "$WORK/state" "$WORK/audit" "$WORK/run" "$WORK/seed"
cp "$SCANNER_BIN" "$WORK/bin/rhel-sec-scanner-linux-x86_64"
chmod 0755 "$WORK/bin/rhel-sec-scanner-linux-x86_64"
printf '{"repositories":[]}\n' > "$WORK/config/repos.json"

PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
SUPER_USER="e2e-admin"
SUPER_TOKEN="e2e-super-admin-secret-token"
RELOAD_TOKEN="e2e-reload-secret-token"

start_server() {
    RHEL_SUPER_ADMIN_USER="$SUPER_USER" \
    RHEL_SUPER_ADMIN_TOKEN="$SUPER_TOKEN" \
    RHEL_RELOAD_TOKEN="$RELOAD_TOKEN" \
    RHEL_SKIP_UPDATE=1 \
    "$SERVER_BIN" \
        --addr "127.0.0.1:${PORT}" \
        --secdb "$ROOT/data/sec-db/rhel9-sec-db.json" \
        --repos "$WORK/repos" \
        --repo-config "$WORK/config/repos.json" \
        --update-config "$WORK/config/updater.json" \
        --repocache "$WORK/repocache" \
        --scans "$WORK/uploads" \
        --seed-dir "$WORK/seed" \
        --state-db "$WORK/state/control-web.sqlite" \
        --audit "$WORK/audit/audit.jsonl" \
        --pid-file "$WORK/run/server.pid" \
        --log-file "$WORK/run/server.log" \
        --agent-bin-dir "$WORK/bin" \
        --skip-update-check \
        >"$WORK/run/server.stdout.log" 2>&1 &
    SERVER_PID=$!

    for _ in $(seq 1 50); do
        if curl -fsS "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1; then
            return 0
        fi
        if ! kill -0 "$SERVER_PID" 2>/dev/null; then
            echo "[e2e] server exited unexpectedly:" >&2
            cat "$WORK/run/server.stdout.log" >&2
            return 1
        fi
        sleep 0.2
    done
    echo "[e2e] timed out waiting for rhel-sec-server health" >&2
    cat "$WORK/run/server.stdout.log" >&2
    return 1
}

echo "[e2e] 2/7 Starting temporary rhel-sec-server on 127.0.0.1:${PORT}..."
start_server

ENROLL_JSON=$(curl -fsS -X POST "http://127.0.0.1:${PORT}/api/v1/tokens/enrollment" \
    -H "Authorization: Bearer ${SUPER_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{"label":"e2e-rocky9","default_admin":"e2e-admin","ttl_secs":3600,"max_uses":2}')
ENROLL_TOKEN=$(printf '%s' "$ENROLL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["enrollment_token"])')

echo "[e2e] 3/7 Launching Rocky Linux 9 container and executing 1-line curl|sh bootstrap..."
CONTAINER_ID=$(docker run -d --network=host --hostname rocky9-e2e-node quay.io/rockylinux/rockylinux:9 sleep infinity)

docker exec -e ENROLL_TOKEN="$ENROLL_TOKEN" "$CONTAINER_ID" sh -c \
    "curl -fsSL http://127.0.0.1:${PORT}/install.sh | RHEL_TOKEN=\"\$ENROLL_TOKEN\" sh -s - --server http://127.0.0.1:${PORT} --tags test,container --owner qa --interval 30 --jitter 2"

echo "[e2e] 4/7 Verifying installed files, 0600 permissions, and running detached daemon in container..."
docker exec "$CONTAINER_ID" sh -ec '
    test -x /usr/local/bin/rhel-sec-scanner
    test -f /etc/rhel-manager/agent.json
    mode=$(stat -c "%a" /etc/rhel-manager/agent.json)
    test "$mode" = "600"
    test -f /var/lib/rhel-manager-agent/rhel-agent.pid
    pid=$(cat /var/lib/rhel-manager-agent/rhel-agent.pid)
    kill -0 "$pid"
    echo "[container] daemon running pid=$pid, config mode=$mode"
'
if docker exec -e ENROLL_TOKEN="$ENROLL_TOKEN" "$CONTAINER_ID" sh -c 'grep -qF "$ENROLL_TOKEN" /etc/rhel-manager/agent.json /var/lib/rhel-manager-agent/rhel-agent.log 2>/dev/null'; then
    echo "[e2e] ERROR: one-time enrollment token leaked into config or log" >&2
    exit 1
fi

AGENTS_JSON=$(curl -fsS -H "Authorization: Bearer ${SUPER_TOKEN}" "http://127.0.0.1:${PORT}/api/v1/agents")
AGENT_ID=$(printf '%s' "$AGENTS_JSON" | python3 -c '
import json, sys
agents = json.load(sys.stdin)
assert len(agents) == 1, f"expected 1 agent, got {agents}"
a = agents[0]
assert a["hostname"] == "rocky9-e2e-node", a
assert a["owner"] == "qa", a
assert set(a["tags"]) >= {"test", "container"}, a
assert a["service_mode"] == "daemon", a
assert a["status"] == "active", a
assert a["root_capable"] is True, a
assert a["kernel"], a
assert a["last_seen_at"] > 0 and a["last_scan_at"] > 0, a
print(a["agent_id"])
')
echo "[e2e] Enrolled agent verified: agent_id=$AGENT_ID"

SNAP_JSON=$(curl -fsS -H "Authorization: Bearer ${SUPER_TOKEN}" "http://127.0.0.1:${PORT}/api/v1/agents/${AGENT_ID}/snapshot")
printf '%s' "$SNAP_JSON" | python3 -c '
import json, os, sys
s = json.load(sys.stdin)
assert s["package_count"] > 50, s
assert s["raw_rpmdb"]["present"] is True, s
assert s["raw_rpmdb"]["bytes"] > 0, s
assert os.path.isfile(s["raw_rpmdb"]["path"]), s["raw_rpmdb"]["path"]
sid, pkgs, procs, rbytes = s["snapshot_id"], s["package_count"], s["process_count"], s["raw_rpmdb"]["bytes"]
print(f"[e2e] Initial snapshot verified: snapshot_id={sid} pkgs={pkgs} procs={procs} raw_rpmdb_bytes={rbytes}")
'

echo "[e2e] 5/7 Restarting temporary rhel-sec-server to verify SQLite & snapshot persistence..."
kill "$SERVER_PID"
wait "$SERVER_PID" || true
SERVER_PID=""
start_server

AGENTS_AFTER=$(curl -fsS -H "Authorization: Bearer ${SUPER_TOKEN}" "http://127.0.0.1:${PORT}/api/v1/agents")
printf '%s' "$AGENTS_AFTER" | python3 -c '
import json, sys
agents = json.load(sys.stdin)
assert len(agents) == 1, agents
a = agents[0]
assert a["agent_id"] == "'"$AGENT_ID"'"
assert a["owner"] == "qa"
assert set(a["tags"]) >= {"test", "container"}
assert a["last_scan_at"] > 0
print("[e2e] Post-restart GET /api/v1/agents retained agent metadata cleanly")
'

SNAP_AFTER=$(curl -fsS -H "Authorization: Bearer ${SUPER_TOKEN}" "http://127.0.0.1:${PORT}/api/v1/agents/${AGENT_ID}/snapshot")
printf '%s' "$SNAP_AFTER" | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["package_count"] > 50 and s["raw_rpmdb"]["present"] is True
print("[e2e] Post-restart GET /api/v1/agents/:id/snapshot retained snapshot cleanly")
'

echo "[e2e] 6/7 Waiting for automatic 2nd periodic scan cycle from container daemon..."
SECOND_SEEN=0
for _ in $(seq 1 45); do
    HIST_JSON=$(curl -fsS -H "Authorization: Bearer ${SUPER_TOKEN}" "http://127.0.0.1:${PORT}/api/v1/agents/${AGENT_ID}/snapshots")
    COUNT=$(printf '%s' "$HIST_JSON" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
    if [ "$COUNT" -ge 2 ]; then
        SECOND_SEEN=1
        printf '%s' "$HIST_JSON" | python3 -c '
import json, sys
items = json.load(sys.stdin)
sid0, sid1 = items[0]["snapshot_id"], items[1]["snapshot_id"]
print(f"[e2e] Automatic 2nd periodic scan verified: count={len(items)}, latest={sid0}, previous={sid1}")
'
        break
    fi
    sleep 1
done
if [ "$SECOND_SEEN" -ne 1 ]; then
    echo "[e2e] ERROR: 2nd periodic scan did not arrive within 45s" >&2
    docker exec "$CONTAINER_ID" cat /var/lib/rhel-manager-agent/rhel-agent.log >&2 || true
    exit 1
fi

echo "[e2e] 7/7 Running uninstall inside container and verifying full cleanup..."
docker exec "$CONTAINER_ID" /usr/local/bin/rhel-sec-scanner uninstall
docker exec "$CONTAINER_ID" sh -ec '
    test ! -e /etc/rhel-manager/agent.json
    test ! -e /var/lib/rhel-manager-agent
    test ! -e /usr/local/bin/rhel-sec-scanner
    echo "[container] uninstall cleanup verified: config, state, pid, and binary removed"
'

echo "[e2e] ALL W02+W03 CONTAINER E2E CHECKS PASSED!"
