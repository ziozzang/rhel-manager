#!/bin/bash
# Real offline end-to-end verification in a `ubi9:9.2` container against the NAS mirror
# (`/mnt/smb_storage/rhel-mirror`) with all upstream `.repo` files deleted:
#   1. Builds static musl `rhel-sec-scanner` and `rhel-sec-server`
#   2. Starts `rhel-sec-server` with NVMe blob cache, SQLite state, and mirror root
#   3. Bootstraps `ubi9:9.2` container via 1-line `install.sh` (`--job-poll-secs 2`)
#   4. Test 1: `pkg_install` (`jq` from `rhel-9.2-eus-appstream-x86_64`)
#   5. Test 2: `pkg_upgrade` (`jq` -> `jq-1.6-16.el9_4.2` & `curl-minimal` -> `7.76.1-23.el9_2.7`)
#   6. Test 3: `config_apply` valid JSON + broken JSON automatic rollback
#   7. Test 4: `pkg_remove` (`jq`) + protected package guard (`glibc` HTTP 400)
#   8. Test 5: `os_minor_upgrade` (`9.2` -> `9.4` `distro-sync`, `/etc/redhat-release`, central snapshot)
#   9. Test 6: NVMe hot-cache hit stats, central logs, and `audit_chain_valid: true`
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
export LIBSOLV_PREFIX="${LIBSOLV_PREFIX:-/data/scratch/rhel-manager/target/native-solv}"
MIRROR_ROOT="${RHEL_MIRROR_ROOT:-/mnt/smb_storage/rhel-mirror}"

if [ ! -d "$MIRROR_ROOT/repos/rhel-9.4-eus-baseos-x86_64/repodata" ]; then
    echo "[e2e] ERROR: real mirror root missing at $MIRROR_ROOT" >&2
    exit 1
fi

WORK=$(mktemp -d /tmp/rhel-stream-e2e.XXXXXX)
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

echo "[e2e] 1/9 Building static musl rhel-sec-scanner and release rhel-sec-server..."
cargo build --release --target x86_64-unknown-linux-musl -p rhel-scanner --bin rhel-sec-scanner
cargo build --release -p rhel-server --bin rhel-sec-server

TARGET_DIR=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
SCANNER_BIN="$TARGET_DIR/x86_64-unknown-linux-musl/release/rhel-sec-scanner"
SERVER_BIN="$TARGET_DIR/release/rhel-sec-server"

mkdir -p "$WORK/bin" "$WORK/repos" "$WORK/config" "$WORK/repocache" "$WORK/uploads" "$WORK/state" "$WORK/blob-cache" "$WORK/audit" "$WORK/run" "$WORK/seed"
cp "$SCANNER_BIN" "$WORK/bin/rhel-sec-scanner-linux-x86_64"
chmod 0755 "$WORK/bin/rhel-sec-scanner-linux-x86_64"
printf '{"repositories":[]}\n' > "$WORK/config/repos.json"

PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
SUPER_USER="stream-admin"
SUPER_TOKEN="stream-e2e-super-admin-token"
RELOAD_TOKEN="stream-e2e-reload-token"

echo "[e2e] 2/9 Starting temporary rhel-sec-server on 127.0.0.1:${PORT} (mirror=$MIRROR_ROOT)..."
RHEL_MIRROR_ROOT="$MIRROR_ROOT" \
RHEL_STREAM_CACHE_DIR="$WORK/blob-cache" \
RHEL_AGENT_BIN_DIR="$WORK/bin" \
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
    --skip-update-check \
    >"$WORK/run/server.stdout.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1; then
        break
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "[e2e] ERROR: server exited unexpectedly:" >&2
        cat "$WORK/run/server.stdout.log" >&2
        exit 1
    fi
    sleep 0.2
done
curl -fsS "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null

api_get() {
    curl -fsS -H "Authorization: Bearer ${SUPER_TOKEN}" "http://127.0.0.1:${PORT}$1"
}

api_post_job() {
    local agent_id="$1"
    local payload="$2"
    curl -fsS -X POST "http://127.0.0.1:${PORT}/api/v1/node-ops/agents/${agent_id}/jobs" \
        -H "Authorization: Bearer ${SUPER_TOKEN}" \
        -H "Content-Type: application/json" \
        -d "$payload"
}

wait_for_job() {
    local job_id="$1"
    local expected_status="$2"
    local max_wait="${3:-180}"
    for _ in $(seq 1 "$max_wait"); do
        local job_json status
        job_json=$(api_get "/api/v1/node-ops/jobs/${job_id}")
        status=$(printf '%s' "$job_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')
        if [ "$status" = "$expected_status" ]; then
            printf '%s' "$job_json"
            return 0
        fi
        if [ "$status" = "failed" ] || [ "$status" = "rejected" ] || [ "$status" = "rolled_back" ] || [ "$status" = "completed" ]; then
            echo "[e2e] ERROR: job $job_id reached unexpected terminal status '$status' (expected '$expected_status'):" >&2
            printf '%s\n' "$job_json" >&2
            api_get "/api/v1/node-ops/jobs/${job_id}/logs" >&2 || true
            return 1
        fi
        sleep 1
    done
    echo "[e2e] ERROR: timed out waiting for job $job_id -> $expected_status" >&2
    api_get "/api/v1/node-ops/jobs/${job_id}" >&2 || true
    api_get "/api/v1/node-ops/jobs/${job_id}/logs" >&2 || true
    return 1
}

ENROLL_JSON=$(curl -fsS -X POST "http://127.0.0.1:${PORT}/api/v1/tokens/enrollment" \
    -H "Authorization: Bearer ${SUPER_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{"label":"ubi9-stream-e2e","default_admin":"stream-admin","ttl_secs":3600,"max_uses":2}')
ENROLL_TOKEN=$(printf '%s' "$ENROLL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["enrollment_token"])')

echo "[e2e] 3/9 Launching offline ubi9:9.2 container (deleting all /etc/yum.repos.d/*.repo)..."
CONTAINER_ID=$(docker run -d --network=host --hostname ubi9-stream-e2e registry.access.redhat.com/ubi9/ubi:9.2 sleep infinity)

docker exec "$CONTAINER_ID" sh -ec '
    rm -f /etc/yum.repos.d/*.repo
    test -z "$(ls -A /etc/yum.repos.d 2>/dev/null || true)"
    grep -q "9.2 (Plow)" /etc/redhat-release
    if rpm -q jq >/dev/null 2>&1; then
        echo "jq unexpectedly installed in base image" >&2
        exit 1
    fi
    echo "[container] initial /etc/redhat-release: $(cat /etc/redhat-release)"
    echo "[container] initial curl-minimal: $(rpm -q curl-minimal)"
    echo "[container] initial openssl-libs: $(rpm -q openssl-libs)"
    echo "[container] initial glibc: $(rpm -q glibc)"
'

docker exec -e ENROLL_TOKEN="$ENROLL_TOKEN" "$CONTAINER_ID" sh -c \
    "curl -fsSL http://127.0.0.1:${PORT}/install.sh | RHEL_TOKEN=\"\$ENROLL_TOKEN\" sh -s - --server http://127.0.0.1:${PORT} --job-poll-secs 2 --interval 600 --jitter 0"

AGENT_ID=$(api_get "/api/v1/agents" | python3 -c '
import json, sys
agents = json.load(sys.stdin)
assert len(agents) == 1, agents
print(agents[0]["agent_id"])
')
SNAP0=$(api_get "/api/v1/agents/${AGENT_ID}/snapshot")
printf '%s' "$SNAP0" | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["os_version"] == "9.2", s["os_version"]
aid, osver, pkgs = s["agent_id"], s["os_version"], s["package_count"]
print(f"[e2e] Bootstrapped agent={aid} os_version={osver} pkgs={pkgs}")
'

echo "[e2e] 4/9 Test 1 — New Package Stream Install (pkg_install: jq)..."
J1=$(api_post_job "$AGENT_ID" '{"action_kind":"pkg_install","repos":["rhel-9.2-eus-appstream-x86_64"],"packages":["jq"],"reason":"E2E Test 1 install jq"}')
J1_ID=$(printf '%s' "$J1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])')
J1_DONE=$(wait_for_job "$J1_ID" "completed" 90)
printf '%s' "$J1_DONE" | python3 -c '
import json, sys
j = json.load(sys.stdin)
assert j["bytes_streamed"] > 0, j
jid, st, tx, bs = j["job_id"], j["status"], j["tx_id"], j["bytes_streamed"]
print(f"[e2e] Test 1 job={jid} status={st} tx_id={tx} bytes_streamed={bs}")
'
docker exec "$CONTAINER_ID" sh -ec '
    jq_ver=$(rpm -q jq)
    echo "[container] installed jq: $jq_ver"
    case "$jq_ver" in jq-1.6-14.el9*) ;; *) echo "unexpected jq version: $jq_ver" >&2; exit 1 ;; esac
    out=$(echo "{\"ok\":true}" | jq -r .ok)
    test "$out" = "true"
'

# Wait briefly for post-job snapshot to settle before dependent upgrades
sleep 2

echo "[e2e] 5/9 Test 2 — Specific Package Force Upgrade (jq-1.6-16.el9_4.2 & curl-minimal)..."
J2A=$(api_post_job "$AGENT_ID" '{"action_kind":"pkg_upgrade","repos":["rhel-9.4-eus-baseos-x86_64"],"packages":["jq-1.6-16.el9_4.2"],"reason":"E2E Test 2a upgrade jq"}')
J2A_ID=$(printf '%s' "$J2A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])')
J2A_DONE=$(wait_for_job "$J2A_ID" "completed" 90)
printf '%s' "$J2A_DONE" | python3 -c '
import json, sys
j = json.load(sys.stdin)
jid, st, tx, bs = j["job_id"], j["status"], j["tx_id"], j["bytes_streamed"]
print(f"[e2e] Test 2a job={jid} status={st} tx_id={tx} bytes_streamed={bs}")
'

J2B=$(api_post_job "$AGENT_ID" '{"action_kind":"pkg_upgrade","repos":["rhel-9.2-eus-baseos-x86_64"],"packages":["curl-minimal"],"reason":"E2E Test 2b upgrade curl-minimal"}')
J2B_ID=$(printf '%s' "$J2B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])')
J2B_DONE=$(wait_for_job "$J2B_ID" "completed" 90)
printf '%s' "$J2B_DONE" | python3 -c '
import json, sys
j = json.load(sys.stdin)
jid, st, tx, bs = j["job_id"], j["status"], j["tx_id"], j["bytes_streamed"]
print(f"[e2e] Test 2b job={jid} status={st} tx_id={tx} bytes_streamed={bs}")
'

docker exec "$CONTAINER_ID" sh -ec '
    jq_ver=$(rpm -q jq)
    curl_ver=$(rpm -q curl-minimal)
    echo "[container] upgraded jq: $jq_ver"
    echo "[container] upgraded curl-minimal: $curl_ver"
    case "$jq_ver" in jq-1.6-16.el9_4.2*) ;; *) echo "unexpected jq version: $jq_ver" >&2; exit 1 ;; esac
    case "$curl_ver" in curl-minimal-7.76.1-23.el9_2.7*) ;; *) echo "unexpected curl-minimal: $curl_ver" >&2; exit 1 ;; esac
'

echo "[e2e] 6/9 Test 3 — Declarative Config Apply + Automatic Rollback on Invalid JSON..."
GOOD_B64=$(python3 -c 'import base64; print(base64.b64encode(b"{\"app\":\"stream-e2e\",\"enabled\":true}\n").decode())')
J3A=$(api_post_job "$AGENT_ID" "{\"action_kind\":\"config_apply\",\"reason\":\"E2E Test 3a valid json\",\"config_files\":[{\"path\":\"/etc/rhel-manager/managed.d/test-app.json\",\"content_b64\":\"${GOOD_B64}\",\"mode\":\"0644\",\"validator\":\"json\"}]}")
J3A_ID=$(printf '%s' "$J3A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])')
wait_for_job "$J3A_ID" "completed" 60 >/dev/null
docker exec "$CONTAINER_ID" sh -ec '
    mode=$(stat -c "%a" /etc/rhel-manager/managed.d/test-app.json)
    test "$mode" = "644"
    grep -q "\"stream-e2e\"" /etc/rhel-manager/managed.d/test-app.json
    echo "[container] applied config verified mode=$mode content=$(cat /etc/rhel-manager/managed.d/test-app.json)"
'

BAD_B64=$(python3 -c 'import base64; print(base64.b64encode(b"{bad json").decode())')
J3B=$(api_post_job "$AGENT_ID" "{\"action_kind\":\"config_apply\",\"reason\":\"E2E Test 3b invalid json rollback\",\"config_files\":[{\"path\":\"/etc/rhel-manager/managed.d/test-app.json\",\"content_b64\":\"${BAD_B64}\",\"mode\":\"0644\",\"validator\":\"json\"}]}")
J3B_ID=$(printf '%s' "$J3B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])')
J3B_DONE=$(wait_for_job "$J3B_ID" "rolled_back" 60)
J3B_LOGS=$(api_get "/api/v1/node-ops/jobs/${J3B_ID}/logs")
printf '%s' "$J3B_LOGS" | python3 -c '
import json, sys
logs = json.load(sys.stdin)["logs"]
msgs = "\n".join(l["message"] for l in logs)
assert "json validation failed" in msgs or "rolled back" in msgs, msgs
print(f"[e2e] Test 3b rollback logs verified ({len(logs)} entries)")
'
docker exec "$CONTAINER_ID" sh -ec '
    grep -q "\"stream-e2e\"" /etc/rhel-manager/managed.d/test-app.json
    echo "[container] config rollback verified: valid JSON preserved intact"
'

echo "[e2e] 7/9 Test 4 — Package Removal (jq) & Protected Package Guard (glibc HTTP 400)..."
J4=$(api_post_job "$AGENT_ID" '{"action_kind":"pkg_remove","packages":["jq"],"reason":"E2E Test 4 remove jq"}')
J4_ID=$(printf '%s' "$J4" | python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])')
wait_for_job "$J4_ID" "completed" 60 >/dev/null
docker exec "$CONTAINER_ID" sh -ec '
    if rpm -q jq >/dev/null 2>&1; then
        echo "jq was not removed!" >&2
        exit 1
    fi
    echo "[container] verified jq removed"
'

GUARD_CODE=$(curl -s -o "$WORK/guard_resp.json" -w "%{http_code}" \
    -X POST "http://127.0.0.1:${PORT}/api/v1/node-ops/agents/${AGENT_ID}/jobs" \
    -H "Authorization: Bearer ${SUPER_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{"action_kind":"pkg_remove","packages":["glibc"],"reason":"E2E Test 4 protected guard"}')
if [ "$GUARD_CODE" != "400" ]; then
    echo "[e2e] ERROR: expected HTTP 400 for protected package glibc, got $GUARD_CODE" >&2
    cat "$WORK/guard_resp.json" >&2
    exit 1
fi
python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
err = d.get("error", "")
assert "protected_package" in err or d.get("code") == "protected_package", d
print(f"[e2e] Protected package guard verified HTTP 400: {err}")
' "$WORK/guard_resp.json"
docker exec "$CONTAINER_ID" rpm -q glibc

# Wait briefly so latest post-Test-4 snapshot (without jq) is stored before OS upgrade planning
sleep 2

echo "[e2e] 8/9 Test 5 — Real OS Minor Distribution Upgrade (RHEL 9.2 -> RHEL 9.4)..."
J5=$(api_post_job "$AGENT_ID" '{"action_kind":"os_minor_upgrade","target_releasever":"9.4","repos":["rhel-9.4-eus-baseos-x86_64","rhel-9.4-eus-appstream-x86_64"],"reason":"E2E Test 5 minor upgrade 9.2 -> 9.4"}')
J5_ID=$(printf '%s' "$J5" | python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])')
J5_DONE=$(wait_for_job "$J5_ID" "completed" 240)
printf '%s' "$J5_DONE" | python3 -c '
import json, sys
j = json.load(sys.stdin)
jid, st, tx, bs = j["job_id"], j["status"], j["tx_id"], j["bytes_streamed"]
print(f"[e2e] Test 5 job={jid} status={st} tx_id={tx} bytes_streamed={bs}")
'
docker exec "$CONTAINER_ID" sh -ec '
    rel=$(cat /etc/redhat-release)
    rv=$(cat /etc/dnf/vars/releasever)
    ossl=$(rpm -q openssl-libs)
    curlv=$(rpm -q curl-minimal)
    glibcv=$(rpm -q glibc)
    echo "[container] /etc/redhat-release: $rel"
    echo "[container] /etc/dnf/vars/releasever: $rv"
    echo "[container] openssl-libs: $ossl"
    echo "[container] curl-minimal: $curlv"
    echo "[container] glibc: $glibcv"
    test "$rel" = "Red Hat Enterprise Linux release 9.4 (Plow)"
    test "$rv" = "9.4"
    case "$ossl" in *el9_4*) ;; *) echo "openssl-libs not el9_4: $ossl" >&2; exit 1 ;; esac
    case "$curlv" in *el9_4*) ;; *) echo "curl-minimal not el9_4: $curlv" >&2; exit 1 ;; esac
    case "$glibcv" in *el9_4*) ;; *) echo "glibc not el9_4: $glibcv" >&2; exit 1 ;; esac
'

SNAP_94_OK=0
for _ in $(seq 1 20); do
    SNAP_NOW=$(api_get "/api/v1/agents/${AGENT_ID}/snapshot")
    OS_VER=$(printf '%s' "$SNAP_NOW" | python3 -c 'import json,sys; print(json.load(sys.stdin)["os_version"])')
    if [ "$OS_VER" = "9.4" ]; then
        SNAP_94_OK=1
        printf '%s' "$SNAP_NOW" | python3 -c '
import json, sys
s = json.load(sys.stdin)
sid, osver, pkgs = s["snapshot_id"], s["os_version"], s["package_count"]
print(f"[e2e] Central snapshot updated: snapshot_id={sid} os_version={osver} pkgs={pkgs}")
'
        break
    fi
    sleep 1
done
if [ "$SNAP_94_OK" -ne 1 ]; then
    echo "[e2e] ERROR: central snapshot did not update to os_version=9.4" >&2
    exit 1
fi

echo "[e2e] 9/9 Test 6 — NVMe Cache Hit, Central Jobs/Logs, and Audit Chain Verification..."
# Repeat blob fetch for jq-1.6-14.el9.x86_64.rpm (already cached during Test 1!) to assert hot-cache hit
JQ92_SHA="03ebecbcecc0a698368f1bacff466b48d5256ae63615d0b1dbf3275e3b25678f"
curl -fsS -H "Authorization: Bearer ${SUPER_TOKEN}" \
    -o /dev/null \
    "http://127.0.0.1:${PORT}/api/v1/blobs/sha256/${JQ92_SHA}"

CACHE_STATS=$(api_get "/api/v1/node-ops/cache/stats")
printf '%s' "$CACHE_STATS" | python3 -c '
import json, sys
c = json.load(sys.stdin)
assert c["cache_hits"] > 0, c
assert c["cache_entries"] > 0, c
assert c["bytes_streamed"] > 0, c
ce, cb, ch, cm, bs = c["cache_entries"], c["cache_bytes"], c["cache_hits"], c["cache_misses"], c["bytes_streamed"]
print(f"[e2e] Cache stats: entries={ce} bytes={cb} hits={ch} misses={cm} bytes_streamed={bs}")
'

HEALTH=$(curl -fsS "http://127.0.0.1:${PORT}/api/v1/health")
printf '%s' "$HEALTH" | python3 -c '
import json, sys
h = json.load(sys.stdin)
assert h["audit_chain_valid"] is True, h
acv, ae = h["audit_chain_valid"], h["audit_entries"]
print(f"[e2e] Health audit_chain_valid={acv} audit_entries={ae}")
'

JOBS_LIST=$(api_get "/api/v1/node-ops/jobs")
printf '%s' "$JOBS_LIST" | python3 -c '
import json, sys, urllib.request
jobs = json.load(sys.stdin)
assert len(jobs) >= 6, len(jobs)
for j in jobs:
    jid = j["job_id"]
    req = urllib.request.Request(
        f"http://127.0.0.1:'"$PORT"'/api/v1/node-ops/jobs/{jid}/logs",
        headers={"Authorization": "Bearer '"$SUPER_TOKEN"'"},
    )
    with urllib.request.urlopen(req) as resp:
        logs = json.loads(resp.read())["logs"]
        assert len(logs) > 0, f"empty logs for {jid}"
print(f"[e2e] Verified {len(jobs)} jobs all have non-empty central logs")
'

echo "[e2e] ALL 6 OFFLINE UBI9:9.2 STREAM NODE-OPS E2E TESTS PASSED!"
