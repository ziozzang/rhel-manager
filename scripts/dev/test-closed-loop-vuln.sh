#!/bin/bash
# Real closed-loop vulnerability verification in an offline `ubi9:9.2` container against:
#   - Real NAS mirror (`/mnt/smb_storage/rhel-mirror`) including CISA KEV & FIRST EPSS feeds
#   - Real live Sec-DB (`.sqlite.zst`)
#   - Real `rhel-sec-scanner` agent daemon (`--job-poll-secs 2`)
#
# Verifies:
#   1. ThreatIntel overlay loading (`intel_kev_count > 1000`, `intel_epss_count > 100000`)
#   2. Offline `ubi9:9.2` bootstrap & initial snapshot vulnerability detection (`active_cves > 0`, Track A, non-zero EPSS)
#   3. Exception creation (`expires_at = now + 3600`) suppression & revoke re-exposure
#   4. Closed-loop `POST /api/v1/vulns/remediate` -> Ed25519 stream `pkg_upgrade` -> post-job auto-rescan -> CVE resolved & `after_active_cves < before_active_cves`
#   5. `audit_chain_valid: true` and clean `trap EXIT` teardown
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
export LIBSOLV_PREFIX="${LIBSOLV_PREFIX:-/data/scratch/rhel-manager/target/native-solv}"
MIRROR_ROOT="${RHEL_MIRROR_ROOT:-/mnt/smb_storage/rhel-mirror}"

if [ ! -d "$MIRROR_ROOT/repos/rhel-9.4-eus-baseos-x86_64/repodata" ]; then
    echo "[e2e] ERROR: real mirror root missing at $MIRROR_ROOT" >&2
    exit 1
fi
if [ ! -f "$MIRROR_ROOT/security-feeds/cisa-kev/known_exploited_vulnerabilities.json" ] || \
   [ ! -f "$MIRROR_ROOT/security-feeds/epss-scores/epss_scores-current.csv.gz" ]; then
    echo "[e2e] ERROR: NAS KEV/EPSS feeds missing under $MIRROR_ROOT/security-feeds/" >&2
    exit 1
fi

SECDB_FILE="${RHEL_SECDB_PATH:-}"
if [ -z "$SECDB_FILE" ]; then
    for candidate in \
        /home/ziozzang/.local/state/rhel-manager/data/sec-db/*.sqlite.zst \
        /home/ziozzang/.local/state/rhel-manager/data/secdb/*.sqlite.zst \
        "$ROOT"/data/sec-db/*.sqlite.zst \
        "$ROOT"/data/secdb/*.sqlite.zst \
        "$ROOT"/data/sec-db/rhel9-sec-db.json; do
        if [ -f "$candidate" ]; then
            SECDB_FILE="$candidate"
            break
        fi
    done
fi
if [ -z "$SECDB_FILE" ] || [ ! -f "$SECDB_FILE" ]; then
    echo "[e2e] ERROR: no Sec-DB found" >&2
    exit 1
fi
echo "[e2e] Using real Sec-DB: $SECDB_FILE"

WORK=$(mktemp -d /tmp/rhel-closed-loop-vuln.XXXXXX)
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

echo "[e2e] 1/6 Building static musl rhel-sec-scanner and release rhel-sec-server..."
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
SUPER_USER="vuln-admin"
SUPER_TOKEN="vuln-e2e-super-admin-token"
RELOAD_TOKEN="vuln-e2e-reload-token"

echo "[e2e] 2/6 Starting rhel-sec-server on 127.0.0.1:${PORT}..."
RHEL_MIRROR_ROOT="$MIRROR_ROOT" \
RHEL_STREAM_CACHE_DIR="$WORK/blob-cache" \
RHEL_AGENT_BIN_DIR="$WORK/bin" \
RHEL_SUPER_ADMIN_USER="$SUPER_USER" \
RHEL_SUPER_ADMIN_TOKEN="$SUPER_TOKEN" \
RHEL_RELOAD_TOKEN="$RELOAD_TOKEN" \
RHEL_SKIP_UPDATE=1 \
"$SERVER_BIN" \
    --addr "127.0.0.1:${PORT}" \
    --secdb "$SECDB_FILE" \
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

for _ in $(seq 1 150); do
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

HEALTH0=$(curl -fsS "http://127.0.0.1:${PORT}/api/v1/health")
printf '%s' "$HEALTH0" | python3 -c "
import json, sys
h = json.load(sys.stdin)
assert h['intel_kev_count'] > 1000, h
assert h['intel_epss_count'] > 100000, h
print(f\"[e2e] Server ready: secdb={h['secdb_version']} ({h['advisory_count']} CVEs), KEV={h['intel_kev_count']}, EPSS={h['intel_epss_count']}\")
"

api_get() {
    curl -fsS -H "Authorization: Bearer ${SUPER_TOKEN}" "http://127.0.0.1:${PORT}$1"
}

api_post() {
    curl -fsS -X POST "http://127.0.0.1:${PORT}$1" \
        -H "Authorization: Bearer ${SUPER_TOKEN}" \
        -H "Content-Type: application/json" \
        -d "$2"
}

api_delete() {
    curl -fsS -X DELETE -H "Authorization: Bearer ${SUPER_TOKEN}" "http://127.0.0.1:${PORT}$1"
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
            echo "[e2e] ERROR: job $job_id reached unexpected terminal status '$status' (expected '$expected_status')" >&2
            printf '%s\n' "$job_json" >&2
            api_get "/api/v1/node-ops/jobs/${job_id}/logs" >&2 || true
            return 1
        fi
        sleep 1
    done
    echo "[e2e] ERROR: timed out waiting for job $job_id -> $expected_status" >&2
    return 1
}

ENROLL_JSON=$(api_post "/api/v1/tokens/enrollment" '{"label":"ubi9-closed-loop","default_admin":"vuln-admin","ttl_secs":3600,"max_uses":2}')
ENROLL_TOKEN=$(printf '%s' "$ENROLL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["enrollment_token"])')

echo "[e2e] 3/6 Bootstrapping offline ubi9:9.2 container..."
CONTAINER_ID=$(docker run -d --network=host --hostname ubi9-vuln-e2e registry.access.redhat.com/ubi9/ubi:9.2 sleep infinity)
docker exec "$CONTAINER_ID" sh -ec '
    rm -f /etc/yum.repos.d/*.repo
    test -z "$(ls -A /etc/yum.repos.d 2>/dev/null || true)"
    grep -q "9.2 (Plow)" /etc/redhat-release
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
SNAP0_ID=$(printf '%s' "$SNAP0" | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["os_version"] == "9.2", s["os_version"]
print(s["snapshot_id"])
')
echo "[e2e] Agent enrolled: agent_id=$AGENT_ID snapshot_id=$SNAP0_ID (os_version=9.2)"

echo "[e2e] 4/6 Verifying Fleet CVE detection (KEV/EPSS/Track A)..."
FLEET_BEFORE=$(api_get "/api/v1/vulns/fleet?limit=1000")
TARGET_INFO=$(printf '%s' "$FLEET_BEFORE" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['intel_kev_count'] > 1000, d
assert d['intel_epss_count'] > 100000, d
assert d['active_cves'] > 0, d
assert d['track_a_cves'] > 0, d
items = d['items']
assert any(it['max_epss'] > 0.0 for it in items), 'expected non-zero EPSS score'
known_pkgs = {'curl-minimal', 'openssl-libs'}
assert any(known_pkgs.intersection(it['packages']) for it in items), 'expected curl-minimal or openssl-libs findings'

preferred = None
for it in items:
    if it['track'] != 'A':
        continue
    if 'curl-minimal' in it['packages']:
        hosts = it.get('affected_hosts', [])
        for h in hosts:
            fe = h.get('fixed_evr', '')
            if h.get('package_name') == 'curl-minimal' and ('el9_2' in fe or 'el9_3' in fe or 'el9_4' in fe):
                preferred = it
                break
    if preferred:
        break
if not preferred:
    for it in items:
        if it['track'] == 'A' and 'curl-minimal' in it['packages']:
            preferred = it
            break
assert preferred is not None, 'no Track A curl-minimal CVE found'
print(f\"{d['active_cves']}|{preferred['cve_id']}|{preferred['advisory_id']}\")
")
BEFORE_ACTIVE_CVES=$(printf '%s' "$TARGET_INFO" | cut -d'|' -f1)
TARGET_CVE=$(printf '%s' "$TARGET_INFO" | cut -d'|' -f2)
TARGET_ADV=$(printf '%s' "$TARGET_INFO" | cut -d'|' -f3)
echo "[e2e] Fleet CVEs before remediation: active_cves=$BEFORE_ACTIVE_CVES, target=$TARGET_CVE ($TARGET_ADV on curl-minimal)"

echo "[e2e] 5/6 Verifying Exception suppression & revocation re-exposure..."
NOW_TS=$(date +%s)
EXP_TS=$((NOW_TS + 3600))
EXC_RESP=$(api_post "/api/v1/vulns/exceptions" "{\"cve_id\":\"${TARGET_CVE}\",\"agent_id\":\"${AGENT_ID}\",\"decision\":\"accept_risk\",\"reason\":\"E2E exception suppression check\",\"expires_at\":${EXP_TS}}")
EXC_ID=$(printf '%s' "$EXC_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["exception_id"])')

FLEET_SUPPRESSED=$(api_get "/api/v1/vulns/fleet?limit=1000")
printf '%s' "$FLEET_SUPPRESSED" | python3 -c "
import json, sys
d = json.load(sys.stdin)
target = sys.argv[1]
before_cnt = int(sys.argv[2])
exc_id = sys.argv[3]
assert d['active_cves'] == before_cnt - 1, (d['active_cves'], before_cnt)
assert d['excepted_cves'] >= 1, d
assert not any(it['cve_id'] == target for it in d['items']), f'{target} was not suppressed!'
print(f\"[e2e] Exception {exc_id} suppressed {target}: active_cves={d['active_cves']} excepted_cves={d['excepted_cves']}\")
" "$TARGET_CVE" "$BEFORE_ACTIVE_CVES" "$EXC_ID"

api_delete "/api/v1/vulns/exceptions/${EXC_ID}" >/dev/null
FLEET_REVOKED=$(api_get "/api/v1/vulns/fleet?limit=1000")
printf '%s' "$FLEET_REVOKED" | python3 -c "
import json, sys
d = json.load(sys.stdin)
target = sys.argv[1]
before_cnt = int(sys.argv[2])
assert d['active_cves'] == before_cnt, (d['active_cves'], before_cnt)
assert any(it['cve_id'] == target for it in d['items']), f'{target} did not re-appear after revoke!'
print(f\"[e2e] Exception revoked: {target} immediately re-exposed (active_cves={d['active_cves']})\")
" "$TARGET_CVE" "$BEFORE_ACTIVE_CVES"

echo "[e2e] 6/6 Verifying closed-loop remediation: POST /api/v1/vulns/remediate -> Stream Patch -> Auto-Rescan..."
REM_RESP=$(api_post "/api/v1/vulns/remediate" "{\"agent_id\":\"${AGENT_ID}\",\"cve_id\":\"${TARGET_CVE}\"}")
JOB_ID=$(printf '%s' "$REM_RESP" | python3 -c "
import json, sys
r = json.load(sys.stdin)
assert r['ok'] is True, r
print(f\"[e2e] Dispatched {r['job_id']} packages={r['packages']} repos={r['repos']}\", file=sys.stderr)
print(r['job_id'])
")

JOB_DONE=$(wait_for_job "$JOB_ID" "completed" 120)
printf '%s' "$JOB_DONE" | python3 -c "
import json, sys
j = json.load(sys.stdin)
assert j['bytes_streamed'] > 0, j
print(f\"[e2e] Remediation job={j['job_id']} status={j['status']} bytes_streamed={j['bytes_streamed']}\")
"

RESCAN_OK=0
for _ in $(seq 1 30); do
    SNAP_NOW=$(api_get "/api/v1/agents/${AGENT_ID}/snapshot")
    SNAP_NOW_ID=$(printf '%s' "$SNAP_NOW" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot_id"])')
    if [ "$SNAP_NOW_ID" != "$SNAP0_ID" ]; then
        RESCAN_OK=1
        echo "[e2e] Automatic post-job rescan captured: snapshot_id=$SNAP_NOW_ID"
        break
    fi
    sleep 1
done
if [ "$RESCAN_OK" -ne 1 ]; then
    echo "[e2e] ERROR: post-job rescan snapshot was not uploaded" >&2
    exit 1
fi

FLEET_AFTER=$(api_get "/api/v1/vulns/fleet?limit=1000")
printf '%s' "$FLEET_AFTER" | python3 -c '
import json, sys
d = json.load(sys.stdin)
target = sys.argv[1]
before_cnt = int(sys.argv[2])
after_cnt = d["active_cves"]
assert not any(it["cve_id"] == target for it in d["items"]), f"{target} still active after remediation!"
assert after_cnt < before_cnt, f"expected after_active_cves ({after_cnt}) < before_active_cves ({before_cnt})"
print(f"[e2e] CLOSED-LOOP CONVERGED: {target} RESOLVED! before_active_cves={before_cnt} -> after_active_cves={after_cnt}")
' "$TARGET_CVE" "$BEFORE_ACTIVE_CVES"

HEALTH_END=$(curl -fsS "http://127.0.0.1:${PORT}/api/v1/health")
printf '%s' "$HEALTH_END" | python3 -c "
import json, sys
h = json.load(sys.stdin)
assert h['audit_chain_valid'] is True, h
print(f\"[e2e] Audit chain valid: audit_chain_valid={h['audit_chain_valid']} entries={h['audit_entries']}\")
"

echo "[e2e] REAL OFFLINE UBI9:9.2 CLOSED-LOOP VULNERABILITY E2E TEST PASSED!"
