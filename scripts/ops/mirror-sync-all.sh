#!/usr/bin/env bash
# Incremental automatic sync of all NAS mirror sets:
#   1. Security feeds (24 feeds: Red Hat CSAF/VEX/OVAL/CPE, KEV, EPSS, OSV, Go VulnDB, GHSA, Debian, Alpine)
#   2. Language runtime releases (Node.js nvm/fnm, Python pyenv, Go)
#   3. Public RPM repositories (Docker, CUDA 13 R580+, DOCA-OFED, EPEL 9, K8s, NCT, PGSQL, Temurin, NodeSource)
#   4. Red Hat subscription RHEL 9 repositories (rolling + even minors 9.2/9.4/9.6/9.8 + EUS + CRB)
#
# Uses flock so overlapping runs are safely skipped, writes timestamped logs and a
# summary JSON under /mnt/smb_storage/rhel-mirror/logs/, and prunes logs older than 30 days.
set -euo pipefail

BIN="${RHEL_MIRROR_BIN:-$HOME/.local/state/rhel-manager/bin/rhel-mirror}"
CFG_DIR="${RHEL_MIRROR_CFG_DIR:-/data/scratch/rhel-manager/data/config}"
DEST="${RHEL_MIRROR_DEST:-/mnt/smb_storage/rhel-mirror}"
LOG_DIR="$DEST/logs"
LOCK_FILE="${XDG_RUNTIME_DIR:-/tmp}/rhel-mirror-sync.lock"
EXTRA_ARGS=("$@")

if [ ! -x "$BIN" ]; then
  echo "rhel-mirror binary not found or not executable: $BIN" >&2
  exit 1
fi
if ! mountpoint -q /mnt/smb_storage 2>/dev/null && [ ! -d "$DEST" ]; then
  echo "NAS mirror root unavailable: $DEST" >&2
  exit 1
fi
mkdir -p "$LOG_DIR"

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  echo "[$(date -Is)] another rhel-mirror-sync run is already active; skipping" >&2
  exit 0
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
RUN_LOG="$LOG_DIR/auto-sync-$STAMP.log"
SUMMARY_JSON="$LOG_DIR/auto-sync-last.json"

exec > >(tee -a "$RUN_LOG") 2>&1
echo "[$(date -Is)] === rhel-mirror-sync start (dest=$DEST) ==="

CONFIGS=(
  "security-feeds|$CFG_DIR/mirror-rhel9-security-feeds.json"
  "runtimes|$CFG_DIR/mirror-rhel9-runtimes.json"
  "public|$CFG_DIR/mirror-rhel9-public.json"
  "subscription|$CFG_DIR/mirror-rhel9-subscription.json"
)

overall_rc=0
for entry in "${CONFIGS[@]}"; do
  name="${entry%%|*}"
  cfg="${entry#*|}"
  out_json="$LOG_DIR/auto-$name-last.json"
  echo "[$(date -Is)] --- syncing $name ($cfg) ---"
  if "$BIN" -c "$cfg" --dest "$DEST" "${EXTRA_ARGS[@]}" >"$out_json"; then
    echo "[$(date -Is)] --- $name OK ---"
  else
    rc=$?
    echo "[$(date -Is)] --- $name FAILED (exit=$rc) ---"
    overall_rc=$rc
  fi
done

# Build compact overall summary JSON without ever touching secrets.
python3 - "$LOG_DIR" "$SUMMARY_JSON" "$STAMP" "$overall_rc" <<'PY'
import glob, json, os, sys
log_dir, out_path, stamp, rc = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
summary = {"stamp": stamp, "exit_code": rc, "groups": {}}
for name in ("security-feeds", "runtimes", "public", "subscription"):
    p = os.path.join(log_dir, f"auto-{name}-last.json")
    if not os.path.exists(p):
        continue
    try:
        items = json.load(open(p))
    except Exception as e:
        summary["groups"][name] = {"error": str(e)}
        continue
    summary["groups"][name] = {
        "total": len(items),
        "published": sum(1 for x in items if x.get("published")),
        "unchanged": sum(1 for x in items if x.get("unchanged")),
        "downloaded_files": sum(x.get("downloaded_files", 0) for x in items),
        "downloaded_bytes": sum(x.get("downloaded_bytes", 0) for x in items),
        "pruned_files": sum(x.get("pruned_files", 0) for x in items),
        "failed": [x["id"] for x in items if x.get("failed")],
    }
payload = json.dumps(summary, indent=2)
tmp = out_path + ".tmp"
try:
    with open(tmp, "w") as f:
        f.write(payload)
    os.replace(tmp, out_path)
except PermissionError:
    # SMB/CIFS (`nounix`) can reject rename-over-open-target; fall back to in-place write.
    with open(out_path, "w") as f:
        f.write(payload)
    if os.path.exists(tmp):
        try:
            os.remove(tmp)
        except OSError:
            pass
print(json.dumps(summary, ensure_ascii=False))
PY

# Prune old auto-sync logs (>30 days).
find "$LOG_DIR" -maxdepth 1 -name 'auto-sync-*.log' -type f -mtime +30 -delete 2>/dev/null || true

echo "[$(date -Is)] === rhel-mirror-sync done (exit=$overall_rc) ==="
exit "$overall_rc"
