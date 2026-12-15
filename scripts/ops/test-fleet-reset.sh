#!/usr/bin/env bash
# Reset and re-enroll pristine offline UBI 9 even-minor test containers (9.2, 9.4, 9.6, 9.8)
# against the local live rhel-manager server for repeatable patch/upgrade testing.
set -euo pipefail

SERVER_LOCAL="${RHEL_TEST_SERVER_LOCAL:-http://127.0.0.1:18095}"
SERVER_CONTAINER="${RHEL_TEST_SERVER_CONTAINER:-http://10.2.2.10:18095}"
VERSIONS="${RHEL_TEST_VERSIONS:-9.2 9.4 9.6 9.8}"
LOCK_FILE="${XDG_RUNTIME_DIR:-/tmp}/rhel-test-fleet-reset.lock"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --versions)
      VERSIONS="$2"
      shift 2
      ;;
    --only)
      VERSIONS="$2"
      shift 2
      ;;
    --help|-h)
      cat <<'EOF'
Usage: test-fleet-reset.sh [--versions "9.2 9.4 9.6 9.8"] [--only 9.2]

Recreates pristine offline UBI 9 test containers (deleting /etc/yum.repos.d/*.repo),
removes stale agent records for those test hostnames, and re-enrolls each container
via the K3s-style 1-line /install.sh bootstrap against the live rhel-manager server.
EOF
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  echo "[test-fleet-reset] another reset is already running; skipping" >&2
  exit 0
fi

if ! curl -fsS "${SERVER_LOCAL}/api/v1/health" >/dev/null 2>&1; then
  echo "[test-fleet-reset] rhel-manager server at ${SERVER_LOCAL} is not reachable" >&2
  exit 1
fi

export SERVER_LOCAL SERVER_CONTAINER VERSIONS
python3 - <<'PY'
import http.cookiejar
import json
import os
import shlex
import subprocess
import sys
import urllib.request

server_local = os.environ["SERVER_LOCAL"].rstrip("/")
server_container = os.environ["SERVER_CONTAINER"].rstrip("/")
versions = [v.strip() for v in os.environ["VERSIONS"].split() if v.strip()]

TIER_MAP = {
    "9.2": ("lab", "RHEL 9.2 (EUS) 초기 상태 오프라인 테스트 컨테이너"),
    "9.4": ("dev", "RHEL 9.4 (EUS) 초기 상태 오프라인 테스트 컨테이너"),
    "9.6": ("stage", "RHEL 9.6 (EUS) 초기 상태 오프라인 테스트 컨테이너"),
    "9.8": ("prod", "RHEL 9.8 (EUS) 초기 상태 오프라인 테스트 컨테이너"),
}

# Read live web login credentials from systemd unit env in memory (never logged)
env_raw = subprocess.check_output(
    ["systemctl", "--user", "show", "-p", "Environment", "--value", "rhel-manager.service"],
    text=True,
)
env = {}
for tok in shlex.split(env_raw):
    if "=" in tok:
        k, v = tok.split("=", 1)
        env[k] = v

user = env.get("RHEL_WEB_USER", "admin")
pw = env.get("RHEL_WEB_PASSWORD", "")
if not pw:
    sys.exit("[test-fleet-reset] RHEL_WEB_PASSWORD not configured on rhel-manager.service")

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
hdrs = {"Content-Type": "application/json", "X-Requested-With": "rhel-console"}

opener.open(urllib.request.Request(
    f"{server_local}/api/v1/auth/login",
    data=json.dumps({"username": user, "password": pw}).encode(),
    headers=hdrs,
    method="POST",
)).read()

target_specs = []
for ver in versions:
    compact = ver.replace(".", "")
    cname = f"rhel-test-ubi{compact}"
    hname = f"ubi{compact}-test-node"
    image = f"registry.access.redhat.com/ubi9/ubi:{ver}"
    crit, desc = TIER_MAP.get(ver, ("lab", f"RHEL {ver} 오프라인 테스트 컨테이너"))
    target_specs.append((ver, cname, hname, image, crit, desc))

target_hostnames = {h for _, _, h, _, _, _ in target_specs}

# 1. Remove stale agent registrations ONLY for target test hostnames
agents_raw = json.loads(opener.open(f"{server_local}/api/v1/agents").read().decode())
agents_list = agents_raw if isinstance(agents_raw, list) else agents_raw.get("agents", [])
for a in agents_list:
    if a.get("hostname") in target_hostnames:
        aid = a.get("agent_id")
        if aid:
            try:
                opener.open(urllib.request.Request(
                    f"{server_local}/api/v1/agents/{aid}",
                    headers={"X-Requested-With": "rhel-console"},
                    method="DELETE",
                )).read()
            except Exception as e:
                print(f"[warn] delete old agent {aid}: {e}", file=sys.stderr)

# 2. Recreate pristine containers and bootstrap each via /install.sh
results = []
for ver, cname, hname, image, crit, desc in target_specs:
    subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([
        "docker", "run", "-d",
        "--name", cname,
        "--hostname", hname,
        image,
        "sh", "-c", "rm -f /etc/yum.repos.d/*.repo; exec sleep infinity",
    ], check=True, stdout=subprocess.DEVNULL)

    tok_resp = json.loads(opener.open(urllib.request.Request(
        f"{server_local}/api/v1/tokens/enrollment",
        data=json.dumps({
            "label": f"test-fleet-{ver}",
            "owner": "ziozzang",
            "tags": [f"os=rhel{ver}", "env=test", "type=container", "auto_reset=1"],
            "max_uses": 1,
            "ttl_secs": 300,
        }).encode(),
        headers=hdrs,
        method="POST",
    )).read().decode())
    enroll_token = tok_resp["enrollment_token"]

    res = subprocess.run([
        "docker", "exec", "-e", f"RHEL_TOKEN={enroll_token}", cname,
        "sh", "-c",
        f"curl -fsSL {server_container}/install.sh | sh -s - "
        f"--server {server_container} "
        f"--hostname {hname} "
        f"--owner ziozzang "
        f"--tags env=test,os=rhel{ver},type=container,auto_reset=1 "
        f"--interval 300 --jitter 30 --job-poll-secs 5",
    ], text=True, capture_output=True)
    if res.returncode != 0:
        print(f"[error] bootstrap failed for {cname} ({ver}):\n{res.stderr}\n{res.stdout}", file=sys.stderr)
        sys.exit(res.returncode)

    info = json.loads(res.stdout)
    aid = info["agent_id"]

    opener.open(urllib.request.Request(
        f"{server_local}/api/v1/agents/{aid}/metadata",
        data=json.dumps({
            "owners": ["ziozzang", "secops"],
            "description": desc,
            "tags": {"env": "test", "os": f"rhel{ver}", "tier": crit, "auto_reset": "hourly"},
            "host_group": "lab-rhel9",
            "criticality": crit,
            "maintenance_window": "Sun 02:00-05:00 KST",
        }).encode(),
        headers=hdrs,
        method="PUT",
    )).read()

    snap = json.loads(opener.open(f"{server_local}/api/v1/agents/{aid}/snapshot").read().decode())
    vs = snap.get("vulnerability_summary") or {}
    results.append({
        "version": ver,
        "container": cname,
        "agent_id": aid,
        "hostname": hname,
        "tier": crit,
        "pid": info.get("daemon_pid"),
        "pkgs": snap.get("package_count"),
        "vuln_pkgs": vs.get("vulnerable_packages"),
        "findings": vs.get("total_findings"),
        "critical": vs.get("critical_count"),
        "important": vs.get("important_count"),
        "kev": vs.get("kev_count"),
    })

print("[test-fleet-reset] Reset complete:")
for r in results:
    print(
        f"  RHEL {r['version']} | {r['container']:15s} | {r['agent_id']:22s} | tier={r['tier']:5s} | "
        f"pid={str(r['pid']):3s} | pkgs={r['pkgs']:3d} | vuln_pkgs={r['vuln_pkgs']} | "
        f"findings={r['findings']} (crit={r['critical']}, imp={r['important']}, kev={r['kev']})"
    )
PY
