#!/usr/bin/env bash
# Production systemd installer for EL-Manager (RHEL 7 / 8 / 9 / 10 / Rocky / Alma / Ubuntu).
# Supports clear air-gapped separation:
#   --mode external   (DMZ / internet-connected producer: syncs feeds & repos, exports Base/Incremental ZIPs)
#   --mode internal   (Air-gapped consumer: imports ZIPs, manages inventory, CVE/OSV review & signed patching)
#   --mode combined   (Single-zone lab/integrated deployment)
set -euo pipefail

MODE="internal"
ADDR="0.0.0.0:18095"
INSTALL_PREFIX="/opt/el-manager"
DATA_DIR="/var/lib/el-manager"
MIRROR_ROOT="/var/lib/el-manager/mirror"
SERVICE_USER="elmanager"
TLS_CERT=""
TLS_KEY=""
WEB_USER="admin"
WEB_PASSWORD=""

while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --addr) ADDR="$2"; shift 2 ;;
    --prefix) INSTALL_PREFIX="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --mirror-root) MIRROR_ROOT="$2"; shift 2 ;;
    --user) SERVICE_USER="$2"; shift 2 ;;
    --tls-cert) TLS_CERT="$2"; shift 2 ;;
    --tls-key) TLS_KEY="$2"; shift 2 ;;
    --web-user) WEB_USER="$2"; shift 2 ;;
    --web-password) WEB_PASSWORD="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: sudo $0 [--mode external|internal|combined] [--addr 0.0.0.0:18095] [--mirror-root /path] [--tls-cert /path/cert.pem --tls-key /path/key.pem] [--web-user admin --web-password secret]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$MODE" in
  external|internal|combined) ;;
  *) echo "Invalid --mode '$MODE' (expected external|internal|combined)" >&2; exit 2 ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (e.g. sudo $0 ...)" >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA_DIR" --shell /sbin/nologin --comment "EL-Manager Service" "$SERVICE_USER"
fi

mkdir -p "$INSTALL_PREFIX/bin" "$INSTALL_PREFIX/config" "$INSTALL_PREFIX/scripts" \
         "$DATA_DIR/state" "$DATA_DIR/uploads" "$DATA_DIR/repocache" "$DATA_DIR/audit" "$DATA_DIR/sec-db" \
         "$MIRROR_ROOT" /etc/el-manager

install -m 0755 "$SRC_DIR/bin/rhel-sec-server" "$INSTALL_PREFIX/bin/rhel-sec-server"
install -m 0755 "$SRC_DIR/bin/rhel-mirror" "$INSTALL_PREFIX/bin/rhel-mirror"
for f in "$SRC_DIR"/bin/rhel-sec-scanner* "$SRC_DIR/bin/SHA256SUMS"; do
  [ -f "$f" ] && install -m 0755 "$f" "$INSTALL_PREFIX/bin/$(basename "$f")"
done
[ -f "$INSTALL_PREFIX/bin/SHA256SUMS" ] && chmod 0644 "$INSTALL_PREFIX/bin/SHA256SUMS"
for cfg in "$SRC_DIR"/config/*.json; do
  [ -f "$cfg" ] && [ ! -f "$INSTALL_PREFIX/config/$(basename "$cfg")" ] && install -m 0644 "$cfg" "$INSTALL_PREFIX/config/$(basename "$cfg")"
done
[ -f "$SRC_DIR/scripts/mirror-sync-all.sh" ] && install -m 0755 "$SRC_DIR/scripts/mirror-sync-all.sh" "$INSTALL_PREFIX/scripts/mirror-sync-all.sh"

chown -R "${SERVICE_USER}:${SERVICE_USER}" "$DATA_DIR" "$MIRROR_ROOT" "$INSTALL_PREFIX/config"

if [ -z "$WEB_PASSWORD" ]; then
  WEB_PASSWORD="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)"
  echo "[install] generated initial admin password for user '${WEB_USER}': ${WEB_PASSWORD}"
  echo "[install] (stored in /etc/el-manager/server.env with 0600 permissions)"
fi

ENV_FILE="/etc/el-manager/server.env"
cat > "$ENV_FILE" <<EOF
EL_MANAGER_MODE=${MODE}
RHEL_MIRROR_ROOT=${MIRROR_ROOT}
RHEL_MIRROR_CFG_DIR=${INSTALL_PREFIX}/config
RHEL_STATE_DB=${DATA_DIR}/state/control-web.sqlite
RHEL_AGENT_BIN_DIR=${INSTALL_PREFIX}/bin
RHEL_REPO_CONFIG=${INSTALL_PREFIX}/config/repos.json
RHEL_UPDATER_CONFIG=${INSTALL_PREFIX}/config/updater.json
RHEL_PID_FILE=${DATA_DIR}/state/rhel-sec-server.pid
RHEL_LOG_FILE=${DATA_DIR}/state/rhel-sec-server.log
RHEL_WEB_USER=${WEB_USER}
RHEL_WEB_PASSWORD=${WEB_PASSWORD}
EL_MANAGER_TLS_CERT=${TLS_CERT}
EL_MANAGER_TLS_KEY=${TLS_KEY}
EOF
chmod 0600 "$ENV_FILE"
chown "${SERVICE_USER}:${SERVICE_USER}" "$ENV_FILE"

cat > /etc/systemd/system/el-manager.service <<EOF
[Unit]
Description=EL-Manager Enterprise Linux Patch & Inventory Server (${MODE})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${DATA_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=${INSTALL_PREFIX}/bin/rhel-sec-server --addr ${ADDR} --mode ${MODE} --mirror-root ${MIRROR_ROOT} --state-db ${DATA_DIR}/state/control-web.sqlite --repocache ${DATA_DIR}/repocache --scans ${DATA_DIR}/uploads --audit ${DATA_DIR}/audit/audit.jsonl --secdb ${DATA_DIR}/sec-db/rhel9-secdb.sqlite.zst
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=${DATA_DIR} ${MIRROR_ROOT} ${INSTALL_PREFIX}/config ${INSTALL_PREFIX}/bin

[Install]
WantedBy=multi-user.target
EOF

if [ "$MODE" = "external" ] || [ "$MODE" = "combined" ]; then
  cat > /etc/systemd/system/el-manager-mirror-sync.service <<EOF
[Unit]
Description=EL-Manager Incremental Remote Mirror Sync
After=network-online.target

[Service]
Type=oneshot
User=${SERVICE_USER}
Group=${SERVICE_USER}
EnvironmentFile=${ENV_FILE}
ExecStart=${INSTALL_PREFIX}/scripts/mirror-sync-all.sh all
EOF

  cat > /etc/systemd/system/el-manager-mirror-sync.timer <<EOF
[Unit]
Description=Daily EL-Manager Remote Mirror Sync Timer

[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
EOF
fi

systemctl daemon-reload
systemctl enable --now el-manager.service
if [ "$MODE" = "external" ] || [ "$MODE" = "combined" ]; then
  systemctl enable --now el-manager-mirror-sync.timer
fi

PROTO="http"
[ -n "$TLS_CERT" ] && PROTO="https"
echo "[install] EL-Manager (${MODE}) installed and started."
echo "[install] Console URL : ${PROTO}://${ADDR}"
echo "[install] Health probe: ${PROTO}://${ADDR}/healthz"
echo "[install] Metrics     : ${PROTO}://${ADDR}/metrics"
