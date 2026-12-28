#!/usr/bin/env bash
# Builds a self-contained EL-Manager production release bundle (.tar.gz + SHA256SUMS)
# containing:
#   - rhel-sec-server (release)
#   - rhel-mirror (release)
#   - rhel-sec-scanner-linux-x86_64 (static musl release — works on RHEL 7 / 8 / 9 / 10 / UBI)
#   - config templates, ops scripts, and 5-minute systemd installer (`install-server.sh`)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-0.6.1-$(date +%Y%m%d)}"
OUT_DIR="${2:-$REPO_ROOT/dist}"
ARCH="$(uname -m)"
LIBSOLV_PREFIX="${LIBSOLV_PREFIX:-$REPO_ROOT/target/native-solv}"

echo "[release] building EL-Manager v${VERSION} (${ARCH})..."
mkdir -p "$OUT_DIR"

export LIBSOLV_PREFIX
cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" \
  -p rhel-server -p rhel-mirror

MUSL_TARGET="${ARCH}-unknown-linux-musl"
if rustup target list --installed | grep -qx "$MUSL_TARGET"; then
  echo "[release] building static musl scanner (${MUSL_TARGET})..."
  cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" \
    -p rhel-scanner --target "$MUSL_TARGET"
  SCANNER_BIN="$REPO_ROOT/target/${MUSL_TARGET}/release/rhel-sec-scanner"
else
  echo "[release] musl target ${MUSL_TARGET} not installed; falling back to native release scanner..."
  cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" -p rhel-scanner
  SCANNER_BIN="$REPO_ROOT/target/release/rhel-sec-scanner"
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG_NAME="el-manager-${VERSION}-linux-${ARCH}"
ROOT="$STAGE/$PKG_NAME"
mkdir -p "$ROOT/bin" "$ROOT/config" "$ROOT/scripts"

install -m 0755 "$REPO_ROOT/target/release/rhel-sec-server" "$ROOT/bin/rhel-sec-server"
install -m 0755 "$REPO_ROOT/target/release/rhel-mirror" "$ROOT/bin/rhel-mirror"
install -m 0755 "$SCANNER_BIN" "$ROOT/bin/rhel-sec-scanner-linux-${ARCH}"
cp "$ROOT/bin/rhel-sec-scanner-linux-${ARCH}" "$ROOT/bin/rhel-sec-scanner"

for cfg in "$REPO_ROOT"/data/config/mirror-rhel9-*.json "$REPO_ROOT"/data/config/repos.json "$REPO_ROOT"/data/config/updater.json; do
  [ -f "$cfg" ] && install -m 0644 "$cfg" "$ROOT/config/$(basename "$cfg")"
done
install -m 0755 "$REPO_ROOT/scripts/ops/mirror-sync-all.sh" "$ROOT/scripts/mirror-sync-all.sh"
install -m 0755 "$REPO_ROOT/scripts/release/install-server.sh" "$ROOT/install-server.sh"

(cd "$ROOT/bin" && sha256sum rhel-sec-server rhel-mirror "rhel-sec-scanner-linux-${ARCH}" rhel-sec-scanner > SHA256SUMS)
cat > "$ROOT/VERSION" <<EOF
version=${VERSION}
arch=${ARCH}
built_at=$(date -Iseconds)
EOF

TARBALL="$OUT_DIR/${PKG_NAME}.tar.gz"
tar -C "$STAGE" -czf "$TARBALL" "$PKG_NAME"
(cd "$OUT_DIR" && sha256sum "$(basename "$TARBALL")" > "${PKG_NAME}.tar.gz.sha256")
echo "[release] created: $TARBALL ($(du -h "$TARBALL" | awk '{print $1}'))"
