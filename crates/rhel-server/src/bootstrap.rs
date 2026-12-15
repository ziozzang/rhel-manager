//! K3s-style 1-line bootstrap installer script and validated agent binary downloads.

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use rhel_core::json::{obj, JsonValue};
use rhel_core::storage_path::{safe_join, StorageName};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{send_file, send_json, send_response, AppState};

const ALLOWED_ARCHES: [&str; 2] = ["x86_64", "aarch64"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct AgentArtifactInfo {
    pub arch: String,
    pub filename: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub mtime_unix: u64,
    pub version: String,
    pub download_path: String,
}

#[derive(Debug, Clone)]
struct CachedArtifactEntry {
    mtime_unix: u64,
    size_bytes: u64,
    sha256: String,
    version: String,
}

fn artifact_cache() -> &'static Mutex<HashMap<PathBuf, CachedArtifactEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedArtifactEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn probe_binary_version(path: &Path, arch: &str) -> String {
    if arch != env::consts::ARCH {
        return String::new();
    }
    let Ok(out) = Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
    else {
        return String::new();
    };
    if !out.status.success() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    text.strip_prefix("rhel-sec-scanner")
        .map(str::trim)
        .unwrap_or(&text)
        .chars()
        .take(64)
        .collect()
}

pub(super) fn resolve_agent_artifact_for_arch(
    dirs: &[PathBuf],
    arch: &str,
) -> Result<Option<AgentArtifactInfo>, (u16, String)> {
    let norm_arch = match arch.trim() {
        "x86_64" | "amd64" => "x86_64",
        "aarch64" | "arm64" => "aarch64",
        _ => return Ok(None),
    };
    let download_name = format!("rhel-sec-scanner-linux-{norm_arch}");
    for dir in dirs {
        if !dir.exists() {
            continue;
        }
        let Ok(manifest) = read_manifest_checksums(dir) else {
            return Err((500, "invalid agent SHA256SUMS manifest".to_string()));
        };
        let mut candidate_names = vec![download_name.as_str()];
        if host_download_filename() == Some(download_name.as_str()) {
            candidate_names.push("rhel-sec-scanner");
        }
        for name in candidate_names {
            let Ok(path) = safe_join(dir, [name]) else {
                continue;
            };
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let size_bytes = meta.len();
            let mtime_unix = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            let cached = artifact_cache()
                .lock()
                .ok()
                .and_then(|map| map.get(&path).cloned())
                .filter(|c| c.mtime_unix == mtime_unix && c.size_bytes == size_bytes);

            let (actual_sha, version) = if let Some(c) = cached {
                (c.sha256, c.version)
            } else {
                let sha = sha256_file(&path).map_err(|e| (500, e))?;
                let ver = probe_binary_version(&path, norm_arch);
                if let Ok(mut map) = artifact_cache().lock() {
                    map.insert(
                        path.clone(),
                        CachedArtifactEntry {
                            mtime_unix,
                            size_bytes,
                            sha256: sha.clone(),
                            version: ver.clone(),
                        },
                    );
                }
                (sha, ver)
            };

            if let Some(expected) = manifest.get(&download_name).or_else(|| manifest.get(name)) {
                if expected != &actual_sha {
                    return Err((500, format!("SHA256SUMS mismatch for {download_name}")));
                }
            }
            return Ok(Some(AgentArtifactInfo {
                arch: norm_arch.to_string(),
                filename: download_name.clone(),
                path: path.display().to_string(),
                sha256: actual_sha,
                size_bytes,
                mtime_unix,
                version,
                download_path: format!("/downloads/{download_name}"),
            }));
        }
    }
    Ok(None)
}

pub(super) fn list_agent_artifacts(state: &AppState) -> Vec<AgentArtifactInfo> {
    let dirs = candidate_bin_dirs(state);
    let mut out = Vec::new();
    for arch in ALLOWED_ARCHES {
        if let Ok(Some(info)) = resolve_agent_artifact_for_arch(&dirs, arch) {
            out.push(info);
        }
    }
    out
}

pub(super) fn candidate_bin_dirs(state: &AppState) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = &state.agent_bin_dir {
        if !dir.as_os_str().is_empty() {
            dirs.push(dir.clone());
        }
    }
    if let Some(data_dir) = state
        .scan_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        dirs.push(data_dir.join("bin"));
    } else {
        dirs.push(PathBuf::from("data/bin"));
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
        }
    }
    dirs
}

fn host_download_filename() -> Option<&'static str> {
    match env::consts::ARCH {
        "x86_64" => Some("rhel-sec-scanner-linux-x86_64"),
        "aarch64" => Some("rhel-sec-scanner-linux-aarch64"),
        _ => None,
    }
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn read_manifest_checksums(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let Ok(path) = safe_join(dir, ["SHA256SUMS"]) else {
        return Ok(BTreeMap::new());
    };
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Ok(BTreeMap::new());
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("SHA256SUMS must be a regular non-symlink file".to_string());
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("read SHA256SUMS: {e}"))?;
    let mut out = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(sum) = parts.next() else { continue };
        let Some(name) = parts.next() else { continue };
        let name = name.strip_prefix('*').unwrap_or(name);
        if sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit()) {
            out.insert(name.to_string(), sum.to_ascii_lowercase());
        }
    }
    Ok(out)
}

pub(super) fn resolve_agent_binary(
    dirs: &[PathBuf],
    download_name: &str,
) -> Result<Option<(PathBuf, String)>, (u16, String)> {
    if StorageName::new(download_name).is_err() {
        return Err((400, "invalid download name".to_string()));
    }
    let allowed = ALLOWED_ARCHES
        .iter()
        .any(|arch| download_name == format!("rhel-sec-scanner-linux-{arch}"));
    if !allowed {
        return Err((404, "unknown binary artifact".to_string()));
    }

    for dir in dirs {
        if !dir.exists() {
            continue;
        }
        let Ok(manifest) = read_manifest_checksums(dir) else {
            return Err((500, "invalid agent SHA256SUMS manifest".to_string()));
        };
        let mut candidate_names = vec![download_name];
        if host_download_filename() == Some(download_name) {
            candidate_names.push("rhel-sec-scanner");
        }
        for name in candidate_names {
            let Ok(path) = safe_join(dir, [name]) else {
                continue;
            };
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let actual_sha = sha256_file(&path).map_err(|e| (500, e))?;
            if let Some(expected) = manifest.get(download_name).or_else(|| manifest.get(name)) {
                if expected != &actual_sha {
                    return Err((500, format!("SHA256SUMS mismatch for {download_name}")));
                }
            }
            return Ok(Some((path, actual_sha)));
        }
    }
    Ok(None)
}

pub(super) fn build_sha256sums(dirs: &[PathBuf]) -> Result<Option<String>, (u16, String)> {
    let mut lines = Vec::new();
    for arch in ALLOWED_ARCHES {
        let name = format!("rhel-sec-scanner-linux-{arch}");
        if let Some((_path, sha)) = resolve_agent_binary(dirs, &name)? {
            lines.push(format!("{sha}  {name}\n"));
        }
    }
    if lines.is_empty() {
        Ok(None)
    } else {
        Ok(Some(lines.concat()))
    }
}

fn sanitized_default_server(host_header: Option<&str>) -> String {
    let Some(raw) = host_header.map(str::trim).filter(|s| !s.is_empty()) else {
        return String::new();
    };
    if raw.len() <= 253
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        format!("http://{raw}")
    } else {
        String::new()
    }
}

/// Renders the POSIX `sh` bootstrap script served by `GET /install.sh`.
pub(super) fn render_install_script(host_header: Option<&str>) -> String {
    let default_server = sanitized_default_server(host_header);
    format!(
        r#"#!/bin/sh
set -eu

DEFAULT_SERVER='{default_server}'
SERVER_URL="${{RHEL_SERVER:-$DEFAULT_SERVER}}"
TAGS=""
OWNER=""
MAC_MODE=""
INTERVAL=""
JITTER=""
JOB_POLL_SECS=""
NO_SERVICE="0"
CONFIG_PATH=""
HOSTNAME_OVERRIDE=""
BIN_DIR_OVERRIDE=""

usage() {{
    cat <<'EOF'
Usage:
  curl -fsSL http://<server>/install.sh | RHEL_TOKEN=<token> sh -s - --server http://<server> [options]

Options:
  --server <url>       RHEL Manager server URL (required unless RHEL_SERVER is set)
  --tags <a,b>         Comma-separated host tags
  --owner <name>       Host owner label
  --mac-mode <mode>    Network MAC reporting mode: off|full (default: off)
  --interval <secs>    Scan interval in seconds (default: 21600)
  --jitter <secs>      Max random jitter in seconds (default: 900)
  --job-poll-secs <n>  Signed node-ops job poll interval in seconds (default: 10)
  --no-service         Enroll and run initial scan only without daemonizing
  --config <path>      Override agent config path
  --bin-dir <path>     Override install binary directory
  --hostname <name>    Override reported hostname
EOF
}}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --server)
            [ "$#" -ge 2 ] || {{ echo "error: --server requires a value" >&2; exit 2; }}
            SERVER_URL="$2"
            shift 2
            ;;
        --tags)
            [ "$#" -ge 2 ] || {{ echo "error: --tags requires a value" >&2; exit 2; }}
            TAGS="$2"
            shift 2
            ;;
        --owner)
            [ "$#" -ge 2 ] || {{ echo "error: --owner requires a value" >&2; exit 2; }}
            OWNER="$2"
            shift 2
            ;;
        --mac-mode)
            [ "$#" -ge 2 ] || {{ echo "error: --mac-mode requires a value" >&2; exit 2; }}
            MAC_MODE="$2"
            shift 2
            ;;
        --interval)
            [ "$#" -ge 2 ] || {{ echo "error: --interval requires a value" >&2; exit 2; }}
            INTERVAL="$2"
            shift 2
            ;;
        --jitter)
            [ "$#" -ge 2 ] || {{ echo "error: --jitter requires a value" >&2; exit 2; }}
            JITTER="$2"
            shift 2
            ;;
        --job-poll-secs)
            [ "$#" -ge 2 ] || {{ echo "error: --job-poll-secs requires a value" >&2; exit 2; }}
            JOB_POLL_SECS="$2"
            shift 2
            ;;
        --no-service)
            NO_SERVICE="1"
            shift
            ;;
        --config)
            [ "$#" -ge 2 ] || {{ echo "error: --config requires a value" >&2; exit 2; }}
            CONFIG_PATH="$2"
            shift 2
            ;;
        --hostname)
            [ "$#" -ge 2 ] || {{ echo "error: --hostname requires a value" >&2; exit 2; }}
            HOSTNAME_OVERRIDE="$2"
            shift 2
            ;;
        --bin-dir)
            [ "$#" -ge 2 ] || {{ echo "error: --bin-dir requires a value" >&2; exit 2; }}
            BIN_DIR_OVERRIDE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ -z "${{RHEL_TOKEN:-}}" ]; then
    echo "error: RHEL_TOKEN environment variable is required" >&2
    exit 1
fi
if [ -z "$SERVER_URL" ]; then
    echo "error: --server <url> is required" >&2
    exit 1
fi
SERVER_URL="${{SERVER_URL%/}}"

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *)
        echo "error: unsupported architecture: $RAW_ARCH" >&2
        exit 1
        ;;
esac

UID_NUM="$(id -u)"
if [ -n "$BIN_DIR_OVERRIDE" ]; then
    BIN_DIR="$BIN_DIR_OVERRIDE"
elif [ "$UID_NUM" -eq 0 ]; then
    BIN_DIR="/usr/local/bin"
else
    BIN_DIR="${{HOME:-/tmp}}/.local/bin"
fi
mkdir -p "$BIN_DIR"
TARGET_BIN="$BIN_DIR/rhel-sec-scanner"

SYSTEMD_MODE="daemon"
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    if [ "$UID_NUM" -eq 0 ]; then
        if systemctl is-system-running >/dev/null 2>&1 || [ "$(cat /proc/1/comm 2>/dev/null || true)" = "systemd" ]; then
            SYSTEMD_MODE="systemd-system"
        fi
    else
        if systemctl --user status >/dev/null 2>&1; then
            SYSTEMD_MODE="systemd-user"
        fi
    fi
fi

download_file() {{
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        echo "error: curl or wget is required" >&2
        return 1
    fi
}}

compute_sha256() {{
    file_path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file_path" | while read -r sum _; do
            printf '%s\n' "$sum"
            break
        done
    elif command -v openssl >/dev/null 2>&1; then
        out="$(openssl dgst -sha256 "$file_path")"
        printf '%s\n' "${{out##* }}"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file_path" | while read -r sum _; do
            printf '%s\n' "$sum"
            break
        done
    else
        echo "error: sha256sum, openssl, or shasum is required" >&2
        return 1
    fi
}}

to_lower() {{
    if command -v tr >/dev/null 2>&1; then
        printf '%s' "$1" | tr 'A-F' 'a-f'
    else
        printf '%s' "$1"
    fi
}}

TMP_DIR="$(mktemp -d)"
cleanup() {{
    rm -rf "$TMP_DIR"
}}
trap cleanup EXIT INT TERM

BIN_NAME="rhel-sec-scanner-linux-$ARCH"
echo "[install] downloading $BIN_NAME (mode=$SYSTEMD_MODE, uid=$UID_NUM)..." >&2
download_file "$SERVER_URL/downloads/SHA256SUMS" "$TMP_DIR/SHA256SUMS"
download_file "$SERVER_URL/downloads/$BIN_NAME" "$TMP_DIR/$BIN_NAME"

EXPECTED_SHA=""
while read -r sum name _; do
    name="${{name#\*}}"
    if [ "$name" = "$BIN_NAME" ]; then
        EXPECTED_SHA="$(to_lower "$sum")"
        break
    fi
done < "$TMP_DIR/SHA256SUMS"

if [ -z "$EXPECTED_SHA" ] || [ "${{#EXPECTED_SHA}}" -ne 64 ]; then
    echo "error: missing checksum for $BIN_NAME in SHA256SUMS" >&2
    exit 1
fi

ACTUAL_SHA="$(to_lower "$(compute_sha256 "$TMP_DIR/$BIN_NAME")")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    echo "error: SHA-256 verification failed for $BIN_NAME (expected=$EXPECTED_SHA, actual=$ACTUAL_SHA)" >&2
    exit 1
fi

TMP_INSTALL="$BIN_DIR/.rhel-sec-scanner.tmp.$$"
cp "$TMP_DIR/$BIN_NAME" "$TMP_INSTALL"
chmod 0755 "$TMP_INSTALL"
mv -f "$TMP_INSTALL" "$TARGET_BIN"
echo "[install] verified and installed $TARGET_BIN (sha256=$ACTUAL_SHA)" >&2

export RHEL_TOKEN
set -- bootstrap --server "$SERVER_URL" --token-env RHEL_TOKEN
if [ -n "$TAGS" ]; then
    set -- "$@" --tags "$TAGS"
fi
if [ -n "$OWNER" ]; then
    set -- "$@" --owner "$OWNER"
fi
if [ -n "$MAC_MODE" ]; then
    set -- "$@" --mac-mode "$MAC_MODE"
fi
if [ -n "$INTERVAL" ]; then
    set -- "$@" --interval "$INTERVAL"
fi
if [ -n "$JITTER" ]; then
    set -- "$@" --jitter "$JITTER"
fi
if [ -n "$JOB_POLL_SECS" ]; then
    set -- "$@" --job-poll-secs "$JOB_POLL_SECS"
fi
if [ "$NO_SERVICE" = "1" ]; then
    set -- "$@" --no-service
fi
if [ -n "$CONFIG_PATH" ]; then
    set -- "$@" --config "$CONFIG_PATH"
fi
if [ -n "$HOSTNAME_OVERRIDE" ]; then
    set -- "$@" --hostname "$HOSTNAME_OVERRIDE"
fi

"$TARGET_BIN" "$@"
"#
    )
}

pub(super) fn handle_install_sh(stream: &mut TcpStream, host_header: Option<&str>) {
    let script = render_install_script(host_header);
    send_response(
        stream,
        200,
        "text/x-shellscript; charset=utf-8",
        script.as_bytes(),
        None,
    );
}

pub(super) fn handle_download(stream: &mut TcpStream, path: &str, state: &AppState) {
    let Some(name) = path.strip_prefix("/downloads/") else {
        send_json(
            stream,
            404,
            &obj(vec![("error", JsonValue::String("not found".into()))]),
        );
        return;
    };
    if name.is_empty() || name.contains('/') || StorageName::new(name).is_err() {
        send_json(
            stream,
            400,
            &obj(vec![(
                "error",
                JsonValue::String("invalid download name".into()),
            )]),
        );
        return;
    }

    let dirs = candidate_bin_dirs(state);
    if name == "SHA256SUMS" {
        match build_sha256sums(&dirs) {
            Ok(Some(body)) => send_response(
                stream,
                200,
                "text/plain; charset=utf-8",
                body.as_bytes(),
                None,
            ),
            Ok(None) => send_json(
                stream,
                404,
                &obj(vec![(
                    "error",
                    JsonValue::String("no agent binaries found".into()),
                )]),
            ),
            Err((code, msg)) => {
                send_json(stream, code, &obj(vec![("error", JsonValue::String(msg))]))
            }
        }
        return;
    }

    match resolve_agent_binary(&dirs, name) {
        Ok(Some((bin_path, _sha))) => {
            let Ok(file) = File::open(&bin_path) else {
                send_json(
                    stream,
                    500,
                    &obj(vec![(
                        "error",
                        JsonValue::String("failed to open binary".into()),
                    )]),
                );
                return;
            };
            let Ok(meta) = file.metadata() else {
                send_json(
                    stream,
                    500,
                    &obj(vec![(
                        "error",
                        JsonValue::String("failed to stat binary".into()),
                    )]),
                );
                return;
            };
            let cd = format!("attachment; filename=\"{name}\"");
            send_file(stream, file, meta.len(), "application/octet-stream", &cd);
        }
        Ok(None) => send_json(
            stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String(format!("agent binary not found: {name}")),
            )]),
        ),
        Err((code, msg)) => send_json(stream, code, &obj(vec![("error", JsonValue::String(msg))])),
    }
}
