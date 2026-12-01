use std::cmp::Ordering;
use std::env;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use rhel_core::json::{self, obj, JsonValue};
use rhel_core::sha256::sha256_hex;

pub const CURRENT_SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_UPDATER_CONFIG_PATH: &str = "data/config/updater.json";
pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
pub const DEFAULT_GITHUB_REPO: &str = "ziozzang/rhel-manager";

/// Self-upgrade configuration supporting three operational modes:
/// - `"github"`: Checks GitHub Releases REST API (`/repos/{owner}/{repo}/releases/latest`)
/// - `"internal"`: Checks an intranet/air-gapped release server URL or local/NFS JSON manifest
/// - `"disabled"`: Completely skips all update checks
#[derive(Clone, Debug)]
pub struct UpdaterConfig {
    pub mode: String,
    pub github_api_base: String,
    pub github_repo: String,
    pub github_token: String,
    pub internal_manifest_url: String,
    pub check_on_startup: bool,
    pub auto_apply_on_startup: bool,
    pub allow_prerelease: bool,
    pub verify_tls: bool,
    pub proxy_url: String,
    pub timeout_secs: u64,
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        Self {
            mode: "github".to_string(),
            github_api_base: DEFAULT_GITHUB_API_BASE.to_string(),
            github_repo: DEFAULT_GITHUB_REPO.to_string(),
            github_token: String::new(),
            internal_manifest_url: String::new(),
            check_on_startup: false,
            auto_apply_on_startup: false,
            allow_prerelease: false,
            verify_tls: true,
            proxy_url: String::new(),
            timeout_secs: 15,
        }
    }
}

impl UpdaterConfig {
    pub fn load_or_init(path: &Path) -> Result<Self, String> {
        if path.exists() {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("read updater config {}: {}", path.display(), e))?;
            let v = json::parse(&raw)
                .map_err(|e| format!("parse updater config {}: {}", path.display(), e))?;
            return Ok(Self::from_json(&v));
        }
        let cfg = Self::default();
        let _ = cfg.save(path);
        Ok(cfg)
    }

    pub fn from_json(v: &JsonValue) -> Self {
        let def = Self::default();
        let mode = {
            let m = v.get_str("mode").to_ascii_lowercase();
            match m.as_str() {
                "github" | "internal" | "disabled" => m,
                _ => def.mode,
            }
        };
        let github_api_base = {
            let s = v.get_str("github_api_base");
            if s.trim().is_empty() {
                def.github_api_base
            } else {
                s.trim().trim_end_matches('/').to_string()
            }
        };
        let github_repo = {
            let s = v.get_str("github_repo");
            if s.trim().is_empty() {
                def.github_repo
            } else {
                s.trim().trim_matches('/').to_string()
            }
        };
        let timeout_secs = {
            let t = v.get_f64("timeout_secs") as u64;
            if t == 0 {
                def.timeout_secs
            } else {
                t.clamp(3, 300)
            }
        };
        let verify_tls = v
            .get("verify_tls")
            .and_then(|b| b.as_bool())
            .unwrap_or(true);

        Self {
            mode,
            github_api_base,
            github_repo,
            github_token: v.get_str("github_token"),
            internal_manifest_url: v.get_str("internal_manifest_url").trim().to_string(),
            check_on_startup: v.get_bool("check_on_startup"),
            // Configuration writable over HTTP cannot authorize executable replacement.
            auto_apply_on_startup: false,
            allow_prerelease: v.get_bool("allow_prerelease"),
            verify_tls,
            proxy_url: v.get_str("proxy_url").trim().to_string(),
            timeout_secs,
        }
    }

    pub(super) fn display_proxy_url(&self) -> String {
        if self.proxy_url.is_empty() {
            return String::new();
        }
        let Ok(url) = reqwest::Url::parse(&self.proxy_url) else {
            return "********".into();
        };
        if url.host().is_none() {
            return "********".into();
        }
        if url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
        {
            return self.proxy_url.clone();
        }
        let mut display = url;
        if display.set_password(None).is_err() || display.set_username("********").is_err() {
            return "********".into();
        }
        display.set_path("");
        display.set_query(None);
        display.set_fragment(None);
        display.to_string()
    }

    pub fn to_json(&self, mask_secrets: bool) -> JsonValue {
        let tok_out = if mask_secrets && !self.github_token.is_empty() {
            "********".to_string()
        } else {
            self.github_token.clone()
        };
        obj(vec![
            ("mode", JsonValue::String(self.mode.clone())),
            (
                "github_api_base",
                JsonValue::String(self.github_api_base.clone()),
            ),
            ("github_repo", JsonValue::String(self.github_repo.clone())),
            ("github_token", JsonValue::String(tok_out)),
            (
                "has_github_token",
                JsonValue::Bool(!self.github_token.is_empty()),
            ),
            (
                "internal_manifest_url",
                JsonValue::String(self.internal_manifest_url.clone()),
            ),
            ("check_on_startup", JsonValue::Bool(self.check_on_startup)),
            (
                "auto_apply_on_startup",
                JsonValue::Bool(self.auto_apply_on_startup),
            ),
            ("allow_prerelease", JsonValue::Bool(self.allow_prerelease)),
            ("verify_tls", JsonValue::Bool(self.verify_tls)),
            (
                "proxy_url",
                JsonValue::String(if mask_secrets {
                    self.display_proxy_url()
                } else {
                    self.proxy_url.clone()
                }),
            ),
            ("timeout_secs", JsonValue::Number(self.timeout_secs as f64)),
        ])
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create config dir {}: {}", parent.display(), e))?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, self.to_json(false).to_json_pretty())
            .map_err(|e| format!("write temp updater config: {}", e))?;
        fs::rename(&tmp, path).map_err(|e| format!("rename updater config: {}", e))
    }
}

#[derive(Clone, Debug)]
pub struct ReleaseAssetCandidate {
    pub name: String,
    pub download_url: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct UpdateCheckResult {
    pub skipped: bool,
    pub mode: String,
    pub endpoint: String,
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub published_at: String,
    pub release_notes: String,
    pub target_os: String,
    pub target_arch: String,
    pub asset: Option<ReleaseAssetCandidate>,
    pub checked_at: u64,
}

impl UpdateCheckResult {
    pub fn to_json(&self) -> JsonValue {
        let asset_json = match &self.asset {
            Some(a) => obj(vec![
                ("name", JsonValue::String(a.name.clone())),
                ("download_url", JsonValue::String(a.download_url.clone())),
                ("sha256", JsonValue::String(a.sha256.clone())),
                ("size_bytes", JsonValue::Number(a.size_bytes as f64)),
            ]),
            None => JsonValue::Null,
        };
        obj(vec![
            ("skipped", JsonValue::Bool(self.skipped)),
            ("mode", JsonValue::String(self.mode.clone())),
            ("endpoint", JsonValue::String(self.endpoint.clone())),
            (
                "current_version",
                JsonValue::String(self.current_version.clone()),
            ),
            (
                "latest_version",
                JsonValue::String(self.latest_version.clone()),
            ),
            ("update_available", JsonValue::Bool(self.update_available)),
            ("published_at", JsonValue::String(self.published_at.clone())),
            (
                "release_notes",
                JsonValue::String(self.release_notes.clone()),
            ),
            ("target_os", JsonValue::String(self.target_os.clone())),
            ("target_arch", JsonValue::String(self.target_arch.clone())),
            ("asset", asset_json),
            ("checked_at", JsonValue::Number(self.checked_at as f64)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct UpdateApplyResult {
    pub previous_version: String,
    pub new_version: String,
    pub binary_path: String,
    pub backup_path: String,
    pub sha256: String,
    pub bytes_written: usize,
}

impl UpdateApplyResult {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("status", JsonValue::String("applied".to_string())),
            (
                "previous_version",
                JsonValue::String(self.previous_version.clone()),
            ),
            ("new_version", JsonValue::String(self.new_version.clone())),
            ("binary_path", JsonValue::String(self.binary_path.clone())),
            ("backup_path", JsonValue::String(self.backup_path.clone())),
            ("sha256", JsonValue::String(self.sha256.clone())),
            (
                "bytes_written",
                JsonValue::Number(self.bytes_written as f64),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: String,
}

fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V', ' ']);
    if trimmed.is_empty() {
        return None;
    }
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) => (c, p.to_string()),
        None => (without_build, String::new()),
    };
    let mut nums = core.split('.');
    let major = nums.next()?.parse::<u64>().ok()?;
    let minor = nums.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = nums.next().unwrap_or("0").parse::<u64>().ok()?;
    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

/// Compares two SemVer strings (`"v0.2.0"` > `"0.1.0"`, `"0.2.0"` > `"0.2.0-rc.1"`).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    match (parse_semver(a), parse_semver(b)) {
        (Some(va), Some(vb)) => va
            .major
            .cmp(&vb.major)
            .then_with(|| va.minor.cmp(&vb.minor))
            .then_with(|| va.patch.cmp(&vb.patch))
            .then_with(|| match (va.pre.is_empty(), vb.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => va.pre.cmp(&vb.pre),
            }),
        _ => a.trim().cmp(b.trim()),
    }
}

fn build_http_client(cfg: &UpdaterConfig) -> Result<reqwest::blocking::Client, String> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(cfg.timeout_secs.max(3)))
        .danger_accept_invalid_certs(!cfg.verify_tls)
        .user_agent(format!("rhel-sec-server/{}", CURRENT_SERVER_VERSION));

    if !cfg.proxy_url.trim().is_empty() {
        let proxy = reqwest::Proxy::all(cfg.proxy_url.trim())
            .map_err(|_| "invalid proxy URL".to_string())?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|e| format!("build http client: {}", e))
}

fn fetch_bytes_from_url_or_path(
    url_or_path: &str,
    cfg: &UpdaterConfig,
    accept_header: Option<&str>,
    base_dir_for_relative: Option<&Path>,
) -> Result<Vec<u8>, String> {
    let trimmed = url_or_path.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let client = build_http_client(cfg)?;
        let mut req = client.get(trimmed);
        if let Some(acc) = accept_header {
            req = req.header("Accept", acc);
        }
        if !cfg.github_token.trim().is_empty() {
            req = req.header(
                "Authorization",
                format!("Bearer {}", cfg.github_token.trim()),
            );
        }
        let resp = req
            .send()
            .map_err(|e| format!("GET {} failed: {}", trimmed, e))?
            .error_for_status()
            .map_err(|e| format!("HTTP status error for {}: {}", trimmed, e))?;
        resp.bytes()
            .map(|b| b.to_vec())
            .map_err(|e| format!("read body {}: {}", trimmed, e))
    } else {
        let clean = trimmed.strip_prefix("file://").unwrap_or(trimmed);
        let p = Path::new(clean);
        let resolved = if p.is_relative() {
            if let Some(base) = base_dir_for_relative {
                base.join(p)
            } else {
                p.to_path_buf()
            }
        } else {
            p.to_path_buf()
        };
        fs::read(&resolved)
            .map_err(|e| format!("read local release file {}: {}", resolved.display(), e))
    }
}

/// Checks for a newer release according to `cfg.mode` (`github`, `internal`, or `disabled`),
/// respecting `force_skip` (`--skip-update-check` / `RHEL_SKIP_UPDATE=1`).
pub fn check_for_updates(
    cfg: &UpdaterConfig,
    current_version: &str,
    force_skip: bool,
) -> Result<UpdateCheckResult, String> {
    check_for_updates_for_platform(
        cfg,
        current_version,
        env::consts::OS,
        env::consts::ARCH,
        force_skip,
    )
}

pub fn check_for_updates_for_platform(
    cfg: &UpdaterConfig,
    current_version: &str,
    target_os: &str,
    target_arch: &str,
    force_skip: bool,
) -> Result<UpdateCheckResult, String> {
    let now = unix_now();
    if force_skip || cfg.mode == "disabled" {
        return Ok(UpdateCheckResult {
            skipped: true,
            mode: if force_skip {
                "skipped".to_string()
            } else {
                "disabled".to_string()
            },
            endpoint: String::new(),
            current_version: current_version.to_string(),
            latest_version: current_version.to_string(),
            update_available: false,
            published_at: String::new(),
            release_notes: "업데이트 검사가 건너뛰기(skip/disabled) 설정으로 생략되었습니다."
                .to_string(),
            target_os: target_os.to_string(),
            target_arch: target_arch.to_string(),
            asset: None,
            checked_at: now,
        });
    }

    let (endpoint, base_dir) = match cfg.mode.as_str() {
        "internal" => {
            if cfg.internal_manifest_url.trim().is_empty() {
                return Err(
                    "내부망(internal) 업데이트 모드가 선택되었으나 internal_manifest_url이 비어 있습니다."
                        .to_string(),
                );
            }
            let ep = cfg.internal_manifest_url.trim().to_string();
            let bdir = if !ep.starts_with("http://") && !ep.starts_with("https://") {
                let clean = ep.strip_prefix("file://").unwrap_or(&ep);
                Path::new(clean).parent().map(|p| p.to_path_buf())
            } else {
                None
            };
            (ep, bdir)
        }
        _ => {
            let url = if cfg.allow_prerelease {
                format!(
                    "{}/repos/{}/releases",
                    cfg.github_api_base.trim_end_matches('/'),
                    cfg.github_repo.trim_matches('/')
                )
            } else {
                format!(
                    "{}/repos/{}/releases/latest",
                    cfg.github_api_base.trim_end_matches('/'),
                    cfg.github_repo.trim_matches('/')
                )
            };
            (url, None)
        }
    };

    let raw_bytes = fetch_bytes_from_url_or_path(
        &endpoint,
        cfg,
        Some("application/vnd.github+json"),
        base_dir.as_deref(),
    )?;
    let raw_str = String::from_utf8_lossy(&raw_bytes);
    let parsed = json::parse(&raw_str)
        .map_err(|e| format!("릴리스 매니페스트 JSON 파싱 실패 ({}): {}", endpoint, e))?;

    // If `/releases` returned an array, select the first non-draft release matching `allow_prerelease`
    let rel_obj = if let Some(arr) = parsed.as_array() {
        arr.iter()
            .find(|item| {
                !item.get_bool("draft") && (cfg.allow_prerelease || !item.get_bool("prerelease"))
            })
            .ok_or_else(|| "조건에 맞는 배포 릴리스가 없습니다".to_string())?
    } else {
        &parsed
    };

    let latest_tag = {
        let t = rel_obj.get_str("tag_name");
        if !t.is_empty() {
            t
        } else {
            rel_obj.get_str("version")
        }
    };
    if latest_tag.is_empty() {
        return Err(format!(
            "릴리스 응답({})에 tag_name 또는 version 필드가 없습니다",
            endpoint
        ));
    }

    let published_at = {
        let p = rel_obj.get_str("published_at");
        if !p.is_empty() {
            p
        } else {
            rel_obj.get_str("released_at")
        }
    };
    let release_notes = {
        let b = rel_obj.get_str("body");
        if !b.is_empty() {
            b
        } else {
            rel_obj.get_str("notes")
        }
    };

    let asset = select_matching_asset(rel_obj, target_os, target_arch, cfg, base_dir.as_deref());
    let is_newer = compare_versions(&latest_tag, current_version) == Ordering::Greater;

    Ok(UpdateCheckResult {
        skipped: false,
        mode: cfg.mode.clone(),
        endpoint,
        current_version: current_version.to_string(),
        latest_version: latest_tag,
        update_available: is_newer,
        published_at,
        release_notes,
        target_os: target_os.to_string(),
        target_arch: target_arch.to_string(),
        asset,
        checked_at: now,
    })
}

fn select_matching_asset(
    rel_obj: &JsonValue,
    target_os: &str,
    target_arch: &str,
    cfg: &UpdaterConfig,
    base_dir: Option<&Path>,
) -> Option<ReleaseAssetCandidate> {
    let assets = rel_obj.get("assets")?.as_array()?;
    if assets.is_empty() {
        return None;
    }

    let os_tokens: &[&str] = match target_os {
        "linux" => &["linux", "unknown-linux", "el9", "rhel"],
        "macos" => &["macos", "darwin", "apple-darwin"],
        other => &[other],
    };
    let arch_tokens: &[&str] = match target_arch {
        "x86_64" => &["x86_64", "amd64"],
        "aarch64" => &["aarch64", "arm64"],
        other => &[other],
    };

    // Optional checksum map from `SHA256SUMS` or `checksums.txt` asset if published alongside binaries
    let mut sidecar_sums = std::collections::BTreeMap::new();
    for item in assets {
        let aname = item.get_str("name");
        let lower = aname.to_ascii_lowercase();
        if lower == "sha256sums" || lower == "checksums.txt" || lower.ends_with("sha256sums.txt") {
            let dl = {
                let u = item.get_str("browser_download_url");
                if !u.is_empty() {
                    u
                } else {
                    item.get_str("url")
                }
            };
            if !dl.is_empty() {
                if let Ok(bytes) = fetch_bytes_from_url_or_path(&dl, cfg, None, base_dir) {
                    for line in String::from_utf8_lossy(&bytes).lines() {
                        let mut parts = line.split_whitespace();
                        if let (Some(hash), Some(fname)) = (parts.next(), parts.next()) {
                            let clean_fname = fname.trim_start_matches('*');
                            if hash.len() == 64 {
                                sidecar_sums.insert(clean_fname.to_string(), hash.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    let mut best_score = 0i32;
    let mut best_cand: Option<ReleaseAssetCandidate> = None;

    for item in assets {
        let name = item.get_str("name");
        let name_lower = name.to_ascii_lowercase();
        if name_lower.ends_with(".sha256")
            || name_lower.ends_with(".sig")
            || name_lower.contains("sha256sums")
        {
            continue;
        }

        let explicit_os = item.get_str("os").to_ascii_lowercase();
        let explicit_arch = item.get_str("arch").to_ascii_lowercase();

        let os_match = if !explicit_os.is_empty() {
            os_tokens.iter().any(|t| explicit_os.contains(t))
        } else {
            os_tokens.iter().any(|t| name_lower.contains(t))
        };
        let arch_match = if !explicit_arch.is_empty() {
            arch_tokens.iter().any(|t| explicit_arch.contains(t))
        } else {
            arch_tokens.iter().any(|t| name_lower.contains(t))
        };

        if !os_match || !arch_match {
            continue;
        }

        let mut score = 10;
        if name_lower.contains("rhel-sec-server") || name_lower.contains("rhel-manager") {
            score += 20;
        }
        if !name_lower.ends_with(".zip") {
            score += 5;
        }

        if score > best_score {
            let download_url = {
                let u = item.get_str("browser_download_url");
                if !u.is_empty() {
                    u
                } else {
                    item.get_str("url")
                }
            };
            if download_url.is_empty() {
                continue;
            }
            // Resolve SHA-256 from explicit `sha256`, GitHub's `digest: "sha256:..."`, or `SHA256SUMS`
            let mut sha = item.get_str("sha256");
            if sha.is_empty() {
                let dig = item.get_str("digest");
                if let Some(stripped) = dig.strip_prefix("sha256:") {
                    sha = stripped.to_string();
                }
            }
            if sha.is_empty() {
                if let Some(s) = sidecar_sums.get(&name) {
                    sha = s.clone();
                }
            }
            let size_bytes = {
                let s = item.get_f64("size") as u64;
                if s > 0 {
                    s
                } else {
                    item.get_f64("size_bytes") as u64
                }
            };

            best_score = score;
            best_cand = Some(ReleaseAssetCandidate {
                name,
                download_url,
                sha256: sha,
                size_bytes,
            });
        }
    }

    best_cand
}

/// Downloads the matched release asset, verifies SHA-256 (if declared) + native executable magic
/// (`ELF` on Linux, `Mach-O` on macOS), extracts `.tar.gz` if archived, backs up the current binary
/// to `<exe>.prev`, and atomically swaps `<exe>` via same-directory `rename(2)` (avoiding `ETXTBSY` on Linux).
pub fn apply_update_to_binary(
    cfg: &UpdaterConfig,
    check: &UpdateCheckResult,
    target_exe: &Path,
) -> Result<UpdateApplyResult, String> {
    apply_update_internal(cfg, check, target_exe, false)
}

fn apply_update_internal(
    cfg: &UpdaterConfig,
    check: &UpdateCheckResult,
    target_exe: &Path,
    allow_script_magic: bool,
) -> Result<UpdateApplyResult, String> {
    let asset = check.asset.as_ref().ok_or_else(|| {
        format!(
            "현재 플랫폼({}/{})용 바이너리 에셋을 릴리스에서 찾지 못했습니다",
            check.target_os, check.target_arch
        )
    })?;

    let base_dir =
        if !check.endpoint.starts_with("http://") && !check.endpoint.starts_with("https://") {
            let clean = check
                .endpoint
                .strip_prefix("file://")
                .unwrap_or(&check.endpoint);
            Path::new(clean).parent().map(|p| p.to_path_buf())
        } else {
            None
        };

    let raw_asset_bytes = fetch_bytes_from_url_or_path(
        &asset.download_url,
        cfg,
        Some("application/octet-stream"),
        base_dir.as_deref(),
    )?;
    if raw_asset_bytes.is_empty() {
        return Err("다운로드된 업데이트 에셋이 비어 있습니다".to_string());
    }

    let asset_sha = sha256_hex(&raw_asset_bytes);
    if !asset.sha256.trim().is_empty() && !asset_sha.eq_ignore_ascii_case(asset.sha256.trim()) {
        return Err(format!(
            "업데이트 에셋 SHA-256 불일치: expected={}, actual={}",
            asset.sha256.trim(),
            asset_sha
        ));
    }

    let binary_bytes = if asset.name.ends_with(".tar.gz") || asset.name.ends_with(".tgz") {
        extract_server_binary_from_targz(&raw_asset_bytes, "rhel-sec-server")?
    } else {
        raw_asset_bytes
    };

    verify_executable_magic(&binary_bytes, allow_script_magic)?;
    let bin_sha = sha256_hex(&binary_bytes);

    let exe_dir = target_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let exe_name = target_exe
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rhel-sec-server".to_string());

    let staged_new = exe_dir.join(format!(".{}.new.{}", exe_name, std::process::id()));
    let backup_prev = target_exe.with_extension("prev");

    fs::write(&staged_new, &binary_bytes)
        .map_err(|e| format!("write staged binary {}: {}", staged_new.display(), e))?;
    set_executable_permissions(&staged_new)?;

    // Preserve previous binary at `<exe>.prev` via hard-link/copy so rollback is always available,
    // then atomically `rename(2)` staged binary over `target_exe` (safe even while `target_exe` is running on Linux!).
    if target_exe.exists() {
        let _ = fs::remove_file(&backup_prev);
        if fs::hard_link(target_exe, &backup_prev).is_err() {
            let _ = fs::copy(target_exe, &backup_prev);
        }
    }

    if let Err(e) = fs::rename(&staged_new, target_exe) {
        let _ = fs::remove_file(&staged_new);
        return Err(format!(
            "원자적 바이너리 교체(rename -> {}) 실패: {}",
            target_exe.display(),
            e
        ));
    }

    Ok(UpdateApplyResult {
        previous_version: check.current_version.clone(),
        new_version: check.latest_version.clone(),
        binary_path: target_exe.to_string_lossy().to_string(),
        backup_path: backup_prev.to_string_lossy().to_string(),
        sha256: bin_sha,
        bytes_written: binary_bytes.len(),
    })
}

/// Atomically rolls back `target_exe` from `<target_exe>.prev`.
pub fn rollback_binary(target_exe: &Path) -> Result<JsonValue, String> {
    let backup_prev = target_exe.with_extension("prev");
    if !backup_prev.exists() {
        return Err(format!(
            "롤백 백업 바이너리({})가 존재하지 않습니다",
            backup_prev.display()
        ));
    }
    let bytes = fs::read(&backup_prev).map_err(|e| format!("read backup: {}", e))?;
    let sha = sha256_hex(&bytes);
    let staged = target_exe.with_extension("rollback.tmp");
    fs::write(&staged, &bytes).map_err(|e| format!("write rollback temp: {}", e))?;
    set_executable_permissions(&staged)?;
    fs::rename(&staged, target_exe).map_err(|e| format!("atomic rollback rename: {}", e))?;

    Ok(obj(vec![
        ("status", JsonValue::String("rolled_back".to_string())),
        (
            "binary_path",
            JsonValue::String(target_exe.to_string_lossy().to_string()),
        ),
        (
            "restored_from",
            JsonValue::String(backup_prev.to_string_lossy().to_string()),
        ),
        ("sha256", JsonValue::String(sha)),
    ]))
}

fn extract_server_binary_from_targz(gz_bytes: &[u8], bin_name: &str) -> Result<Vec<u8>, String> {
    let dec = GzDecoder::new(gz_bytes);
    let mut archive = tar::Archive::new(dec);
    let entries = archive
        .entries()
        .map_err(|e| format!("read tar.gz archive: {}", e))?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| format!("tar entry error: {}", e))?;
        let path = entry
            .path()
            .map_err(|e| format!("tar entry path: {}", e))?
            .to_path_buf();
        let fname = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if fname == bin_name {
            let mut out = Vec::new();
            entry
                .read_to_end(&mut out)
                .map_err(|e| format!("extract {}: {}", bin_name, e))?;
            return Ok(out);
        }
    }
    Err(format!(
        "릴리스 아카이브(.tar.gz) 내부에서 '{}' 실행 파일을 찾지 못했습니다",
        bin_name
    ))
}

fn verify_executable_magic(bytes: &[u8], allow_script: bool) -> Result<(), String> {
    if bytes.len() < 4 {
        return Err("실행 바이너리 크기가 비정상적으로 작습니다 (< 4 bytes)".to_string());
    }
    let m = &bytes[..4];
    // ELF: 0x7F 'E' 'L' 'F'
    let is_elf = m == b"\x7fELF";
    // Mach-O 64-bit / Universal fat binary (macOS)
    let is_macho = m == [0xCF, 0xFA, 0xED, 0xFE]
        || m == [0xFE, 0xED, 0xFA, 0xCF]
        || m == [0xCA, 0xFE, 0xBA, 0xBE]
        || m == [0xBE, 0xBA, 0xFE, 0xCA];
    let is_script = allow_script && bytes.starts_with(b"#!");

    if is_elf || is_macho || is_script {
        Ok(())
    } else {
        Err(
            "다운로드된 파일이 유효한 네이티브 실행 바이너리(ELF / Mach-O) 헤더가 아닙니다 (교체 차단)"
                .to_string(),
        )
    }
}

fn set_executable_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(path, perms)
            .map_err(|e| format!("chmod 0755 {}: {}", path.display(), e))?;
    }
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    #[test]
    fn test_semver_comparison_and_skip_mode() {
        assert_eq!(compare_versions("v0.2.0", "0.1.0"), Ordering::Greater);
        assert_eq!(compare_versions("0.1.0", "v0.1.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.0", "1.0.0-rc.1"), Ordering::Greater);
        assert_eq!(compare_versions("0.1.9", "0.2.0"), Ordering::Less);

        let cfg = UpdaterConfig::default();
        let skipped = check_for_updates(&cfg, "0.1.0", true).expect("force skip");
        assert!(skipped.skipped);
        assert!(!skipped.update_available);

        let disabled_cfg = UpdaterConfig {
            mode: "disabled".into(),
            ..Default::default()
        };
        let dis = check_for_updates(&disabled_cfg, "0.1.0", false).expect("disabled mode");
        assert!(dis.skipped);
    }

    #[test]
    fn test_intranet_release_manifest_check_atomic_swap_and_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let mirror_dir = tmp.path().join("intranet-mirror");
        fs::create_dir_all(&mirror_dir).unwrap();

        // Build a `.tar.gz` release archive containing an ELF-header payload for `rhel-sec-server`
        let mut fake_elf_v2 = b"\x7fELF".to_vec();
        fake_elf_v2.extend_from_slice(b"-rhel-sec-server-v0.2.0-payload");

        let tar_gz_bytes = {
            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            {
                let mut builder = tar::Builder::new(&mut gz);
                let mut header = tar::Header::new_gnu();
                header.set_size(fake_elf_v2.len() as u64);
                header.set_mode(0o755);
                header.set_cksum();
                builder
                    .append_data(&mut header, "rhel-sec-server", fake_elf_v2.as_slice())
                    .unwrap();
                builder.finish().unwrap();
            }
            gz.finish().unwrap()
        };

        let archive_name = "rhel-sec-server-v0.2.0-linux-x86_64.tar.gz";
        let archive_sha = sha256_hex(&tar_gz_bytes);
        fs::write(mirror_dir.join(archive_name), &tar_gz_bytes).unwrap();

        // Write GitHub/Intranet-compatible release manifest JSON
        let manifest = obj(vec![
            ("tag_name", JsonValue::String("v0.2.0".to_string())),
            (
                "published_at",
                JsonValue::String("2026-12-01T01:00:00Z".to_string()),
            ),
            (
                "body",
                JsonValue::String("Intranet air-gapped security release 0.2.0".to_string()),
            ),
            (
                "assets",
                JsonValue::Array(vec![obj(vec![
                    ("name", JsonValue::String(archive_name.to_string())),
                    (
                        "browser_download_url",
                        JsonValue::String(archive_name.to_string()),
                    ),
                    ("sha256", JsonValue::String(archive_sha.clone())),
                    ("size", JsonValue::Number(tar_gz_bytes.len() as f64)),
                ])]),
            ),
        ]);
        let manifest_path = mirror_dir.join("latest.json");
        fs::write(&manifest_path, manifest.to_json_pretty()).unwrap();

        let cfg = UpdaterConfig {
            mode: "internal".into(),
            internal_manifest_url: manifest_path.to_string_lossy().to_string(),
            ..Default::default()
        };

        // 1) Check update for linux/x86_64 against current 0.1.0
        let check =
            check_for_updates_for_platform(&cfg, "0.1.0", "linux", "x86_64", false).unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest_version, "v0.2.0");
        assert_eq!(check.asset.as_ref().unwrap().sha256, archive_sha);

        // 2) Stage initial v0.1.0 binary, apply v0.2.0 update atomically, and verify `.prev` backup
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let target_exe = bin_dir.join("rhel-sec-server");
        let mut fake_elf_v1 = b"\x7fELF".to_vec();
        fake_elf_v1.extend_from_slice(b"-rhel-sec-server-v0.1.0-old");
        fs::write(&target_exe, &fake_elf_v1).unwrap();

        let applied = apply_update_to_binary(&cfg, &check, &target_exe).expect("atomic swap");
        assert_eq!(applied.new_version, "v0.2.0");
        assert_eq!(fs::read(&target_exe).unwrap(), fake_elf_v2);
        assert!(Path::new(&applied.backup_path).exists());

        // 3) Verify tampered SHA-256 is rejected before touching binary!
        let mut bad_check = check.clone();
        bad_check.asset.as_mut().unwrap().sha256 = "0000badhash".to_string();
        assert!(apply_update_to_binary(&cfg, &bad_check, &target_exe).is_err());
        assert_eq!(fs::read(&target_exe).unwrap(), fake_elf_v2);

        // 4) Rollback to v0.1.0 cleanly
        rollback_binary(&target_exe).expect("rollback to .prev");
        assert_eq!(fs::read(&target_exe).unwrap(), fake_elf_v1);
    }

    #[test]
    fn test_non_executable_payload_is_blocked() {
        let html_err = b"<html>404 Not Found</html>";
        assert!(verify_executable_magic(html_err, false).is_err());
    }
}
