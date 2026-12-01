//! Persistent, hot-editable external, 3rd-party (Docker CE, NVIDIA CUDA, EPEL, Container runtimes),
//! and local RPM repository configuration (`repos.json`) + native `/etc/yum.repos.d/*.repo` INI parser.
//!
//! Supports DNF/YUM & mirror variable expansion (`{default_base_url}`, `{docker_base_url}`,
//! `{cuda_repo_url}`, `{epel_base_url}`, `$BASE_URL`, `$releasever`, `{releasever}`,
//! `$basearch`, `{basearch}`, `$cuda_arch`, `{cuda_arch}`) so operators can switch RHEL versions,
//! CPU architectures (`x86_64` <-> `aarch64` / NVIDIA `sbsa`), or corporate Nexus/Pulp mirrors centrally.

use std::fs;
use std::path::Path;

use rhel_core::json::{self, obj, JsonValue};

use crate::sync::RepoSourceSpec;

#[derive(Debug, Clone)]
pub struct RepoConnectionSettings {
    pub default_base_url: String,
    pub docker_centos_url: String,
    pub docker_base_url: String,
    pub cuda_x86_64_url: String,
    pub cuda_sbsa_url: String,
    pub epel_base_url: String,
    pub releasever: String,
    pub basearch: String,
    pub timeout_secs: u64,
    pub verify_tls: bool,
    pub proxy_url: String,
    pub user_agent: String,
    pub auto_sync_on_startup: bool,
}

impl Default for RepoConnectionSettings {
    fn default() -> Self {
        let docker_rhel = "https://download.docker.com/linux/rhel/".to_string();
        let docker_centos = docker_rhel.replace("/rhel/", "/centos/");
        Self {
            default_base_url: "https://cdn-ubi.redhat.com/content/public/ubi/dist/ubi9/9/x86_64"
                .to_string(),
            docker_centos_url: docker_centos,
            docker_base_url: docker_rhel,
            cuda_x86_64_url: "https://developer.download.nvidia.com/compute/cuda/repos/rhel9/x86_64/"
                .to_string(),
            cuda_sbsa_url: "https://developer.download.nvidia.com/compute/cuda/repos/rhel9/sbsa/"
                .to_string(),
            epel_base_url: "https://kojipkgs.fedoraproject.org/pub/epel/9/Everything/".to_string(),
            releasever: "9".to_string(),
            basearch: "x86_64".to_string(),
            timeout_secs: 30,
            verify_tls: true,
            proxy_url: String::new(),
            user_agent: "rhel-manager-repocache/0.5".to_string(),
            auto_sync_on_startup: false,
        }
    }
}

impl RepoConnectionSettings {
    /// Maps standard RPM `basearch` (`x86_64`, `aarch64`) to NVIDIA CUDA's architecture path segment
    /// (`aarch64` / `arm64` -> `sbsa` Server Base System Architecture; `x86_64` -> `x86_64`).
    pub fn cuda_arch(&self) -> &str {
        match self.basearch.as_str() {
            "aarch64" | "arm64" => "sbsa",
            other if !other.trim().is_empty() => other.trim(),
            _ => "x86_64",
        }
    }

    pub fn active_cuda_repo_url(&self) -> &str {
        match self.cuda_arch() {
            "sbsa" => self.cuda_sbsa_url.trim_end_matches('/'),
            _ => self.cuda_x86_64_url.trim_end_matches('/'),
        }
    }

    pub fn from_json(v: &JsonValue) -> Self {
        let def = Self::default();
        let norm_or = |raw: String, fallback: String| {
            if raw.trim().is_empty() {
                fallback.trim_end_matches('/').to_string()
            } else {
                raw.trim().trim_end_matches('/').to_string()
            }
        };
        let rel = v.get_str("releasever");
        let arch = v.get_str("basearch");
        let timeout = v.get_f64("timeout_secs") as u64;
        let ua = v.get_str("user_agent");
        Self {
            default_base_url: normalize_repo_base_url(&norm_or(
                v.get_str("default_base_url"),
                def.default_base_url,
            )),
            docker_centos_url: normalize_repo_base_url(&norm_or(
                v.get_str("docker_centos_url"),
                def.docker_centos_url,
            )),
            docker_base_url: normalize_repo_base_url(&norm_or(
                v.get_str("docker_base_url"),
                def.docker_base_url,
            )),
            cuda_x86_64_url: normalize_repo_base_url(&norm_or(
                v.get_str("cuda_x86_64_url"),
                def.cuda_x86_64_url,
            )),
            cuda_sbsa_url: normalize_repo_base_url(&norm_or(
                v.get_str("cuda_sbsa_url"),
                def.cuda_sbsa_url,
            )),
            epel_base_url: normalize_repo_base_url(&norm_or(
                v.get_str("epel_base_url"),
                def.epel_base_url,
            )),
            releasever: if rel.trim().is_empty() {
                def.releasever
            } else {
                rel.trim().to_string()
            },
            basearch: if arch.trim().is_empty() {
                def.basearch
            } else {
                arch.trim().to_string()
            },
            timeout_secs: if timeout == 0 {
                def.timeout_secs
            } else {
                timeout.max(3)
            },
            verify_tls: v.get("verify_tls").and_then(|b| b.as_bool()).unwrap_or(true),
            proxy_url: v.get_str("proxy_url").trim().to_string(),
            user_agent: if ua.trim().is_empty() {
                def.user_agent
            } else {
                ua.trim().to_string()
            },
            auto_sync_on_startup: v.get_bool("auto_sync_on_startup"),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            (
                "default_base_url",
                JsonValue::String(self.default_base_url.trim_end_matches('/').to_string()),
            ),
            (
                "docker_centos_url",
                JsonValue::String(self.docker_centos_url.trim_end_matches('/').to_string()),
            ),
            (
                "docker_base_url",
                JsonValue::String(self.docker_base_url.trim_end_matches('/').to_string()),
            ),
            (
                "cuda_x86_64_url",
                JsonValue::String(self.cuda_x86_64_url.trim_end_matches('/').to_string()),
            ),
            (
                "cuda_sbsa_url",
                JsonValue::String(self.cuda_sbsa_url.trim_end_matches('/').to_string()),
            ),
            (
                "epel_base_url",
                JsonValue::String(self.epel_base_url.trim_end_matches('/').to_string()),
            ),
            ("releasever", JsonValue::String(self.releasever.clone())),
            ("basearch", JsonValue::String(self.basearch.clone())),
            ("cuda_arch", JsonValue::String(self.cuda_arch().to_string())),
            ("timeout_secs", JsonValue::Number(self.timeout_secs as f64)),
            ("verify_tls", JsonValue::Bool(self.verify_tls)),
            ("proxy_url", JsonValue::String(self.proxy_url.clone())),
            ("user_agent", JsonValue::String(self.user_agent.clone())),
            (
                "auto_sync_on_startup",
                JsonValue::Bool(self.auto_sync_on_startup),
            ),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct RepoEntryConfig {
    pub repo_id: String,
    pub name: String,
    pub source_url: String,
    pub priority: i32,
    pub enabled: bool,
    pub category: String,
    pub gpgkey: String,
}

/// Normalizes a pasted repository URL or local path into the canonical repository root.
///
/// Operators frequently copy-paste browser directory URLs ending in `/repodata/`,
/// `/repodata/repomd.xml`, or `/Packages/`. Stripping those suffixes prevents
/// `.../repodata/repodata/repomd.xml` HTTP 404 failures.
pub fn normalize_repo_base_url(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return s;
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        if let Some((before_q, _)) = s.split_once('?') {
            s = before_q.to_string();
        }
        if let Some((before_h, _)) = s.split_once('#') {
            s = before_h.to_string();
        }
    }

    loop {
        while s.len() > 1 && s.ends_with('/') && !s.ends_with("://") {
            s.pop();
        }
        let lower = s.to_ascii_lowercase();
        let strip_len = if lower.ends_with("/repodata/repomd.xml") {
            Some("/repodata/repomd.xml".len())
        } else if lower.ends_with("/repomd.xml") {
            Some("/repomd.xml".len())
        } else if lower.ends_with("/repodata") {
            Some("/repodata".len())
        } else if lower.ends_with("/packages") {
            Some("/packages".len())
        } else {
            None
        };

        if let Some(n) = strip_len {
            let candidate = &s[..s.len() - n];
            if !candidate.is_empty() && !candidate.ends_with("://") {
                s = candidate.to_string();
                continue;
            }
        }
        break;
    }
    s
}

/// Automatically infers a clean `(repo_id, display_name)` when a user pastes a URL
/// without filling in `repo_id`.
pub fn infer_repo_id_and_name(raw_url: &str) -> (String, String) {
    let norm = normalize_repo_base_url(raw_url);
    let lower = norm.to_ascii_lowercase();
    if lower.contains("download.docker.com/linux/centos") || lower.contains("{docker_centos_url}") {
        return (
            "docker-ce-centos".to_string(),
            "Docker CE Stable (CentOS/RHEL)".to_string(),
        );
    }
    if lower.contains("download.docker.com/linux/rhel") || lower.contains("{docker_base_url}") {
        return (
            "docker-ce-rhel".to_string(),
            "Docker CE Stable (RHEL)".to_string(),
        );
    }
    if lower.contains("developer.download.nvidia.com/compute/cuda")
        || lower.contains("{cuda_repo_url}")
    {
        return (
            "nvidia-cuda".to_string(),
            "NVIDIA CUDA Repository".to_string(),
        );
    }
    if lower.contains("libnvidia-container") || lower.contains("nvidia-container-toolkit") {
        return (
            "nvidia-container-toolkit".to_string(),
            "NVIDIA Container Toolkit".to_string(),
        );
    }
    if lower.contains("pkgs.k8s.io") {
        return ("kubernetes".to_string(), "Kubernetes Official RPM Repo".to_string());
    }
    if lower.contains("fedoraproject") || lower.contains("/epel/") || lower.contains("{epel_base_url}") {
        return ("epel".to_string(), "Fedora EPEL Repository".to_string());
    }

    let without_scheme = norm
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(norm.as_str());
    let segs: Vec<&str> = without_scheme
        .split('/')
        .filter(|p| !p.is_empty() && !p.starts_with('{') && !p.starts_with('$'))
        .collect();

    let slug_raw = if segs.len() >= 2 {
        let host_part = segs[0].split('.').next().unwrap_or("repo");
        let tail = segs[segs.len() - 1];
        format!("{}-{}", host_part, tail)
    } else if let Some(last) = segs.last() {
        (*last).to_string()
    } else {
        "custom-repo".to_string()
    };

    let mut repo_id = String::new();
    for ch in slug_raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            repo_id.push(ch.to_ascii_lowercase());
        } else if !repo_id.ends_with('-') {
            repo_id.push('-');
        }
    }
    let repo_id = repo_id.trim_matches('-').to_string();
    let final_id = if repo_id.is_empty() {
        "custom-repo".to_string()
    } else {
        repo_id
    };
    let display = format!("Custom Repo ({})", final_id);
    (final_id, display)
}

impl RepoEntryConfig {
    pub fn new(
        repo_id: impl Into<String>,
        name: impl Into<String>,
        source_url: impl Into<String>,
        priority: i32,
        enabled: bool,
    ) -> Self {
        let raw_id = repo_id.into();
        let raw_name = name.into();
        let source_url = normalize_repo_base_url(&source_url.into());
        let (inferred_id, inferred_name) = infer_repo_id_and_name(&source_url);
        let repo_id = if raw_id.trim().is_empty() {
            inferred_id
        } else {
            raw_id.trim().to_string()
        };
        let name = if raw_name.trim().is_empty() {
            inferred_name
        } else {
            raw_name.trim().to_string()
        };
        let category = infer_repo_category(&repo_id, &source_url);
        Self {
            repo_id,
            name,
            source_url,
            priority,
            enabled,
            category,
            gpgkey: String::new(),
        }
    }

    pub fn with_meta(mut self, category: impl Into<String>, gpgkey: impl Into<String>) -> Self {
        self.category = category.into();
        self.gpgkey = gpgkey.into();
        self
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let raw_source_url = {
            let s = v.get_str("source_url");
            if s.is_empty() {
                v.get_str("url")
            } else {
                s
            }
        };
        let source_url = normalize_repo_base_url(&raw_source_url);
        if source_url.is_empty() {
            return None;
        }
        let (inferred_id, inferred_name) = infer_repo_id_and_name(&source_url);
        let raw_id = v.get_str("repo_id").trim().to_string();
        let repo_id = if raw_id.is_empty() { inferred_id } else { raw_id };
        let name = {
            let n = v.get_str("name");
            if n.trim().is_empty() {
                inferred_name
            } else {
                n.trim().to_string()
            }
        };
        let p = v.get_f64("priority") as i32;
        let priority = if p == 0 { 50 } else { p };
        let enabled = v.get("enabled").and_then(|b| b.as_bool()).unwrap_or(true);
        let category = {
            let c = v.get_str("category");
            if c.trim().is_empty() {
                infer_repo_category(&repo_id, &source_url)
            } else {
                c.trim().to_string()
            }
        };
        let gpgkey = v.get_str("gpgkey").trim().to_string();
        Some(Self {
            repo_id,
            name,
            source_url,
            priority,
            enabled,
            category,
            gpgkey,
        })
    }

    pub fn to_json(&self, resolved_url: &str) -> JsonValue {
        obj(vec![
            ("repo_id", JsonValue::String(self.repo_id.clone())),
            ("name", JsonValue::String(self.name.clone())),
            ("source_url", JsonValue::String(self.source_url.clone())),
            ("resolved_url", JsonValue::String(resolved_url.to_string())),
            ("priority", JsonValue::Number(self.priority as f64)),
            ("enabled", JsonValue::Bool(self.enabled)),
            ("category", JsonValue::String(self.category.clone())),
            ("gpgkey", JsonValue::String(self.gpgkey.clone())),
        ])
    }
}

pub fn infer_repo_category(repo_id: &str, url: &str) -> String {
    let lower = format!("{} {}", repo_id.to_ascii_lowercase(), url.to_ascii_lowercase());
    if lower.contains("nvidia") || lower.contains("cuda") {
        "nvidia".to_string()
    } else if lower.contains("docker") || lower.contains("containerd") {
        "docker".to_string()
    } else if lower.contains("k8s") || lower.contains("kubernetes") {
        "kubernetes".to_string()
    } else if lower.contains("epel") || lower.contains("fedoraproject") {
        "epel".to_string()
    } else if lower.contains("ubi") || lower.contains("redhat.com") || lower.contains("{default_base_url}") {
        "redhat".to_string()
    } else if !url.starts_with("http://")
        && !url.starts_with("https://")
        && !url.starts_with('{')
        && !url.starts_with('$')
    {
        "local".to_string()
    } else {
        "custom".to_string()
    }
}

#[derive(Debug, Clone)]
pub struct RepoServerConfig {
    pub settings: RepoConnectionSettings,
    pub repositories: Vec<RepoEntryConfig>,
}

impl RepoServerConfig {
    /// Canonical built-in external & 3rd-party RPM repository presets:
    /// - Red Hat UBI 9 (`ubi9-codeready`, `ubi9-baseos`, `ubi9-appstream`)
    /// - Fedora EPEL (`epel`)
    /// - Docker CE Stable (`docker-ce-stable`: `docker-ce`, `docker-ce-cli`, `containerd.io`, `docker-compose-plugin`)
    /// - NVIDIA CUDA & GPU Drivers (`nvidia-cuda`: `cuda`, `cuda-drivers`, `kmod-nvidia*`, `cublas`, `nccl`)
    pub fn builtin_external_presets(enabled_by_default: bool) -> Vec<RepoEntryConfig> {
        vec![
            RepoEntryConfig::new(
                "ubi9-codeready",
                "Red Hat UBI 9 CodeReady Builder (External)",
                "{default_base_url}/codeready-builder/os",
                35,
                enabled_by_default,
            )
            .with_meta("redhat", ""),
            RepoEntryConfig::new(
                "ubi9-baseos",
                "Red Hat UBI 9 BaseOS (External)",
                "{default_base_url}/baseos/os",
                40,
                enabled_by_default,
            )
            .with_meta("redhat", ""),
            RepoEntryConfig::new(
                "ubi9-appstream",
                "Red Hat UBI 9 AppStream (External)",
                "{default_base_url}/appstream/os",
                45,
                enabled_by_default,
            )
            .with_meta("redhat", ""),
            RepoEntryConfig::new(
                "epel",
                "Fedora EPEL $releasever Everything",
                "{epel_base_url}/$basearch",
                50,
                enabled_by_default,
            )
            .with_meta("epel", ""),
            RepoEntryConfig::new(
                "docker-ce-stable",
                "Docker CE Stable (CentOS/RHEL $releasever $basearch)",
                "{docker_centos_url}/$releasever/$basearch/stable",
                55,
                enabled_by_default,
            )
            .with_meta("docker", "{docker_centos_url}/gpg"),
            RepoEntryConfig::new(
                "docker-ce-rhel",
                "Docker CE Stable (RHEL Dedicated $releasever $basearch)",
                "{docker_base_url}/$releasever/$basearch/stable",
                56,
                false,
            )
            .with_meta("docker", "{docker_base_url}/gpg"),
            RepoEntryConfig::new(
                "nvidia-cuda",
                "NVIDIA CUDA & GPU Drivers (RHEL $releasever / $cuda_arch)",
                "{cuda_repo_url}",
                60,
                enabled_by_default,
            )
            .with_meta("nvidia", "{cuda_repo_url}/D42D0685.pub"),
        ]
    }

    pub fn default_with_local_and_presets(local_repo_dir: Option<&Path>) -> Self {
        let mut repos = Vec::new();
        if let Some(dir) = local_repo_dir {
            if let Ok(entries) = fs::read_dir(dir) {
                for e in entries.flatten() {
                    let p = e.path();
                    let name = e.file_name().to_string_lossy().to_string();
                    if p.is_dir() && !name.starts_with('.') {
                        let prio = if name.eq_ignore_ascii_case("BaseOS") {
                            10
                        } else if name.eq_ignore_ascii_case("AppStream") {
                            20
                        } else {
                            30
                        };
                        repos.push(
                            RepoEntryConfig::new(
                                name.clone(),
                                format!("Local {} Repository", name),
                                p.to_string_lossy().to_string(),
                                prio,
                                true,
                            )
                            .with_meta("local", ""),
                        );
                    }
                }
            }
        }
        repos.extend(Self::builtin_external_presets(false));
        repos.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.repo_id.cmp(&b.repo_id)));

        Self {
            settings: RepoConnectionSettings::default(),
            repositories: repos,
        }
    }

    pub fn load_or_init(config_path: &Path, local_repo_dir: Option<&Path>) -> Result<Self, String> {
        if config_path.is_file() {
            let raw = fs::read_to_string(config_path)
                .map_err(|e| format!("read repo config {}: {}", config_path.display(), e))?;
            let val = json::parse(&raw)
                .map_err(|e| format!("parse repo config {}: {}", config_path.display(), e))?;
            let settings = val
                .get("settings")
                .map(RepoConnectionSettings::from_json)
                .unwrap_or_else(|| RepoConnectionSettings::from_json(&val));
            let repositories = val
                .get("repositories")
                .and_then(|a| a.as_array())
                .map(|arr| arr.iter().filter_map(RepoEntryConfig::from_json).collect())
                .unwrap_or_default();
            Ok(Self {
                settings,
                repositories,
            })
        } else {
            let cfg = Self::default_with_local_and_presets(local_repo_dir);
            cfg.save(config_path)?;
            Ok(cfg)
        }
    }

    pub fn save(&self, config_path: &Path) -> Result<(), String> {
        if let Some(parent) = config_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create config dir {}: {}", parent.display(), e))?;
            }
        }
        let payload = obj(vec![
            ("settings", self.settings.to_json()),
            (
                "repositories",
                JsonValue::Array(
                    self.repositories
                        .iter()
                        .map(|r| r.to_json(&self.resolve_url(&r.source_url)))
                        .collect(),
                ),
            ),
        ])
        .to_json_pretty();

        let tmp = config_path.with_extension("json.tmp");
        fs::write(&tmp, payload)
            .map_err(|e| format!("write temp config {}: {}", tmp.display(), e))?;
        fs::rename(&tmp, config_path)
            .map_err(|e| format!("atomic save config {}: {}", config_path.display(), e))?;
        Ok(())
    }

    /// Expands mirror base URLs and DNF/YUM variables (`{default_base_url}`, `{docker_base_url}`,
    /// `{cuda_repo_url}`, `{epel_base_url}`, `$BASE_URL`, `$releasever`, `{releasever}`,
    /// `$basearch`, `{basearch}`, `$cuda_arch`, `{cuda_arch}`).
    pub fn resolve_url(&self, raw_url: &str) -> String {
        let base = self.settings.default_base_url.trim_end_matches('/');
        let docker_centos = self.settings.docker_centos_url.trim_end_matches('/');
        let docker_base = self.settings.docker_base_url.trim_end_matches('/');
        let cuda_url = self.settings.active_cuda_repo_url();
        let epel_base = self.settings.epel_base_url.trim_end_matches('/');
        let rel = self.settings.releasever.trim();
        let arch = self.settings.basearch.trim();
        let cuda_arch = self.settings.cuda_arch();

        let expanded = raw_url
            .replace("{default_base_url}", base)
            .replace("$BASE_URL", base)
            .replace("{docker_centos_url}", docker_centos)
            .replace("{docker_base_url}", docker_base)
            .replace("{cuda_repo_url}", cuda_url)
            .replace("{epel_base_url}", epel_base)
            .replace("{releasever}", rel)
            .replace("$releasever", rel)
            .replace("{basearch}", arch)
            .replace("$basearch", arch)
            .replace("{cuda_arch}", cuda_arch)
            .replace("$cuda_arch", cuda_arch);
        normalize_repo_base_url(&expanded)
    }

    /// Registers any missing built-in presets (or filtered preset IDs) without overwriting
    /// existing user-configured repositories. Returns number of newly added entries.
    pub fn ensure_presets(&mut self, filter_ids: &[String], enabled: bool) -> usize {
        let mut added = 0usize;
        for preset in Self::builtin_external_presets(enabled) {
            if !filter_ids.is_empty() && !filter_ids.contains(&preset.repo_id) {
                continue;
            }
            if !self.repositories.iter().any(|r| r.repo_id == preset.repo_id) {
                self.repositories.push(preset);
                added += 1;
            }
        }
        if added > 0 {
            self.repositories.sort_by(|a, b| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| a.repo_id.cmp(&b.repo_id))
            });
        }
        added
    }

    pub fn upsert_repo(&mut self, entry: RepoEntryConfig) {
        if let Some(existing) = self
            .repositories
            .iter_mut()
            .find(|r| r.repo_id == entry.repo_id)
        {
            *existing = entry;
        } else {
            self.repositories.push(entry);
        }
        self.repositories
            .sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.repo_id.cmp(&b.repo_id)));
    }

    pub fn set_enabled(&mut self, repo_id: &str, enabled: bool) -> bool {
        if let Some(r) = self.repositories.iter_mut().find(|r| r.repo_id == repo_id) {
            r.enabled = enabled;
            true
        } else {
            false
        }
    }

    pub fn remove_repo(&mut self, repo_id: &str) -> bool {
        let before = self.repositories.len();
        self.repositories.retain(|r| r.repo_id != repo_id);
        self.repositories.len() < before
    }

    pub fn to_sync_specs(&self, only_enabled: bool, filter_ids: &[String]) -> Vec<RepoSourceSpec> {
        self.repositories
            .iter()
            .filter(|r| {
                if !filter_ids.is_empty() {
                    filter_ids.contains(&r.repo_id)
                } else if only_enabled {
                    r.enabled
                } else {
                    true
                }
            })
            .map(|r| RepoSourceSpec {
                repo_id: r.repo_id.clone(),
                source_url: self.resolve_url(&r.source_url),
                priority: r.priority,
                enabled: r.enabled,
            })
            .collect()
    }

    pub fn to_json(&self, config_path: &str) -> JsonValue {
        obj(vec![
            ("config_path", JsonValue::String(config_path.to_string())),
            ("settings", self.settings.to_json()),
            (
                "repositories",
                JsonValue::Array(
                    self.repositories
                        .iter()
                        .map(|r| r.to_json(&self.resolve_url(&r.source_url)))
                        .collect(),
                ),
            ),
        ])
    }
}

/// Parses standard RHEL/DNF `/etc/yum.repos.d/*.repo` INI content (such as `docker-ce.repo`,
/// `cuda-rhel9.repo`, `nvidia-container-toolkit.repo`, or `epel.repo`) into `RepoEntryConfig` entries.
///
/// Automatically skips `-debuginfo` and `-source` sections unless `include_debug_source` is `true`.
pub fn parse_yum_repo_ini(
    raw_ini: &str,
    include_debug_source: bool,
) -> Result<Vec<RepoEntryConfig>, String> {
    #[derive(Default)]
    struct RawSection {
        id: String,
        name: String,
        baseurl: String,
        enabled: Option<bool>,
        priority: Option<i32>,
        gpgkey: String,
    }

    let mut sections: Vec<RawSection> = Vec::new();
    let mut current: Option<RawSection> = None;
    let mut last_key = String::new();

    for raw_line in raw_ini.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
            if let Some(sec) = current.take() {
                sections.push(sec);
            }
            let sec_id = trimmed[1..trimmed.len() - 1].trim().to_string();
            current = Some(RawSection {
                id: sec_id,
                ..Default::default()
            });
            last_key.clear();
            continue;
        }

        let Some(ref mut sec) = current else {
            continue;
        };

        // Handle indented multi-line continuation (common for `baseurl` and `gpgkey` in `.repo` files)
        if (raw_line.starts_with(' ') || raw_line.starts_with('\t')) && !trimmed.contains('=') {
            match last_key.as_str() {
                "baseurl" if sec.baseurl.is_empty() => {
                    sec.baseurl = trimmed.split_whitespace().next().unwrap_or("").to_string();
                }
                "gpgkey" if sec.gpgkey.is_empty() => {
                    sec.gpgkey = trimmed.split_whitespace().next().unwrap_or("").to_string();
                }
                _ => {}
            }
            continue;
        }

        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            last_key = key.clone();
            match key.as_str() {
                "name" => sec.name = val.to_string(),
                "baseurl" => {
                    if let Some(first_url) = val.split_whitespace().next() {
                        if !first_url.is_empty() {
                            sec.baseurl = first_url.to_string();
                        }
                    }
                }
                "enabled" => {
                    sec.enabled = Some(matches!(
                        val.to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes"
                    ));
                }
                "priority" => {
                    if let Ok(p) = val.parse::<i32>() {
                        sec.priority = Some(p.max(1));
                    }
                }
                "gpgkey" => {
                    if let Some(first_key) = val.split_whitespace().next() {
                        sec.gpgkey = first_key.to_string();
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(sec) = current.take() {
        sections.push(sec);
    }

    let mut out = Vec::new();
    for sec in sections {
        if sec.id.is_empty() || sec.baseurl.is_empty() {
            continue;
        }
        let id_lower = sec.id.to_ascii_lowercase();
        let is_debug_or_src = id_lower.ends_with("-debuginfo")
            || id_lower.ends_with("-debug")
            || id_lower.ends_with("-source")
            || id_lower.contains("-debuginfo-")
            || id_lower.contains("-source-");
        if is_debug_or_src && !include_debug_source {
            continue;
        }

        let enabled = sec.enabled.unwrap_or(true);
        let category = infer_repo_category(&sec.id, &sec.baseurl);
        let default_prio = match category.as_str() {
            "redhat" => 40,
            "epel" => 50,
            "docker" => 55,
            "nvidia" => 60,
            _ => 65,
        };
        let name = if sec.name.is_empty() {
            sec.id.clone()
        } else {
            sec.name
        };

        out.push(RepoEntryConfig {
            repo_id: sec.id,
            name,
            source_url: normalize_repo_base_url(&sec.baseurl),
            priority: sec.priority.unwrap_or(default_prio),
            enabled,
            category,
            gpgkey: sec.gpgkey,
        });
    }

    if out.is_empty() {
        return Err(
            "유효한 [repo] 섹션 및 baseurl 항목을 찾을 수 없습니다 (mirrorlist 전용 항목은 baseurl을 지정해 주세요)"
                .to_string(),
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dnf_variables_and_nvidia_cuda_sbsa_arch_resolution() {
        let mut cfg = RepoServerConfig::default_with_local_and_presets(None);
        assert_eq!(cfg.settings.releasever, "9");
        assert_eq!(cfg.settings.basearch, "x86_64");

        // Verify x86_64 resolution for Docker CE, NVIDIA CUDA, and EPEL presets
        let docker_resolved = cfg.resolve_url("{docker_base_url}/$releasever/$basearch/stable");
        assert!(docker_resolved.ends_with("/linux/rhel/9/x86_64/stable"));

        let cuda_resolved = cfg.resolve_url("{cuda_repo_url}");
        assert!(cuda_resolved.ends_with("/compute/cuda/repos/rhel9/x86_64"));

        let epel_resolved = cfg.resolve_url("{epel_base_url}/$basearch");
        assert!(epel_resolved.ends_with("/pub/epel/9/Everything/x86_64"));

        // Switch architecture to ARM64 (`aarch64`): NVIDIA CUDA must automatically map to `sbsa`!
        cfg.settings.basearch = "aarch64".to_string();
        assert_eq!(cfg.settings.cuda_arch(), "sbsa");
        assert!(
            cfg.resolve_url("{docker_base_url}/$releasever/$basearch/stable")
                .ends_with("/linux/rhel/9/aarch64/stable")
        );
        assert!(
            cfg.resolve_url("{cuda_repo_url}")
                .ends_with("/compute/cuda/repos/rhel9/sbsa")
        );
    }

    #[test]
    fn test_parse_docker_and_nvidia_yum_repo_ini() {
        let raw_ini = r#"
[docker-ce-stable]
name=Docker CE Stable - $basearch
baseurl={docker_base_url}/$releasever/$basearch/stable
enabled=1
gpgcheck=1

[docker-ce-stable-debuginfo]
name=Docker CE Stable - Debuginfo $basearch
baseurl={docker_base_url}/$releasever/debug-$basearch/stable
enabled=0

[docker-ce-nightly]
name=Docker CE Nightly - $basearch
baseurl={docker_base_url}/$releasever/$basearch/nightly
enabled=0

[cuda-rhel9-x86_64]
name=cuda-rhel9-x86_64
baseurl={cuda_repo_url}
enabled=1
gpgcheck=1
gpgkey={cuda_repo_url}/D42D0685.pub

[nvidia-container-toolkit]
name=nvidia-container-toolkit
baseurl=/mnt/mirror/libnvidia-container/stable/rpm/$basearch
enabled=1
"#;

        let parsed = parse_yum_repo_ini(raw_ini, false).expect("parse .repo ini");
        // `-debuginfo` skipped automatically; 4 valid repos parsed
        assert_eq!(parsed.len(), 4);

        assert_eq!(parsed[0].repo_id, "docker-ce-stable");
        assert_eq!(parsed[0].category, "docker");
        assert!(parsed[0].enabled);

        assert_eq!(parsed[1].repo_id, "docker-ce-nightly");
        assert!(!parsed[1].enabled);

        assert_eq!(parsed[2].repo_id, "cuda-rhel9-x86_64");
        assert_eq!(parsed[2].category, "nvidia");
        assert!(parsed[2].gpgkey.ends_with("D42D0685.pub"));

        assert_eq!(parsed[3].repo_id, "nvidia-container-toolkit");
        assert_eq!(parsed[3].category, "nvidia");
    }

    #[test]
    fn test_repodata_suffix_normalization_and_auto_repo_id_inference() {
        let docker_root = "https://download.docker.com/linux/centos/9/x86_64/stable/";
        let pasted = format!("{}repodata/", docker_root);
        let norm = normalize_repo_base_url(&pasted);
        assert_eq!(norm, docker_root.trim_end_matches('/'));

        let cuda_root = "https://developer.download.nvidia.com/compute/cuda/repos/rhel9/x86_64/";
        let cuda_pasted = format!("{}repodata/repomd.xml", cuda_root);
        assert_eq!(
            normalize_repo_base_url(&cuda_pasted),
            cuda_root.trim_end_matches('/')
        );

        // Verify from_json succeeds even when repo_id is omitted and URL ends with /repodata/
        let entry = RepoEntryConfig::from_json(&obj(vec![(
            "source_url",
            JsonValue::String(pasted),
        )]))
        .expect("auto-inferred repo entry");
        assert_eq!(entry.repo_id, "docker-ce-centos");
        assert_eq!(entry.category, "docker");
        assert_eq!(entry.source_url, docker_root.trim_end_matches('/'));
    }
}
