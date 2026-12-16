//! Persistent, hot-editable external & local RPM repository configuration (`repos.json`).
//!
//! Supports `{default_base_url}` / `$BASE_URL` template expansion so operators can switch
//! upstream mirrors (e.g., Red Hat Public UBI CDN <-> corporate Nexus / Pulp / Satellite)
//! by changing a single server setting or editing `data/config/repos.json`.

use std::fs;
use std::path::{Path, PathBuf};

use rhel_core::json::{self, obj, JsonValue};
use rhel_core::storage_path::{safe_join, StorageName};

use crate::sync::RepoSourceSpec;

#[derive(Debug, Clone)]
pub struct RepoConnectionSettings {
    pub default_base_url: String,
    pub timeout_secs: u64,
    pub verify_tls: bool,
    pub proxy_url: String,
    pub user_agent: String,
    pub auto_sync_on_startup: bool,
}

impl Default for RepoConnectionSettings {
    fn default() -> Self {
        Self {
            default_base_url: "https://cdn-ubi.redhat.com/content/public/ubi/dist/ubi9/9/x86_64"
                .to_string(),
            timeout_secs: 30,
            verify_tls: true,
            proxy_url: String::new(),
            user_agent: "rhel-manager-repocache/0.4".to_string(),
            auto_sync_on_startup: false,
        }
    }
}

impl RepoConnectionSettings {
    pub fn from_json(v: &JsonValue) -> Self {
        let def = Self::default();
        let base = v.get_str("default_base_url");
        let timeout = v.get_f64("timeout_secs") as u64;
        let ua = v.get_str("user_agent");
        Self {
            default_base_url: if base.trim().is_empty() {
                def.default_base_url
            } else {
                base.trim().trim_end_matches('/').to_string()
            },
            timeout_secs: if timeout == 0 {
                def.timeout_secs
            } else {
                timeout.max(3)
            },
            verify_tls: v
                .get("verify_tls")
                .and_then(|b| b.as_bool())
                .unwrap_or(true),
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
                JsonValue::String(self.default_base_url.clone()),
            ),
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
}

impl RepoEntryConfig {
    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let repo_id = v.get_str("repo_id");
        rhel_core::storage_path::StorageName::new(&repo_id).ok()?;
        let source_url = {
            let s = v.get_str("source_url");
            if s.is_empty() {
                v.get_str("url")
            } else {
                s
            }
        }
        .trim()
        .to_string();
        if source_url.is_empty() {
            return None;
        }
        let name = {
            let n = v.get_str("name");
            if n.trim().is_empty() {
                repo_id.clone()
            } else {
                n.trim().to_string()
            }
        };
        let p = v.get_f64("priority") as i32;
        let priority = if p == 0 { 50 } else { p };
        let enabled = v.get("enabled").and_then(|b| b.as_bool()).unwrap_or(true);
        Some(Self {
            repo_id,
            name,
            source_url,
            priority,
            enabled,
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
        ])
    }
}

#[derive(Debug, Clone)]
pub struct RepoServerConfig {
    pub settings: RepoConnectionSettings,
    pub repositories: Vec<RepoEntryConfig>,
}

impl RepoServerConfig {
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
                        repos.push(RepoEntryConfig {
                            repo_id: name.clone(),
                            name: format!("Local {} Repository", name),
                            source_url: p.to_string_lossy().to_string(),
                            priority: prio,
                            enabled: true,
                        });
                    }
                }
            }
        }
        repos.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.repo_id.cmp(&b.repo_id))
        });

        // Pre-configured external RHEL 9 / UBI 9 / 3rd-party repositories using `{default_base_url}`
        repos.push(RepoEntryConfig {
            repo_id: "ubi9-codeready".to_string(),
            name: "Red Hat UBI 9 CodeReady Builder (External)".to_string(),
            source_url: "{default_base_url}/codeready-builder/os".to_string(),
            priority: 35,
            enabled: false,
        });
        repos.push(RepoEntryConfig {
            repo_id: "ubi9-baseos".to_string(),
            name: "Red Hat UBI 9 BaseOS (External)".to_string(),
            source_url: "{default_base_url}/baseos/os".to_string(),
            priority: 40,
            enabled: false,
        });
        repos.push(RepoEntryConfig {
            repo_id: "ubi9-appstream".to_string(),
            name: "Red Hat UBI 9 AppStream (External)".to_string(),
            source_url: "{default_base_url}/appstream/os".to_string(),
            priority: 45,
            enabled: false,
        });
        repos.push(RepoEntryConfig {
            repo_id: "cuda-rhel9".to_string(),
            name: "NVIDIA CUDA RHEL 9 (External)".to_string(),
            source_url: "https://developer.download.nvidia.com/compute/cuda/repos/rhel9/x86_64"
                .to_string(),
            priority: 40,
            enabled: false,
        });
        repos.push(RepoEntryConfig {
            repo_id: "docker".to_string(),
            name: "Docker CE RHEL/CentOS 9 (External)".to_string(),
            source_url: "https://download.docker.com/linux/centos/9/x86_64/stable/".to_string(),
            priority: 40,
            enabled: false,
        });
        repos.push(RepoEntryConfig {
            repo_id: "k8s-1.37".to_string(),
            name: "Kubernetes v1.37 (External)".to_string(),
            source_url: "https://pkgs.k8s.io/core:/stable:/v1.37/rpm/".to_string(),
            priority: 40,
            enabled: false,
        });
        repos.push(RepoEntryConfig {
            repo_id: "el9-baseos".to_string(),
            name: "EL9 전체 BaseOS (AlmaLinux 9 호환)".to_string(),
            source_url: "https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os".to_string(),
            priority: 55,
            enabled: false,
        });
        repos.push(RepoEntryConfig {
            repo_id: "el9-appstream".to_string(),
            name: "EL9 전체 AppStream (AlmaLinux 9 호환)".to_string(),
            source_url: "https://repo.almalinux.org/almalinux/9/AppStream/x86_64/os".to_string(),
            priority: 60,
            enabled: false,
        });
        repos.push(RepoEntryConfig {
            repo_id: "el9-crb".to_string(),
            name: "EL9 전체 CRB (AlmaLinux 9 호환)".to_string(),
            source_url: "https://repo.almalinux.org/almalinux/9/CRB/x86_64/os".to_string(),
            priority: 65,
            enabled: false,
        });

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

    pub fn resolve_url(&self, raw_url: &str) -> String {
        let base = self.settings.default_base_url.trim_end_matches('/');
        raw_url
            .replace("{default_base_url}", base)
            .replace("$BASE_URL", base)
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
        self.repositories.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.repo_id.cmp(&b.repo_id))
        });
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredMirrorRepo {
    pub repo_id: String,
    pub name: String,
    pub repo_path: PathBuf,
    pub source_url: String,
    pub priority: i32,
    pub published: Option<bool>,
    pub selected_packages: Option<u64>,
    pub finished_at: String,
    pub upstream_revision: String,
}

impl DiscoveredMirrorRepo {
    pub fn to_entry_config(&self, enabled: bool) -> RepoEntryConfig {
        RepoEntryConfig {
            repo_id: self.repo_id.clone(),
            name: self.name.clone(),
            source_url: self.source_url.clone(),
            priority: self.priority,
            enabled,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("repo_id", JsonValue::String(self.repo_id.clone())),
            ("name", JsonValue::String(self.name.clone())),
            (
                "repo_path",
                JsonValue::String(self.repo_path.to_string_lossy().to_string()),
            ),
            ("source_url", JsonValue::String(self.source_url.clone())),
            ("priority", JsonValue::Number(self.priority as f64)),
            (
                "published",
                self.published
                    .map(JsonValue::Bool)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "selected_packages",
                self.selected_packages
                    .map(|n| JsonValue::Number(n as f64))
                    .unwrap_or(JsonValue::Null),
            ),
            ("finished_at", JsonValue::String(self.finished_at.clone())),
            (
                "upstream_revision",
                JsonValue::String(self.upstream_revision.clone()),
            ),
        ])
    }
}

pub fn mirror_repo_priority(repo_id: &str) -> i32 {
    let lower = repo_id.to_ascii_lowercase();
    let is_eus = lower.contains("-eus-") || lower.ends_with("-eus");
    if lower.contains("baseos") {
        if is_eus {
            12
        } else {
            10
        }
    } else if lower.contains("appstream") {
        if is_eus {
            22
        } else {
            20
        }
    } else if lower.contains("codeready-builder") || lower.contains("-crb") || lower == "crb" {
        30
    } else if lower.starts_with("epel-") || lower == "epel" {
        40
    } else if lower.starts_with("cuda-")
        || lower.starts_with("doca-")
        || lower.starts_with("docker-")
        || lower.starts_with("k8s-")
        || lower.starts_with("pgdg-")
        || lower.starts_with("temurin-")
        || lower.starts_with("nodesource-")
        || lower.starts_with("nvidia-")
    {
        50
    } else {
        100
    }
}

/// Safely scans `<mirror_root>/repos/<id>/` for published local RPM repositories.
/// Validates each `<id>` with `StorageName`, rejects symlinks at root/repos/entry/repomd,
/// requires `repodata/repomd.xml`, reads optional `<mirror_root>/state/<id>.report.json`
/// metadata, skips entries with `"published": false`, and assigns priority rankings.
pub fn discover_local_mirror_repos(
    mirror_root: &Path,
) -> Result<Vec<DiscoveredMirrorRepo>, String> {
    let root_meta = fs::symlink_metadata(mirror_root)
        .map_err(|e| format!("mirror root {}: {}", mirror_root.display(), e))?;
    if root_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked mirror root {}",
            mirror_root.display()
        ));
    }
    if !root_meta.is_dir() {
        return Err(format!(
            "mirror root {} is not a directory",
            mirror_root.display()
        ));
    }

    let state_dir = safe_join(mirror_root, ["state"]).ok().filter(|p| {
        fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
    });

    // Support 3 air-gap layouts:
    //  1) Standard NAS/EL-Manager layout: <root>/repos/<repo_id>/repodata/repomd.xml
    //  2) Single direct repo directory:    <root>/repodata/repomd.xml
    //  3) ISO / grouped subdir layout:     <root>/<subdir>/repodata/repomd.xml (e.g. BaseOS, AppStream)
    let repos_subdir = safe_join(mirror_root, ["repos"]).ok();
    let has_repos_subdir = repos_subdir.as_ref().is_some_and(|p| {
        fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
    });
    let direct_repomd = safe_join(mirror_root, ["repodata", "repomd.xml"]).ok();
    let is_direct_repo = direct_repomd.as_ref().is_some_and(|p| {
        fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
    });

    let mut candidate_dirs: Vec<(String, PathBuf)> = Vec::new();
    if has_repos_subdir {
        let repos_dir = repos_subdir.unwrap();
        let entries = fs::read_dir(&repos_dir)
            .map_err(|e| format!("read mirror repos {}: {}", repos_dir.display(), e))?;
        for entry in entries.flatten() {
            let Some(id) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if StorageName::new(&id).is_err() {
                continue;
            }
            let Ok(repo_dir) = safe_join(&repos_dir, [id.as_str()]) else {
                continue;
            };
            candidate_dirs.push((id, repo_dir));
        }
    } else if is_direct_repo {
        let raw_id = mirror_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("local-mirror")
            .to_string();
        let id = if StorageName::new(&raw_id).is_ok() {
            raw_id
        } else {
            "local-mirror".to_string()
        };
        candidate_dirs.push((id, mirror_root.to_path_buf()));
    } else {
        let entries = fs::read_dir(mirror_root)
            .map_err(|e| format!("read mirror root {}: {}", mirror_root.display(), e))?;
        for entry in entries.flatten() {
            let Some(id) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if StorageName::new(&id).is_err() {
                continue;
            }
            let Ok(repo_dir) = safe_join(mirror_root, [id.as_str()]) else {
                continue;
            };
            candidate_dirs.push((id, repo_dir));
        }
        let has_any_repomd = candidate_dirs.iter().any(|(_, d)| {
            fs::symlink_metadata(d).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                && safe_join(d, ["repodata", "repomd.xml"]).ok().is_some_and(|p| {
                    fs::symlink_metadata(&p)
                        .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                })
        });
        if !has_any_repomd {
            return Err(format!(
                "missing repos directory {} and no repodata/repomd.xml found under {}",
                mirror_root.join("repos").display(),
                mirror_root.display()
            ));
        }
    }

    let mut out = Vec::new();
    for (id, repo_dir) in candidate_dirs {
        if !fs::symlink_metadata(&repo_dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            continue;
        }
        let Ok(repomd_path) = safe_join(&repo_dir, ["repodata", "repomd.xml"]) else {
            continue;
        };
        if !fs::symlink_metadata(&repomd_path)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        {
            continue;
        }

        let mut published: Option<bool> = None;
        let mut selected_packages: Option<u64> = None;
        let mut finished_at = String::new();
        let mut upstream_revision = String::new();

        if let Some(ref sdir) = state_dir {
            let report_name = format!("{id}.report.json");
            if let Ok(rpath) = safe_join(sdir, [report_name.as_str()]) {
                if fs::symlink_metadata(&rpath).is_ok_and(|m| {
                    m.is_file() && !m.file_type().is_symlink() && m.len() <= 4 * 1024 * 1024
                }) {
                    if let Ok(raw) = fs::read_to_string(&rpath) {
                        if let Ok(val) = json::parse(&raw) {
                            published = val.get("published").and_then(|v| v.as_bool());
                            selected_packages = val
                                .get("selected_packages")
                                .and_then(|v| v.as_f64())
                                .map(|n| n.max(0.0) as u64);
                            finished_at = val.get_str("finished_at");
                            upstream_revision = val.get_str("upstream_revision");
                        }
                    }
                }
            }
        }

        if published == Some(false) {
            continue;
        }

        let priority = mirror_repo_priority(&id);
        let source_url = repo_dir.to_string_lossy().to_string();
        out.push(DiscoveredMirrorRepo {
            repo_id: id.clone(),
            name: format!("Local Mirror {}", id),
            repo_path: repo_dir,
            source_url,
            priority,
            published,
            selected_packages,
            finished_at,
            upstream_revision,
        });
    }

    out.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.repo_id.cmp(&b.repo_id))
    });
    Ok(out)
}
