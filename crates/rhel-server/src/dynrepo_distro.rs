//! Dynamic Per-IP / Per-Hostname Virtual Repository Gateway & Distro Upgrade Readiness Engine
//!
//! 1. **Dynamic Virtual Repository Gateway (`/repo/dynamic/{arch}/...`)**:
//!    - Evaluates incoming DNF/YUM client requests by Client IP (IPv4 CIDR matching, e.g. `10.20.0.0/16`,
//!      `192.168.10.15/32`), enrolled Host/Agent reverse IP lookup (`TargetMeta.ip_addrs` -> `hostname` & `tags`),
//!      or explicit hostname (`/repo/by-host/{hostname}/{arch}/...`, `X-Host-Name`).
//!    - Dynamically synthesizes standards-compliant `repodata/repomd.xml` and `<sha256>-primary.xml.gz`
//!      directly from `repocache.sqlite` combining ONLY the `repo_ids` (and optional package allowlist/blocklist)
//!      assigned to that client's matched policy rule, caching generated artifacts by `(policy_sig, db_sig, arch)`.
//!    - Streams SHA-256 verified `.rpm` payloads at `/repo/dynamic/{arch}/Packages/{repo_id}/{filename}`
//!      enforcing per-client repository authorization without changing `/etc/yum.repos.d/*.repo` on hosts!
//!
//! 2. **Distro Upgrade Readiness & Inhibitor Analyzer (`analyze_distro_upgrade`)**:
//!    - Evaluates Minor Release Upgrades (`9.2 -> 9.4 / 9.5` `distro-sync`) and Major Release Upgrades
//!      (`8.x -> 9.x`, `9.x -> 10.x` `leapp` / initramfs transaction) against `repocache.sqlite`:
//!      - Separates `installonly` kernel packages (`kernel`, `kernel-core`, `kernel-modules`, `kernel-uki-virt`)
//!        from standard in-place upgrades so running fallback kernels are never overwritten.
//!      - Flags Upgrade Inhibitors: kernel module ABI lock-in (`kmod-*` / `akmod-*` missing in target repos),
//!        3rd-party / orphaned packages whose required shared libraries / capabilities vanish in target repos,
//!        and core ABI jumps (`glibc`, `systemd`, `openssl-libs`, `python3`, `rpm`, `dnf`, `redhat-release`).
//!      - Supports 1-click Dynamic Upgrade Channel Binding (pinning a specific host/IP to target release repos).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::write::GzEncoder;
use flate2::Compression;
use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::model::{AgentRecord, HostScan};
use rhel_core::rpmver::compare_evr;
use rhel_core::sha256::sha256_hex;
use rhel_repocache::query::resolve_closure_pkg_ids;
use rhel_repocache::RepoCacheStore;
use rhel_secdb_core::rpmver::check_evr_match;
use rusqlite::{params, Connection};

#[derive(Debug, Clone)]
pub struct DynamicRepoRule {
    pub rule_id: String,
    pub name: String,
    pub priority: i32,
    pub enabled: bool,
    pub cidrs: Vec<String>,
    pub host_globs: Vec<String>,
    pub tags: Vec<String>,
    pub repo_ids: Vec<String>,
    pub package_allowlist: Vec<String>,
    pub package_blocklist: Vec<String>,
    pub target_releasever: String,
    pub description: String,
}

impl DynamicRepoRule {
    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let raw_id = v.get_str("rule_id");
        let rule_id: String = raw_id
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | '.'))
            .collect();
        if rule_id.is_empty() {
            return None;
        }
        let name = {
            let n = v.get_str("name");
            if n.trim().is_empty() {
                rule_id.clone()
            } else {
                n.trim().to_string()
            }
        };
        let priority = {
            let p = v.get_f64("priority") as i32;
            if p == 0 && v.get("priority").is_none() {
                100
            } else {
                p
            }
        };
        let enabled = v.get("enabled").and_then(|b| b.as_bool()).unwrap_or(true);
        let cidrs = parse_str_list(v, "cidrs", "cidrs_csv");
        let host_globs = parse_str_list(v, "host_globs", "host_globs_csv");
        let tags = parse_str_list(v, "tags", "tags_csv");
        let repo_ids = parse_str_list(v, "repo_ids", "repo_ids_csv");
        let package_allowlist = parse_str_list(v, "package_allowlist", "package_allowlist_csv");
        let package_blocklist = parse_str_list(v, "package_blocklist", "package_blocklist_csv");
        let target_releasever = v.get_str("target_releasever").trim().to_string();
        let description = v.get_str("description").trim().to_string();

        Some(Self {
            rule_id,
            name,
            priority,
            enabled,
            cidrs,
            host_globs,
            tags,
            repo_ids,
            package_allowlist,
            package_blocklist,
            target_releasever,
            description,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("rule_id", JsonValue::String(self.rule_id.clone())),
            ("name", JsonValue::String(self.name.clone())),
            ("priority", JsonValue::Number(self.priority as f64)),
            ("enabled", JsonValue::Bool(self.enabled)),
            ("cidrs", str_array(&self.cidrs)),
            ("host_globs", str_array(&self.host_globs)),
            ("tags", str_array(&self.tags)),
            ("repo_ids", str_array(&self.repo_ids)),
            ("package_allowlist", str_array(&self.package_allowlist)),
            ("package_blocklist", str_array(&self.package_blocklist)),
            (
                "target_releasever",
                JsonValue::String(self.target_releasever.clone()),
            ),
            ("description", JsonValue::String(self.description.clone())),
        ])
    }

    fn signature(&self) -> String {
        self.to_json().to_json_string()
    }
}

#[derive(Debug, Clone)]
pub struct DynamicRepoConfig {
    pub fallback_to_enabled_repos: bool,
    pub rules: Vec<DynamicRepoRule>,
}

impl Default for DynamicRepoConfig {
    fn default() -> Self {
        Self {
            fallback_to_enabled_repos: true,
            rules: vec![
                DynamicRepoRule {
                    rule_id: "gpu-cluster-extra".to_string(),
                    name: "GPU / AI 노드 전용 확장 리포 (BaseOS + AppStream + EPEL/CUDA)".to_string(),
                    priority: 20,
                    enabled: true,
                    cidrs: vec!["10.50.0.0/16".to_string()],
                    host_globs: vec!["gpu-*".to_string(), "ai-*".to_string()],
                    tags: vec!["gpu".to_string(), "cuda".to_string()],
                    repo_ids: vec![
                        "BaseOS".to_string(),
                        "AppStream".to_string(),
                        "epel-9".to_string(),
                    ],
                    package_allowlist: Vec::new(),
                    package_blocklist: Vec::new(),
                    target_releasever: "9.4".to_string(),
                    description:
                        "10.50.0.0/16 대역 또는 gpu-* 호스트 접속 시 추가 리포까지 병합된 repomd.xml 제공"
                            .to_string(),
                },
                DynamicRepoRule {
                    rule_id: "db-subnet-kernel-freeze".to_string(),
                    name: "운영 DB 서브넷 커널 변경 잠금 정책".to_string(),
                    priority: 30,
                    enabled: true,
                    cidrs: vec!["10.30.0.0/16".to_string()],
                    host_globs: vec!["*db*".to_string()],
                    tags: vec!["database".to_string()],
                    repo_ids: vec!["BaseOS".to_string(), "AppStream".to_string()],
                    package_allowlist: Vec::new(),
                    package_blocklist: vec![
                        "kernel".to_string(),
                        "kernel-core".to_string(),
                        "kernel-modules".to_string(),
                    ],
                    target_releasever: "9.4".to_string(),
                    description:
                        "DB 호스트에는 BaseOS/AppStream만 노출하되 kernel 계열 패키지를 동적 primary.xml.gz에서 제외"
                            .to_string(),
                },
            ],
        }
    }
}

impl DynamicRepoConfig {
    pub fn load_or_init(path: &Path) -> Self {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(v) = json::parse(&raw) {
                let fallback = v
                    .get("fallback_to_enabled_repos")
                    .and_then(|b| b.as_bool())
                    .unwrap_or(true);
                let mut rules: Vec<DynamicRepoRule> = v
                    .get("rules")
                    .and_then(|a| a.as_array())
                    .map(|arr| arr.iter().filter_map(DynamicRepoRule::from_json).collect())
                    .unwrap_or_default();
                rules.sort_by_key(|r| (r.priority, r.rule_id.clone()));
                return Self {
                    fallback_to_enabled_repos: fallback,
                    rules,
                };
            }
        }
        let def = Self::default();
        let _ = def.save(path);
        def
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(p).map_err(|e| format!("create dynrepo config dir: {}", e))?;
        }
        fs::write(path, self.to_json().to_json_pretty())
            .map_err(|e| format!("write dynrepo config: {}", e))
    }

    pub fn upsert_rule(&mut self, rule: DynamicRepoRule) {
        if let Some(existing) = self.rules.iter_mut().find(|r| r.rule_id == rule.rule_id) {
            *existing = rule;
        } else {
            self.rules.push(rule);
        }
        self.rules.sort_by_key(|r| (r.priority, r.rule_id.clone()));
    }

    pub fn remove_rule(&mut self, rule_id: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.rule_id != rule_id);
        self.rules.len() != before
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            (
                "fallback_to_enabled_repos",
                JsonValue::Bool(self.fallback_to_enabled_repos),
            ),
            (
                "rules",
                JsonValue::Array(self.rules.iter().map(|r| r.to_json()).collect()),
            ),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct ClientContext {
    pub client_ip: String,
    pub hostname: String,
    pub tags: Vec<String>,
    pub os_version: String,
    pub identity_source: String,
}

#[derive(Debug, Clone)]
pub struct ResolvedDynamicPolicy {
    pub matched_rule_id: String,
    pub matched_rule_name: String,
    pub match_reason: String,
    pub repo_ids: Vec<String>,
    pub package_allowlist: Vec<String>,
    pub package_blocklist: Vec<String>,
    pub target_releasever: String,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct SynthesizedRepodata {
    pub repomd_xml: Vec<u8>,
    pub primary_filename: String,
    pub primary_gz: Vec<u8>,
    pub primary_sha256: String,
    pub open_sha256: String,
    pub package_count: usize,
    pub sample_packages: Vec<JsonValue>,
}

#[derive(Clone)]
pub struct DynamicRepoManager {
    config: Arc<RwLock<DynamicRepoConfig>>,
    config_path: PathBuf,
    cache: Arc<RwLock<BTreeMap<String, SynthesizedRepodata>>>,
}

impl DynamicRepoManager {
    pub fn open(config_path: PathBuf) -> Self {
        let cfg = DynamicRepoConfig::load_or_init(&config_path);
        Self {
            config: Arc::new(RwLock::new(cfg)),
            config_path,
            cache: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub fn get_config_view(&self) -> JsonValue {
        let cfg = self.config.read().unwrap().clone();
        obj(vec![
            (
                "config_path",
                JsonValue::String(self.config_path.to_string_lossy().to_string()),
            ),
            (
                "fallback_to_enabled_repos",
                JsonValue::Bool(cfg.fallback_to_enabled_repos),
            ),
            (
                "rules",
                JsonValue::Array(cfg.rules.iter().map(|r| r.to_json()).collect()),
            ),
        ])
    }

    pub fn upsert_rule(&self, rule: DynamicRepoRule) -> Result<JsonValue, String> {
        {
            let mut cfg = self.config.write().unwrap();
            cfg.upsert_rule(rule);
            cfg.save(&self.config_path)?;
        }
        self.invalidate_cache();
        Ok(self.get_config_view())
    }

    pub fn update_fallback(&self, fallback: bool) -> Result<JsonValue, String> {
        {
            let mut cfg = self.config.write().unwrap();
            cfg.fallback_to_enabled_repos = fallback;
            cfg.save(&self.config_path)?;
        }
        self.invalidate_cache();
        Ok(self.get_config_view())
    }

    pub fn delete_rule(&self, rule_id: &str) -> Result<JsonValue, String> {
        {
            let mut cfg = self.config.write().unwrap();
            if !cfg.remove_rule(rule_id) {
                return Err(format!("동적 리포 규칙 '{}'을(를) 찾을 수 없습니다.", rule_id));
            }
            cfg.save(&self.config_path)?;
        }
        self.invalidate_cache();
        Ok(self.get_config_view())
    }

    pub fn invalidate_cache(&self) {
        if let Ok(mut c) = self.cache.write() {
            c.clear();
        }
    }

    /// Resolves client identity by combining socket/header IP + optional hostname hint + enrolled host inventory!
    pub fn build_client_context(
        &self,
        raw_ip: &str,
        hostname_hint: Option<&str>,
        agents: &[AgentRecord],
        scans: &BTreeMap<String, HostScan>,
    ) -> ClientContext {
        let clean_ip = normalize_client_ip(raw_ip);
        let hint_host = hostname_hint.unwrap_or("").trim();

        // 1. If explicit hostname hint provided, enrich tags/os_version from enrolled agent or scan
        if !hint_host.is_empty() {
            if let Some(agt) = agents
                .iter()
                .find(|a| !a.revoked && a.hostname.eq_ignore_ascii_case(hint_host))
            {
                let ip = if clean_ip.is_empty() {
                    agt.meta.ip_addrs.first().cloned().unwrap_or_default()
                } else {
                    clean_ip
                };
                return ClientContext {
                    client_ip: ip,
                    hostname: agt.hostname.clone(),
                    tags: agt.meta.tags.clone(),
                    os_version: agt.os_version.clone(),
                    identity_source: "hostname+agent_inventory".to_string(),
                };
            }
            if let Some(sc) = scans
                .values()
                .find(|s| s.hostname.eq_ignore_ascii_case(hint_host) || s.scan_id == hint_host)
            {
                let ip = if clean_ip.is_empty() {
                    sc.meta.ip_addrs.first().cloned().unwrap_or_default()
                } else {
                    clean_ip
                };
                return ClientContext {
                    client_ip: ip,
                    hostname: sc.hostname.clone(),
                    tags: sc.meta.tags.clone(),
                    os_version: sc.os_version.clone(),
                    identity_source: "hostname+scan_inventory".to_string(),
                };
            }
            return ClientContext {
                client_ip: clean_ip,
                hostname: hint_host.to_string(),
                tags: Vec::new(),
                os_version: String::new(),
                identity_source: "explicit_hostname".to_string(),
            };
        }

        // 2. Reverse-lookup enrolled Agent or HostScan whose `meta.ip_addrs` contains `clean_ip`!
        if !clean_ip.is_empty() {
            if let Some(agt) = agents
                .iter()
                .find(|a| !a.revoked && a.meta.ip_addrs.iter().any(|ip| ip.trim() == clean_ip))
            {
                return ClientContext {
                    client_ip: clean_ip,
                    hostname: agt.hostname.clone(),
                    tags: agt.meta.tags.clone(),
                    os_version: agt.os_version.clone(),
                    identity_source: "ip_reverse_agent".to_string(),
                };
            }
            if let Some(sc) = scans
                .values()
                .find(|s| s.meta.ip_addrs.iter().any(|ip| ip.trim() == clean_ip))
            {
                return ClientContext {
                    client_ip: clean_ip,
                    hostname: sc.hostname.clone(),
                    tags: sc.meta.tags.clone(),
                    os_version: sc.os_version.clone(),
                    identity_source: "ip_reverse_scan".to_string(),
                };
            }
        }

        ClientContext {
            client_ip: clean_ip,
            hostname: String::new(),
            tags: Vec::new(),
            os_version: String::new(),
            identity_source: "client_ip_only".to_string(),
        }
    }

    /// Evaluates priority-ordered `DynamicRepoRule`s for `ctx`.
    /// Note: within a rule, all non-empty match dimensions (e.g. CIDR OR host_glob OR tag — wait:
    /// let's evaluate clearly: if a rule specifies `cidrs`, `host_globs`, or `tags`, matching ANY of
    /// the configured selectors on that rule triggers it, so an operator can list both `10.50.0.0/16`
    /// AND `gpu-*` in a single rule without failing when a client connects via IP alone!).
    pub fn resolve_policy(
        &self,
        ctx: &ClientContext,
        default_enabled_repos: &[String],
    ) -> Result<ResolvedDynamicPolicy, String> {
        let cfg = self.config.read().unwrap().clone();

        for rule in cfg.rules.iter().filter(|r| r.enabled) {
            let mut reasons = Vec::new();
            if !ctx.client_ip.is_empty() {
                for cidr in &rule.cidrs {
                    if ip_matches_cidr_or_wildcard(&ctx.client_ip, cidr) {
                        reasons.push(format!("IP/CIDR '{}' 일치 ({})", cidr, ctx.client_ip));
                        break;
                    }
                }
            }
            if !ctx.hostname.is_empty() {
                for pat in &rule.host_globs {
                    if wildcard_match_ci(pat, &ctx.hostname) {
                        reasons.push(format!("호스트 패턴 '{}' 일치 ({})", pat, ctx.hostname));
                        break;
                    }
                }
            }
            if !ctx.tags.is_empty() {
                for t in &rule.tags {
                    if ctx.tags.iter().any(|ht| ht.eq_ignore_ascii_case(t)) {
                        reasons.push(format!("호스트 태그 '{}' 일치", t));
                        break;
                    }
                }
            }

            if !reasons.is_empty() {
                let repos = if rule.repo_ids.is_empty() {
                    default_enabled_repos.to_vec()
                } else {
                    rule.repo_ids.clone()
                };
                return Ok(ResolvedDynamicPolicy {
                    matched_rule_id: rule.rule_id.clone(),
                    matched_rule_name: rule.name.clone(),
                    match_reason: reasons.join(" + "),
                    repo_ids: repos,
                    package_allowlist: rule.package_allowlist.clone(),
                    package_blocklist: rule.package_blocklist.clone(),
                    target_releasever: rule.target_releasever.clone(),
                    signature: rule.signature(),
                });
            }
        }

        if cfg.fallback_to_enabled_repos {
            let sig = format!("fallback:{:?}", default_enabled_repos);
            Ok(ResolvedDynamicPolicy {
                matched_rule_id: "default-fallback".to_string(),
                matched_rule_name: "기본 활성 리포지터리 정책 (Fallback)".to_string(),
                match_reason: "매칭된 전용 IP/호스트 규칙 없음 -> 기본 활성 리포 제공".to_string(),
                repo_ids: default_enabled_repos.to_vec(),
                package_allowlist: Vec::new(),
                package_blocklist: Vec::new(),
                target_releasever: String::new(),
                signature: sig,
            })
        } else {
            Err(format!(
                "클라이언트(ip={}, host={})에 매칭되는 동적 리포 정책이 없으며 기본 폴백이 비활성화되어 있습니다.",
                ctx.client_ip, ctx.hostname
            ))
        }
    }

    /// Synthesizes (or serves from cache) `repomd.xml` + `<sha256>-primary.xml.gz` for `policy` and `arch`.
    pub fn get_or_build_repodata(
        &self,
        repocache: &RepoCacheStore,
        policy: &ResolvedDynamicPolicy,
        arch: &str,
    ) -> Result<SynthesizedRepodata, String> {
        let eff_arch = if arch.trim().is_empty() {
            "x86_64"
        } else {
            arch.trim()
        };

        let db_fingerprint = repocache.with_conn(|conn, _| compute_repos_fingerprint(conn, &policy.repo_ids))?;
        let cache_key = sha256_hex(
            format!("{}|{}|{}", policy.signature, db_fingerprint, eff_arch).as_bytes(),
        );

        if let Ok(guard) = self.cache.read() {
            if let Some(hit) = guard.get(&cache_key) {
                return Ok(hit.clone());
            }
        }

        let built = repocache.with_conn(|conn, _| {
            synthesize_repodata_from_sqlite(conn, policy, eff_arch)
        })?;

        if let Ok(mut guard) = self.cache.write() {
            if guard.len() > 64 {
                guard.clear();
            }
            guard.insert(cache_key, built.clone());
        }
        Ok(built)
    }

    /// Produces a rich JSON simulation preview for the Web Console (showing matched rule, `repomd.xml`,
    /// package count, sample packages, and ready-to-paste `/etc/yum.repos.d/*.repo` snippet).
    pub fn preview_client_repodata(
        &self,
        repocache: &RepoCacheStore,
        ctx: &ClientContext,
        arch: &str,
        server_base_url: &str,
    ) -> Result<JsonValue, String> {
        let default_repos = repocache
            .catalog_stats()
            .map(|s| s.enabled_repos)
            .unwrap_or_default();
        let policy = self.resolve_policy(ctx, &default_repos)?;
        let repodata = self.get_or_build_repodata(repocache, &policy, arch)?;
        let eff_arch = if arch.trim().is_empty() {
            "x86_64"
        } else {
            arch.trim()
        };
        let base = server_base_url.trim_end_matches('/');
        let dnf_snippet = format!(
            "[rhel-manager-dynamic]\nname=RHEL Manager Dynamic Policy Repo ($basearch)\nbaseurl={}/repo/dynamic/$basearch\nenabled=1\ngpgcheck=0\nmetadata_expire=30\n",
            base
        );
        let host_dnf_snippet = if !ctx.hostname.is_empty() {
            format!(
                "[rhel-manager-host]\nname=RHEL Manager Host Repo ({})\nbaseurl={}/repo/by-host/{}/$basearch\nenabled=1\ngpgcheck=0\nmetadata_expire=30\n",
                ctx.hostname, base, ctx.hostname
            )
        } else {
            String::new()
        };

        Ok(obj(vec![
            (
                "client",
                obj(vec![
                    ("client_ip", JsonValue::String(ctx.client_ip.clone())),
                    ("hostname", JsonValue::String(ctx.hostname.clone())),
                    ("tags", str_array(&ctx.tags)),
                    ("os_version", JsonValue::String(ctx.os_version.clone())),
                    (
                        "identity_source",
                        JsonValue::String(ctx.identity_source.clone()),
                    ),
                ]),
            ),
            ("matched_rule_id", JsonValue::String(policy.matched_rule_id)),
            (
                "matched_rule_name",
                JsonValue::String(policy.matched_rule_name),
            ),
            ("match_reason", JsonValue::String(policy.match_reason)),
            ("exposed_repos", str_array(&policy.repo_ids)),
            (
                "target_releasever",
                JsonValue::String(policy.target_releasever),
            ),
            ("arch", JsonValue::String(eff_arch.to_string())),
            (
                "package_count",
                JsonValue::Number(repodata.package_count as f64),
            ),
            (
                "primary_filename",
                JsonValue::String(repodata.primary_filename),
            ),
            ("primary_sha256", JsonValue::String(repodata.primary_sha256)),
            ("open_sha256", JsonValue::String(repodata.open_sha256)),
            (
                "primary_gz_bytes",
                JsonValue::Number(repodata.primary_gz.len() as f64),
            ),
            (
                "repomd_xml",
                JsonValue::String(String::from_utf8_lossy(&repodata.repomd_xml).to_string()),
            ),
            (
                "sample_packages",
                JsonValue::Array(repodata.sample_packages),
            ),
            ("dnf_repo_snippet", JsonValue::String(dnf_snippet)),
            ("host_dnf_repo_snippet", JsonValue::String(host_dnf_snippet)),
        ]))
    }
}

fn compute_repos_fingerprint(conn: &Connection, repo_ids: &[String]) -> Result<String, String> {
    let mut parts = Vec::new();
    let mut stmt = conn
        .prepare("SELECT repo_id, primary_sha256, pkg_count, synced_at FROM repo_sources WHERE repo_id = ?1")
        .map_err(|e| e.to_string())?;
    for rid in repo_ids {
        if let Ok((id, sha, cnt, ts)) = stmt.query_row(params![rid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        }) {
            parts.push(format!("{}:{}:{}:{}", id, sha, cnt, ts));
        } else {
            parts.push(format!("{}:missing", rid));
        }
    }
    Ok(parts.join(";"))
}

fn synthesize_repodata_from_sqlite(
    conn: &Connection,
    policy: &ResolvedDynamicPolicy,
    arch: &str,
) -> Result<SynthesizedRepodata, String> {
    let allowed_closure: Option<BTreeSet<i64>> = if !policy.package_allowlist.is_empty() {
        Some(
            resolve_closure_pkg_ids(conn, &policy.package_allowlist, arch)
                .map_err(|e| format!("allowlist closure error: {:#}", e))?,
        )
    } else {
        None
    };

    let mut pkg_stmt = conn
        .prepare(
            "SELECT pkg_id, repo_id, name, epoch, version, release, arch,
                    srpm_name, location_href, pkg_sha256, size_bytes, summary
             FROM repo_packages
             WHERE repo_id = ?1
               AND (arch = ?2 OR arch = 'noarch' OR ?2 = 'all')
             ORDER BY name ASC, version DESC",
        )
        .map_err(|e| e.to_string())?;

    let mut prov_stmt = conn
        .prepare(
            "SELECT c.name, c.flag, c.evr
             FROM repo_pkg_provides pp
             JOIN repo_capabilities c ON c.cap_id = pp.cap_id
             WHERE pp.pkg_id = ?1",
        )
        .map_err(|e| e.to_string())?;

    let mut req_stmt = conn
        .prepare(
            "SELECT c.name, c.flag, c.evr
             FROM repo_pkg_requires pr
             JOIN repo_capabilities c ON c.cap_id = pr.cap_id
             WHERE pr.pkg_id = ?1",
        )
        .map_err(|e| e.to_string())?;

    #[allow(clippy::type_complexity)]
    let mut selected_rows: Vec<(
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        i64,
        String,
    )> = Vec::new();
    let mut seen_nevra_repo: BTreeSet<(String, String, String, String, String)> = BTreeSet::new();

    for rid in &policy.repo_ids {
        let rows = pkg_stmt
            .query_map(params![rid, arch], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, String>(11)?,
                ))
            })
            .map_err(|e| e.to_string())?;

        for r in rows {
            let row = r.map_err(|e| e.to_string())?;
            let pid = row.0;
            let name = &row.2;

            if let Some(ref allow_ids) = allowed_closure {
                if !allow_ids.contains(&pid) {
                    continue;
                }
            }
            if policy
                .package_blocklist
                .iter()
                .any(|pat| wildcard_match_ci(pat, name))
            {
                continue;
            }
            // Deduplicate identical NEVRA across overlapping repos (first repo in policy wins!)
            let key = (
                row.2.clone(),
                row.3.clone(),
                row.4.clone(),
                row.5.clone(),
                row.6.clone(),
            );
            if seen_nevra_repo.insert(key) {
                selected_rows.push(row);
            }
        }
    }

    let pkg_count = selected_rows.len();
    let mut sample_packages = Vec::new();
    let mut xml = String::with_capacity(512 + pkg_count * 420);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(&format!(
        "<metadata xmlns=\"http://linux.duke.edu/metadata/common\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"{}\">\n",
        pkg_count
    ));

    for (
        pid,
        repo_id,
        name,
        epoch,
        version,
        release,
        pkg_arch,
        srpm,
        href,
        sha256,
        size_bytes,
        summary,
    ) in selected_rows
    {
        let fname = Path::new(&href)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{}-{}-{}.{}.rpm", name, version, release, pkg_arch));
        let dyn_href = format!("Packages/{}/{}", repo_id, fname);
        let ep = if epoch.is_empty() { "0" } else { &epoch };

        if sample_packages.len() < 25 {
            sample_packages.push(obj(vec![
                ("name", JsonValue::String(name.clone())),
                ("evr", JsonValue::String(format!("{}:{}-{}", ep, version, release))),
                ("arch", JsonValue::String(pkg_arch.clone())),
                ("source_repo", JsonValue::String(repo_id.clone())),
                ("dynamic_href", JsonValue::String(dyn_href.clone())),
                ("size_bytes", JsonValue::Number(size_bytes as f64)),
            ]));
        }

        xml.push_str("  <package type=\"rpm\">\n");
        xml.push_str(&format!("    <name>{}</name>\n", xml_escape(&name)));
        xml.push_str(&format!("    <arch>{}</arch>\n", xml_escape(&pkg_arch)));
        xml.push_str(&format!(
            "    <version epoch=\"{}\" ver=\"{}\" rel=\"{}\"/>\n",
            xml_escape(ep),
            xml_escape(&version),
            xml_escape(&release)
        ));
        xml.push_str(&format!(
            "    <checksum type=\"sha256\" pkgid=\"YES\">{}</checksum>\n",
            xml_escape(&sha256)
        ));
        xml.push_str(&format!(
            "    <summary>{}</summary>\n",
            xml_escape(&summary)
        ));
        xml.push_str(&format!(
            "    <size package=\"{}\" installed=\"{}\" archive=\"{}\"/>\n",
            size_bytes.max(0),
            size_bytes.max(0),
            size_bytes.max(0)
        ));
        xml.push_str(&format!(
            "    <location href=\"{}\"/>\n",
            xml_escape(&dyn_href)
        ));
        xml.push_str("    <format>\n");
        if !srpm.is_empty() {
            xml.push_str(&format!(
                "      <rpm:sourcerpm>{}</rpm:sourcerpm>\n",
                xml_escape(&srpm)
            ));
        }

        // Emit provides
        xml.push_str("      <rpm:provides>\n");
        if let Ok(provs) = prov_stmt.query_map(params![pid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            for pr in provs.flatten() {
                append_rpm_entry_xml(&mut xml, &pr.0, &pr.1, &pr.2);
            }
        }
        xml.push_str("      </rpm:provides>\n");

        // Emit requires
        xml.push_str("      <rpm:requires>\n");
        if let Ok(reqs) = req_stmt.query_map(params![pid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            for rq in reqs.flatten() {
                append_rpm_entry_xml(&mut xml, &rq.0, &rq.1, &rq.2);
            }
        }
        xml.push_str("      </rpm:requires>\n");
        xml.push_str("    </format>\n");
        xml.push_str("  </package>\n");
    }
    xml.push_str("</metadata>\n");

    let open_bytes = xml.as_bytes();
    let open_sha = sha256_hex(open_bytes);
    let open_size = open_bytes.len();

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(open_bytes).map_err(|e| e.to_string())?;
    let primary_gz = enc.finish().map_err(|e| e.to_string())?;
    let primary_sha = sha256_hex(&primary_gz);
    let primary_fname = format!("{}-primary.xml.gz", &primary_sha[..16]);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1700000000);

    let repomd_str = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<repomd xmlns=\"http://linux.duke.edu/metadata/repo\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">\n\
  <revision>{rev}</revision>\n\
  <data type=\"primary\">\n\
    <checksum type=\"sha256\">{gz_sha}</checksum>\n\
    <open-checksum type=\"sha256\">{open_sha}</open-checksum>\n\
    <location href=\"repodata/{fname}\"/>\n\
    <timestamp>{rev}</timestamp>\n\
    <size>{gz_size}</size>\n\
    <open-size>{open_size}</open-size>\n\
  </data>\n\
</repomd>\n",
        rev = ts,
        gz_sha = primary_sha,
        open_sha = open_sha,
        fname = primary_fname,
        gz_size = primary_gz.len(),
        open_size = open_size,
    );

    Ok(SynthesizedRepodata {
        repomd_xml: repomd_str.into_bytes(),
        primary_filename: primary_fname,
        primary_gz,
        primary_sha256: primary_sha,
        open_sha256: open_sha,
        package_count: pkg_count,
        sample_packages,
    })
}

fn append_rpm_entry_xml(out: &mut String, cap_name: &str, flag: &str, evr: &str) {
    if flag.is_empty() || evr.is_empty() {
        out.push_str(&format!(
            "        <rpm:entry name=\"{}\"/>\n",
            xml_escape(cap_name)
        ));
        return;
    }
    let (ep, rest) = evr.split_once(':').unwrap_or(("0", evr));
    let (ver, rel) = match rest.split_once('-') {
        Some((v, r)) => (v, Some(r)),
        None => (rest, None),
    };
    if let Some(r) = rel {
        out.push_str(&format!(
            "        <rpm:entry name=\"{}\" flags=\"{}\" epoch=\"{}\" ver=\"{}\" rel=\"{}\"/>\n",
            xml_escape(cap_name),
            xml_escape(flag),
            xml_escape(ep),
            xml_escape(ver),
            xml_escape(r)
        ));
    } else {
        out.push_str(&format!(
            "        <rpm:entry name=\"{}\" flags=\"{}\" epoch=\"{}\" ver=\"{}\"/>\n",
            xml_escape(cap_name),
            xml_escape(flag),
            xml_escape(ep),
            xml_escape(ver)
        ));
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

// ============================================================================
// 2. Distro Upgrade Readiness & Inhibitor Analyzer (`analyze_distro_upgrade`)
// ============================================================================

const INSTALLONLY_KERNEL_PKGS: &[&str] = &[
    "kernel",
    "kernel-core",
    "kernel-modules",
    "kernel-modules-core",
    "kernel-modules-extra",
    "kernel-uki-virt",
    "kernel-rt",
    "kernel-rt-core",
];

const CORE_ABI_PKGS: &[&str] = &[
    "redhat-release",
    "rocky-release",
    "almalinux-release",
    "centos-stream-release",
    "glibc",
    "systemd",
    "openssl-libs",
    "python3",
    "python3-libs",
    "rpm",
    "dnf",
    "dbus",
    "selinux-policy",
];

pub fn analyze_distro_upgrade(
    repocache: &RepoCacheStore,
    scan: &HostScan,
    target_release: &str,
    requested_repo_ids: &[String],
) -> Result<JsonValue, String> {
    let cur_rel = if scan.os_version.trim().is_empty() {
        "9.0"
    } else {
        scan.os_version.trim()
    };
    let tgt_rel = if target_release.trim().is_empty() {
        "9.5"
    } else {
        target_release.trim()
    };

    let cur_major = parse_major_ver(cur_rel);
    let tgt_major = parse_major_ver(tgt_rel);
    let upgrade_kind = if tgt_major > cur_major && cur_major > 0 {
        "major_cross_release"
    } else if tgt_major < cur_major && tgt_major > 0 {
        "unsupported_major_downgrade"
    } else {
        "minor_inplace"
    };

    let host_arch = if scan.arch.trim().is_empty() {
        "x86_64"
    } else {
        scan.arch.trim()
    };

    repocache.with_conn(|conn, _| {
        let target_repos: Vec<String> = if requested_repo_ids.is_empty() {
            let mut stmt = conn
                .prepare("SELECT repo_id FROM repo_sources WHERE enabled = 1 ORDER BY priority ASC")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            rows.flatten().collect()
        } else {
            requested_repo_ids.to_vec()
        };

        // Load best candidate per package name across `target_repos`, plus all provided capabilities in `target_repos`
        #[derive(Clone)]
        struct TargetPkg {
            repo_id: String,
            epoch: String,
            version: String,
            release: String,
            size_bytes: u64,
        }
        impl TargetPkg {
            fn evr(&self) -> String {
                let ep = if self.epoch.is_empty() { "0" } else { &self.epoch };
                format!("{}:{}-{}", ep, self.version, self.release)
            }
        }

        let mut best_by_name: HashMap<String, TargetPkg> = HashMap::new();
        let mut target_caps: HashMap<String, Vec<String>> = HashMap::new();

        let mut pkg_q = conn
            .prepare(
                "SELECT pkg_id, name, epoch, version, release, size_bytes
                 FROM repo_packages
                 WHERE repo_id = ?1 AND (arch = ?2 OR arch = 'noarch')",
            )
            .map_err(|e| e.to_string())?;
        let mut prov_q = conn
            .prepare(
                "SELECT c.name, c.evr
                 FROM repo_pkg_provides pp
                 JOIN repo_capabilities c ON c.cap_id = pp.cap_id
                 WHERE pp.pkg_id = ?1",
            )
            .map_err(|e| e.to_string())?;

        for rid in &target_repos {
            let rows = pkg_q
                .query_map(params![rid, host_arch], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?.max(0) as u64,
                    ))
                })
                .map_err(|e| e.to_string())?;

            for row in rows.flatten() {
                let (pid, name, epoch, version, release, sz) = row;
                let cand = TargetPkg {
                    repo_id: rid.clone(),
                    epoch,
                    version,
                    release,
                    size_bytes: sz,
                };
                target_caps
                    .entry(name.clone())
                    .or_default()
                    .push(cand.evr());

                if let Ok(provs) = prov_q.query_map(params![pid], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                }) {
                    for (cname, cevr) in provs.flatten() {
                        target_caps.entry(cname).or_default().push(cevr);
                    }
                }

                let replace = match best_by_name.get(&name) {
                    None => true,
                    Some(cur) => {
                        compare_evr(
                            &cur.epoch,
                            &cur.version,
                            &cur.release,
                            &cand.epoch,
                            &cand.version,
                            &cand.release,
                        ) == Ordering::Less
                    }
                };
                if replace {
                    best_by_name.insert(name, cand);
                }
            }
        }

        let mut inhibitors: Vec<JsonValue> = Vec::new();
        let mut warnings: Vec<JsonValue> = Vec::new();
        let mut kernel_installonly_plan: Vec<JsonValue> = Vec::new();
        let mut core_transitions: Vec<JsonValue> = Vec::new();
        let mut upgrades: Vec<JsonValue> = Vec::new();
        let mut downgrades_distro_sync: Vec<JsonValue> = Vec::new();
        let mut orphaned_third_party: Vec<JsonValue> = Vec::new();
        let mut unchanged_count = 0usize;
        let mut total_download_bytes: u64 = 0;

        if upgrade_kind == "unsupported_major_downgrade" {
            inhibitors.push(obj(vec![
                ("code", JsonValue::String("MAJOR_DOWNGRADE_BLOCKED".to_string())),
                ("severity", JsonValue::String("inhibitor".to_string())),
                ("package", JsonValue::String("redhat-release".to_string())),
                (
                    "detail",
                    JsonValue::String(format!(
                        "메이저 버전 다운그레이드({} -> {})는 RHEL 인플레이스 지원 대상이 아닙니다.",
                        cur_rel, tgt_rel
                    )),
                ),
            ]));
        } else if upgrade_kind == "major_cross_release" {
            warnings.push(obj(vec![
                ("code", JsonValue::String("MAJOR_LEAPP_WORKFLOW_REQUIRED".to_string())),
                ("severity", JsonValue::String("warning".to_string())),
                ("package", JsonValue::String("leapp-upgrade".to_string())),
                (
                    "detail",
                    JsonValue::String(format!(
                        "메이저 릴리스 전환({} -> {})은 단순 dnf update가 아닌 leapp preupgrade / initramfs 트랜잭션 및 SELinux 재레이블링 절차가 필요합니다.",
                        cur_rel, tgt_rel
                    )),
                ),
            ]));
        }

        if best_by_name.is_empty() {
            inhibitors.push(obj(vec![
                ("code", JsonValue::String("EMPTY_TARGET_REPOS".to_string())),
                ("severity", JsonValue::String("inhibitor".to_string())),
                ("package", JsonValue::String("*".to_string())),
                (
                    "detail",
                    JsonValue::String(
                        "선택한 타겟 리포지터리에 동기화된 패키지 메타데이터가 없습니다. 먼저 타겟 OS 리포를 동기화하거나 미러링하세요."
                            .to_string(),
                    ),
                ),
            ]));
        }

        for inst in &scan.packages {
            let is_kernel_pkg = INSTALLONLY_KERNEL_PKGS.contains(&inst.name.as_str());
            let is_core_abi = CORE_ABI_PKGS.contains(&inst.name.as_str());
            let is_kmod = inst.name.starts_with("kmod-")
                || inst.name.starts_with("akmod-")
                || inst.name.contains("nvidia-driver");

            match best_by_name.get(&inst.name) {
                Some(tgt) => {
                    let cmp = compare_evr(
                        &inst.epoch,
                        &inst.version,
                        &inst.release,
                        &tgt.epoch,
                        &tgt.version,
                        &tgt.release,
                    );
                    match cmp {
                        Ordering::Less => {
                            total_download_bytes += tgt.size_bytes;
                            let entry = obj(vec![
                                ("name", JsonValue::String(inst.name.clone())),
                                ("repo_id", JsonValue::String(tgt.repo_id.clone())),
                                ("installed_evr", JsonValue::String(inst.evr())),
                                ("target_evr", JsonValue::String(tgt.evr())),
                                (
                                    "strategy",
                                    JsonValue::String(
                                        if is_kernel_pkg {
                                            "installonly (병행 설치 · 기존 커널 보존)"
                                        } else {
                                            "upgrade"
                                        }
                                        .to_string(),
                                    ),
                                ),
                                ("size_bytes", JsonValue::Number(tgt.size_bytes as f64)),
                            ]);
                            if is_kernel_pkg {
                                kernel_installonly_plan.push(entry.clone());
                            }
                            if is_core_abi {
                                core_transitions.push(entry.clone());
                            }
                            upgrades.push(entry);
                        }
                        Ordering::Equal => {
                            unchanged_count += 1;
                        }
                        Ordering::Greater => {
                            downgrades_distro_sync.push(obj(vec![
                                ("name", JsonValue::String(inst.name.clone())),
                                ("repo_id", JsonValue::String(tgt.repo_id.clone())),
                                ("installed_evr", JsonValue::String(inst.evr())),
                                ("target_evr", JsonValue::String(tgt.evr())),
                            ]));
                        }
                    }
                }
                None => {
                    // Package installed on host does NOT exist in `target_repos`!
                    // Check if any of its `requires` vanish when moving to `target_repos`
                    let mut broken_reqs = Vec::new();
                    for req in &inst.requires {
                        let (cap, req_flag, req_evr) = parse_installed_req(req);
                        if cap.is_empty() || cap.starts_with("rpmlib(") || cap.starts_with('/') {
                            continue;
                        }
                        let satisfied_in_target = target_caps
                            .get(&cap)
                            .map(|evrs| {
                                evrs.iter().any(|pevr| {
                                    check_evr_match(pevr, req_flag.as_deref(), &req_evr)
                                })
                            })
                            .unwrap_or(false);
                        // Also check if another kept host package (not replaced by target_repos) provides it!
                        let satisfied_by_kept_host = scan.packages.iter().any(|hp| {
                            !best_by_name.contains_key(&hp.name)
                                && (hp.name == cap
                                    || hp.provides.iter().any(|p| {
                                        p.split_whitespace().next().unwrap_or("") == cap
                                    }))
                        });
                        if !satisfied_in_target && !satisfied_by_kept_host && !best_by_name.is_empty() {
                            broken_reqs.push(req.clone());
                        }
                    }

                    if is_kmod {
                        inhibitors.push(obj(vec![
                            ("code", JsonValue::String("KMOD_MISSING_IN_TARGET_REPO".to_string())),
                            ("severity", JsonValue::String("inhibitor".to_string())),
                            ("package", JsonValue::String(inst.name.clone())),
                            (
                                "detail",
                                JsonValue::String(format!(
                                    "커널 모듈/드라이버 패키지 '{}' ({})가 타겟 리포지터리({:?})에 없습니다. 신규 커널 부팅 시 모듈 로드 실패 위험이 있으므로 타겟 릴리스용 드라이버 리포를 함께 연결해야 합니다.",
                                    inst.name,
                                    inst.evr(),
                                    target_repos
                                )),
                            ),
                        ]));
                    } else if !broken_reqs.is_empty() {
                        inhibitors.push(obj(vec![
                            (
                                "code",
                                JsonValue::String("BROKEN_THIRD_PARTY_DEPENDENCY".to_string()),
                            ),
                            ("severity", JsonValue::String("inhibitor".to_string())),
                            ("package", JsonValue::String(inst.name.clone())),
                            (
                                "detail",
                                JsonValue::String(format!(
                                    "타겟 리포에 없는 패키지 '{}' ({})가 요구하는 의존성 {:?} 이(가) 타겟 배포판 리포에서 제공되지 않습니다 (라이브러리 ABI 단절).",
                                    inst.name,
                                    inst.evr(),
                                    broken_reqs
                                )),
                            ),
                        ]));
                    } else {
                        warnings.push(obj(vec![
                            ("code", JsonValue::String("UNMANAGED_THIRD_PARTY_PKG".to_string())),
                            ("severity", JsonValue::String("warning".to_string())),
                            ("package", JsonValue::String(inst.name.clone())),
                            (
                                "detail",
                                JsonValue::String(format!(
                                    "서드파티/로컬 설치 패키지 '{}' ({})가 타겟 리포지터리에 없습니다 (업그레이드 후 현 버전 유지 여부 확인 필요).",
                                    inst.name,
                                    inst.evr()
                                )),
                            ),
                        ]));
                    }

                    orphaned_third_party.push(obj(vec![
                        ("name", JsonValue::String(inst.name.clone())),
                        ("installed_evr", JsonValue::String(inst.evr())),
                        ("broken_requires", str_array(&broken_reqs)),
                        ("is_kernel_module", JsonValue::Bool(is_kmod)),
                    ]));
                }
            }
        }

        let ready = inhibitors.is_empty();
        let reboot_required = !kernel_installonly_plan.is_empty()
            || !core_transitions.is_empty()
            || upgrade_kind == "major_cross_release";

        let recommended_cmd = if upgrade_kind == "major_cross_release" {
            format!(
                "sudo leapp preupgrade --target {} && sudo leapp upgrade --target {} && sudo systemctl reboot",
                tgt_rel, tgt_rel
            )
        } else {
            format!(
                "sudo dnf --disablerepo='*' --enablerepo='rhel-manager-dynamic' --releasever={} distro-sync --assumeno",
                tgt_rel
            )
        };

        Ok(obj(vec![
            ("scan_id", JsonValue::String(scan.scan_id.clone())),
            ("hostname", JsonValue::String(scan.hostname.clone())),
            ("current_release", JsonValue::String(cur_rel.to_string())),
            ("target_release", JsonValue::String(tgt_rel.to_string())),
            ("upgrade_kind", JsonValue::String(upgrade_kind.to_string())),
            ("ready_to_proceed", JsonValue::Bool(ready)),
            ("reboot_required", JsonValue::Bool(reboot_required)),
            ("target_repos", str_array(&target_repos)),
            (
                "inhibitors_count",
                JsonValue::Number(inhibitors.len() as f64),
            ),
            ("warnings_count", JsonValue::Number(warnings.len() as f64)),
            ("upgrades_count", JsonValue::Number(upgrades.len() as f64)),
            (
                "kernel_installonly_count",
                JsonValue::Number(kernel_installonly_plan.len() as f64),
            ),
            (
                "core_abi_transitions_count",
                JsonValue::Number(core_transitions.len() as f64),
            ),
            (
                "distro_sync_downgrades_count",
                JsonValue::Number(downgrades_distro_sync.len() as f64),
            ),
            (
                "orphaned_packages_count",
                JsonValue::Number(orphaned_third_party.len() as f64),
            ),
            ("unchanged_count", JsonValue::Number(unchanged_count as f64)),
            (
                "total_download_bytes",
                JsonValue::Number(total_download_bytes as f64),
            ),
            ("inhibitors", JsonValue::Array(inhibitors)),
            ("warnings", JsonValue::Array(warnings)),
            (
                "kernel_installonly_plan",
                JsonValue::Array(kernel_installonly_plan),
            ),
            ("core_transitions", JsonValue::Array(core_transitions)),
            ("upgrades", JsonValue::Array(upgrades)),
            (
                "distro_sync_downgrades",
                JsonValue::Array(downgrades_distro_sync),
            ),
            (
                "orphaned_third_party",
                JsonValue::Array(orphaned_third_party),
            ),
            (
                "recommended_command",
                JsonValue::String(recommended_cmd),
            ),
        ]))
    })
}

// ============================================================================
// Pure-Rust IPv4 CIDR & Wildcard Helpers
// ============================================================================

fn normalize_client_ip(raw: &str) -> String {
    let first = raw.split(',').next().unwrap_or(raw).trim();
    if let Some(v4_mapped) = first.strip_prefix("::ffff:") {
        return v4_mapped.split(':').next().unwrap_or(v4_mapped).to_string();
    }
    if first.starts_with('[') {
        return first
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or(first)
            .to_string();
    }
    // Strip `:port` for IPv4 `a.b.c.d:12345`
    if first.matches('.').count() == 3 {
        if let Some((ip_part, _port)) = first.split_once(':') {
            return ip_part.to_string();
        }
    }
    first.to_string()
}

pub fn ip_matches_cidr_or_wildcard(ip_str: &str, rule_cidr: &str) -> bool {
    let pat = rule_cidr.trim();
    if pat.is_empty() {
        return false;
    }
    if pat == "*" || pat == "0.0.0.0/0" {
        return true;
    }
    if pat.contains('*') {
        return wildcard_match_ci(pat, ip_str);
    }
    let Some(ip_u32) = parse_ipv4_u32(ip_str) else {
        return ip_str.eq_ignore_ascii_case(pat);
    };
    if let Some((net_str, prefix_str)) = pat.split_once('/') {
        let Some(net_u32) = parse_ipv4_u32(net_str.trim()) else {
            return false;
        };
        let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
            return false;
        };
        if prefix > 32 {
            return false;
        }
        let mask = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        (ip_u32 & mask) == (net_u32 & mask)
    } else if let Some(net_u32) = parse_ipv4_u32(pat) {
        ip_u32 == net_u32
    } else {
        false
    }
}

fn parse_ipv4_u32(s: &str) -> Option<u32> {
    let mut octets = [0u8; 4];
    let mut parts = s.trim().split('.');
    for slot in &mut octets {
        let p = parts.next()?;
        *slot = p.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(u32::from_be_bytes(octets))
}

pub fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.trim().to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.trim().to_ascii_lowercase().chars().collect();
    if p.is_empty() {
        return false;
    }
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn parse_str_list(v: &JsonValue, arr_key: &str, csv_key: &str) -> Vec<String> {
    let mut v_arr = v.get_string_vec(arr_key);
    if v_arr.is_empty() {
        let csv = v.get_str(csv_key);
        v_arr = csv
            .split(|c: char| c == ',' || c == '\n')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    v_arr
}

fn parse_major_ver(v: &str) -> u32 {
    v.trim()
        .split(|c: char| !c.is_ascii_digit())
        .find(|s| !s.is_empty())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0)
}

fn parse_installed_req(raw: &str) -> (String, Option<String>, String) {
    let s = raw.trim();
    for (sep, flag) in [
        (" >= ", "GE"),
        (" <= ", "LE"),
        (" = ", "EQ"),
        (" > ", "GT"),
        (" < ", "LT"),
    ] {
        if let Some((left, right)) = s.split_once(sep) {
            let r = right.trim();
            let norm = if r.contains(':') {
                r.to_string()
            } else {
                format!("0:{}", r)
            };
            return (left.trim().to_string(), Some(flag.to_string()), norm);
        }
    }
    (s.to_string(), None, String::new())
}
