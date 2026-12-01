//! Sec-DB Lifecycle Studio & Background Mirror Orchestrator for `rhel-server`:
//! - Online Red Hat CSAF / CPE connectivity probe (`probe_secdb_feeds`)
//! - Non-blocking online Sec-DB `.sqlite.zst` Full Build & Incremental Diff Sync (`SecDbBuildManager`)
//! - Air-gapped Export (`.tar.gz` bundle with `sec-db-manifest.json` + `.sha256` + `.meta.json`, or raw file)
//! - Air-gapped Import (`.tar.gz`/`.tar` bundle or standalone `.sqlite.zst`/`.sqlite`/`.json` with SHA-256 + schema verification)
//! - Local Sec-DB version catalog listing, instant hot-switch activation, and safe cleanup
//! - Non-blocking External-to-Local Repository Mirror job runner (`RepoMirrorManager`)

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::sha256::sha256_hex;
use rhel_repocache::config::RepoConnectionSettings;
use rhel_repocache::mirror::{MirrorOptions, MirrorProgress, MirrorSummary};
use rhel_secdb::Matcher;
use rhel_secdb_builder::archive::{
    compress_to_zst_and_remove, decompress_to_temp, is_zst_path, DEFAULT_ZSTD_LEVEL,
};
use rhel_secdb_builder::db::{
    finalize_for_archive, finalize_incremental, get_sync_timestamps, get_table_counts, init_schema,
    open_connection,
};
use rhel_secdb_builder::ingest_cpe::{ingest_repo_cpe, DEFAULT_REPO_CPE_URL};
use rhel_secdb_builder::ingest_csaf::{
    apply_remote_delta_plan, ingest_csaf_feed_remote, plan_remote_delta, sync_csaf_incremental,
    DEFAULT_ADVISORIES_BASE, DEFAULT_VEX_FEED_BASE,
};
use rhel_secdb_builder::ingest_external::{
    harvest_external_feeds, query_and_ingest_osv_batch, ExternalHarvestConfig,
    DEFAULT_CISA_KEV_URL, DEFAULT_FIRST_EPSS_URL, DEFAULT_GHSA_API_URL, DEFAULT_GO_VULNDB_ZIP_URL,
    DEFAULT_OSV_API_BASE, DEFAULT_OSV_ECOSYSTEMS, DEFAULT_OSV_GCS_BASE,
};
use rhel_secdb_builder::ingest_repodata::{
    default_ubi_repos, ingest_local_repodata_dir, ingest_remote_repo, resolve_dependencies,
};
use rhel_secdb_builder::notify::{
    compute_file_sha256, read_meta_sidecar, write_meta_sidecar, write_sha256_sidecar,
};

#[derive(Debug, Clone)]
pub struct SecDbBuildRequest {
    pub mode: String, // "build" | "sync"
    pub output_filename: String,
    pub rhel_versions: Vec<u8>,
    pub include_eus: bool,
    pub repodata_mode: String, // "local_cache" | "skip" | "remote_ubi"
    pub arch: String,
    pub zstd_level: i32,
    pub auto_activate: bool,
    pub proxy_url: String,
    pub verify_tls: bool,
    pub timeout_secs: u64,
    pub repo_cpe_url: String,
    pub vex_base_url: String,
    pub advisories_base_url: String,
    pub with_external: bool,
    pub external_sources: Vec<String>,
    pub osv_ecosystems: Vec<String>,
    pub external_local_dir: String,
}

impl SecDbBuildRequest {
    pub fn from_json(v: &JsonValue) -> Self {
        let mode = {
            let m = v.get_str("mode").to_ascii_lowercase();
            if m == "sync" {
                "sync".to_string()
            } else {
                "build".to_string()
            }
        };
        let mut rhel_versions: Vec<u8> = v
            .get("rhel_versions")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| match x {
                        JsonValue::Number(n) => Some(*n as u8),
                        JsonValue::String(s) => s.trim().parse::<u8>().ok(),
                        _ => None,
                    })
                    .filter(|&ver| (7..=12).contains(&ver))
                    .collect()
            })
            .unwrap_or_default();
        if rhel_versions.is_empty() {
            let s = v.get_str("rhel_versions_csv");
            for part in s.split(',') {
                if let Ok(ver) = part.trim().parse::<u8>() {
                    if (7..=12).contains(&ver) {
                        rhel_versions.push(ver);
                    }
                }
            }
        }
        if rhel_versions.is_empty() {
            rhel_versions.push(9);
        }
        rhel_versions.sort_unstable();
        rhel_versions.dedup();

        let default_fname = if rhel_versions.len() == 1 {
            format!("rhel{}-secdb.sqlite.zst", rhel_versions[0])
        } else {
            let joined: Vec<String> = rhel_versions.iter().map(|n| n.to_string()).collect();
            format!("rhel{}-secdb.sqlite.zst", joined.join("_"))
        };
        let raw_fname = v.get_str("output_filename");
        let output_filename = sanitize_secdb_filename(
            if raw_fname.trim().is_empty() {
                &default_fname
            } else {
                raw_fname.trim()
            },
            "sqlite.zst",
        );

        let repodata_mode = {
            let rm = v.get_str("repodata_mode").to_ascii_lowercase();
            if rm == "skip" || rm == "remote_ubi" || rm == "local_cache" {
                rm
            } else if v.get_bool("skip_repodata") {
                "skip".to_string()
            } else {
                "local_cache".to_string()
            }
        };

        let arch = {
            let a = v.get_str("arch");
            if a.trim().is_empty() {
                "x86_64".to_string()
            } else {
                a.trim().to_string()
            }
        };
        let zstd_level = {
            let lv = v.get_f64("zstd_level") as i32;
            if (1..=19).contains(&lv) {
                lv
            } else {
                DEFAULT_ZSTD_LEVEL
            }
        };
        let auto_activate = v
            .get("auto_activate")
            .and_then(|b| b.as_bool())
            .unwrap_or(true);
        let verify_tls = v
            .get("verify_tls")
            .and_then(|b| b.as_bool())
            .unwrap_or(true);
        let timeout_secs = {
            let t = v.get_f64("timeout_secs") as u64;
            if t == 0 {
                300
            } else {
                t.max(5)
            }
        };
        let repo_cpe_url = {
            let u = v.get_str("repo_cpe_url");
            if u.trim().is_empty() {
                DEFAULT_REPO_CPE_URL.to_string()
            } else {
                u.trim().to_string()
            }
        };
        let vex_base_url = {
            let u = v.get_str("vex_base_url");
            if u.trim().is_empty() {
                DEFAULT_VEX_FEED_BASE.to_string()
            } else {
                u.trim().to_string()
            }
        };
        let advisories_base_url = {
            let u = v.get_str("advisories_base_url");
            if u.trim().is_empty() {
                DEFAULT_ADVISORIES_BASE.to_string()
            } else {
                u.trim().to_string()
            }
        };

        let with_external = v.get_bool("with_external");
        let mut external_sources = v.get_string_vec("external_sources");
        if external_sources.is_empty() {
            let csv = v.get_str("external_sources_csv");
            external_sources = csv
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if external_sources.is_empty() && with_external {
            external_sources = vec![
                "kev".to_string(),
                "epss".to_string(),
                "ghsa".to_string(),
                "govulndb".to_string(),
                "osv".to_string(),
            ];
        }
        let mut osv_ecosystems = v.get_string_vec("osv_ecosystems");
        if osv_ecosystems.is_empty() {
            let csv = v.get_str("osv_ecosystems_csv");
            osv_ecosystems = csv
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if osv_ecosystems.is_empty() {
            osv_ecosystems = DEFAULT_OSV_ECOSYSTEMS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
        }
        let external_local_dir = v.get_str("external_local_dir").trim().to_string();

        Self {
            mode,
            output_filename,
            rhel_versions,
            include_eus: v.get_bool("include_eus"),
            repodata_mode,
            arch,
            zstd_level,
            auto_activate,
            proxy_url: v.get_str("proxy_url").trim().to_string(),
            verify_tls,
            timeout_secs,
            repo_cpe_url,
            vex_base_url,
            advisories_base_url,
            with_external,
            external_sources,
            osv_ecosystems,
            external_local_dir,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SecDbBuildState {
    pub status: String, // "idle" | "running" | "succeeded" | "failed"
    pub mode: String,
    pub phase: String,
    pub step_index: usize,
    pub total_steps: usize,
    pub output_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub cves_count: usize,
    pub vuln_rows_count: usize,
    pub packages_count: usize,
    pub activated: bool,
    pub started_at: String,
    pub finished_at: String,
    pub error: String,
    pub logs: Vec<String>,
}

impl Default for SecDbBuildState {
    fn default() -> Self {
        Self {
            status: "idle".to_string(),
            mode: String::new(),
            phase: "ready".to_string(),
            step_index: 0,
            total_steps: 5,
            output_path: String::new(),
            sha256: String::new(),
            size_bytes: 0,
            cves_count: 0,
            vuln_rows_count: 0,
            packages_count: 0,
            activated: false,
            started_at: String::new(),
            finished_at: String::new(),
            error: String::new(),
            logs: Vec::new(),
        }
    }
}

impl SecDbBuildState {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("status", JsonValue::String(self.status.clone())),
            ("mode", JsonValue::String(self.mode.clone())),
            ("phase", JsonValue::String(self.phase.clone())),
            ("step_index", JsonValue::Number(self.step_index as f64)),
            ("total_steps", JsonValue::Number(self.total_steps as f64)),
            ("output_path", JsonValue::String(self.output_path.clone())),
            ("sha256", JsonValue::String(self.sha256.clone())),
            ("size_bytes", JsonValue::Number(self.size_bytes as f64)),
            ("cves_count", JsonValue::Number(self.cves_count as f64)),
            (
                "vuln_rows_count",
                JsonValue::Number(self.vuln_rows_count as f64),
            ),
            (
                "packages_count",
                JsonValue::Number(self.packages_count as f64),
            ),
            ("activated", JsonValue::Bool(self.activated)),
            ("started_at", JsonValue::String(self.started_at.clone())),
            ("finished_at", JsonValue::String(self.finished_at.clone())),
            ("error", JsonValue::String(self.error.clone())),
            ("logs", str_array(&self.logs)),
        ])
    }

    fn push_log(&mut self, step: usize, phase: &str, msg: impl Into<String>) {
        self.step_index = step;
        self.phase = phase.to_string();
        let ts = Utc::now().format("%H:%M:%S").to_string();
        self.logs.push(format!("[{}] {}", ts, msg.into()));
        if self.logs.len() > 120 {
            let drain = self.logs.len() - 120;
            self.logs.drain(0..drain);
        }
    }
}

#[derive(Clone, Default)]
pub struct SecDbBuildManager {
    inner: Arc<Mutex<SecDbBuildState>>,
}

impl SecDbBuildManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> JsonValue {
        self.inner.lock().unwrap().to_json()
    }

    pub fn start_job<F>(
        &self,
        secdb_dir: PathBuf,
        local_repodata_dirs: Vec<PathBuf>,
        req: SecDbBuildRequest,
        on_completed: F,
    ) -> Result<JsonValue, String>
    where
        F: FnOnce(&Path, &str, bool) -> Result<(), String> + Send + 'static,
    {
        {
            let mut st = self.inner.lock().unwrap();
            if st.status == "running" {
                return Err(
                    "이미 Sec-DB 빌드/동기화 작업이 진행 중입니다. 진행 상태를 확인하세요.".to_string(),
                );
            }
            let has_ext = req.with_external || !req.external_local_dir.trim().is_empty();
            let steps = if req.mode == "sync" {
                if has_ext { 4 } else { 3 }
            } else if has_ext {
                6
            } else {
                5
            };
            *st = SecDbBuildState {
                status: "running".to_string(),
                mode: req.mode.clone(),
                phase: "initializing".to_string(),
                step_index: 0,
                total_steps: steps,
                output_path: secdb_dir
                    .join(&req.output_filename)
                    .to_string_lossy()
                    .to_string(),
                started_at: Utc::now().to_rfc3339(),
                ..Default::default()
            };
            st.push_log(
                0,
                "initializing",
                format!(
                    "Sec-DB {} 시작 -> {} (RHEL {:?}, EUS={}, repodata={}, 외부DB={})",
                    req.mode,
                    req.output_filename,
                    req.rhel_versions,
                    req.include_eus,
                    req.repodata_mode,
                    has_ext
                ),
            );
        }

        let state_arc = Arc::clone(&self.inner);
        let initial_snap = self.snapshot();

        thread::spawn(move || {
            let res = execute_secdb_pipeline(
                &state_arc,
                &secdb_dir,
                &local_repodata_dirs,
                &req,
            );
            match res {
                Ok((out_path, sha, sz, cves, vulns, pkgs)) => {
                    let mut activated = false;
                    let mut act_err = None;
                    if req.auto_activate {
                        match on_completed(&out_path, &sha, true) {
                            Ok(()) => activated = true,
                            Err(e) => act_err = Some(e),
                        }
                    } else {
                        let _ = on_completed(&out_path, &sha, false);
                    }

                    let mut st = state_arc.lock().unwrap();
                    st.output_path = out_path.to_string_lossy().to_string();
                    st.sha256 = sha.clone();
                    st.size_bytes = sz;
                    st.cves_count = cves;
                    st.vuln_rows_count = vulns;
                    st.packages_count = pkgs;
                    st.activated = activated;
                    st.finished_at = Utc::now().to_rfc3339();
                    if let Some(err) = act_err {
                        st.status = "failed".to_string();
                        let msg = format!("빌드는 완료되었으나 활성화 실패: {}", err);
                        st.error = msg.clone();
                        let total = st.total_steps;
                        st.push_log(total, "failed", msg);
                    } else {
                        st.status = "succeeded".to_string();
                        let total = st.total_steps;
                        st.push_log(
                            total,
                            "completed",
                            format!(
                                "완료: {} ({:.2} KB, CVEs={}, 상태행={}, SHA256={}…, 활성반영={})",
                                out_path.display(),
                                sz as f64 / 1024.0,
                                cves,
                                vulns,
                                &sha[..12.min(sha.len())],
                                activated
                            ),
                        );
                    }
                }
                Err(e) => {
                    let mut st = state_arc.lock().unwrap();
                    st.status = "failed".to_string();
                    st.finished_at = Utc::now().to_rfc3339();
                    st.error = e.clone();
                    let cur_step = st.step_index;
                    st.push_log(cur_step, "failed", format!("오류 발생: {}", e));
                }
            }
        });

        Ok(initial_snap)
    }
}

/// Runs the full Sec-DB build or incremental CSAF sync pipeline synchronously (used by background worker & tests).
pub fn run_secdb_pipeline_blocking(
    secdb_dir: &Path,
    local_repodata_dirs: &[PathBuf],
    req: &SecDbBuildRequest,
) -> Result<(PathBuf, String, u64, usize, usize, usize), String> {
    let dummy = Arc::new(Mutex::new(SecDbBuildState::default()));
    execute_secdb_pipeline(&dummy, secdb_dir, local_repodata_dirs, req)
}

fn execute_secdb_pipeline(
    state_arc: &Arc<Mutex<SecDbBuildState>>,
    secdb_dir: &Path,
    local_repodata_dirs: &[PathBuf],
    req: &SecDbBuildRequest,
) -> Result<(PathBuf, String, u64, usize, usize, usize), String> {
    fs::create_dir_all(secdb_dir)
        .map_err(|e| format!("Sec-DB 디렉터리 생성 실패 ({}): {}", secdb_dir.display(), e))?;
    let output_path = secdb_dir.join(&req.output_filename);
    let client = build_secdb_http_client(&req.proxy_url, req.verify_tls, req.timeout_secs)?;

    if req.mode == "sync" && output_path.is_file() {
        {
            let mut st = state_arc.lock().unwrap();
            st.push_log(
                1,
                "delta_plan",
                format!("기존 {} 증분 변경분(changes.csv) 확인 중...", output_path.display()),
            );
        }

        let mut precomputed = None;
        if let Some(meta) = read_meta_sidecar(&output_path) {
            if let (Some(vex_ts), Some(adv_ts)) = (
                meta.sync_timestamps.get("csaf_vex"),
                meta.sync_timestamps.get("csaf_advisories"),
            ) {
                if is_http_or_https(&req.vex_base_url) && is_http_or_https(&req.advisories_base_url)
                {
                    let vp = plan_remote_delta(&client, &req.vex_base_url, vex_ts)
                        .map_err(|e| format!("VEX changes.csv 조회 실패: {:#}", e))?;
                    let ap = plan_remote_delta(&client, &req.advisories_base_url, adv_ts)
                        .map_err(|e| format!("Advisories changes.csv 조회 실패: {:#}", e))?;
                    if vp.is_empty()
                        && ap.is_empty()
                        && !req.with_external
                        && req.external_local_dir.trim().is_empty()
                    {
                        let (sz, sha) = compute_file_sha256(&output_path)
                            .map_err(|e| format!("{:#}", e))?;
                        let (_g, sq) =
                            rhel_secdb_builder::archive::resolve_readable_db(&output_path)
                                .map_err(|e| format!("{:#}", e))?;
                        let conn = open_connection(&sq, false).map_err(|e| format!("{:#}", e))?;
                        let (cves, vulns, pkgs) = summarize_counts(&conn);
                        return Ok((output_path, sha, sz, cves, vulns, pkgs));
                    }
                    precomputed = Some((vp, ap));
                }
            }
        }

        let (_guard, sqlite_path) = if is_zst_path(&output_path) {
            let (d, p) = decompress_to_temp(&output_path).map_err(|e| format!("{:#}", e))?;
            (Some(d), p)
        } else {
            (None, output_path.clone())
        };

        let mut conn = open_connection(&sqlite_path, false).map_err(|e| format!("{:#}", e))?;
        init_schema(&conn).map_err(|e| format!("{:#}", e))?;

        {
            let mut st = state_arc.lock().unwrap();
            st.push_log(2, "csaf_sync", "CSAF VEX & Advisories 증분 패치 반영 중...");
        }

        let (vs, as_) = if let Some((vp, ap)) = precomputed {
            let v = apply_remote_delta_plan(
                &mut conn,
                &client,
                "csaf_vex",
                &req.vex_base_url,
                &req.rhel_versions,
                req.include_eus,
                &vp,
            )
            .map_err(|e| format!("VEX 증분 반영 실패: {:#}", e))?;
            let a = apply_remote_delta_plan(
                &mut conn,
                &client,
                "csaf_advisories",
                &req.advisories_base_url,
                &req.rhel_versions,
                req.include_eus,
                &ap,
            )
            .map_err(|e| format!("Advisories 증분 반영 실패: {:#}", e))?;
            (v, a)
        } else {
            let v = sync_csaf_incremental(
                &mut conn,
                &client,
                "csaf_vex",
                &req.vex_base_url,
                &req.rhel_versions,
                req.include_eus,
                None,
            )
            .map_err(|e| format!("VEX 증분 동기화 실패: {:#}", e))?;
            let a = sync_csaf_incremental(
                &mut conn,
                &client,
                "csaf_advisories",
                &req.advisories_base_url,
                &req.rhel_versions,
                req.include_eus,
                None,
            )
            .map_err(|e| format!("Advisories 증분 동기화 실패: {:#}", e))?;
            (v, a)
        };

        if req.with_external || !req.external_local_dir.trim().is_empty() {
            {
                let mut st = state_arc.lock().unwrap();
                st.push_log(
                    3,
                    "external_feeds",
                    format!(
                        "외부 취약점 DB 증분 병합 중 ({:?})...",
                        req.external_sources
                    ),
                );
            }
            let ext_cfg = build_ext_harvest_config_from_req(req);
            let ext_st = harvest_external_feeds(&mut conn, &client, &ext_cfg)
                .map_err(|e| format!("외부 취약점 DB 수집 실패: {:#}", e))?;
            let mut st = state_arc.lock().unwrap();
            st.push_log(
                3,
                "external_feeds",
                format!(
                    "외부 DB 병합 완료: 권고 {}건, CVE 보강 {}건",
                    ext_st.advisories_upserted, ext_st.cve_enrichments_upserted
                ),
            );
        }

        finalize_incremental(&conn, false).map_err(|e| format!("{:#}", e))?;
        let (cves, vulns, pkgs) = summarize_counts(&conn);
        let sync_ts = get_sync_timestamps(&conn).map_err(|e| format!("{:#}", e))?;
        drop(conn);

        {
            let mut st = state_arc.lock().unwrap();
            let comp_step = st.total_steps;
            st.push_log(
                comp_step,
                "compressing",
                format!(
                    "증분 반영 완료 (VEX +{}, Adv +{}), .sqlite.zst 압축 및 SHA-256 생성 중...",
                    vs.vuln_rows_upserted, as_.vuln_rows_upserted
                ),
            );
        }

        let final_size = if is_zst_path(&output_path) {
            compress_to_zst_and_remove(&sqlite_path, &output_path, req.zstd_level)
                .map_err(|e| format!("{:#}", e))?
        } else {
            fs::metadata(&output_path).map(|m| m.len()).unwrap_or(0)
        };
        let (_, sha) = compute_file_sha256(&output_path).map_err(|e| format!("{:#}", e))?;
        let _ = write_sha256_sidecar(&output_path, &sha);
        let _ = write_meta_sidecar(&output_path, final_size, &sha, sync_ts);
        return Ok((output_path, sha, final_size, cves, vulns, pkgs));
    }

    // Full Build (`mode == "build"` or `sync` when target file doesn't exist yet)
    let tmp_dir = tempfile::tempdir().map_err(|e| format!("임시 빌드 디렉터리 오류: {}", e))?;
    let work_sqlite = if is_zst_path(&output_path) {
        tmp_dir.path().join("secdb-build.sqlite")
    } else {
        output_path.clone()
    };

    let mut conn = open_connection(&work_sqlite, true).map_err(|e| format!("{:#}", e))?;
    init_schema(&conn).map_err(|e| format!("{:#}", e))?;

    {
        let mut st = state_arc.lock().unwrap();
        st.push_log(
            1,
            "cpe_mapping",
            format!("[1/5] repository-to-cpe 매핑 수집 ({})...", req.repo_cpe_url),
        );
    }
    let cpe_cnt = ingest_cpe_with_client(
        &mut conn,
        &client,
        &req.repo_cpe_url,
        &req.rhel_versions,
        req.include_eus,
    )?;
    {
        let mut st = state_arc.lock().unwrap();
        st.push_log(1, "cpe_mapping", format!("CPE 매핑 {}건 적재 완료", cpe_cnt));
    }

    if req.repodata_mode != "skip" {
        {
            let mut st = state_arc.lock().unwrap();
            st.push_log(
                2,
                "repodata",
                format!("[2/5] 패키지 의존성 메타데이터 수집 (모드={})...", req.repodata_mode),
            );
        }
        if req.repodata_mode == "local_cache" {
            let mut loaded_pkgs = 0usize;
            for dir in local_repodata_dirs {
                if dir.is_dir() {
                    if let Ok(s) = ingest_local_repodata_dir(&mut conn, dir) {
                        loaded_pkgs += s.packages;
                    }
                }
            }
            let edges = resolve_dependencies(&mut conn).unwrap_or(0);
            let mut st = state_arc.lock().unwrap();
            st.push_log(
                2,
                "repodata",
                format!("로컬 리포 캐시에서 패키지 {}개, 의존성 엣지 {}개 구성", loaded_pkgs, edges),
            );
        } else if req.repodata_mode == "remote_ubi" {
            let mut loaded_pkgs = 0usize;
            for &ver in &req.rhel_versions {
                for (rid, url) in default_ubi_repos(ver, &req.arch) {
                    if let Ok(s) = ingest_remote_repo(&mut conn, &client, &rid, &url) {
                        loaded_pkgs += s.packages;
                    }
                }
            }
            let edges = resolve_dependencies(&mut conn).unwrap_or(0);
            let mut st = state_arc.lock().unwrap();
            st.push_log(
                2,
                "repodata",
                format!("원격 UBI 리포에서 패키지 {}개, 의존성 엣지 {}개 구성", loaded_pkgs, edges),
            );
        }
    } else {
        let mut st = state_arc.lock().unwrap();
        st.push_log(2, "repodata", "[2/5] repodata 수집 건너뜀 (Sec-DB 전용 고속 빌드)");
    }

    {
        let mut st = state_arc.lock().unwrap();
        st.push_log(
            3,
            "csaf_vex",
            format!("[3/5] CSAF 2.0 VEX 피드 스트리밍 수집 ({})...", req.vex_base_url),
        );
    }
    let vex_stats = ingest_csaf_auto_source(
        &mut conn,
        &client,
        "csaf_vex",
        &req.vex_base_url,
        &req.rhel_versions,
        req.include_eus,
    )?;
    {
        let mut st = state_arc.lock().unwrap();
        st.push_log(
            3,
            "csaf_vex",
            format!(
                "VEX 처리 완료: 문서 {}건 매칭, CVE {}건, 상태 {}행",
                vex_stats.files_matched, vex_stats.cves_upserted, vex_stats.vuln_rows_upserted
            ),
        );
        st.push_log(
            4,
            "csaf_advisories",
            format!(
                "[4/5] CSAF 2.0 RHSA Advisories 피드 수집 ({})...",
                req.advisories_base_url
            ),
        );
    }

    let adv_stats = ingest_csaf_auto_source(
        &mut conn,
        &client,
        "csaf_advisories",
        &req.advisories_base_url,
        &req.rhel_versions,
        req.include_eus,
    )?;
    {
        let mut st = state_arc.lock().unwrap();
        st.push_log(
            4,
            "csaf_advisories",
            format!(
                "Advisories 처리 완료: 문서 {}건 매칭, CVE {}건, 상태 {}행",
                adv_stats.files_matched, adv_stats.cves_upserted, adv_stats.vuln_rows_upserted
            ),
        );
    }

    if req.with_external || !req.external_local_dir.trim().is_empty() {
        {
            let mut st = state_arc.lock().unwrap();
            st.push_log(
                5,
                "external_feeds",
                format!(
                    "외부 다중 취약점 DB 수집 중 (sources={:?}, local_dir='{}')...",
                    req.external_sources, req.external_local_dir
                ),
            );
        }
        let ext_cfg = build_ext_harvest_config_from_req(req);
        let ext_stats = harvest_external_feeds(&mut conn, &client, &ext_cfg)
            .map_err(|e| format!("외부 취약점 DB 수집 실패: {:#}", e))?;
        let mut st = state_arc.lock().unwrap();
        st.push_log(
            5,
            "external_feeds",
            format!(
                "외부 DB 병합 완료: 권고 {}건, 버전범위 {}행, CVE 보강 {}건 (KEV {}, EPSS {})",
                ext_stats.advisories_upserted,
                ext_stats.range_rows_upserted,
                ext_stats.cve_enrichments_upserted,
                ext_stats.kev_entries,
                ext_stats.epss_entries
            ),
        );
    }

    {
        let mut st = state_arc.lock().unwrap();
        let comp_step = st.total_steps;
        st.push_log(
            comp_step,
            "compressing",
            format!(
                "SQLite ANALYZE + VACUUM 및 zstd(레벨 {}) 압축·체크섬 생성 중...",
                req.zstd_level
            ),
        );
    }

    finalize_for_archive(&conn).map_err(|e| format!("SQLite 최적화 실패: {:#}", e))?;
    let (cves, vulns, pkgs) = summarize_counts(&conn);
    let sync_ts = get_sync_timestamps(&conn).map_err(|e| format!("{:#}", e))?;
    drop(conn);

    let tmp_out = secdb_dir.join(format!(".{}.building", req.output_filename));
    let final_size = if is_zst_path(&output_path) {
        let sz = compress_to_zst_and_remove(&work_sqlite, &tmp_out, req.zstd_level)
            .map_err(|e| format!("zstd 압축 실패: {:#}", e))?;
        fs::rename(&tmp_out, &output_path)
            .map_err(|e| format!("원자적 파일 교체 실패: {}", e))?;
        sz
    } else {
        fs::metadata(&output_path).map(|m| m.len()).unwrap_or(0)
    };

    let (_, sha) = compute_file_sha256(&output_path).map_err(|e| format!("{:#}", e))?;
    let _ = write_sha256_sidecar(&output_path, &sha);
    let _ = write_meta_sidecar(&output_path, final_size, &sha, sync_ts);

    Ok((output_path, sha, final_size, cves, vulns, pkgs))
}

fn ingest_cpe_with_client(
    conn: &mut rusqlite::Connection,
    client: &reqwest::blocking::Client,
    source: &str,
    rhel_versions: &[u8],
    include_eus: bool,
) -> Result<usize, String> {
    if is_http_or_https(source) {
        let raw = client
            .get(source)
            .send()
            .map_err(|e| format!("CPE URL 연결 실패 ({source}): {e}"))?
            .error_for_status()
            .map_err(|e| format!("CPE HTTP 응답 오류 ({source}): {e}"))?
            .bytes()
            .map_err(|e| format!("CPE 응답 수신 오류: {e}"))?;
        rhel_secdb_builder::ingest_cpe::ingest_repo_cpe_bytes(
            conn,
            &raw,
            rhel_versions,
            include_eus,
        )
        .map_err(|e| format!("CPE JSON 파싱 실패: {:#}", e))
    } else {
        ingest_repo_cpe(conn, source, rhel_versions, include_eus)
            .map_err(|e| format!("로컬 CPE 적재 실패: {:#}", e))
    }
}

/// Supports both remote HTTP CSAF feeds (`archive_latest.txt` + `.tar.zst` + `changes.csv`)
/// AND local directory feeds (for air-gapped DMZ mirrors or deterministic offline unit tests!).
fn ingest_csaf_auto_source(
    conn: &mut rusqlite::Connection,
    client: &reqwest::blocking::Client,
    source_name: &str,
    base: &str,
    rhel_versions: &[u8],
    include_eus: bool,
) -> Result<rhel_secdb_builder::ingest_csaf::CsafStats, String> {
    if is_http_or_https(base) {
        return ingest_csaf_feed_remote(conn, client, source_name, base, rhel_versions, include_eus)
            .map_err(|e| format!("{} 피드 수집 실패: {:#}", source_name, e));
    }

    let clean = base.strip_prefix("file://").unwrap_or(base);
    let p = Path::new(clean);
    if !p.exists() {
        return Err(format!("로컬 CSAF 피드 경로가 존재하지 않습니다: {}", p.display()));
    }

    let latest_txt = p.join("archive_latest.txt");
    if latest_txt.is_file() {
        let archive_name = fs::read_to_string(&latest_txt)
            .map_err(|e| e.to_string())?
            .trim()
            .to_string();
        let archive_file = fs::File::open(p.join(&archive_name))
            .map_err(|e| format!("로컬 CSAF 아카이브 열기 실패 ({archive_name}): {e}"))?;
        let stats = rhel_secdb_builder::ingest_csaf::ingest_csaf_tar_zst_reader(
            conn,
            archive_file,
            rhel_versions,
            include_eus,
        )
        .map_err(|e| format!("로컬 CSAF tar.zst 처리 실패: {:#}", e))?;
        let now = Utc::now().to_rfc3339();
        let _ = conn.execute(
            "INSERT OR REPLACE INTO sync_meta (source_name, last_sync_timestamp, last_file, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![source_name, now, archive_name, now],
        );
        return Ok(stats);
    }

    // Directory of `.json` CSAF documents
    let mut agg = rhel_secdb_builder::ingest_csaf::CsafStats::default();
    let mut stack = vec![p.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let ep = e.path();
            if ep.is_dir() {
                stack.push(ep);
            } else if ep.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Ok(bytes) = fs::read(&ep) {
                    if let Ok(s) = rhel_secdb_builder::ingest_csaf::ingest_csaf_json_bytes(
                        conn,
                        &bytes,
                        rhel_versions,
                        include_eus,
                    ) {
                        agg.files_scanned += s.files_scanned;
                        agg.files_matched += s.files_matched;
                        agg.cves_upserted += s.cves_upserted;
                        agg.vuln_rows_upserted += s.vuln_rows_upserted;
                    }
                }
            }
        }
    }
    let now = Utc::now().to_rfc3339();
    let _ = conn.execute(
        "INSERT OR REPLACE INTO sync_meta (source_name, last_sync_timestamp, last_file, updated_at)
         VALUES (?1, ?2, 'local-dir', ?3)",
        rusqlite::params![source_name, now, now],
    );
    Ok(agg)
}

fn summarize_counts(conn: &rusqlite::Connection) -> (usize, usize, usize) {
    let counts = get_table_counts(conn).unwrap_or_default();
    let mut cves = 0usize;
    let mut vulns = 0usize;
    let mut pkgs = 0usize;
    for (name, cnt) in counts {
        match name.as_str() {
            "cves" => cves = cnt.max(0) as usize,
            "vuln_status" => vulns = cnt.max(0) as usize,
            "packages" => pkgs = cnt.max(0) as usize,
            _ => {}
        }
    }
    (cves, vulns, pkgs)
}

/// Probes Red Hat CSAF / CPE upstream endpoints (or custom URLs) to detect whether external internet
/// or a DMZ security mirror is reachable from the current server.
pub fn probe_secdb_feeds(v: &JsonValue) -> JsonValue {
    let proxy_url = v.get_str("proxy_url");
    let verify_tls = v
        .get("verify_tls")
        .and_then(|b| b.as_bool())
        .unwrap_or(true);
    let timeout_secs = {
        let t = v.get_f64("timeout_secs") as u64;
        if t == 0 {
            10
        } else {
            t.clamp(3, 60)
        }
    };
    let cpe_url = {
        let u = v.get_str("repo_cpe_url");
        if u.trim().is_empty() {
            DEFAULT_REPO_CPE_URL.to_string()
        } else {
            u.trim().to_string()
        }
    };
    let vex_base = {
        let u = v.get_str("vex_base_url");
        if u.trim().is_empty() {
            DEFAULT_VEX_FEED_BASE.to_string()
        } else {
            u.trim().to_string()
        }
    };
    let adv_base = {
        let u = v.get_str("advisories_base_url");
        if u.trim().is_empty() {
            DEFAULT_ADVISORIES_BASE.to_string()
        } else {
            u.trim().to_string()
        }
    };

    let Ok(client) = build_secdb_http_client(&proxy_url, verify_tls, timeout_secs) else {
        return obj(vec![
            ("online_reachable", JsonValue::Bool(false)),
            (
                "error",
                JsonValue::String("HTTP 클라이언트 초기화 실패 (프록시 설정을 확인하세요)".to_string()),
            ),
        ]);
    };

    let vex_latest_url = join_feed_file(&vex_base, "archive_latest.txt");
    let adv_latest_url = join_feed_file(&adv_base, "archive_latest.txt");

    let cpe_chk = probe_single_feed(&client, "repo_cpe", &cpe_url, true);
    let vex_chk = probe_single_feed(&client, "csaf_vex", &vex_latest_url, false);
    let adv_chk = probe_single_feed(&client, "csaf_advisories", &adv_latest_url, false);

    let all_ok = cpe_chk.get_bool("reachable")
        && vex_chk.get_bool("reachable")
        && adv_chk.get_bool("reachable");

    let mut external_checks = Vec::new();
    if v.get_bool("include_external") {
        let osv_url = format!("{}/ecosystems.txt", DEFAULT_OSV_GCS_BASE);
        let ghsa_url = format!("{}?per_page=1", DEFAULT_GHSA_API_URL);
        external_checks.push(probe_single_feed(&client, "google_osv_gcs", &osv_url, false));
        external_checks.push(probe_single_feed(&client, "github_ghsa", &ghsa_url, true));
        external_checks.push(probe_single_feed(&client, "cisa_kev", DEFAULT_CISA_KEV_URL, true));
        external_checks.push(probe_single_feed(&client, "first_epss", DEFAULT_FIRST_EPSS_URL, true));
        external_checks.push(probe_single_feed(&client, "go_vulndb", DEFAULT_GO_VULNDB_ZIP_URL, true));
    }
    let ext_ok = !external_checks.is_empty()
        && external_checks.iter().any(|c| c.get_bool("reachable"));

    obj(vec![
        ("online_reachable", JsonValue::Bool(all_ok)),
        ("external_reachable", JsonValue::Bool(ext_ok)),
        (
            "environment_hint",
            JsonValue::String(if all_ok {
                "online_build_ready".to_string()
            } else {
                "air_gapped_import_recommended".to_string()
            }),
        ),
        (
            "checks",
            JsonValue::Array(vec![cpe_chk, vex_chk, adv_chk]),
        ),
        ("external_checks", JsonValue::Array(external_checks)),
    ])
}

fn probe_single_feed(
    client: &reqwest::blocking::Client,
    name: &str,
    endpoint: &str,
    head_only: bool,
) -> JsonValue {
    let st = Instant::now();
    if !is_http_or_https(endpoint) {
        let clean = endpoint.strip_prefix("file://").unwrap_or(endpoint);
        let p = Path::new(clean);
        let exists = p.exists();
        let detail = if p.is_file() && !head_only {
            fs::read_to_string(p)
                .unwrap_or_default()
                .lines()
                .next()
                .unwrap_or("local file")
                .trim()
                .to_string()
        } else if exists {
            "local path available".to_string()
        } else {
            "local path not found".to_string()
        };
        return obj(vec![
            ("source", JsonValue::String(name.to_string())),
            ("endpoint", JsonValue::String(endpoint.to_string())),
            ("reachable", JsonValue::Bool(exists)),
            ("latency_ms", JsonValue::Number(st.elapsed().as_millis() as f64)),
            ("detail", JsonValue::String(detail)),
        ]);
    }

    let req = if head_only {
        client.head(endpoint)
    } else {
        client.get(endpoint)
    };
    match req.send() {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let ok = resp.status().is_success();
            let detail = if ok && !head_only {
                resp.text()
                    .unwrap_or_default()
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string()
            } else {
                format!("HTTP {}", code)
            };
            obj(vec![
                ("source", JsonValue::String(name.to_string())),
                ("endpoint", JsonValue::String(endpoint.to_string())),
                ("reachable", JsonValue::Bool(ok)),
                ("latency_ms", JsonValue::Number(st.elapsed().as_millis() as f64)),
                ("detail", JsonValue::String(detail)),
            ])
        }
        Err(e) => obj(vec![
            ("source", JsonValue::String(name.to_string())),
            ("endpoint", JsonValue::String(endpoint.to_string())),
            ("reachable", JsonValue::Bool(false)),
            ("latency_ms", JsonValue::Number(st.elapsed().as_millis() as f64)),
            ("detail", JsonValue::String(e.to_string())),
        ]),
    }
}

fn join_feed_file(base: &str, leaf: &str) -> String {
    if is_http_or_https(base) {
        format!("{}/{}", base.trim_end_matches('/'), leaf)
    } else {
        let clean = base.strip_prefix("file://").unwrap_or(base);
        let p = Path::new(clean);
        if p.is_file() {
            base.to_string()
        } else {
            p.join(leaf).to_string_lossy().to_string()
        }
    }
}

/// Lists all local Sec-DB artifacts in `secdb_dir` (plus `active_path` if outside `secdb_dir`).
pub fn list_secdb_catalog(secdb_dir: &Path, active_path: &str) -> JsonValue {
    let active_canon = fs::canonicalize(active_path)
        .unwrap_or_else(|_| PathBuf::from(active_path));
    let mut candidate_paths: Vec<PathBuf> = Vec::new();

    if let Ok(entries) = fs::read_dir(secdb_dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_file() && is_secdb_artifact_file(&p) {
                candidate_paths.push(p);
            }
        }
    }
    let act_pb = PathBuf::from(active_path);
    if act_pb.is_file()
        && !candidate_paths.iter().any(|p| {
            fs::canonicalize(p).unwrap_or_else(|_| p.clone()) == active_canon
        })
    {
        candidate_paths.push(act_pb);
    }

    candidate_paths.sort();
    let mut items = Vec::new();
    for p in candidate_paths {
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("secdb")
            .to_string();
        let is_active = fs::canonicalize(&p).unwrap_or_else(|_| p.clone()) == active_canon;
        let meta_fs = fs::metadata(&p).ok();
        let size_bytes = meta_fs.as_ref().map(|m| m.len()).unwrap_or(0);
        let mtime_iso = meta_fs
            .and_then(|m| m.modified().ok())
            .map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339())
            .unwrap_or_default();

        let sidecar_meta = read_meta_sidecar(&p);
        let sha = sidecar_meta
            .as_ref()
            .map(|m| m.sha256.clone())
            .or_else(|| read_sha256_sidecar_hex(&p))
            .unwrap_or_else(|| {
                fs::read(&p)
                    .map(|b| sha256_hex(&b))
                    .unwrap_or_default()
            });

        let kind = detect_secdb_kind_by_name_or_magic(&p);
        let sync_obj = sidecar_meta
            .as_ref()
            .map(|m| {
                obj(m
                    .sync_timestamps
                    .iter()
                    .map(|(k, v)| (k.as_str(), JsonValue::String(v.clone())))
                    .collect())
            })
            .unwrap_or_else(|| obj(Vec::new()));

        items.push(obj(vec![
            ("filename", JsonValue::String(fname)),
            ("path", JsonValue::String(p.to_string_lossy().to_string())),
            ("active", JsonValue::Bool(is_active)),
            ("backend_kind", JsonValue::String(kind)),
            ("size_bytes", JsonValue::Number(size_bytes as f64)),
            ("sha256", JsonValue::String(sha)),
            (
                "updated_at",
                JsonValue::String(
                    sidecar_meta
                        .map(|m| m.updated_at)
                        .unwrap_or(mtime_iso),
                ),
            ),
            ("sync_timestamps", sync_obj),
        ]));
    }

    obj(vec![
        (
            "secdb_dir",
            JsonValue::String(secdb_dir.to_string_lossy().to_string()),
        ),
        ("active_path", JsonValue::String(active_path.to_string())),
        ("items", JsonValue::Array(items)),
    ])
}

/// Resolves a target Sec-DB path from optional `file_param` (filename in `secdb_dir`) or `active_path`.
pub fn resolve_catalog_secdb_path(
    secdb_dir: &Path,
    active_path: &str,
    file_param: Option<&str>,
) -> Result<PathBuf, String> {
    let Some(f) = file_param.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        let p = PathBuf::from(active_path);
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!("현재 활성 Sec-DB 파일을 찾을 수 없습니다: {}", active_path));
    };

    if f.contains("..") || f.contains('/') || f.contains('\\') {
        return Err("잘못된 파일명입니다 (경로 구분자 불가).".to_string());
    }
    let candidate = secdb_dir.join(f);
    if candidate.is_file() {
        return Ok(candidate);
    }
    let act = PathBuf::from(active_path);
    if act.file_name().and_then(|s| s.to_str()) == Some(f) && act.is_file() {
        return Ok(act);
    }
    Err(format!("Sec-DB 카탈로그에 '{}' 파일이 없습니다.", f))
}

/// Deletes an inactive Sec-DB file (and its `.sha256` / `.meta.json` sidecars) from `secdb_dir`.
pub fn delete_secdb_catalog_item(
    secdb_dir: &Path,
    active_path: &str,
    filename: &str,
) -> Result<(), String> {
    let target = resolve_catalog_secdb_path(secdb_dir, active_path, Some(filename))?;
    let act_canon = fs::canonicalize(active_path).unwrap_or_else(|_| PathBuf::from(active_path));
    let tgt_canon = fs::canonicalize(&target).unwrap_or_else(|_| target.clone());
    if act_canon == tgt_canon {
        return Err("현재 활성(Active) 상태인 Sec-DB는 삭제할 수 없습니다. 먼저 다른 버전을 활성화하세요.".to_string());
    }
    fs::remove_file(&target).map_err(|e| format!("파일 삭제 실패: {}", e))?;
    let _ = fs::remove_file(format!("{}.sha256", target.display()));
    let _ = fs::remove_file(format!("{}.meta.json", target.display()));
    Ok(())
}

/// Exports a Sec-DB artifact for air-gapped transfer:
/// - `format = "bundle"`: self-verifying `.tar.gz` containing `<filename>`, `<filename>.sha256`,
///   `<filename>.meta.json` (if present), and `sec-db-manifest.json`.
/// - `format = "raw"`: raw `.sqlite.zst` / `.sqlite` / `.json` bytes.
/// - `format = "sha256"`: standard `<sha256>  <filename>\n` checksum text.
pub fn export_secdb_package(
    secdb_dir: &Path,
    active_path: &str,
    file_param: Option<&str>,
    format: &str,
) -> Result<(String, &'static str, Vec<u8>, String), String> {
    let target = resolve_catalog_secdb_path(secdb_dir, active_path, file_param)?;
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("rhel-secdb.sqlite.zst")
        .to_string();
    let db_bytes = fs::read(&target).map_err(|e| format!("Sec-DB 읽기 실패: {}", e))?;
    let sha = sha256_hex(&db_bytes);
    let sha_line = format!("{}  {}\n", sha, fname);

    match format.trim().to_ascii_lowercase().as_str() {
        "raw" => Ok((fname, "application/octet-stream", db_bytes, sha)),
        "sha256" => Ok((
            format!("{}.sha256", fname),
            "text/plain; charset=utf-8",
            sha_line.into_bytes(),
            sha,
        )),
        _ => {
            // Build `.tar.gz` air-gapped transfer bundle
            let matcher_info = Matcher::load_from_file(&target).ok();
            let manifest = obj(vec![
                ("bundle_type", JsonValue::String("rhel-secdb-export-v1".to_string())),
                ("filename", JsonValue::String(fname.clone())),
                ("sha256", JsonValue::String(sha.clone())),
                ("size_bytes", JsonValue::Number(db_bytes.len() as f64)),
                (
                    "secdb_version",
                    JsonValue::String(
                        matcher_info
                            .as_ref()
                            .map(|m| m.version.clone())
                            .unwrap_or_default(),
                    ),
                ),
                (
                    "secdb_backend",
                    JsonValue::String(
                        matcher_info
                            .as_ref()
                            .map(|m| m.backend_kind.clone())
                            .unwrap_or_else(|| detect_secdb_kind_by_name_or_magic(&target)),
                    ),
                ),
                (
                    "advisory_count",
                    JsonValue::Number(
                        matcher_info
                            .as_ref()
                            .map(|m| m.advisory_count as f64)
                            .unwrap_or(0.0),
                    ),
                ),
                ("exported_at", JsonValue::String(Utc::now().to_rfc3339())),
            ]);

            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            {
                let mut builder = tar::Builder::new(&mut gz);
                let mtime = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);

                append_tar_file(&mut builder, &fname, &db_bytes, mtime)?;
                append_tar_file(
                    &mut builder,
                    &format!("{}.sha256", fname),
                    sha_line.as_bytes(),
                    mtime,
                )?;
                let meta_path = PathBuf::from(format!("{}.meta.json", target.display()));
                if let Ok(meta_bytes) = fs::read(&meta_path) {
                    append_tar_file(
                        &mut builder,
                        &format!("{}.meta.json", fname),
                        &meta_bytes,
                        mtime,
                    )?;
                }
                let manifest_bytes = manifest.to_json_pretty().into_bytes();
                append_tar_file(&mut builder, "sec-db-manifest.json", &manifest_bytes, mtime)?;
                builder
                    .finish()
                    .map_err(|e| format!("tar 아카이브 마감 실패: {}", e))?;
            }
            let archive_bytes = gz
                .finish()
                .map_err(|e| format!("gzip 마감 실패: {}", e))?;

            let stem = fname
                .trim_end_matches(".sqlite.zst")
                .trim_end_matches(".sqlite")
                .trim_end_matches(".json");
            let bundle_name = format!("secdb-export-{}.tar.gz", stem);
            Ok((bundle_name, "application/gzip", archive_bytes, sha))
        }
    }
}

fn append_tar_file<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    bytes: &[u8],
    mtime: u64,
) -> Result<(), String> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(mtime);
    header.set_cksum();
    builder
        .append_data(&mut header, path, Cursor::new(bytes))
        .map_err(|e| format!("tar 엔트리 추가 실패 ({}): {}", path, e))
}

pub struct ImportedSecDbOutcome {
    pub filename: String,
    pub saved_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub was_bundle: bool,
    pub secdb_version: String,
    pub secdb_backend: String,
    pub advisory_count: usize,
    pub matcher: Matcher,
}

/// Imports an air-gapped Sec-DB upload (`raw_bytes`), supporting BOTH:
/// 1. Exported `.tar.gz` / `.tar` bundles (`secdb-export-*.tar.gz`) — automatically extracts and
///    verifies embedded `.sha256` + `sec-db-manifest.json` digests!
/// 2. Standalone `.sqlite.zst`, `.sqlite`, or `.json` files — verifies optional `expected_sha256`,
///    validates `Matcher::load_from_file` on a temp file BEFORE touching `secdb_dir`, and writes
///    `.sha256` sidecar atomically.
pub fn import_secdb_package(
    secdb_dir: &Path,
    raw_bytes: &[u8],
    filename_hint: Option<&str>,
    expected_sha256: Option<&str>,
) -> Result<ImportedSecDbOutcome, String> {
    if raw_bytes.is_empty() {
        return Err("빈 파일은 반입(Import)할 수 없습니다.".to_string());
    }
    fs::create_dir_all(secdb_dir)
        .map_err(|e| format!("Sec-DB 디렉터리 생성 실패: {}", e))?;

    let hint_lower = filename_hint.unwrap_or("").to_ascii_lowercase();
    let is_gzip = raw_bytes.len() >= 2 && raw_bytes[0] == 0x1f && raw_bytes[1] == 0x8b;
    let is_raw_tar = raw_bytes.len() > 265 && &raw_bytes[257..262] == b"ustar";

    if is_gzip || is_raw_tar || hint_lower.ends_with(".tar.gz") || hint_lower.ends_with(".tar") {
        // Note: if caller passed `expected_sha256` of either the outer `.tar.gz` OR the inner DB, accept either!
        let outer_sha = sha256_hex(raw_bytes);
        let reader: Box<dyn Read> = if is_gzip {
            Box::new(GzDecoder::new(Cursor::new(raw_bytes)))
        } else {
            Box::new(Cursor::new(raw_bytes))
        };
        let mut archive = tar::Archive::new(reader);
        let mut db_entry: Option<(String, Vec<u8>)> = None;
        let mut embedded_sha: Option<String> = None;
        let mut meta_bytes: Option<Vec<u8>> = None;

        let entries = archive
            .entries()
            .map_err(|e| format!("반입 번들(.tar.gz) 열기 실패: {}", e))?;
        for ent_res in entries {
            let mut ent = ent_res.map_err(|e| format!("번들 엔트리 손상: {}", e))?;
            if !ent.header().entry_type().is_file() {
                continue;
            }
            let name = ent
                .path()
                .ok()
                .and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_string()))
                .unwrap_or_default();
            if name.is_empty() || name.contains("..") {
                continue;
            }
            let mut buf = Vec::new();
            ent.read_to_end(&mut buf)
                .map_err(|e| format!("번들 파일 읽기 실패 ({}): {}", name, e))?;

            if name == "sec-db-manifest.json" {
                if let Ok(v) = json::parse(&String::from_utf8_lossy(&buf)) {
                    let m_sha = v.get_str("sha256");
                    if !m_sha.is_empty() {
                        embedded_sha = Some(m_sha);
                    }
                }
            } else if name.ends_with(".sha256") {
                if embedded_sha.is_none() {
                    if let Some(tok) = String::from_utf8_lossy(&buf).split_whitespace().next() {
                        if tok.len() == 64 {
                            embedded_sha = Some(tok.to_string());
                        }
                    }
                }
            } else if name.ends_with(".meta.json") {
                meta_bytes = Some(buf);
            } else if is_secdb_filename(&name) {
                db_entry = Some((name, buf));
            }
        }

        let (db_fname, db_bytes) = db_entry.ok_or_else(|| {
            "반입 번들 내부에 유효한 Sec-DB 파일(.sqlite.zst / .sqlite / .json)이 없습니다.".to_string()
        })?;
        let inner_sha = sha256_hex(&db_bytes);

        if let Some(ref emb) = embedded_sha {
            if !inner_sha.eq_ignore_ascii_case(emb) {
                return Err(format!(
                    "번들 내부 SHA-256 무결성 검증 실패: manifest/sha256={}, 실제={}",
                    emb, inner_sha
                ));
            }
        }
        if let Some(exp) = expected_sha256.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let exp_tok = exp.split_whitespace().next().unwrap_or(exp);
            if !inner_sha.eq_ignore_ascii_case(exp_tok) && !outer_sha.eq_ignore_ascii_case(exp_tok)
            {
                return Err(format!(
                    "지정한 SHA-256 해시 불일치: 기대값={}, DB해시={}, 번들해시={}",
                    exp_tok, inner_sha, outer_sha
                ));
            }
        }

        let outcome = validate_and_persist_db_bytes(
            secdb_dir,
            &db_fname,
            &db_bytes,
            &inner_sha,
            meta_bytes.as_deref(),
            true,
        )?;
        return Ok(outcome);
    }

    // Standalone `.sqlite.zst` / `.sqlite` / `.json` import
    let actual_sha = sha256_hex(raw_bytes);
    if let Some(exp) = expected_sha256.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let exp_tok = exp.split_whitespace().next().unwrap_or(exp);
        if !actual_sha.eq_ignore_ascii_case(exp_tok) {
            return Err(format!(
                "Sec-DB SHA-256 해시 검증 실패: 기대값={}, 실제={}",
                exp_tok, actual_sha
            ));
        }
    }

    let ext = if raw_bytes.len() >= 4 && raw_bytes[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        "sqlite.zst"
    } else if raw_bytes.starts_with(b"SQLite format 3") {
        "sqlite"
    } else {
        "json"
    };

    let safe_fname = filename_hint
        .map(|h| sanitize_secdb_filename(h, ext))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            format!("imported-secdb-{}.{}", ts, ext)
        });

    validate_and_persist_db_bytes(secdb_dir, &safe_fname, raw_bytes, &actual_sha, None, false)
}

fn validate_and_persist_db_bytes(
    secdb_dir: &Path,
    safe_fname: &str,
    db_bytes: &[u8],
    sha256: &str,
    meta_sidecar_bytes: Option<&[u8]>,
    was_bundle: bool,
) -> Result<ImportedSecDbOutcome, String> {
    // Write to a temporary staging file with the right extension so `Matcher::load_from_file`
    // validates SQLite schema / JSON syntax BEFORE touching the destination path!
    let tmp_path = secdb_dir.join(format!(".import-stage-{}", safe_fname));
    fs::write(&tmp_path, db_bytes).map_err(|e| format!("임시 파일 기록 실패: {}", e))?;

    let matcher = match Matcher::load_from_file(&tmp_path) {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Sec-DB 포맷/스키마 검증 실패: {}", e));
        }
    };

    let dest_path = secdb_dir.join(safe_fname);
    fs::rename(&tmp_path, &dest_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Sec-DB 원자적 저장 실패: {}", e)
    })?;

    let _ = write_sha256_sidecar(&dest_path, sha256);
    if let Some(mb) = meta_sidecar_bytes {
        let meta_dest = PathBuf::from(format!("{}.meta.json", dest_path.display()));
        let _ = fs::write(meta_dest, mb);
    }

    let secdb_version = matcher.version.clone();
    let secdb_backend = matcher.backend_kind.clone();
    let advisory_count = matcher.advisory_count;
    Ok(ImportedSecDbOutcome {
        filename: safe_fname.to_string(),
        saved_path: dest_path.to_string_lossy().to_string(),
        sha256: sha256.to_string(),
        size_bytes: db_bytes.len() as u64,
        was_bundle,
        secdb_version,
        secdb_backend,
        advisory_count,
        matcher,
    })
}

// --- Background External-to-Local Repository Mirror Runner ---

#[derive(Debug, Clone, Default)]
pub struct MirrorJobState {
    pub status: String, // "idle" | "running" | "succeeded" | "failed"
    pub repo_id: String,
    pub source_url: String,
    pub dest_dir: String,
    pub phase: String,
    pub total_rpms: usize,
    pub processed_rpms: usize,
    pub downloaded_rpms: usize,
    pub skipped_existing_rpms: usize,
    pub bytes_written: u64,
    pub current_item: String,
    pub registered_local_repo: String,
    pub started_at: String,
    pub finished_at: String,
    pub error: String,
    pub summary: Option<MirrorSummary>,
}

impl MirrorJobState {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("status", JsonValue::String(self.status.clone())),
            ("repo_id", JsonValue::String(self.repo_id.clone())),
            ("source_url", JsonValue::String(self.source_url.clone())),
            ("dest_dir", JsonValue::String(self.dest_dir.clone())),
            ("phase", JsonValue::String(self.phase.clone())),
            ("total_rpms", JsonValue::Number(self.total_rpms as f64)),
            (
                "processed_rpms",
                JsonValue::Number(self.processed_rpms as f64),
            ),
            (
                "downloaded_rpms",
                JsonValue::Number(self.downloaded_rpms as f64),
            ),
            (
                "skipped_existing_rpms",
                JsonValue::Number(self.skipped_existing_rpms as f64),
            ),
            (
                "bytes_written",
                JsonValue::Number(self.bytes_written as f64),
            ),
            ("current_item", JsonValue::String(self.current_item.clone())),
            (
                "registered_local_repo",
                JsonValue::String(self.registered_local_repo.clone()),
            ),
            ("started_at", JsonValue::String(self.started_at.clone())),
            ("finished_at", JsonValue::String(self.finished_at.clone())),
            ("error", JsonValue::String(self.error.clone())),
            (
                "summary",
                self.summary
                    .as_ref()
                    .map(|s| s.to_json())
                    .unwrap_or(JsonValue::Null),
            ),
        ])
    }
}

#[derive(Clone)]
pub struct RepoMirrorManager {
    inner: Arc<Mutex<MirrorJobState>>,
}

impl Default for RepoMirrorManager {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(MirrorJobState {
                status: "idle".to_string(),
                phase: "ready".to_string(),
                ..Default::default()
            })),
        }
    }
}

impl RepoMirrorManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> JsonValue {
        self.inner.lock().unwrap().to_json()
    }

    pub fn start_mirror<F>(
        &self,
        opts: MirrorOptions,
        settings: RepoConnectionSettings,
        run_fn: F,
    ) -> Result<JsonValue, String>
    where
        F: FnOnce(
                MirrorOptions,
                RepoConnectionSettings,
                Arc<Mutex<MirrorJobState>>,
            ) -> Result<(MirrorSummary, String), String>
            + Send
            + 'static,
    {
        {
            let mut st = self.inner.lock().unwrap();
            if st.status == "running" {
                return Err(
                    "이미 리포지터리 미러링 작업이 실행 중입니다. 진행 상태를 확인하세요.".to_string(),
                );
            }
            *st = MirrorJobState {
                status: "running".to_string(),
                repo_id: opts.repo_id.clone(),
                source_url: opts.source_url.clone(),
                dest_dir: opts.dest_dir.to_string_lossy().to_string(),
                phase: "syncing_repodata".to_string(),
                started_at: Utc::now().to_rfc3339(),
                ..Default::default()
            };
        }

        let state_arc = Arc::clone(&self.inner);
        let snap = self.snapshot();

        thread::spawn(move || {
            let runner_arc = Arc::clone(&state_arc);
            match run_fn(opts, settings, runner_arc) {
                Ok((summary, reg_id)) => {
                    let mut st = state_arc.lock().unwrap();
                    st.status = "succeeded".to_string();
                    st.phase = "completed".to_string();
                    st.dest_dir = summary.dest_dir.clone();
                    st.total_rpms = summary.total_rpms;
                    st.processed_rpms = summary.total_rpms;
                    st.downloaded_rpms = summary.downloaded_rpms;
                    st.skipped_existing_rpms = summary.skipped_existing_rpms;
                    st.bytes_written = summary.bytes_written;
                    st.registered_local_repo = reg_id;
                    st.finished_at = Utc::now().to_rfc3339();
                    st.summary = Some(summary);
                }
                Err(e) => {
                    let mut st = state_arc.lock().unwrap();
                    st.status = "failed".to_string();
                    st.phase = "failed".to_string();
                    st.error = e;
                    st.finished_at = Utc::now().to_rfc3339();
                }
            }
        });

        Ok(snap)
    }
}

pub fn update_mirror_progress(state_arc: &Arc<Mutex<MirrorJobState>>, p: MirrorProgress) {
    if let Ok(mut st) = state_arc.lock() {
        st.phase = p.phase;
        st.total_rpms = p.total_rpms;
        st.processed_rpms = p.processed_rpms;
        st.downloaded_rpms = p.downloaded_rpms;
        st.skipped_existing_rpms = p.skipped_existing_rpms;
        st.bytes_written = p.bytes_written;
        st.current_item = p.current_item;
    }
}

fn build_secdb_http_client(
    proxy_url: &str,
    verify_tls: bool,
    timeout_secs: u64,
) -> Result<reqwest::blocking::Client, String> {
    let mut builder = reqwest::blocking::Client::builder()
        .user_agent("rhel-sec-server-secdb-builder/0.1")
        .pool_max_idle_per_host(24)
        .connect_timeout(Duration::from_secs(timeout_secs.min(20).max(3)))
        .timeout(Duration::from_secs(timeout_secs.max(5)))
        .danger_accept_invalid_certs(!verify_tls);
    if !proxy_url.trim().is_empty() {
        let p = reqwest::Proxy::all(proxy_url.trim())
            .map_err(|e| format!("잘못된 프록시 URL '{}': {}", proxy_url, e))?;
        builder = builder.proxy(p);
    }
    builder
        .build()
        .map_err(|e| format!("HTTP 클라이언트 생성 실패: {}", e))
}

fn is_http_or_https(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

fn is_secdb_filename(fname: &str) -> bool {
    let l = fname.to_ascii_lowercase();
    if l.starts_with('.') || l.ends_with(".meta.json") || l == "sec-db-manifest.json" {
        return false;
    }
    l.ends_with(".sqlite.zst") || l.ends_with(".sqlite") || l.ends_with(".db") || l.ends_with(".json")
}

fn is_secdb_artifact_file(p: &Path) -> bool {
    p.file_name()
        .and_then(|s| s.to_str())
        .map(is_secdb_filename)
        .unwrap_or(false)
}

fn detect_secdb_kind_by_name_or_magic(p: &Path) -> String {
    let l = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if l.ends_with(".sqlite.zst") {
        "sqlite.zst".to_string()
    } else if l.ends_with(".sqlite") || l.ends_with(".db") {
        "sqlite".to_string()
    } else {
        "json".to_string()
    }
}

fn read_sha256_sidecar_hex(db_path: &Path) -> Option<String> {
    let sp = PathBuf::from(format!("{}.sha256", db_path.display()));
    let txt = fs::read_to_string(sp).ok()?;
    let tok = txt.split_whitespace().next()?.trim();
    if tok.len() == 64 {
        Some(tok.to_string())
    } else {
        None
    }
}

fn sanitize_secdb_filename(raw: &str, default_ext: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | '.'))
        .collect();
    if cleaned.is_empty() || cleaned.starts_with('.') {
        return format!("rhel9-secdb.{}", default_ext);
    }
    if is_secdb_filename(&cleaned) {
        cleaned
    } else {
        format!("{}.{}", cleaned, default_ext)
    }
}

#[allow(dead_code)]
pub fn empty_meta_map() -> BTreeMap<String, String> {
    BTreeMap::new()
}

fn build_ext_harvest_config_from_req(req: &SecDbBuildRequest) -> ExternalHarvestConfig {
    let mut cfg = ExternalHarvestConfig::default();
    if !req.external_sources.is_empty() {
        cfg.sources = req.external_sources.clone();
    } else if !req.with_external {
        cfg.sources.clear();
    }
    if !req.osv_ecosystems.is_empty() {
        cfg.osv_ecosystems = req.osv_ecosystems.clone();
    }
    if !req.external_local_dir.trim().is_empty() {
        cfg.local_dir = Some(PathBuf::from(req.external_local_dir.trim()));
    }
    cfg
}

fn build_ext_harvest_config_from_json(v: &JsonValue) -> ExternalHarvestConfig {
    let mut cfg = ExternalHarvestConfig::default();
    let mut srcs = v.get_string_vec("sources");
    if srcs.is_empty() {
        let csv = v.get_str("sources_csv");
        srcs = csv
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    let local_dir_str = v.get_str("local_dir");
    if !srcs.is_empty() {
        cfg.sources = srcs;
    } else if !local_dir_str.trim().is_empty() {
        cfg.sources.clear();
    }

    let mut ecos = v.get_string_vec("osv_ecosystems");
    if ecos.is_empty() {
        let csv = v.get_str("osv_ecosystems_csv");
        ecos = csv
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if !ecos.is_empty() {
        cfg.osv_ecosystems = ecos;
    }
    if !v.get_str("osv_gcs_base").trim().is_empty() {
        cfg.osv_gcs_base = v.get_str("osv_gcs_base").trim().to_string();
    }
    if !v.get_str("ghsa_api_url").trim().is_empty() {
        cfg.ghsa_api_url = v.get_str("ghsa_api_url").trim().to_string();
    }
    if !v.get_str("github_token").trim().is_empty() {
        cfg.github_token = Some(v.get_str("github_token").trim().to_string());
    }
    let max_p = v.get_f64("ghsa_max_pages") as usize;
    if max_p > 0 {
        cfg.ghsa_max_pages = max_p;
    }
    if !v.get_str("kev_url").trim().is_empty() {
        cfg.kev_url = v.get_str("kev_url").trim().to_string();
    }
    if !v.get_str("epss_url").trim().is_empty() {
        cfg.epss_url = v.get_str("epss_url").trim().to_string();
    }
    if !v.get_str("go_vulndb_url").trim().is_empty() {
        cfg.go_vulndb_url = v.get_str("go_vulndb_url").trim().to_string();
    }
    if !v.get_str("nvd_url").trim().is_empty() {
        cfg.nvd_url = Some(v.get_str("nvd_url").trim().to_string());
    }
    if !local_dir_str.trim().is_empty() {
        cfg.local_dir = Some(PathBuf::from(local_dir_str.trim()));
    }
    cfg
}

/// Harvests external vulnerability databases (Google OSV, GitHub GHSA, CISA KEV, FIRST EPSS,
/// Go VulnDB, NVD CVE 2.0, or an air-gapped local directory) directly into an active SQLite/Zst
/// Sec-DB (or upgrades a legacy JSON Sec-DB into a new `multi-source-secdb.sqlite.zst` inside `secdb_dir`).
pub fn harvest_external_into_secdb(
    secdb_dir: &Path,
    active_secdb_path: &Path,
    v: &JsonValue,
    default_proxy: &str,
    default_verify_tls: bool,
) -> Result<(PathBuf, Matcher, JsonValue), String> {
    fs::create_dir_all(secdb_dir)
        .map_err(|e| format!("Sec-DB 디렉터리 생성 실패: {}", e))?;

    let proxy = {
        let p = v.get_str("proxy_url");
        if p.trim().is_empty() {
            default_proxy.to_string()
        } else {
            p.trim().to_string()
        }
    };
    let verify_tls = v
        .get("verify_tls")
        .and_then(|b| b.as_bool())
        .unwrap_or(default_verify_tls);
    let timeout_secs = {
        let t = v.get_f64("timeout_secs") as u64;
        if t == 0 { 180 } else { t.max(5) }
    };

    let client = build_secdb_http_client(&proxy, verify_tls, timeout_secs)?;
    let cfg = build_ext_harvest_config_from_json(v);

    // Determine target `.sqlite` or `.sqlite.zst` path (if current active DB is `.json`, create a new SQLite.zst)
    let kind = detect_secdb_kind_by_name_or_magic(active_secdb_path);
    let target_path = if (kind == "sqlite.zst" || kind == "sqlite") && active_secdb_path.is_file() {
        active_secdb_path.to_path_buf()
    } else {
        secdb_dir.join("multi-source-secdb.sqlite.zst")
    };

    let tmp_dir = tempfile::tempdir().map_err(|e| format!("임시 디렉터리 오류: {}", e))?;
    let work_sqlite = if is_zst_path(&target_path) {
        if target_path.is_file() {
            let (_d, dec_p) = decompress_to_temp(&target_path).map_err(|e| format!("{:#}", e))?;
            let dest = tmp_dir.path().join("ext-work.sqlite");
            fs::copy(&dec_p, &dest).map_err(|e| format!("임시 DB 복사 실패: {}", e))?;
            dest
        } else {
            tmp_dir.path().join("ext-work.sqlite")
        }
    } else {
        target_path.clone()
    };

    let mut conn = open_connection(&work_sqlite, false).map_err(|e| format!("{:#}", e))?;
    init_schema(&conn).map_err(|e| format!("{:#}", e))?;

    let stats = harvest_external_feeds(&mut conn, &client, &cfg)
        .map_err(|e| format!("외부 취약점 DB 수집 실패: {:#}", e))?;
    finalize_incremental(&conn, false).map_err(|e| format!("{:#}", e))?;
    let sync_ts = get_sync_timestamps(&conn).map_err(|e| format!("{:#}", e))?;
    drop(conn);

    let final_size = if is_zst_path(&target_path) {
        let stage = secdb_dir.join(".ext-harvest-stage.sqlite.zst");
        let sz = compress_to_zst_and_remove(&work_sqlite, &stage, DEFAULT_ZSTD_LEVEL)
            .map_err(|e| format!("zstd 재압축 실패: {:#}", e))?;
        fs::rename(&stage, &target_path)
            .map_err(|e| format!("원자적 교체 실패: {}", e))?;
        sz
    } else {
        fs::metadata(&target_path).map(|m| m.len()).unwrap_or(0)
    };

    let (_, sha) = compute_file_sha256(&target_path).map_err(|e| format!("{:#}", e))?;
    let _ = write_sha256_sidecar(&target_path, &sha);
    let _ = write_meta_sidecar(&target_path, final_size, &sha, sync_ts);

    let matcher = Matcher::load_from_file(&target_path)
        .map_err(|e| format!("갱신된 Sec-DB 로드 실패: {}", e))?;
    let ms_stats = matcher.multi_source_stats();
    let summary = obj(vec![
        ("db_path", JsonValue::String(target_path.to_string_lossy().to_string())),
        ("sha256", JsonValue::String(sha)),
        ("size_bytes", JsonValue::Number(final_size as f64)),
        ("sources_processed", str_array(&stats.sources_processed)),
        ("advisories_upserted", JsonValue::Number(stats.advisories_upserted as f64)),
        ("range_rows_upserted", JsonValue::Number(stats.range_rows_upserted as f64)),
        ("cve_enrichments_upserted", JsonValue::Number(stats.cve_enrichments_upserted as f64)),
        ("kev_entries", JsonValue::Number(stats.kev_entries as f64)),
        ("epss_entries", JsonValue::Number(stats.epss_entries as f64)),
        ("multi_source_stats", ms_stats),
    ]);
    Ok((target_path, matcher, summary))
}

/// Queries Google OSV.dev live batch API (`POST /v1/querybatch`) for all deep-scanned artifacts
/// and runtimes in `scan`, persists any newly discovered advisories into the active Sec-DB, and
/// returns the reloaded `Matcher`.
pub fn enrich_scan_via_osv_live(
    secdb_dir: &Path,
    active_secdb_path: &Path,
    scan: &rhel_core::model::HostScan,
    osv_api_base: &str,
    default_proxy: &str,
    default_verify_tls: bool,
) -> Result<(PathBuf, Option<Matcher>, JsonValue), String> {
    let mut queries: Vec<(String, String, String)> = Vec::new();
    for art in &scan.artifacts {
        let osv_eco = match art.ecosystem.to_ascii_lowercase().as_str() {
            "cargo" | "crates.io" | "rust" => "crates.io",
            "gomod" | "go" | "golang" => "Go",
            "maven" | "jar" => "Maven",
            "npm" | "node" => "npm",
            "pypi" | "pip" | "python" => "PyPI",
            "composer" | "packagist" | "php" => "Packagist",
            _ => continue,
        };
        let tup = (osv_eco.to_string(), art.name.clone(), art.version.clone());
        if !queries.contains(&tup) {
            queries.push(tup);
        }
    }
    for rt in &scan.runtimes {
        if rt.runtime_type.eq_ignore_ascii_case("go") && !rt.version.is_empty() {
            let tup = ("Go".to_string(), "stdlib".to_string(), rt.version.clone());
            if !queries.contains(&tup) {
                queries.push(tup);
            }
        }
    }

    let api_base = if osv_api_base.trim().is_empty() {
        DEFAULT_OSV_API_BASE
    } else {
        osv_api_base.trim()
    };

    if queries.is_empty() {
        return Ok((
            active_secdb_path.to_path_buf(),
            None,
            obj(vec![
                ("queries_sent", JsonValue::Number(0.0)),
                ("advisories_upserted", JsonValue::Number(0.0)),
            ]),
        ));
    }

    fs::create_dir_all(secdb_dir).map_err(|e| e.to_string())?;
    let client = build_secdb_http_client(default_proxy, default_verify_tls, 45)?;
    let kind = detect_secdb_kind_by_name_or_magic(active_secdb_path);
    let target_path = if (kind == "sqlite.zst" || kind == "sqlite") && active_secdb_path.is_file() {
        active_secdb_path.to_path_buf()
    } else {
        secdb_dir.join("multi-source-secdb.sqlite.zst")
    };

    let tmp_dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let work_sqlite = if is_zst_path(&target_path) {
        if target_path.is_file() {
            let (_d, dec_p) = decompress_to_temp(&target_path).map_err(|e| format!("{:#}", e))?;
            let dest = tmp_dir.path().join("osv-live.sqlite");
            fs::copy(&dec_p, &dest).map_err(|e| e.to_string())?;
            dest
        } else {
            tmp_dir.path().join("osv-live.sqlite")
        }
    } else {
        target_path.clone()
    };

    let mut conn = open_connection(&work_sqlite, false).map_err(|e| format!("{:#}", e))?;
    init_schema(&conn).map_err(|e| format!("{:#}", e))?;
    let stats = query_and_ingest_osv_batch(&mut conn, &client, api_base, &queries)
        .map_err(|e| format!("OSV 실시간 조회 실패: {:#}", e))?;

    if stats.advisories_upserted == 0 && target_path == active_secdb_path {
        return Ok((
            target_path,
            None,
            obj(vec![
                ("queries_sent", JsonValue::Number(queries.len() as f64)),
                ("advisories_upserted", JsonValue::Number(0.0)),
                ("range_rows_upserted", JsonValue::Number(0.0)),
            ]),
        ));
    }

    finalize_incremental(&conn, false).map_err(|e| format!("{:#}", e))?;
    let sync_ts = get_sync_timestamps(&conn).map_err(|e| format!("{:#}", e))?;
    drop(conn);

    let final_size = if is_zst_path(&target_path) {
        let stage = secdb_dir.join(".osv-live-stage.sqlite.zst");
        let sz = compress_to_zst_and_remove(&work_sqlite, &stage, DEFAULT_ZSTD_LEVEL)
            .map_err(|e| format!("{:#}", e))?;
        fs::rename(&stage, &target_path).map_err(|e| e.to_string())?;
        sz
    } else {
        fs::metadata(&target_path).map(|m| m.len()).unwrap_or(0)
    };
    let (_, sha) = compute_file_sha256(&target_path).map_err(|e| format!("{:#}", e))?;
    let _ = write_sha256_sidecar(&target_path, &sha);
    let _ = write_meta_sidecar(&target_path, final_size, &sha, sync_ts);

    let matcher = Matcher::load_from_file(&target_path).map_err(|e| e.to_string())?;
    let info = obj(vec![
        ("queries_sent", JsonValue::Number(queries.len() as f64)),
        ("advisories_upserted", JsonValue::Number(stats.advisories_upserted as f64)),
        ("range_rows_upserted", JsonValue::Number(stats.range_rows_upserted as f64)),
        ("cve_enrichments_upserted", JsonValue::Number(stats.cve_enrichments_upserted as f64)),
    ]);
    Ok((target_path, Some(matcher), info))
}
