//! CLI entrypoint for `rhel-secdb`: automated download, build, zero-overhead incremental sync,
//! multi-source external DB harvesting (Google OSV, GitHub GHSA, CISA KEV, FIRST EPSS, Go VulnDB, NVD),
//! conservative RHEL vendor dispute auditing, CVE checking, and reverse dependency Blast Radius analysis.

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use rhel_secdb_builder::archive::{
    compress_to_zst_and_remove, decompress_to_temp, is_zst_path, resolve_readable_db,
    DEFAULT_ZSTD_LEVEL,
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
    DEFAULT_OSV_API_BASE,
};
use rhel_secdb_builder::ingest_repodata::{
    default_ubi_repos, ingest_local_repodata_dir, ingest_remote_repo, resolve_dependencies,
};
use rhel_secdb_builder::notify::{
    compute_file_sha256, notify_server_reload, read_meta_sidecar, write_meta_sidecar,
    write_sha256_sidecar,
};
use rhel_secdb_builder::query::{
    audit_rhel_disputes, blast_radius_by_pkg_ids, check_package_cve, find_pkg_ids_by_cve,
    find_pkg_ids_by_name_or_nevra,
};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(
    name = "rhel-secdb",
    version,
    about = "Automated Multi-Source Sec-DB (RHEL CSAF + Google OSV + GitHub GHSA + CISA KEV + EPSS + NVD) & RPM dependency graph builder (.sqlite.zst)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Full automated download and build of RHEL Sec-DB + optional External DBs + dependency graph (.sqlite.zst)
    BuildAll {
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        output: PathBuf,

        #[arg(long, value_delimiter = ',', default_value = "9")]
        rhel_versions: Vec<u8>,

        #[arg(long, default_value_t = false)]
        include_eus: bool,

        #[arg(long, default_value = "x86_64")]
        arch: String,

        #[arg(long, default_value_t = DEFAULT_ZSTD_LEVEL)]
        zstd_level: i32,

        #[arg(long)]
        repodata_dir: Option<PathBuf>,

        #[arg(long = "repo-url")]
        repo_urls: Vec<String>,

        #[arg(long, default_value_t = false)]
        skip_repodata: bool,

        #[arg(long, default_value_t = false)]
        skip_vex: bool,

        #[arg(long, default_value_t = false)]
        skip_advisories: bool,

        /// Also harvest external databases (Google OSV, GitHub GHSA, CISA KEV, FIRST EPSS, Go VulnDB)
        #[arg(long, default_value_t = false)]
        with_external: bool,

        /// Comma-separated external feeds (`kev,epss,ghsa,govulndb,osv,nvd`)
        #[arg(long, value_delimiter = ',', default_value = "kev,epss,ghsa,govulndb,osv")]
        external_sources: Vec<String>,

        /// Comma-separated OSV ecosystems (`crates.io,Go,Maven,npm,PyPI,Packagist,Linux`)
        #[arg(long, value_delimiter = ',', default_value = "crates.io,Go,Maven,npm,PyPI,Packagist,Linux")]
        osv_ecosystems: Vec<String>,

        /// Optional local directory containing offline external vulnerability archives (`*.zip`, `*kev*.json`, `*epss*.csv*`)
        #[arg(long)]
        external_local_dir: Option<PathBuf>,

        #[arg(long, default_value_t = true)]
        write_sha256: bool,

        #[arg(long)]
        reload_url: Option<String>,

        #[arg(long)]
        reload_token: Option<String>,

        #[arg(long, default_value = DEFAULT_REPO_CPE_URL)]
        repo_cpe_url: String,

        #[arg(long, default_value = DEFAULT_VEX_FEED_BASE)]
        vex_base_url: String,

        #[arg(long, default_value = DEFAULT_ADVISORIES_BASE)]
        advisories_base_url: String,
    },

    /// Incremental diff sync using Red Hat changes.csv & deletions.csv against an existing .sqlite.zst database
    Sync {
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        db: PathBuf,

        #[arg(long, value_delimiter = ',', default_value = "9")]
        rhel_versions: Vec<u8>,

        #[arg(long, default_value_t = false)]
        include_eus: bool,

        #[arg(long, default_value_t = true)]
        incremental: bool,

        #[arg(long)]
        since: Option<String>,

        /// Also refresh external feeds (CISA KEV, FIRST EPSS, GitHub GHSA, OSV)
        #[arg(long, default_value_t = false)]
        with_external: bool,

        #[arg(long, value_delimiter = ',', default_value = "kev,epss,ghsa")]
        external_sources: Vec<String>,

        #[arg(long, default_value_t = false)]
        vacuum: bool,

        #[arg(long, default_value_t = DEFAULT_ZSTD_LEVEL)]
        zstd_level: i32,

        #[arg(long, default_value_t = true)]
        write_sha256: bool,

        #[arg(long)]
        reload_url: Option<String>,

        #[arg(long)]
        reload_token: Option<String>,

        #[arg(long, default_value = DEFAULT_VEX_FEED_BASE)]
        vex_base_url: String,

        #[arg(long, default_value = DEFAULT_ADVISORIES_BASE)]
        advisories_base_url: String,
    },

    /// Harvest external vulnerability databases (Google OSV, GitHub GHSA, CISA KEV, FIRST EPSS, Go VulnDB, NVD, or offline dir) into .sqlite.zst
    SyncExternal {
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        db: PathBuf,

        /// Comma-separated sources (`kev,epss,ghsa,govulndb,osv,nvd`)
        #[arg(long, value_delimiter = ',', default_value = "kev,epss,ghsa,govulndb,osv")]
        sources: Vec<String>,

        /// Comma-separated OSV ecosystems (`crates.io,Go,Maven,npm,PyPI,Packagist,Linux`)
        #[arg(long, value_delimiter = ',', default_value = "crates.io,Go,Maven,npm,PyPI,Packagist,Linux")]
        ecosystems: Vec<String>,

        /// Optional offline directory containing downloaded OSV `.zip`, CISA KEV `.json`, EPSS `.csv.gz`, GHSA/NVD `.json`
        #[arg(long)]
        local_dir: Option<PathBuf>,

        /// Optional GitHub API token (`GITHUB_TOKEN` env also honored)
        #[arg(long)]
        github_token: Option<String>,

        /// Max pages (100 advisories/page) to pull from GitHub REST API
        #[arg(long, default_value_t = 10)]
        ghsa_max_pages: usize,

        #[arg(long, default_value_t = 0.02)]
        min_epss: f64,

        #[arg(long, default_value_t = DEFAULT_ZSTD_LEVEL)]
        zstd_level: i32,

        #[arg(long)]
        reload_url: Option<String>,

        #[arg(long)]
        reload_token: Option<String>,
    },

    /// Live on-demand OSV.dev batch lookup (`POST https://api.osv.dev/v1/querybatch`) & SQLite enrichment
    QueryOsv {
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        db: PathBuf,

        /// OSV ecosystem (`crates.io`, `Go`, `Maven`, `npm`, `PyPI`, `Packagist`, `Linux`)
        #[arg(long)]
        ecosystem: String,

        #[arg(long)]
        pkg: String,

        #[arg(long, default_value = "")]
        version: String,

        #[arg(long, default_value = DEFAULT_OSV_API_BASE)]
        osv_api_url: String,
    },

    /// Audit conservative RHEL dispositions (`wont_fix`, `known_not_affected`, downrated `Low`/`Moderate`) against external DBs & AI exploitability
    AuditDisputes {
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        db: PathBuf,

        #[arg(long)]
        pkg: Option<String>,

        #[arg(long, default_value_t = 55.0)]
        min_ai_score: f64,

        #[arg(long, default_value_t = 100)]
        limit: usize,

        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Check CVE vulnerability status for an installed RPM NEVRA
    CheckCve {
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        db: PathBuf,

        #[arg(long)]
        nevra: String,

        #[arg(long)]
        cve: Option<String>,

        #[arg(long)]
        cpe: Option<String>,

        #[arg(long)]
        module_stream: Option<String>,

        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Traverse reverse dependency Blast Radius for a package or CVE
    BlastRadius {
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        db: PathBuf,

        #[arg(long)]
        pkg: Option<String>,

        #[arg(long)]
        pkg_id: Option<i64>,

        #[arg(long)]
        cve: Option<String>,

        #[arg(long)]
        max_depth: Option<usize>,

        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Print database table counts, sync metadata, and archive size
    Stats {
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        db: PathBuf,
    },
}

fn build_http_client() -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .user_agent("rhel-secdb/0.2-multisource")
        .pool_max_idle_per_host(32)
        .connect_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(600))
        .build()
        .context("failed to build HTTP client")
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::BuildAll {
            output,
            rhel_versions,
            include_eus,
            arch,
            zstd_level,
            repodata_dir,
            repo_urls,
            skip_repodata,
            skip_vex,
            skip_advisories,
            with_external,
            external_sources,
            osv_ecosystems,
            external_local_dir,
            write_sha256,
            reload_url,
            reload_token,
            repo_cpe_url,
            vex_base_url,
            advisories_base_url,
        } => {
            let total_start = Instant::now();
            let client = build_http_client()?;

            let tmp_dir = tempfile::tempdir().context("failed to create temp build dir")?;
            let work_sqlite = if is_zst_path(&output) {
                tmp_dir.path().join("rhel-secdb.sqlite")
            } else {
                output.clone()
            };

            let mut conn = open_connection(&work_sqlite, true)?;
            init_schema(&conn)?;

            eprintln!(
                "[1/5] Ingesting repository-to-cpe.json (RHEL versions: {:?}, include_eus: {})...",
                rhel_versions, include_eus
            );
            let cpe_count =
                ingest_repo_cpe(&mut conn, &repo_cpe_url, &rhel_versions, include_eus)?;
            eprintln!("      -> {cpe_count} repo-to-CPE mappings loaded.");

            if !skip_repodata {
                eprintln!("[2/5] Ingesting repodata...");
                if let Some(dir) = repodata_dir {
                    let s = ingest_local_repodata_dir(&mut conn, &dir)?;
                    eprintln!(
                        "      -> local dir: {} packages, {} caps, {} module maps",
                        s.packages, s.capabilities, s.module_mappings
                    );
                } else if !repo_urls.is_empty() {
                    for spec in &repo_urls {
                        let (rid, url) = spec.split_once('=').ok_or_else(|| {
                            anyhow!("invalid --repo-url '{spec}', expected repo_id=https://...")
                        })?;
                        let s = ingest_remote_repo(&mut conn, &client, rid, url)?;
                        eprintln!(
                            "      -> {rid}: {} packages, {} caps, {} module maps",
                            s.packages, s.capabilities, s.module_mappings
                        );
                    }
                } else {
                    for &ver in &rhel_versions {
                        for (rid, url) in default_ubi_repos(ver, &arch) {
                            match ingest_remote_repo(&mut conn, &client, &rid, &url) {
                                Ok(s) => eprintln!(
                                    "      -> {rid}: {} packages, {} caps, {} module maps",
                                    s.packages, s.capabilities, s.module_mappings
                                ),
                                Err(e) => {
                                    eprintln!("      -> [WARN] skipped {rid} ({url}): {e}")
                                }
                            }
                        }
                    }
                }

                eprintln!("      -> Pre-resolving package dependency edges...");
                let edges = resolve_dependencies(&mut conn)?;
                eprintln!("      -> {edges} dependency edges resolved.");
            } else {
                eprintln!("[2/5] Skipping repodata (--skip-repodata).");
            }

            if !skip_vex {
                eprintln!("[3/5] Streaming CSAF 2.0 VEX feed + catching up delta...");
                let s = ingest_csaf_feed_remote(
                    &mut conn,
                    &client,
                    "csaf_vex",
                    &vex_base_url,
                    &rhel_versions,
                    include_eus,
                )?;
                eprintln!(
                    "      -> scanned {} JSONs, matched {} docs, {} CVEs, {} status rows",
                    s.files_scanned, s.files_matched, s.cves_upserted, s.vuln_rows_upserted
                );
            } else {
                eprintln!("[3/5] Skipping CSAF VEX (--skip-vex).");
            }

            if !skip_advisories {
                eprintln!("[4/5] Streaming CSAF 2.0 Advisories feed + catching up delta...");
                let s = ingest_csaf_feed_remote(
                    &mut conn,
                    &client,
                    "csaf_advisories",
                    &advisories_base_url,
                    &rhel_versions,
                    include_eus,
                )?;
                eprintln!(
                    "      -> scanned {} JSONs, matched {} docs, {} CVEs, {} status rows",
                    s.files_scanned, s.files_matched, s.cves_upserted, s.vuln_rows_upserted
                );
            } else {
                eprintln!("[4/5] Skipping CSAF Advisories (--skip-advisories).");
            }

            if with_external || external_local_dir.is_some() {
                eprintln!(
                    "[5/5] Harvesting multi-source external feeds (sources={:?}, ecosystems={:?})...",
                    external_sources, osv_ecosystems
                );
                let ext_cfg = ExternalHarvestConfig {
                    sources: if with_external {
                        external_sources
                    } else {
                        Vec::new()
                    },
                    osv_ecosystems,
                    local_dir: external_local_dir,
                    ..Default::default()
                };
                let ext_st = harvest_external_feeds(&mut conn, &client, &ext_cfg)?;
                eprintln!(
                    "      -> external feeds {:?}: {} advisories, {} ranges, {} CVE enrichments (KEV={}, EPSS={})",
                    ext_st.sources_processed,
                    ext_st.advisories_upserted,
                    ext_st.range_rows_upserted,
                    ext_st.cve_enrichments_upserted,
                    ext_st.kev_entries,
                    ext_st.epss_entries
                );
            } else {
                eprintln!("[5/5] Skipping external feeds (pass --with-external to harvest OSV/GHSA/KEV/EPSS).");
            }

            eprintln!("[Finalizing] Running ANALYZE + VACUUM...");
            finalize_for_archive(&conn)?;
            let counts = get_table_counts(&conn)?;
            let sync_ts = get_sync_timestamps(&conn)?;
            drop(conn);

            let final_size = if is_zst_path(&output) {
                eprintln!(
                    "[Compressing] Writing {} (zstd level {}) and removing raw sqlite...",
                    output.display(),
                    zstd_level
                );
                compress_to_zst_and_remove(&work_sqlite, &output, zstd_level)?
            } else {
                std::fs::metadata(&output)?.len()
            };

            let (_, sha256) = compute_file_sha256(&output)?;
            if write_sha256 {
                let sidecar = write_sha256_sidecar(&output, &sha256)?;
                let meta_path = write_meta_sidecar(&output, final_size, &sha256, sync_ts)?;
                eprintln!(
                    "[Checksum] {} & {} -> {}",
                    sidecar.display(),
                    meta_path.display(),
                    sha256
                );
            }

            if let Some(url) = reload_url.as_deref() {
                eprintln!("[Reload] Triggering server refresh -> {url}");
                let resp = notify_server_reload(
                    &client,
                    url,
                    reload_token.as_deref(),
                    &output,
                    final_size,
                    &sha256,
                )?;
                eprintln!("[Reload] Server response: {}", resp.trim());
            }

            eprintln!(
                "\nBuild completed in {:.2}s -> {} ({:.2} MB, sha256={})",
                total_start.elapsed().as_secs_f64(),
                output.display(),
                final_size as f64 / (1024.0 * 1024.0),
                sha256
            );
            for (table, cnt) in counts {
                eprintln!("  {table:<24}: {cnt}");
            }
        }

        Commands::Sync {
            db,
            rhel_versions,
            include_eus,
            incremental,
            since,
            with_external,
            external_sources,
            vacuum,
            zstd_level,
            write_sha256,
            reload_url,
            reload_token,
            vex_base_url,
            advisories_base_url,
        } => {
            if !incremental {
                return Err(anyhow!(
                    "for a full rebuild use `build-all`; `sync` is for `--incremental` updates"
                ));
            }
            let sync_start = Instant::now();
            let client = build_http_client()?;

            let mut precomputed_plans = None;
            if since.is_none() && !with_external {
                if let Some(meta) = read_meta_sidecar(&db) {
                    if let (Some(vex_ts), Some(adv_ts)) = (
                        meta.sync_timestamps.get("csaf_vex"),
                        meta.sync_timestamps.get("csaf_advisories"),
                    ) {
                        let vex_plan = plan_remote_delta(&client, &vex_base_url, vex_ts)?;
                        let adv_plan = plan_remote_delta(&client, &advisories_base_url, adv_ts)?;
                        if vex_plan.is_empty() && adv_plan.is_empty() {
                            eprintln!(
                                "No upstream CSAF changes since last sync (checked in {:.2}s, zero disk I/O).",
                                sync_start.elapsed().as_secs_f64()
                            );
                            return Ok(());
                        }
                        precomputed_plans = Some((vex_plan, adv_plan));
                    }
                }
            }

            let (_guard, sqlite_path) = if is_zst_path(&db) {
                let (d, p) = decompress_to_temp(&db)?;
                (Some(d), p)
            } else {
                (None, db.clone())
            };

            let mut conn = open_connection(&sqlite_path, false)?;
            init_schema(&conn)?;

            let (vex_stats, adv_stats) = if let Some((vex_plan, adv_plan)) = precomputed_plans {
                let vs = apply_remote_delta_plan(
                    &mut conn,
                    &client,
                    "csaf_vex",
                    &vex_base_url,
                    &rhel_versions,
                    include_eus,
                    &vex_plan,
                )?;
                let as_ = apply_remote_delta_plan(
                    &mut conn,
                    &client,
                    "csaf_advisories",
                    &advisories_base_url,
                    &rhel_versions,
                    include_eus,
                    &adv_plan,
                )?;
                (vs, as_)
            } else {
                let vs = sync_csaf_incremental(
                    &mut conn,
                    &client,
                    "csaf_vex",
                    &vex_base_url,
                    &rhel_versions,
                    include_eus,
                    since.as_deref(),
                )?;
                let as_ = sync_csaf_incremental(
                    &mut conn,
                    &client,
                    "csaf_advisories",
                    &advisories_base_url,
                    &rhel_versions,
                    include_eus,
                    since.as_deref(),
                )?;
                (vs, as_)
            };

            let mut ext_changed = false;
            if with_external {
                let ext_cfg = ExternalHarvestConfig {
                    sources: external_sources,
                    ..Default::default()
                };
                let st = harvest_external_feeds(&mut conn, &client, &ext_cfg)?;
                ext_changed =
                    (st.advisories_upserted + st.cve_enrichments_upserted) > 0;
            }

            let any_db_change = ext_changed
                || (vex_stats.vuln_rows_upserted
                    + vex_stats.vuln_rows_replaced
                    + vex_stats.deletions_applied
                    + adv_stats.vuln_rows_upserted
                    + adv_stats.vuln_rows_replaced
                    + adv_stats.deletions_applied)
                    > 0;

            finalize_incremental(&conn, vacuum)?;
            let sync_ts = get_sync_timestamps(&conn)?;
            drop(conn);

            let final_size = if is_zst_path(&db) {
                let size = compress_to_zst_and_remove(&sqlite_path, &db, zstd_level)?;
                eprintln!(
                    "Re-compressed {} ({:.2} MB)",
                    db.display(),
                    size as f64 / (1024.0 * 1024.0)
                );
                size
            } else {
                std::fs::metadata(&db)?.len()
            };

            let (_, sha256) = compute_file_sha256(&db)?;
            if write_sha256 {
                let sidecar = write_sha256_sidecar(&db, &sha256)?;
                let meta_path = write_meta_sidecar(&db, final_size, &sha256, sync_ts)?;
                eprintln!(
                    "[Checksum] {} & {} -> {}",
                    sidecar.display(),
                    meta_path.display(),
                    sha256
                );
            }

            if any_db_change {
                if let Some(url) = reload_url.as_deref() {
                    eprintln!("[Reload] Triggering server refresh -> {url}");
                    let resp = notify_server_reload(
                        &client,
                        url,
                        reload_token.as_deref(),
                        &db,
                        final_size,
                        &sha256,
                    )?;
                    eprintln!("[Reload] Server response: {}", resp.trim());
                }
            }

            eprintln!(
                "Incremental diff sync complete in {:.2}s: VEX(upserted={}, replaced={}, deleted={}), Advisories(upserted={}, replaced={}, deleted={})",
                sync_start.elapsed().as_secs_f64(),
                vex_stats.vuln_rows_upserted,
                vex_stats.vuln_rows_replaced,
                vex_stats.deletions_applied,
                adv_stats.vuln_rows_upserted,
                adv_stats.vuln_rows_replaced,
                adv_stats.deletions_applied,
            );
        }

        Commands::SyncExternal {
            db,
            sources,
            ecosystems,
            local_dir,
            github_token,
            ghsa_max_pages,
            min_epss,
            zstd_level,
            reload_url,
            reload_token,
        } => {
            let started = Instant::now();
            let client = build_http_client()?;
            let (_guard, sqlite_path) = if db.exists() && is_zst_path(&db) {
                let (d, p) = decompress_to_temp(&db)?;
                (Some(d), p)
            } else if is_zst_path(&db) {
                let d = tempfile::tempdir()?;
                let p = d.path().join("secdb-ext.sqlite");
                (Some(d), p)
            } else {
                (None, db.clone())
            };

            let mut conn = open_connection(&sqlite_path, false)?;
            init_schema(&conn)?;

            let mut cfg = ExternalHarvestConfig {
                sources,
                osv_ecosystems: ecosystems,
                ghsa_max_pages,
                min_epss_for_new_cves: min_epss,
                local_dir,
                ..Default::default()
            };
            if github_token.is_some() {
                cfg.github_token = github_token;
            }

            let stats = harvest_external_feeds(&mut conn, &client, &cfg)?;
            finalize_incremental(&conn, false)?;
            let sync_ts = get_sync_timestamps(&conn)?;
            drop(conn);

            let final_size = if is_zst_path(&db) {
                compress_to_zst_and_remove(&sqlite_path, &db, zstd_level)?
            } else {
                std::fs::metadata(&db)?.len()
            };
            let (_, sha256) = compute_file_sha256(&db)?;
            let _ = write_sha256_sidecar(&db, &sha256);
            let _ = write_meta_sidecar(&db, final_size, &sha256, sync_ts);

            if let Some(url) = reload_url.as_deref() {
                let _ = notify_server_reload(
                    &client,
                    url,
                    reload_token.as_deref(),
                    &db,
                    final_size,
                    &sha256,
                );
            }

            println!("{}", serde_json::to_string_pretty(&stats)?);
            eprintln!(
                "External harvest completed in {:.2}s -> {} ({:.2} MB)",
                started.elapsed().as_secs_f64(),
                db.display(),
                final_size as f64 / (1024.0 * 1024.0)
            );
        }

        Commands::QueryOsv {
            db,
            ecosystem,
            pkg,
            version,
            osv_api_url,
        } => {
            let client = build_http_client()?;
            let (_guard, sqlite_path) = if db.exists() && is_zst_path(&db) {
                let (d, p) = decompress_to_temp(&db)?;
                (Some(d), p)
            } else if is_zst_path(&db) {
                let d = tempfile::tempdir()?;
                let p = d.path().join("secdb-osv.sqlite");
                (Some(d), p)
            } else {
                (None, db.clone())
            };

            let mut conn = open_connection(&sqlite_path, false)?;
            let queries = vec![(ecosystem, pkg, version)];
            let stats = query_and_ingest_osv_batch(&mut conn, &client, &osv_api_url, &queries)?;
            finalize_incremental(&conn, false)?;
            let sync_ts = get_sync_timestamps(&conn)?;
            drop(conn);

            if is_zst_path(&db) {
                let sz = compress_to_zst_and_remove(&sqlite_path, &db, DEFAULT_ZSTD_LEVEL)?;
                let (_, sha) = compute_file_sha256(&db)?;
                let _ = write_sha256_sidecar(&db, &sha);
                let _ = write_meta_sidecar(&db, sz, &sha, sync_ts);
            }
            println!("{}", serde_json::to_string_pretty(&stats)?);
        }

        Commands::AuditDisputes {
            db,
            pkg,
            min_ai_score,
            limit,
            json,
        } => {
            let (_guard, sqlite_path) = resolve_readable_db(&db)?;
            let conn = open_connection(&sqlite_path, false)?;
            let disputes = audit_rhel_disputes(&conn, pkg.as_deref(), min_ai_score, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&disputes)?);
            } else if disputes.is_empty() {
                println!("No vendor disputes detected above AI exploitability threshold {min_ai_score}.");
            } else {
                for d in disputes {
                    println!(
                        "{} | {:<28} | pkg={} | RHEL={}({}) | EXT={:?} | KEV={} | EPSS={:.3} | AI={:.1} | srcs={}",
                        d.cve_id,
                        d.dispute_kind,
                        d.pkg_name,
                        d.rhel_disposition,
                        d.rhel_severity,
                        d.ext_cvss,
                        d.kev,
                        d.epss_score,
                        d.ai_exploitability_score,
                        d.external_sources
                    );
                }
            }
        }

        Commands::CheckCve {
            db,
            nevra,
            cve,
            cpe,
            module_stream,
            json,
        } => {
            let (_guard, sqlite_path) = resolve_readable_db(&db)?;
            let conn = open_connection(&sqlite_path, false)?;
            let results = check_package_cve(
                &conn,
                &nevra,
                cve.as_deref(),
                cpe.as_deref(),
                module_stream.as_deref(),
            )?;

            if json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else if results.is_empty() {
                println!("No matching CVE records found for {nevra}.");
            } else {
                for r in results {
                    println!(
                        "{} | {:<19} | {} | cpe={} | fixed={} | rhsa={}",
                        r.cve_id,
                        r.verdict.to_string(),
                        r.installed_nevra,
                        r.cpe,
                        if r.fixed_nevra.is_empty() {
                            "-"
                        } else {
                            &r.fixed_nevra
                        },
                        if r.rhsa_id.is_empty() {
                            "-"
                        } else {
                            &r.rhsa_id
                        }
                    );
                }
            }
        }

        Commands::BlastRadius {
            db,
            pkg,
            pkg_id,
            cve,
            max_depth,
            json,
        } => {
            let (_guard, sqlite_path) = resolve_readable_db(&db)?;
            let conn = open_connection(&sqlite_path, false)?;

            let seed_ids = if let Some(id) = pkg_id {
                vec![id]
            } else if let Some(p) = pkg {
                find_pkg_ids_by_name_or_nevra(&conn, &p)?
            } else if let Some(c) = cve {
                find_pkg_ids_by_cve(&conn, &c)?
            } else {
                return Err(anyhow!("specify one of --pkg, --pkg-id, or --cve"));
            };

            let res = blast_radius_by_pkg_ids(&conn, &seed_ids, max_depth)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "Roots: {:?} | Impacted: {} packages | Max Depth: {} | Elapsed: {:.2} ms",
                    res.root_packages, res.total_impacted, res.max_depth_reached, res.elapsed_ms
                );
                for node in res.impacted.iter().take(50) {
                    println!(
                        "  [depth={}] {} (via {})",
                        node.depth, node.nevra, node.via_cap_name
                    );
                }
                if res.impacted.len() > 50 {
                    println!(
                        "  ... and {} more (use --json for full list)",
                        res.impacted.len() - 50
                    );
                }
            }
        }

        Commands::Stats { db } => {
            let file_size = std::fs::metadata(&db)?.len();
            let (_guard, sqlite_path) = resolve_readable_db(&db)?;
            let conn = open_connection(&sqlite_path, false)?;
            let counts = get_table_counts(&conn)?;
            let sync_ts = get_sync_timestamps(&conn)?;

            println!(
                "Database: {} ({:.2} MB)",
                db.display(),
                file_size as f64 / (1024.0 * 1024.0)
            );
            for (table, cnt) in counts {
                println!("  {table:<24}: {cnt}");
            }
            if !sync_ts.is_empty() {
                println!("Sync Baselines:");
                for (src, ts) in sync_ts {
                    println!("  {src:<24}: {ts}");
                }
            }
        }
    }

    Ok(())
}
