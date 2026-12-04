//! CLI entrypoint for `rhel-secdb`: automated download, build, zero-overhead incremental sync,
//! server hot-reload trigger, CVE checking, and reverse dependency Blast Radius analysis
//! with `.sqlite.zst` compressed output.

mod collect_cli;
mod operations;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use rhel_secdb_builder::archive::{
    compress_to_zst_and_remove, decompress_to_temp, is_zst_path, open_cached_db, DEFAULT_ZSTD_LEVEL,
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
use rhel_secdb_builder::ingest_repodata::{
    default_ubi_repos, ingest_local_repodata_dir, ingest_remote_repo, resolve_dependencies,
};
use rhel_secdb_builder::notify::{
    compute_file_sha256, notify_server_reload, read_meta_sidecar, write_meta_sidecar,
    write_sha256_sidecar,
};
use rhel_secdb_builder::query::{
    blast_radius_by_pkg_ids, check_package_cve, find_pkg_ids_by_cve, find_pkg_ids_by_name_or_nevra,
};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(
    name = "rhel-secdb",
    version,
    about = "Automated RHEL (8/9/10+) Sec-DB & RPM dependency graph builder (.sqlite.zst)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Sign a finished database and write one portable Sec-DB file.
    Export(operations::Export),
    /// Verify and activate a portable Sec-DB file on the server.
    Import {
        package: PathBuf,
        #[command(flatten)]
        server: operations::Server,
    },
    /// Load a signed file from the server's configured import directory.
    Refresh {
        #[arg(default_value = "current.secdb")]
        file: String,
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        server: operations::Server,
    },
    /// Activate a previously admitted SHA-256 digest.
    Switch {
        sha256: String,
        #[command(flatten)]
        server: operations::Server,
    },
    /// Show the active digest and all available editions.
    List {
        #[command(flatten)]
        server: operations::Server,
    },
    /// Collect public advisory revisions into a new JSON Lines file.
    Collect(collect_cli::Collect),
    /// Verify a signed source-revisions file and apply all its records atomically.
    ImportRevisions {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        revisions: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, default_value = "/etc/rhel-manager")]
        trust_dir: PathBuf,
    },
    /// Full automated download and build of RHEL Sec-DB + dependency graph (.sqlite.zst)
    #[command(visible_alias = "build")]
    BuildAll {
        /// Edition label recorded inside the database (defaults to the build timestamp).
        #[arg(long)]
        edition: Option<String>,
        /// Public provenance label recorded inside the database.
        #[arg(long)]
        source: Option<String>,
        /// Ingest a local CSAF document (repeatable, alongside enabled feeds).
        #[arg(long)]
        csaf_file: Vec<PathBuf>,
        /// Output database path (ends with .sqlite.zst; raw .sqlite is deleted after compression)
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        output: PathBuf,

        /// Comma-separated RHEL major versions to include (e.g. `9` or `9,10`)
        #[arg(long, value_delimiter = ',', default_value = "9")]
        rhel_versions: Vec<u8>,

        /// Include minor-pinned EUS/AUS/E4S/TUS CPEs in addition to mainstream major stream
        #[arg(long, default_value_t = false)]
        include_eus: bool,

        /// Target architecture for default UBI repodata downloads
        #[arg(long, default_value = "x86_64")]
        arch: String,

        /// Zstandard compression level (1-19)
        #[arg(long, default_value_t = DEFAULT_ZSTD_LEVEL)]
        zstd_level: i32,

        /// Local directory containing extracted RHEL repodata (*-primary.xml.gz, *-modules.yaml.gz)
        #[arg(long)]
        repodata_dir: Option<PathBuf>,

        /// Custom repo base URLs in the form `repo_id=https://...` (repeatable)
        #[arg(long = "repo-url")]
        repo_urls: Vec<String>,

        /// Skip repodata & dependency graph ingestion (Sec-DB only build)
        #[arg(long, default_value_t = false)]
        skip_repodata: bool,

        /// Skip CSAF VEX feed ingestion
        #[arg(long, default_value_t = false)]
        skip_vex: bool,

        /// Skip CSAF Advisories ingestion
        #[arg(long, default_value_t = false)]
        skip_advisories: bool,

        /// Write `<output>.sha256` and `<output>.meta.json` sidecar files atomically
        #[arg(long, default_value_t = true)]
        write_sha256: bool,

        /// Optional server reload endpoint to POST after build (e.g. http://localhost:8080/api/v1/secdb/reload)
        #[arg(long)]
        reload_url: Option<String>,

        /// Optional Bearer token for `--reload-url`
        #[arg(long)]
        reload_token: Option<String>,

        /// Override repository-to-cpe.json URL or local file path
        #[arg(long, default_value = DEFAULT_REPO_CPE_URL)]
        repo_cpe_url: String,

        /// Override CSAF VEX feed base URL
        #[arg(long, default_value = DEFAULT_VEX_FEED_BASE)]
        vex_base_url: String,

        /// Override CSAF Advisories base URL
        #[arg(long, default_value = DEFAULT_ADVISORIES_BASE)]
        advisories_base_url: String,
    },

    /// Incremental diff sync using Red Hat changes.csv & deletions.csv against an existing .sqlite.zst database
    Sync {
        /// Path to existing .sqlite.zst (or .sqlite) database
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        db: PathBuf,

        /// Comma-separated RHEL major versions to sync (e.g. `9` or `9,10`)
        #[arg(long, value_delimiter = ',', default_value = "9")]
        rhel_versions: Vec<u8>,

        /// Include minor-pinned EUS/AUS/E4S/TUS CPEs
        #[arg(long, default_value_t = false)]
        include_eus: bool,

        /// Enable incremental sync mode via changes.csv & deletions.csv
        #[arg(long, default_value_t = true)]
        incremental: bool,

        /// Override baseline snapshot timestamp (ISO-8601, e.g. 2026-11-25T00:00:00Z)
        #[arg(long)]
        since: Option<String>,

        /// Run full SQLite VACUUM after incremental update (default false for fast updates)
        #[arg(long, default_value_t = false)]
        vacuum: bool,

        /// Zstandard compression level when re-compressing .sqlite.zst
        #[arg(long, default_value_t = DEFAULT_ZSTD_LEVEL)]
        zstd_level: i32,

        /// Write `<db>.sha256` and `<db>.meta.json` sidecar files atomically
        #[arg(long, default_value_t = true)]
        write_sha256: bool,

        /// Optional server reload endpoint to POST when updates are applied
        #[arg(long)]
        reload_url: Option<String>,

        /// Optional Bearer token for `--reload-url`
        #[arg(long)]
        reload_token: Option<String>,

        /// Override CSAF VEX feed base URL
        #[arg(long, default_value = DEFAULT_VEX_FEED_BASE)]
        vex_base_url: String,

        /// Override CSAF Advisories base URL
        #[arg(long, default_value = DEFAULT_ADVISORIES_BASE)]
        advisories_base_url: String,
    },

    /// Check CVE vulnerability status for an installed RPM NEVRA
    CheckCve {
        /// Path to .sqlite.zst or .sqlite database
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        db: PathBuf,

        /// Installed package NEVRA (e.g. openssl-1:3.0.7-27.el9_4.x86_64)
        #[arg(long)]
        nevra: String,

        /// Optional specific CVE ID (e.g. CVE-2024-5535)
        #[arg(long)]
        cve: Option<String>,

        /// Optional CPE filter
        #[arg(long)]
        cpe: Option<String>,

        /// Optional AppStream module stream (e.g. nodejs:20)
        #[arg(long)]
        module_stream: Option<String>,

        /// Output as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Traverse reverse dependency Blast Radius for a package or CVE
    BlastRadius {
        /// Path to .sqlite.zst or .sqlite database
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        db: PathBuf,

        /// Target package name or exact NEVRA
        #[arg(long)]
        pkg: Option<String>,

        /// Target package numeric pkg_id
        #[arg(long)]
        pkg_id: Option<i64>,

        /// Target CVE ID
        #[arg(long)]
        cve: Option<String>,

        /// Maximum BFS traversal depth
        #[arg(long)]
        max_depth: Option<usize>,

        /// Output as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Print database table counts, sync metadata, and archive size
    Stats {
        /// Path to .sqlite.zst or .sqlite database
        #[arg(short, long, default_value = "rhel9-secdb.sqlite.zst")]
        db: PathBuf,
    },
}

fn open_query_db(path: &std::path::Path) -> Result<rusqlite::Connection> {
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".cache"))
        });
    if let Some(cache) = cache {
        return open_cached_db(path, &cache.join("rhel-secdb"), None);
    }
    // An account without a home directory can still run a one-off query.
    let temporary = tempfile::tempdir()?;
    open_cached_db(path, temporary.path(), None)
}

fn build_http_client() -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .user_agent("rhel-secdb/0.1")
        .pool_max_idle_per_host(32)
        .connect_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(600))
        .build()
        .context("failed to build HTTP client")
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Export(args) => return args.run(),
        Commands::Import { package, server } => return server.import(&package),
        Commands::Refresh {
            file,
            force,
            server,
        } => {
            return server.post(
                "refresh",
                serde_json::json!({ "file": file, "force": force }),
            )
        }
        Commands::Switch { sha256, server } => {
            return server.post("switch", serde_json::json!({ "sha256": sha256 }))
        }
        Commands::List { server } => return server.list(),
        Commands::ImportRevisions {
            db,
            revisions,
            manifest,
            trust_dir,
        } => {
            let trust = rhel_trust_store::LocalPolicy::open(&trust_dir)?;
            let wire = rhel_trust_store::bounded_file(&manifest, rhel_crypto::MAX_WIRE_BYTES)?;
            anyhow::ensure!(
                !is_zst_path(&db),
                "decompress .sqlite.zst before importing revisions"
            );
            rhel_secdb_builder::import::authenticate_manifest(&wire, &trust)?;
            let mut conn = rhel_secdb_core::db::open_connection(&db, false)?;
            rhel_secdb_core::db::init_schema(&conn)?;
            let count =
                rhel_secdb_builder::import::revisions(&mut conn, &revisions, &wire, &trust)?;
            println!("Imported {count} signed source documents");
            return Ok(());
        }
        Commands::Collect(args) => return args.run(),
        Commands::BuildAll {
            edition,
            source,
            csaf_file,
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
            write_sha256,
            reload_url,
            reload_token,
            repo_cpe_url,
            vex_base_url,
            advisories_base_url,
        } => {
            let total_start = Instant::now();
            let client = build_http_client()?;

            let parent = output
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new("."));
            std::fs::create_dir_all(parent)?;
            let tmp_dir =
                tempfile::tempdir_in(parent).context("failed to create temp build dir")?;
            let work_sqlite = tmp_dir.path().join("rhel-secdb.sqlite");

            let mut conn = open_connection(&work_sqlite, true)?;
            init_schema(&conn)?;

            eprintln!(
                "[1/4] Ingesting repository-to-cpe.json (RHEL versions: {:?}, include_eus: {})...",
                rhel_versions, include_eus
            );
            let cpe_count = ingest_repo_cpe(&mut conn, &repo_cpe_url, &rhel_versions, include_eus)?;
            eprintln!("      -> {cpe_count} repo-to-CPE mappings loaded.");

            if !skip_repodata {
                eprintln!("[2/4] Ingesting repodata...");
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
                                Err(e) => eprintln!("      -> [WARN] skipped {rid} ({url}): {e}"),
                            }
                        }
                    }
                }

                eprintln!("      -> Pre-resolving package dependency edges...");
                let edges = resolve_dependencies(&mut conn)?;
                eprintln!("      -> {edges} dependency edges resolved.");
            } else {
                eprintln!("[2/4] Skipping repodata (--skip-repodata).");
            }

            if !skip_vex {
                eprintln!("[3/4] Streaming CSAF 2.0 VEX feed + catching up delta...");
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
                eprintln!("[3/4] Skipping CSAF VEX (--skip-vex).");
            }

            if !skip_advisories {
                eprintln!("[4/4] Streaming CSAF 2.0 Advisories feed + catching up delta...");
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
                eprintln!("[4/4] Skipping CSAF Advisories (--skip-advisories).");
            }

            for file in &csaf_file {
                rhel_secdb_builder::ingest_csaf::ingest_csaf_json_bytes(
                    &mut conn,
                    &std::fs::read(file)?,
                    &rhel_versions,
                    include_eus,
                )?;
            }
            let mut inputs = vec!["repository-to-cpe".to_owned()];
            if !skip_vex {
                inputs.push("CSAF VEX".into());
            }
            if !skip_advisories {
                inputs.push("CSAF Advisories".into());
            }
            if !skip_repodata {
                inputs.push("repodata".into());
            }
            inputs.extend(
                csaf_file
                    .iter()
                    .filter_map(|p| p.file_name())
                    .map(|s| s.to_string_lossy().into_owned()),
            );
            let built_at = jiff::Timestamp::now().to_string();
            let edition = edition.as_deref().unwrap_or(&built_at);
            let source = source.unwrap_or_else(|| inputs.join(", "));
            anyhow::ensure!(
                !edition.trim().is_empty() && edition.len() <= 256 && !source.trim().is_empty(),
                "expected non-empty provenance and an edition of at most 256 bytes"
            );
            conn.execute_batch("CREATE TABLE IF NOT EXISTS secdb_build (id INTEGER PRIMARY KEY CHECK(id=1), built_at TEXT NOT NULL, source TEXT NOT NULL, edition TEXT NOT NULL)")?;
            conn.execute(
                "INSERT OR REPLACE INTO secdb_build VALUES(1,?1,?2,?3)",
                rusqlite::params![built_at, source, edition],
            )?;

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
                std::fs::File::open(&work_sqlite)?.sync_all()?;
                std::fs::rename(&work_sqlite, &output)?;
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
                eprintln!("  {table:<18}: {cnt}");
            }
        }

        Commands::Sync {
            db,
            rhel_versions,
            include_eus,
            incremental,
            since,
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

            // Fast zero-decompression pre-flight check when `.meta.json` sidecar is available!
            let mut precomputed_plans = None;
            if since.is_none() {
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
            // Ensure any new indexes (such as idx_vuln_status_rhsa_id) exist before DELETE/UPSERT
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

            let any_db_change = (vex_stats.vuln_rows_upserted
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

        Commands::CheckCve {
            db,
            nevra,
            cve,
            cpe,
            module_stream,
            json,
        } => {
            let conn = open_query_db(&db)?;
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
            let conn = open_query_db(&db)?;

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
            let conn = open_query_db(&db)?;
            let counts = get_table_counts(&conn)?;
            let sync_ts = get_sync_timestamps(&conn)?;

            println!(
                "Database: {} ({:.2} MB)",
                db.display(),
                file_size as f64 / (1024.0 * 1024.0)
            );
            if let Ok((built, source, edition)) = conn.query_row(
                "SELECT built_at,source,edition FROM secdb_build WHERE id=1",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            ) {
                println!("Edition: {edition}\nBuilt: {built}\nSource: {source}");
            }
            for (table, cnt) in counts {
                println!("  {table:<18}: {cnt}");
            }
            if !sync_ts.is_empty() {
                println!("Sync Baselines:");
                for (src, ts) in sync_ts {
                    println!("  {src:<18}: {ts}");
                }
            }
        }
    }

    Ok(())
}
