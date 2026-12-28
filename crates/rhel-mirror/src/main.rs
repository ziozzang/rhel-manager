//! Command line:
//!   `rhel-mirror --config mirror.json [--repo ID]... [--dry-run] [--prune]`
//!   `rhel-mirror snapshot --dest <dir> [--id <id>] [--label <text>] [--repo <id>]...`
//!   `rhel-mirror diff --dest <dir> [--from <base-id>] --to <target-id>`
//!   `rhel-mirror export --dest <dir> [--from <base-id>] --to <target-id> --out <pack.zip>`
//!   `rhel-mirror import --dest <dir> --file <pack.zip> [--allow-missing-parent] [--no-prune]`

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rhel_mirror::pack::{
    create_snapshot, diff_snapshots, export_pack_zip, import_pack_zip, ImportOptions,
    PackSignature, SnapshotOptions,
};
use rhel_mirror::secdb_pack::{
    create_secdb_snapshot, export_release_pack_zip, export_secdb_pack_zip,
    import_release_pack_zip, import_secdb_pack_zip, inspect_pack_artifact_type,
    ARTIFACT_TYPE_RELEASE, ARTIFACT_TYPE_SECDB,
};
use rhel_mirror::{run, MirrorConfig, RunOptions};

#[derive(Parser)]
#[command(name = "rhel-mirror")]
struct PackCli {
    #[command(subcommand)]
    cmd: PackCmd,
}

#[derive(Subcommand)]
enum PackCmd {
    /// Capture an immutable mirror snapshot manifest under `<dest>/snapshots/`.
    Snapshot {
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long = "repo")]
        repos: Vec<String>,
        #[arg(long)]
        include_feeds: bool,
        #[arg(long)]
        include_runtimes: bool,
    },
    /// Show Base or Incremental delta statistics between two snapshots.
    Diff {
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: String,
    },
    /// Export a Base or Incremental packed `.zip` bundle for air-gap transfer.
    Export {
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify and atomically import any packed `.zip` bundle (auto-detects repo_mirror / secdb / release).
    Import {
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        allow_missing_parent: bool,
        #[arg(long)]
        no_prune: bool,
    },
    /// Capture an immutable Sec-DB snapshot from a `.sqlite` or `.sqlite.zst` file.
    #[command(name = "secdb-snapshot")]
    SecdbSnapshot {
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long, default_value = "")]
        version: String,
    },
    /// Export a Base or Incremental (zstd binary patch) Sec-DB `.zip` pack from any past snapshot.
    #[command(name = "secdb-export")]
    SecdbExport {
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Export a Program Release `.zip` pack (server, scanner, mirror binaries).
    #[command(name = "release-export")]
    ReleaseExport {
        #[arg(long)]
        bin_dir: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long, default_value = "x86_64")]
        arch: String,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Parser)]
#[command(
    name = "rhel-mirror",
    about = "Copy public RPM repositories (whole or policy-selected) to local or NAS storage"
)]
struct Args {
    /// Mirror definition (JSON).
    #[arg(long, short)]
    config: PathBuf,
    /// Mirror only these repository ids (also runs ids marked disabled).
    #[arg(long = "repo")]
    repos: Vec<String>,
    /// Read metadata and report what would be mirrored, without writing anything.
    #[arg(long)]
    dry_run: bool,
    /// After publishing, delete RPM files the new metadata no longer lists
    /// (and pool files no repository links to).
    #[arg(long)]
    prune: bool,
    /// Re-check every package even when upstream metadata has not changed.
    #[arg(long)]
    force: bool,
    /// Override the number of parallel downloads.
    #[arg(long)]
    jobs: Option<usize>,
    /// Override the destination directory.
    #[arg(long)]
    dest: Option<PathBuf>,
    /// Write each repository's chosen package list (checksum, size, location) into this directory.
    #[arg(long)]
    write_lists: Option<PathBuf>,
    /// Only print the final JSON report.
    #[arg(long)]
    quiet: bool,
}

fn main() -> ExitCode {
    match real_main() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(e) => {
            eprintln!("rhel-mirror: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn real_main() -> Result<bool> {
    if matches!(
        std::env::args().nth(1).as_deref(),
        Some(
            "snapshot"
                | "diff"
                | "export"
                | "import"
                | "secdb-snapshot"
                | "secdb-export"
                | "release-export"
        )
    ) {
        let cli = PackCli::parse();
        match cli.cmd {
            PackCmd::Snapshot {
                dest,
                id,
                label,
                repos,
                include_feeds,
                include_runtimes,
            } => {
                let snap = create_snapshot(
                    &dest,
                    &SnapshotOptions {
                        snapshot_id: id,
                        label,
                        repos,
                        include_keys: true,
                        include_security_feeds: include_feeds,
                        include_runtimes,
                    },
                )?;
                println!("{}", serde_json::to_string_pretty(&snap)?);
                return Ok(true);
            }
            PackCmd::Diff { dest, from, to } => {
                let diff = diff_snapshots(&dest, from.as_deref(), &to)?;
                println!("{}", serde_json::to_string_pretty(&diff)?);
                return Ok(true);
            }
            PackCmd::Export {
                dest,
                from,
                to,
                out,
            } => {
                let rep = export_pack_zip(
                    &dest,
                    from.as_deref(),
                    &to,
                    &out,
                    None::<fn(&[u8]) -> Result<PackSignature>>,
                )?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(true);
            }
            PackCmd::Import {
                dest,
                file,
                allow_missing_parent,
                no_prune,
            } => {
                let kind = inspect_pack_artifact_type(&file)?;
                match kind.as_str() {
                    ARTIFACT_TYPE_SECDB => {
                        let rep = import_secdb_pack_zip(
                            &dest,
                            &file,
                            false,
                            None::<fn(&[u8], &PackSignature) -> Result<()>>,
                        )?;
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                    }
                    ARTIFACT_TYPE_RELEASE => {
                        let rep = import_release_pack_zip(
                            &dest,
                            &file,
                            false,
                            None::<fn(&[u8], &PackSignature) -> Result<()>>,
                        )?;
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                    }
                    _ => {
                        let rep = import_pack_zip(
                            &dest,
                            &file,
                            &ImportOptions {
                                allow_missing_parent,
                                prune_removed: !no_prune,
                                require_signature: false,
                                expected_pubkey_hex: None,
                            },
                            None::<fn(&[u8], &PackSignature) -> Result<()>>,
                        )?;
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                    }
                }
                return Ok(true);
            }
            PackCmd::SecdbSnapshot {
                dest,
                source,
                id,
                label,
                version,
            } => {
                let snap = create_secdb_snapshot(&dest, &source, id.as_deref(), &label, &version)?;
                println!("{}", serde_json::to_string_pretty(&snap)?);
                return Ok(true);
            }
            PackCmd::SecdbExport {
                dest,
                from,
                to,
                out,
            } => {
                let rep = export_secdb_pack_zip(
                    &dest,
                    from.as_deref(),
                    &to,
                    &out,
                    None::<fn(&[u8]) -> Result<PackSignature>>,
                )?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(true);
            }
            PackCmd::ReleaseExport {
                bin_dir,
                version,
                arch,
                out,
            } => {
                let rep = export_release_pack_zip(
                    &bin_dir,
                    &version,
                    &arch,
                    &out,
                    None::<fn(&[u8]) -> Result<PackSignature>>,
                )?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(true);
            }
        }
    }

    let args = Args::parse();
    let raw =
        std::fs::read(&args.config).with_context(|| format!("read {}", args.config.display()))?;
    let mut cfg: MirrorConfig =
        serde_json::from_slice(&raw).with_context(|| format!("parse {}", args.config.display()))?;
    if let Some(j) = args.jobs {
        cfg.jobs = j;
    }
    if let Some(d) = args.dest {
        cfg.dest = d;
    }
    let reports = run(
        &cfg,
        &RunOptions {
            dry_run: args.dry_run,
            force: args.force,
            prune: args.prune,
            only: args.repos,
            quiet: args.quiet,
            list_dir: args.write_lists,
        },
    )?;
    println!("{}", serde_json::to_string_pretty(&reports)?);
    Ok(reports.iter().all(|r| r.failed.is_empty()))
}
