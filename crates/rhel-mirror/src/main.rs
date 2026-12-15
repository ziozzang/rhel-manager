//! Command line: `rhel-mirror --config mirror.json [--repo ID]... [--dry-run] [--prune]`.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;
use rhel_mirror::{run, MirrorConfig, RunOptions};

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
