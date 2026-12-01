//! Closed-loop post-patch RPMDB & file integrity verifier.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::process::Command;

use rhel_core::model::InstalledPackage;
use rhel_core::rpmver::compare_evr;

/// Splits an EVR string like `"1:3.0.7-28.el9_4"` or `"3.0.7-28.el9"` into `(epoch, version, release)`.
pub fn split_evr(evr: &str) -> (String, String, String) {
    let trimmed = evr.trim();
    let (epoch, rest) = match trimmed.split_once(':') {
        Some((e, r)) if !e.is_empty() => (e.to_string(), r),
        _ => ("0".to_string(), trimmed),
    };
    let (ver, rel) = match rest.rsplit_once('-') {
        Some((v, r)) => (v.to_string(), r.to_string()),
        None => (rest.to_string(), "0".to_string()),
    };
    (epoch, ver, rel)
}

/// Verifies that every `(pkg_name, expected_target_evr)` is present in `post_packages`
/// with `installed_evr >= expected_target_evr` according to RPM `rpmvercmp` rules,
/// and optionally runs `rpm -V` integrity verification on live RHEL systems.
pub fn verify_upgraded_packages(
    expected_targets: &[(String, String)],
    post_packages: &[InstalledPackage],
    run_rpm_verify_cli: bool,
) -> (bool, Vec<String>, Vec<String>) {
    let mut by_name: HashMap<&str, Vec<&InstalledPackage>> = HashMap::new();
    for p in post_packages {
        by_name.entry(p.name.as_str()).or_default().push(p);
    }

    let mut all_ok = true;
    let mut verified = Vec::new();
    let mut errors = Vec::new();

    for (pkg_name, target_evr) in expected_targets {
        let (t_ep, t_ver, t_rel) = split_evr(target_evr);
        let Some(candidates) = by_name.get(pkg_name.as_str()) else {
            all_ok = false;
            errors.push(format!(
                "post-patch rpmdb check failed: package '{}' is not installed",
                pkg_name
            ));
            continue;
        };

        // Note: install-only packages like `kernel-core` can have multiple versions installed side-by-side;
        // verify at least one installed version is >= target_evr.
        let matched = candidates.iter().find(|inst| {
            compare_evr(
                &inst.epoch,
                &inst.version,
                &inst.release,
                &t_ep,
                &t_ver,
                &t_rel,
            ) != Ordering::Less
        });

        let Some(inst) = matched else {
            all_ok = false;
            let current_evrs: Vec<String> = candidates.iter().map(|c| c.evr()).collect();
            errors.push(format!(
                "post-patch EVR mismatch for '{}': expected >= {}, found [{}]",
                pkg_name,
                target_evr,
                current_evrs.join(", ")
            ));
            continue;
        };

        if run_rpm_verify_cli {
            // Skip config-file (`-c`) diffs so legitimate operator `/etc` edits don't fail verification
            if let Ok(out) = Command::new("rpm")
                .args(["-V", "--noconfig", pkg_name])
                .output()
            {
                if !out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    // Flag only if binary/library digest (`5`) or missing file (`missing`) is reported
                    if stdout
                        .lines()
                        .any(|l| l.contains("missing") || l.chars().nth(2) == Some('5'))
                    {
                        all_ok = false;
                        errors.push(format!(
                            "rpm -V integrity mismatch for '{}': {}",
                            pkg_name,
                            stdout.lines().next().unwrap_or("corrupted payload")
                        ));
                        continue;
                    }
                }
            }
        }

        verified.push(format!("{}-{}", inst.name, inst.evr()));
    }

    (all_ok, verified, errors)
}

/// Verifies that every removed package name is completely absent from `post_packages`.
pub fn verify_removed_packages(
    removed_names: &[String],
    post_packages: &[InstalledPackage],
) -> (bool, Vec<String>, Vec<String>) {
    let mut all_ok = true;
    let mut verified = Vec::new();
    let mut errors = Vec::new();

    for name in removed_names {
        if let Some(still) = post_packages.iter().find(|p| &p.name == name) {
            all_ok = false;
            errors.push(format!(
                "package '{}' is still present in rpmdb ({})",
                name,
                still.evr()
            ));
        } else {
            verified.push(format!("removed:{}", name));
        }
    }
    (all_ok, verified, errors)
}
