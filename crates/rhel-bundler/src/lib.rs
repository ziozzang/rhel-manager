use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::model::{BundlePackageItem, BundlePlan, HostScan, InstalledPackage, RepoPackage};
use rhel_core::rpmver::compare_evr;
use rhel_core::sha256::sha256_hex;

pub struct RepoIndex {
    pub root_dir: String,
    pub repos: Vec<String>,
    pub packages: Vec<RepoPackage>,
    pub by_name: HashMap<String, Vec<RepoPackage>>,
    pub providers: HashMap<String, Vec<RepoPackage>>,
}

impl RepoIndex {
    pub fn empty(root_dir: &str) -> Self {
        Self {
            root_dir: root_dir.to_string(),
            repos: Vec::new(),
            packages: Vec::new(),
            by_name: HashMap::new(),
            providers: HashMap::new(),
        }
    }

    pub fn load(root_dir: impl AsRef<Path>) -> Result<Self, String> {
        let root = root_dir.as_ref();
        let mut idx = Self::empty(&root.to_string_lossy());

        let entries = fs::read_dir(root)
            .map_err(|e| format!("read repo root {}: {}", root.display(), e))?;

        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if !path.is_dir() || name.starts_with('.') {
                continue;
            }
            idx.repos.push(name.clone());

            let loaded = load_primary_xml(&name, &path)
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| scan_rpm_fallback(&name, &path));

            for rp in loaded {
                idx.by_name
                    .entry(rp.name.clone())
                    .or_default()
                    .push(rp.clone());
                idx.providers
                    .entry(rp.name.clone())
                    .or_default()
                    .push(rp.clone());
                for prov in &rp.provides {
                    let cap = strip_cap_version(prov);
                    if !cap.is_empty() {
                        idx.providers.entry(cap).or_default().push(rp.clone());
                    }
                }
                idx.packages.push(rp);
            }
        }

        for list in idx.by_name.values_mut() {
            sort_newest_first(list);
        }
        for list in idx.providers.values_mut() {
            sort_newest_first(list);
        }
        idx.repos.sort();
        Ok(idx)
    }

    pub fn plan_bundle(&self, scan: &HostScan, target_pkgs: &[String]) -> BundlePlan {
        let installed: HashMap<&str, &InstalledPackage> =
            scan.packages.iter().map(|p| (p.name.as_str(), p)).collect();

        let mut selected: BTreeMap<String, BundlePackageItem> = BTreeMap::new();
        let mut missing_set: BTreeSet<String> = BTreeSet::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<(String, String)> = target_pkgs
            .iter()
            .map(|t| (t.clone(), "target".to_string()))
            .collect();

        while let Some((pkg_name, reason)) = queue.pop_front() {
            if !visited.insert(pkg_name.clone()) {
                continue;
            }
            let Some(cand) = self.best_candidate(&pkg_name, &scan.arch) else {
                if !installed.contains_key(pkg_name.as_str()) || reason == "target" {
                    missing_set.insert(pkg_name);
                }
                continue;
            };

            let (needs_bundle, action, inst_evr) = match installed.get(cand.name.as_str()) {
                Some(inst) => {
                    let cmp = compare_evr(
                        &inst.epoch,
                        &inst.version,
                        &inst.release,
                        &cand.epoch,
                        &cand.version,
                        &cand.release,
                    );
                    (cmp == Ordering::Less, "upgrade".to_string(), inst.evr())
                }
                None => (true, "install".to_string(), String::new()),
            };

            if needs_bundle {
                let filename = Path::new(&cand.full_path)
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| format!("{}.rpm", cand.name));
                let sha = fs::read(&cand.full_path)
                    .map(|b| sha256_hex(&b))
                    .unwrap_or_default();

                selected.insert(
                    cand.name.clone(),
                    BundlePackageItem {
                        name: cand.name.clone(),
                        repo_name: cand.repo_name.clone(),
                        action,
                        installed_evr: inst_evr,
                        target_evr: cand.evr(),
                        reason: reason.clone(),
                        filename,
                        size_bytes: cand.size_bytes,
                        sha256: sha,
                        full_path: cand.full_path.clone(),
                    },
                );

                for req in &cand.requires {
                    let cap = strip_cap_version(req);
                    if cap.is_empty() || cap.starts_with("rpmlib(") {
                        continue;
                    }
                    if let Some(dep_pkg) = self.best_provider(&cap, &scan.arch) {
                        if !visited.contains(&dep_pkg.name) {
                            queue.push_back((dep_pkg.name.clone(), "dependency".to_string()));
                        }
                    } else if !host_provides(&scan.packages, &cap) {
                        missing_set.insert(cap);
                    }
                }
            }
        }

        let mut items: Vec<BundlePackageItem> = selected.into_values().collect();
        items.sort_by(|a, b| {
            let ra = if a.reason == "dependency" { 0 } else { 1 };
            let rb = if b.reason == "dependency" { 0 } else { 1 };
            ra.cmp(&rb).then_with(|| a.name.cmp(&b.name))
        });

        let total_size_bytes: u64 = items.iter().map(|i| i.size_bytes).sum();

        BundlePlan {
            scan_id: scan.scan_id.clone(),
            hostname: scan.hostname.clone(),
            requested_packages: target_pkgs.to_vec(),
            resolved_items: items,
            missing_deps: missing_set.into_iter().collect(),
            total_size_bytes,
            dry_run_command:
                "tar -xzf rhel-patch-bundle.tar.gz && cd rhel-patch-bundle && sudo ./install.sh --dry-run"
                    .to_string(),
            install_command:
                "tar -xzf rhel-patch-bundle.tar.gz && cd rhel-patch-bundle && sudo ./install.sh"
                    .to_string(),
        }
    }

    /// Produces a valid `.tar.gz` archive (POSIX ustar + RFC 1952 gzip) in memory with zero external deps.
    pub fn build_tar_gz(&self, plan: &BundlePlan) -> Result<Vec<u8>, String> {
        let mut tar_buf = Vec::new();
        let prefix = "rhel-patch-bundle";
        let mtime = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut sha_lines = Vec::new();
        for item in &plan.resolved_items {
            let data = fs::read(&item.full_path)
                .map_err(|e| format!("read rpm {}: {}", item.full_path, e))?;
            let digest = sha256_hex(&data);
            sha_lines.push(format!("{}  rpms/{}", digest, item.filename));
            append_tar_entry(
                &mut tar_buf,
                &format!("{}/rpms/{}", prefix, item.filename),
                &data,
                0o644,
                mtime,
            );
        }

        let manifest = plan.to_json().to_json_pretty();
        append_tar_entry(
            &mut tar_buf,
            &format!("{}/manifest.json", prefix),
            manifest.as_bytes(),
            0o644,
            mtime,
        );

        let sha_content = format!("{}\n", sha_lines.join("\n"));
        append_tar_entry(
            &mut tar_buf,
            &format!("{}/SHA256SUMS", prefix),
            sha_content.as_bytes(),
            0o644,
            mtime,
        );

        let install_sh = generate_install_script(plan);
        append_tar_entry(
            &mut tar_buf,
            &format!("{}/install.sh", prefix),
            install_sh.as_bytes(),
            0o755,
            mtime,
        );

        // Two 512-byte zero blocks terminate a POSIX tar archive
        tar_buf.extend_from_slice(&[0u8; 1024]);

        Ok(gzip_wrap_stored(&tar_buf))
    }

    fn best_candidate(&self, name: &str, arch: &str) -> Option<&RepoPackage> {
        let list = self.by_name.get(name)?;
        list.iter()
            .find(|c| arch.is_empty() || c.arch == arch || c.arch == "noarch")
            .or_else(|| list.first())
    }

    fn best_provider(&self, cap: &str, arch: &str) -> Option<&RepoPackage> {
        let list = self.providers.get(cap)?;
        list.iter()
            .find(|c| arch.is_empty() || c.arch == arch || c.arch == "noarch")
            .or_else(|| list.first())
    }
}

fn generate_install_script(plan: &BundlePlan) -> String {
    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail

# RHEL Offline Security Patch Installer
# Target Host: {host} (Scan ID: {scan_id})
# Packages: {count}

DRY_RUN=0
if [[ "${{1:-}}" == "--dry-run" || "${{1:-}}" == "--test" ]]; then
  DRY_RUN=1
fi

echo "[1/3] Verifying SHA256 checksums..."
sha256sum -c SHA256SUMS

echo "[2/3] Checking RPM transaction (dry-run)..."
rpm -Uvh --test rpms/*.rpm

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "Dry-run succeeded. Re-run without --dry-run to apply updates."
  exit 0
fi

echo "[3/3] Applying offline RPM updates..."
rpm -Uvh rpms/*.rpm
echo "Done. Review impacted services (systemctl status / needs-restarting -s)."
"#,
        host = plan.hostname,
        scan_id = plan.scan_id,
        count = plan.resolved_items.len()
    )
}

fn append_tar_entry(buf: &mut Vec<u8>, name: &str, data: &[u8], mode: u32, mtime: u64) {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    let copy_len = name_bytes.len().min(100);
    header[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

    write_octal(&mut header[100..108], mode as u64);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], data.len() as u64);
    write_octal(&mut header[136..148], mtime);

    // Checksum field filled with spaces during computation
    header[148..156].fill(b' ');
    header[156] = b'0'; // regular file
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|&b| b as u32).sum();
    let chk = format!("{:06o}\0 ", checksum);
    header[148..156].copy_from_slice(&chk.as_bytes()[..8]);

    buf.extend_from_slice(&header);
    buf.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        buf.extend(std::iter::repeat(0u8).take(512 - rem));
    }
}

fn write_octal(slot: &mut [u8], val: u64) {
    let width = slot.len() - 1;
    let s = format!("{:0width$o}", val, width = width);
    let bytes = s.as_bytes();
    let start = bytes.len().saturating_sub(width);
    slot[..width].copy_from_slice(&bytes[start..]);
    slot[width] = 0;
}

/// Wraps raw bytes in a valid RFC 1952 GZIP stream using uncompressed DEFLATE blocks (RFC 1951).
/// Compatible with `tar -xzf` and `gunzip` on every OS with zero external dependencies.
fn gzip_wrap_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 64);
    // GZIP header (10 bytes)
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);

    // DEFLATE stored blocks (max 65535 bytes each)
    let mut offset = 0usize;
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(65535);
            let is_final = offset + chunk_len >= data.len();
            out.push(if is_final { 0x01 } else { 0x00 });
            let len16 = chunk_len as u16;
            let nlen16 = !len16;
            out.extend_from_slice(&len16.to_le_bytes());
            out.extend_from_slice(&nlen16.to_le_bytes());
            out.extend_from_slice(&data[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }

    let crc = crc32_ieee(data);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

// --- Lightweight repodata/primary.xml parser ---

fn load_primary_xml(repo_name: &str, repo_dir: &Path) -> Option<Vec<RepoPackage>> {
    let repodata_dir = repo_dir.join("repodata");
    let entries = fs::read_dir(&repodata_dir).ok()?;
    let mut primary_path: Option<PathBuf> = None;
    for e in entries.flatten() {
        let fname = e.file_name().to_string_lossy().to_string();
        if fname.ends_with("primary.xml") {
            primary_path = Some(e.path());
            break;
        }
    }
    let xml = fs::read_to_string(primary_path?).ok()?;
    let mut pkgs = Vec::new();

    for block in xml.split("<package").skip(1) {
        let Some(end_idx) = block.find("</package>") else {
            continue;
        };
        let body = &block[..end_idx];
        let name = extract_tag_text(body, "name").unwrap_or_default();
        let arch = extract_tag_text(body, "arch").unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let ver_tag = extract_open_tag(body, "version").unwrap_or_default();
        let epoch = extract_attr(&ver_tag, "epoch").unwrap_or_else(|| "0".to_string());
        let version = extract_attr(&ver_tag, "ver").unwrap_or_default();
        let release = extract_attr(&ver_tag, "rel").unwrap_or_default();

        let loc_tag = extract_open_tag(body, "location").unwrap_or_default();
        let href = extract_attr(&loc_tag, "href").unwrap_or_default();
        if href.is_empty() {
            continue;
        }
        let full_path = repo_dir.join(&href);
        let Ok(meta) = fs::metadata(&full_path) else {
            continue;
        };

        let provides = extract_rpm_entries(body, "rpm:provides");
        let requires = extract_rpm_entries(body, "rpm:requires");

        pkgs.push(RepoPackage {
            repo_name: repo_name.to_string(),
            name,
            epoch,
            version,
            release,
            arch,
            relative_path: href,
            full_path: full_path.to_string_lossy().to_string(),
            size_bytes: meta.len(),
            provides,
            requires,
        });
    }
    Some(pkgs)
}

fn extract_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

fn extract_open_tag(xml: &str, tag: &str) -> Option<String> {
    let needle = format!("<{}", tag);
    let start = xml.find(&needle)?;
    let end = xml[start..].find('>')? + start + 1;
    Some(xml[start..end].to_string())
}

fn extract_attr(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{}=\"", attr);
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')? + start;
    Some(tag[start..end].to_string())
}

fn extract_rpm_entries(xml: &str, section: &str) -> Vec<String> {
    let open = format!("<{}>", section);
    let close = format!("</{}>", section);
    let Some(start) = xml.find(&open) else {
        return Vec::new();
    };
    let rest = &xml[start + open.len()..];
    let Some(end) = rest.find(&close) else {
        return Vec::new();
    };
    let block = &rest[..end];

    let mut out = Vec::new();
    for entry in block.split("<rpm:entry").skip(1) {
        let Some(gt) = entry.find('>') else { continue };
        let tag = &entry[..gt];
        if let Some(name) = extract_attr(tag, "name") {
            out.push(name);
        }
    }
    out
}

fn scan_rpm_fallback(repo_name: &str, repo_dir: &Path) -> Vec<RepoPackage> {
    let mut pkgs = Vec::new();
    let mut stack = vec![repo_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                if fname.ends_with(".rpm") {
                    if let Some((name, ver, rel, arch)) = parse_rpm_filename(fname) {
                        let size_bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        let rel_path = p
                            .strip_prefix(repo_dir)
                            .unwrap_or(&p)
                            .to_string_lossy()
                            .to_string();
                        pkgs.push(RepoPackage {
                            repo_name: repo_name.to_string(),
                            name,
                            epoch: "0".to_string(),
                            version: ver,
                            release: rel,
                            arch,
                            relative_path: rel_path,
                            full_path: p.to_string_lossy().to_string(),
                            size_bytes,
                            provides: Vec::new(),
                            requires: Vec::new(),
                        });
                    }
                }
            }
        }
    }
    pkgs
}

fn parse_rpm_filename(filename: &str) -> Option<(String, String, String, String)> {
    let base = filename.strip_suffix(".rpm")?;
    let (rest, arch) = base.rsplit_once('.')?;
    let (rest, rel) = rest.rsplit_once('-')?;
    let (name, ver) = rest.rsplit_once('-')?;
    Some((
        name.to_string(),
        ver.to_string(),
        rel.to_string(),
        arch.to_string(),
    ))
}

fn sort_newest_first(list: &mut [RepoPackage]) {
    list.sort_by(|a, b| {
        compare_evr(
            &b.epoch,
            &b.version,
            &b.release,
            &a.epoch,
            &a.version,
            &a.release,
        )
    });
}

fn strip_cap_version(s: &str) -> String {
    let s = s.trim();
    for sep in [" >=", " <=", " =", " >", " <"] {
        if let Some(idx) = s.find(sep) {
            return s[..idx].trim().to_string();
        }
    }
    s.to_string()
}

fn host_provides(pkgs: &[InstalledPackage], cap: &str) -> bool {
    pkgs.iter().any(|p| {
        p.name == cap
            || p.provides
                .iter()
                .any(|pr| strip_cap_version(pr) == cap)
    })
}
