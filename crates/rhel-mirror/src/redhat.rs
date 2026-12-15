//! Red Hat CDN access through a subscription.
//!
//! `cdn.redhat.com` accepts a client certificate issued for the account. The
//! certificate comes from a subscription allocation (a "manifest") that the
//! Red Hat API exports. Given the account's offline API token, this module
//! keeps a valid certificate on disk: it reuses the stored one until it is
//! close to expiry, then exchanges the token for a short-lived access token,
//! exports the allocation, and extracts the certificate and key. Secrets are
//! written with mode 0600 and never logged.

use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use reqwest::blocking::Client;
use serde::Deserialize;

/// Red Hat's public CA for `cdn.redhat.com` (`/etc/rhsm/ca/redhat-uep.pem`).
pub const REDHAT_UEP_PEM: &[u8] = include_bytes!("../certs/redhat-uep.pem");

const SSO_URL: &str =
    "https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/token";
const API_URL: &str = "https://api.access.redhat.com/management/v1";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedHatAuth {
    /// Subscription allocation whose manifest provides the certificate.
    pub allocation_uuid: String,
    /// File holding `NAME=value` lines with the offline API token.
    #[serde(default = "default_env_file")]
    pub env_file: PathBuf,
    /// Variable name of the offline API token in `env_file` (or the process environment).
    #[serde(default = "default_token_var")]
    pub token_var: String,
    /// Where the certificate and key are stored (kept off the mirror share).
    #[serde(default = "default_cert_dir")]
    pub cert_dir: PathBuf,
    /// Renew when fewer days than this remain.
    #[serde(default = "default_renew_days")]
    pub renew_days: i64,
}

fn default_env_file() -> PathBuf {
    PathBuf::from("~/env")
}
fn default_token_var() -> String {
    "REDHAT_API".into()
}
fn default_cert_dir() -> PathBuf {
    PathBuf::from("~/.config/rhel-manager/redhat")
}
fn default_renew_days() -> i64 {
    14
}

pub fn expand_home(p: &Path) -> PathBuf {
    match (p.strip_prefix("~"), std::env::var_os("HOME")) {
        (Ok(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => p.to_path_buf(),
    }
}

#[derive(Debug, Clone)]
pub struct CdnCredentials {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Seconds since the epoch when the certificate stops being valid.
    pub not_after: i64,
    pub renewed: bool,
}

/// Expiry (seconds since the epoch) of the first certificate in a PEM file.
pub fn cert_not_after(pem: &[u8]) -> Result<i64> {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem).map_err(|e| anyhow!("PEM: {e}"))?;
    let cert = p.parse_x509().map_err(|e| anyhow!("X.509: {e}"))?;
    Ok(cert.validity().not_after.timestamp())
}

fn read_token(auth: &RedHatAuth) -> Result<String> {
    if let Ok(v) = std::env::var(&auth.token_var) {
        if !v.trim().is_empty() {
            return Ok(v.trim().to_string());
        }
    }
    let path = expand_home(&auth.env_file);
    let text = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    for line in text.lines() {
        let line = line.trim();
        let line = line.strip_prefix("export ").unwrap_or(line);
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == auth.token_var {
                let v = v.trim().trim_matches('"').trim_matches('\'');
                if !v.is_empty() {
                    return Ok(v.to_string());
                }
            }
        }
    }
    bail!("{} not found in {}", auth.token_var, path.display())
}

fn write_secret(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = crate::fetch::part_path(path);
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn pem_blocks(text: &str, label_contains: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let block = &rest[start..];
        let Some(head_end) = block[11..].find("-----") else {
            break;
        };
        let label = &block[11..11 + head_end];
        let end_marker = format!("-----END {label}-----");
        let Some(end) = block.find(&end_marker) else {
            break;
        };
        let whole = &block[..end + end_marker.len()];
        if label.contains(label_contains) {
            out.push_str(whole);
            out.push('\n');
        }
        rest = &block[end + end_marker.len()..];
    }
    out
}

/// Returns usable CDN credentials, renewing them through the Red Hat API when
/// missing or about to expire.
pub fn ensure_credentials(auth: &RedHatAuth, client: &Client) -> Result<CdnCredentials> {
    let dir = expand_home(&auth.cert_dir);
    fs::create_dir_all(&dir)?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let cert = dir.join("cdn-cert.pem");
    let key = dir.join("cdn-key.pem");
    let now = jiff::Timestamp::now().as_second();
    if let (Ok(c), true) = (fs::read(&cert), key.exists()) {
        if let Ok(na) = cert_not_after(&c) {
            if na - now > auth.renew_days * 86_400 {
                return Ok(CdnCredentials {
                    cert,
                    key,
                    not_after: na,
                    renewed: false,
                });
            }
        }
    }

    let token = read_token(auth)?;
    #[derive(Deserialize)]
    struct Tok {
        access_token: String,
    }
    let resp = client
        .post(SSO_URL)
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", "rhsm-api"),
            ("refresh_token", token.as_str()),
        ])
        .send()?;
    if !resp.status().is_success() {
        bail!("Red Hat token exchange failed: HTTP {}", resp.status());
    }
    let at = serde_json::from_slice::<Tok>(&resp.bytes()?)?.access_token;
    let get = |url: &str| -> Result<reqwest::blocking::Response> {
        Ok(client.get(url).bearer_auth(&at).send()?)
    };

    #[derive(Deserialize)]
    struct Body<T> {
        body: T,
    }
    #[derive(Deserialize)]
    struct ExportReq {
        #[serde(rename = "exportJobID")]
        export_job_id: String,
    }
    #[derive(Deserialize)]
    struct ExportDone {
        href: String,
    }
    let uuid = &auth.allocation_uuid;
    if !uuid.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        bail!("invalid allocation uuid");
    }
    let r = get(&format!("{API_URL}/allocations/{uuid}/export"))?;
    if !r.status().is_success() {
        bail!("manifest export request failed: HTTP {}", r.status());
    }
    let job = serde_json::from_slice::<Body<ExportReq>>(&r.bytes()?)?
        .body
        .export_job_id;
    let mut href = None;
    for _ in 0..60 {
        let r = get(&format!("{API_URL}/allocations/{uuid}/exportJob/{job}"))?;
        if r.status() == reqwest::StatusCode::OK {
            href = Some(
                serde_json::from_slice::<Body<ExportDone>>(&r.bytes()?)?
                    .body
                    .href,
            );
            break;
        }
        thread::sleep(Duration::from_secs(5));
    }
    let href = href.ok_or_else(|| anyhow!("manifest export did not finish in time"))?;
    if !href.starts_with(API_URL) {
        bail!("unexpected manifest download location");
    }
    let r = get(&href)?;
    if !r.status().is_success() {
        bail!("manifest download failed: HTTP {}", r.status());
    }
    let mut zip_bytes = Vec::new();
    r.take(64 << 20).read_to_end(&mut zip_bytes)?;

    let mut outer = zip::ZipArchive::new(Cursor::new(zip_bytes))?;
    let mut inner_bytes = Vec::new();
    outer
        .by_name("consumer_export.zip")?
        .take(64 << 20)
        .read_to_end(&mut inner_bytes)?;
    let mut inner = zip::ZipArchive::new(Cursor::new(inner_bytes))?;
    // Prefer the content-access certificate (Simple Content Access); otherwise
    // the entitlement certificate that lives longest.
    let mut best: Option<(bool, i64, String)> = None;
    for i in 0..inner.len() {
        let mut f = inner.by_index(i)?;
        let name = f.name()?.to_string();
        let sca = name.contains("content_access_certificates/");
        if !(sca || name.contains("entitlement_certificates/")) || !name.ends_with(".pem") {
            continue;
        }
        let mut text = String::new();
        f.by_ref().take(1 << 20).read_to_string(&mut text)?;
        let Ok(na) = cert_not_after(text.as_bytes()) else {
            continue;
        };
        if best
            .as_ref()
            .is_none_or(|(bs, bn, _)| (sca, na) > (*bs, *bn))
        {
            best = Some((sca, na, text));
        }
    }
    let (_, not_after, text) =
        best.ok_or_else(|| anyhow!("manifest contains no usable certificate"))?;
    let cert_pem = pem_blocks(&text, "CERTIFICATE");
    let key_pem = pem_blocks(&text, "PRIVATE KEY");
    if cert_pem.is_empty() || key_pem.is_empty() {
        bail!("manifest certificate file lacks a certificate or key");
    }
    write_secret(&cert, cert_pem.as_bytes())?;
    write_secret(&key, key_pem.as_bytes())?;
    Ok(CdnCredentials {
        cert,
        key,
        not_after,
        renewed: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_ca_parses_and_pem_split_works() {
        let na = cert_not_after(REDHAT_UEP_PEM).expect("ca");
        assert!(na > 1_900_000_000);
        let text = "junk\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN RSA PRIVATE KEY-----\nBBB\n-----END RSA PRIVATE KEY-----\n";
        assert!(pem_blocks(text, "CERTIFICATE").contains("AAA"));
        assert!(!pem_blocks(text, "CERTIFICATE").contains("BBB"));
        assert!(pem_blocks(text, "PRIVATE KEY").contains("BBB"));
    }
}
