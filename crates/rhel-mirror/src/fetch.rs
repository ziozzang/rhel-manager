//! HTTP downloads that are verified against the repository checksums before
//! they become visible under their final name.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use reqwest::blocking::Client;
use reqwest::header::{CONTENT_RANGE, RANGE};
use reqwest::StatusCode;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

/// Largest metadata document (repomd, primary, filelists, ...) we accept.
pub const MAX_METADATA_BYTES: u64 = 1 << 30;

#[derive(Debug, Clone)]
pub struct HttpSettings {
    pub connect_timeout_secs: u64,
    /// Per-attempt request timeout; Range resume continues large RPMs on retry.
    pub request_timeout_secs: u64,
    pub proxy_url: Option<String>,
    pub user_agent: String,
    pub retries: u32,
    /// PEM client certificate followed by its private key (Red Hat CDN entitlement).
    pub client_identity_pem: Option<Vec<u8>>,
    /// Extra PEM root certificate (e.g. Red Hat's `redhat-uep.pem`).
    pub ca_pem: Option<Vec<u8>>,
}

impl Default for HttpSettings {
    fn default() -> Self {
        Self {
            connect_timeout_secs: 30,
            request_timeout_secs: 900,
            proxy_url: None,
            user_agent: format!("rhel-mirror/{}", env!("CARGO_PKG_VERSION")),
            retries: 4,
            client_identity_pem: None,
            ca_pem: None,
        }
    }
}

pub fn build_client(s: &HttpSettings) -> Result<Client> {
    let mut b = Client::builder()
        .connect_timeout(Duration::from_secs(s.connect_timeout_secs))
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .timeout(Duration::from_secs(s.request_timeout_secs))
        .user_agent(&s.user_agent);
    if let Some(p) = s.proxy_url.as_deref().filter(|p| !p.trim().is_empty()) {
        b = b.proxy(reqwest::Proxy::all(p.trim()).context("invalid proxy URL")?);
    }
    if let Some(pem) = &s.client_identity_pem {
        b = b.identity(reqwest::Identity::from_pem(pem).context("invalid client certificate/key")?);
    }
    if let Some(pem) = &s.ca_pem {
        b = b.add_root_certificate(
            reqwest::Certificate::from_pem(pem).context("invalid CA certificate")?,
        );
    }
    Ok(b.build()?)
}

/// Hex digest of `data` with a repository checksum algorithm.
pub fn digest_hex(algo: &str, data: &[u8]) -> Result<String> {
    let mut h = Hasher::new(algo)?;
    h.update(data);
    Ok(h.finish())
}

pub enum Hasher {
    S224(Sha224),
    S256(Sha256),
    S384(Sha384),
    S512(Sha512),
}

impl Hasher {
    pub fn new(algo: &str) -> Result<Self> {
        Ok(match algo.to_ascii_lowercase().as_str() {
            "sha224" => Hasher::S224(Sha224::new()),
            "sha256" => Hasher::S256(Sha256::new()),
            "sha384" => Hasher::S384(Sha384::new()),
            "sha512" => Hasher::S512(Sha512::new()),
            other => bail!("checksum type '{other}' is not accepted (need sha224/256/384/512)"),
        })
    }
    pub fn update(&mut self, d: &[u8]) {
        match self {
            Hasher::S224(h) => h.update(d),
            Hasher::S256(h) => h.update(d),
            Hasher::S384(h) => h.update(d),
            Hasher::S512(h) => h.update(d),
        }
    }
    pub fn finish(self) -> String {
        match self {
            Hasher::S224(h) => hex::encode(h.finalize()),
            Hasher::S256(h) => hex::encode(h.finalize()),
            Hasher::S384(h) => hex::encode(h.finalize()),
            Hasher::S512(h) => hex::encode(h.finalize()),
        }
    }
}

/// Reads a file back from storage and hashes it.
pub fn hash_file(path: &Path, algo: &str) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut h = Hasher::new(algo)?;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n).unwrap_or_default());
    }
    Ok(h.finish())
}

fn backoff(attempt: u32) {
    thread::sleep(Duration::from_secs(2u64.saturating_pow(attempt.min(6))));
}

/// GETs a small document into memory, with retries.
pub fn get_bytes(client: &Client, url: &str, retries: u32) -> Result<Vec<u8>> {
    let mut last = anyhow!("no attempt");
    for attempt in 0..=retries {
        if attempt > 0 {
            backoff(attempt);
        }
        match get_once(client, url) {
            Ok(v) => return Ok(v),
            Err(e) => last = e,
        }
    }
    Err(last.context(format!("GET {url}")))
}

/// GETs an optional document: `Ok(None)` when the server answers 404.
pub fn get_optional(client: &Client, url: &str, retries: u32) -> Result<Option<Vec<u8>>> {
    let mut last = anyhow!("no attempt");
    for attempt in 0..=retries {
        if attempt > 0 {
            backoff(attempt);
        }
        match client.get(url).send() {
            Ok(r) if r.status() == StatusCode::NOT_FOUND => return Ok(None),
            Ok(r) if r.status().is_success() => match read_limited(r) {
                Ok(v) => return Ok(Some(v)),
                Err(e) => last = e,
            },
            Ok(r) => last = anyhow!("HTTP {}", r.status()),
            Err(e) => last = e.into(),
        }
    }
    Err(last.context(format!("GET {url}")))
}

fn get_once(client: &Client, url: &str) -> Result<Vec<u8>> {
    let resp = client.get(url).send()?;
    if !resp.status().is_success() {
        bail!("HTTP {}", resp.status());
    }
    read_limited(resp)
}

fn read_limited(resp: reqwest::blocking::Response) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    resp.take(MAX_METADATA_BYTES + 1).read_to_end(&mut out)?;
    if out.len() as u64 > MAX_METADATA_BYTES {
        bail!("document larger than {MAX_METADATA_BYTES} bytes");
    }
    Ok(out)
}

pub fn part_path(dest: &Path) -> PathBuf {
    let mut name = dest
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".part");
    dest.with_file_name(name)
}

/// Downloads `url` to `dest`. Bytes go to `<dest>.part` (resuming a previous
/// partial file when the server supports ranges), are flushed, then read back
/// and hashed; only a matching file is renamed to `dest`. Returns the number of
/// bytes transferred.
pub fn download_verified(
    client: &Client,
    url: &str,
    dest: &Path,
    expected_size: u64,
    algo: &str,
    expected_hex: &str,
    retries: u32,
) -> Result<u64> {
    if let Some(dir) = dest.parent() {
        fs::create_dir_all(dir).with_context(|| format!("mkdir {}", dir.display()))?;
    }
    let part = part_path(dest);
    let mut transferred = 0u64;
    let mut last = anyhow!("no attempt");
    for attempt in 0..=retries {
        if attempt > 0 {
            backoff(attempt);
        }
        match fetch_into_part(client, url, &part, expected_size) {
            Ok(n) => transferred += n,
            Err(e) => {
                last = e;
                continue;
            }
        }
        let got = hash_file(&part, algo)?;
        if got.eq_ignore_ascii_case(expected_hex) {
            fs::rename(&part, dest)
                .with_context(|| format!("rename {} -> {}", part.display(), dest.display()))?;
            return Ok(transferred);
        }
        last = anyhow!("checksum mismatch: expected {expected_hex}, got {got}");
        let _ = fs::remove_file(&part);
    }
    Err(last.context(format!("download {url}")))
}

fn fetch_into_part(client: &Client, url: &str, part: &Path, expected_size: u64) -> Result<u64> {
    let have = fs::metadata(part).map(|m| m.len()).unwrap_or(0);
    if expected_size > 0 && have == expected_size {
        return Ok(0);
    }
    if expected_size > 0 && have > expected_size {
        fs::remove_file(part)?;
    }
    let have = fs::metadata(part).map(|m| m.len()).unwrap_or(0);
    let mut req = client.get(url);
    if have > 0 {
        req = req.header(RANGE, format!("bytes={have}-"));
    }
    let mut resp = req.send()?;
    let status = resp.status();
    let mut file = if have > 0 && status == StatusCode::PARTIAL_CONTENT {
        let ok_range = resp
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.starts_with(&format!("bytes {have}-")))
            .unwrap_or(false);
        if !ok_range {
            bail!("server returned an unexpected Content-Range");
        }
        let mut f = OpenOptions::new().append(true).open(part)?;
        f.seek(SeekFrom::End(0))?;
        f
    } else if status.is_success() {
        File::create(part)?
    } else {
        bail!("HTTP {status}");
    };
    let limit = if expected_size > 0 {
        expected_size.saturating_sub(if status == StatusCode::PARTIAL_CONTENT {
            have
        } else {
            0
        }) + 1
    } else {
        u64::MAX
    };
    let n = io::copy(&mut (&mut resp).take(limit), &mut file)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    let now = fs::metadata(part)?.len();
    if expected_size > 0 && now != expected_size {
        if now > expected_size {
            let _ = fs::remove_file(part);
        }
        bail!("size {now} differs from the expected {expected_size} bytes");
    }
    Ok(n)
}

/// Writes bytes atomically: temporary file, flush, read-back check, rename.
pub fn write_atomic(dest: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = dest.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = part_path(dest);
    {
        let mut f = File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(data)?;
        f.flush()?;
        f.sync_all()?;
    }
    let back = fs::read(&tmp)?;
    if back != data {
        let _ = fs::remove_file(&tmp);
        bail!(
            "read-back of {} differs from what was written",
            tmp.display()
        );
    }
    fs::rename(&tmp, dest).with_context(|| format!("rename to {}", dest.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_and_atomic_write() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("a/b.bin");
        write_atomic(&p, b"hello").expect("write");
        assert_eq!(fs::read(&p).expect("read"), b"hello");
        let want = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert_eq!(digest_hex("sha256", b"hello").expect("d"), want);
        assert_eq!(hash_file(&p, "SHA256").expect("h"), want);
        assert!(Hasher::new("sha1").is_err());
        assert!(!part_path(&p).exists());
    }
}
