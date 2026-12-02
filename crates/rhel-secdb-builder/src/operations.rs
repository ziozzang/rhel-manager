use anyhow::{ensure, Context, Result};
use clap::Args;
use reqwest::blocking::{Client, RequestBuilder};
use rhel_crypto::{BundleManifest, Document, SigningKey, Validity};
use rhel_secdb_core::delivery;
use rhel_trust_store::{bounded_file, protected_file, LocalPolicy};
use std::{
    fs::File,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[derive(Args)]
pub struct Export {
    #[arg(long)]
    db: PathBuf,
    #[arg(long)]
    output: PathBuf,
    /// Operator-owned mode 0600 file containing the raw 32-byte delegated Ed25519 seed.
    #[arg(long)]
    signing_key: PathBuf,
    #[arg(long, default_value = "/etc/rhel-manager")]
    trust_dir: PathBuf,
    /// Monotonically increasing publication number within the server trust domain.
    #[arg(long)]
    sequence: u64,
}

impl Export {
    pub fn run(self) -> Result<()> {
        let database = bounded_file(&self.db, delivery::MAX_DATABASE)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let policy = LocalPolicy::open(&self.trust_dir)?.current(now)?;
        let seed = Zeroizing::new(protected_file(&self.signing_key, 32, true)?);
        let signer = SigningKey::from_bytes(
            seed.as_slice()
                .try_into()
                .context("expected a raw 32-byte signing seed")?,
        );
        let digest = rhel_crypto::sha256(&database);
        let signed = BundleManifest {
            snapshot_id: "secdb".into(),
            sequence_number: self.sequence,
            validity: Validity {
                created_at: now,
                expires_at: (now + rhel_crypto::MAX_DOCUMENT_SECONDS)
                    .min(policy.checkpoint().policy.validity.expires_at),
            },
            blobs: [(digest, database.len() as u64)].into(),
        }
        .sign(&signer, policy.checkpoint().clone())?;
        let previous = Default::default();
        let mut checked = signed.verify_bundle(&policy, now, &previous)?;
        checked.verify_blob(digest, database.as_slice())?;
        checked.finish(&policy, now, &previous)?;

        let parent = self
            .output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        delivery::write(&mut tmp, &rhel_crypto::encode(&signed)?, &database)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.output)?;
        println!("{}", serde_json::to_string(&digest)?);
        Ok(())
    }
}

#[derive(Args)]
pub struct Server {
    /// Server origin. Mutations read the maintenance credential from RHEL_RELOAD_TOKEN.
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    server: reqwest::Url,
}

impl Server {
    fn request(&self, method: reqwest::Method, action: &str) -> Result<RequestBuilder> {
        ensure!(
            matches!(self.server.scheme(), "https" | "http")
                && self.server.username().is_empty()
                && self.server.password().is_none(),
            "expected an HTTP(S) server origin"
        );
        let client = Client::builder()
            .timeout(Duration::from_secs(600))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let url = self.server.join(&format!("/api/v1/secdb/{action}"))?;
        let request = client.request(method.clone(), url);
        if method == reqwest::Method::GET {
            return Ok(request);
        }
        let token = std::env::var("RHEL_RELOAD_TOKEN")
            .context("set RHEL_RELOAD_TOKEN for maintenance operations")?;
        Ok(request.bearer_auth(token.trim()))
    }

    fn send(request: RequestBuilder) -> Result<()> {
        let response = request.send()?;
        let status = response.status();
        let body = response.text()?;
        ensure!(status.is_success(), "server returned {status}: {body}");
        println!("{body}");
        Ok(())
    }

    pub fn list(self) -> Result<()> {
        Self::send(self.request(reqwest::Method::GET, "catalog")?)
    }
    pub fn post(self, action: &str, body: serde_json::Value) -> Result<()> {
        Self::send(
            self.request(reqwest::Method::POST, action)?
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(&body)?),
        )
    }
    pub fn import(self, path: &Path) -> Result<()> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        ensure!(
            len <= delivery::MAX_PACKAGE as u64,
            "oversized Sec-DB package"
        );
        Self::send(
            self.request(reqwest::Method::POST, "import")?
                .header("Content-Type", "application/octet-stream")
                .body(reqwest::blocking::Body::sized(file, len)),
        )
    }
}
