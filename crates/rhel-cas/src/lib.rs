#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod store;
pub use store::{Channel, Checkpoint, StageEvidence, Store};

use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, FileTimes},
    io::{self, Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::UNIX_EPOCH,
};
use tempfile::{NamedTempFile, TempDir};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    State(#[from] serde_json::Error),
    #[error("invalid repository: {0}")]
    Invalid(&'static str),
    #[error("repository tool failed: {0}")]
    Metadata(String),
    #[error("channel no longer names the requested snapshot")]
    ChannelChanged,
    #[error("bundle sequence did not advance")]
    Sequence,
    #[error("creation time went backwards")]
    TimeRollback,
    #[error("authorization failed: {0}")]
    Authorization(String),
}
pub type Result<T> = std::result::Result<T, Error>;

pub fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn hash(mut reader: impl Read) -> io::Result<String> {
    let mut digest = Sha256::new();
    io::copy(&mut reader, &mut digest)?;
    Ok(hex::encode(digest.finalize()))
}

/// Only these relative regular files can enter an air-gap repository.
pub fn valid_path(path: &str) -> bool {
    if let Some(id) = path
        .strip_prefix("Packages/")
        .and_then(|s| s.strip_suffix(".rpm"))
    {
        return valid_digest(id);
    }
    matches!(
        path,
        "modules.yaml"
            | "updateinfo.xml"
            | "repodata/updateinfo.xml.gz"
            | "repodata/repomd.xml"
            | "repodata/primary.xml.gz"
            | "repodata/filelists.xml.gz"
            | "repodata/other.xml.gz"
            | "repodata/modules.yaml.gz"
    )
}

/// Private staging directory. All filenames and hashes describe the bytes written here.
pub struct Repository {
    dir: TempDir,
    files: BTreeMap<String, String>,
}

impl Repository {
    pub fn empty(parent: &Path) -> Result<Self> {
        let dir = TempDir::new_in(parent)?;
        fs::create_dir(dir.path().join("Packages"))?;
        fs::create_dir(dir.path().join("repodata"))?;
        Ok(Self {
            dir,
            files: BTreeMap::new(),
        })
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }
    pub fn files(&self) -> &BTreeMap<String, String> {
        &self.files
    }

    /// Hash paths as well as contents so a signature cannot be reused after a rename.
    pub fn id(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"rhel-manager/repo/v1\0");
        for (path, id) in &self.files {
            h.update(path.as_bytes());
            h.update([0]);
            h.update(id.as_bytes());
            h.update([0]);
        }
        hex::encode(h.finalize())
    }

    pub fn receive(&mut self, path: &str, reader: impl Read) -> Result<()> {
        if !valid_path(path) || self.files.contains_key(path) {
            return Err(Error::Invalid("unknown or duplicate path"));
        }
        let (temp, id) = self.copy(reader)?;
        if path.starts_with("Packages/") && path != format!("Packages/{id}.rpm") {
            return Err(Error::Invalid("RPM bytes differ from path digest"));
        }
        temp.persist_noclobber(self.root().join(path))
            .map_err(|e| e.error)?;
        self.files.insert(path.to_owned(), id);
        Ok(())
    }

    fn copy(&self, mut reader: impl Read) -> Result<(NamedTempFile, String)> {
        let mut temp = NamedTempFile::new_in(self.root())?;
        let mut digest = Sha256::new();
        let mut buffer = [0; 65536];
        loop {
            let n = reader.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            let bytes = buffer
                .get(..n)
                .ok_or(Error::Invalid("invalid read length"))?;
            temp.write_all(bytes)?;
            digest.update(bytes);
        }
        temp.as_file()
            .set_times(FileTimes::new().set_modified(UNIX_EPOCH))?;
        Ok((temp, hex::encode(digest.finalize())))
    }

    pub fn generate(
        parent: &Path,
        rpms: &[PathBuf],
        modules: Option<&Path>,
        revision: u64,
    ) -> Result<Self> {
        Self::generate_with_updateinfo(parent, rpms, modules, None, revision)
    }
    pub fn generate_with_updateinfo(
        parent: &Path,
        rpms: &[PathBuf],
        modules: Option<&Path>,
        updateinfo: Option<&Path>,
        revision: u64,
    ) -> Result<Self> {
        let mut repo = Self::empty(parent)?;
        if rpms.is_empty() {
            return Err(Error::Invalid("empty RPM set"));
        }
        for path in rpms {
            let (tmp, id) = repo.copy(File::open(path)?)?;
            let name = format!("Packages/{id}.rpm");
            if !repo.files.contains_key(&name) {
                tmp.persist_noclobber(repo.root().join(&name))
                    .map_err(|e| e.error)?;
                repo.files.insert(name, id);
            }
        }
        if let Some(path) = modules {
            repo.receive("modules.yaml", File::open(path)?)?;
        }
        if let Some(path) = updateinfo {
            repo.receive("updateinfo.xml", File::open(path)?)?;
        }
        repo.generate_metadata(revision)?;
        Ok(repo)
    }

    fn generate_metadata(&mut self, revision: u64) -> Result<()> {
        fs::remove_dir(self.root().join("repodata"))?;
        let parsed = NamedTempFile::new_in(self.root())?;
        let output = Command::new("createrepo_c")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .args([
                "--no-database",
                "--simple-md-filenames",
                "--checksum",
                "sha256",
                "--compress-type",
                "gz",
                "--general-compress-type",
                "gz",
                "--set-timestamp-to-revision",
                "--revision",
                &revision.to_string(),
                "--workers",
                "1",
            ])
            .arg("--read-pkgs-list")
            .arg(parsed.path())
            .arg("--location-prefix=Packages/")
            .arg("--outputdir")
            .arg(self.root())
            .arg(self.root().join("Packages"))
            .env("LC_ALL", "C")
            .output()?;
        // Some versions report unreadable RPM headers as warnings and still exit zero.
        if !output.status.success() || !output.stderr.is_empty() {
            return Err(Error::Metadata(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ));
        }
        let list = fs::read_to_string(parsed.path())?;
        if list.lines().collect::<std::collections::BTreeSet<_>>()
            != self
                .files
                .keys()
                .map(String::as_str)
                .filter(|p| p.starts_with("Packages/"))
                .collect()
        {
            return Err(Error::Invalid("generator did not index every RPM"));
        }
        for (kind, name) in [
            ("modules", "modules.yaml"),
            ("updateinfo", "updateinfo.xml"),
        ] {
            if self.files.contains_key(name) {
                self.optional_record(kind, name, revision)?;
            }
        }
        for entry in fs::read_dir(self.root().join("repodata"))? {
            let entry = entry?;
            let name = format!("repodata/{}", entry.file_name().to_string_lossy());
            if !entry.file_type()?.is_file() || !valid_path(&name) {
                return Err(Error::Invalid("unexpected generated metadata"));
            }
            self.files.insert(name, hash(File::open(entry.path())?)?);
        }
        for p in [
            "repodata/primary.xml.gz",
            "repodata/filelists.xml.gz",
            "repodata/other.xml.gz",
            "repodata/repomd.xml",
        ] {
            if !self.files.contains_key(p) {
                return Err(Error::Invalid("incomplete generated metadata"));
            }
        }
        if self.files.contains_key("modules.yaml")
            && !self.files.contains_key("repodata/modules.yaml.gz")
        {
            return Err(Error::Invalid("generator omitted module metadata"));
        }
        Ok(())
    }

    // Some EL9 builds of createrepo_c omit libmodulemd. Add the standard optional
    // record to its locally generated repomd using deterministic gzip and timestamps.
    fn optional_record(&self, kind: &str, name: &str, revision: u64) -> Result<()> {
        let input = self.root().join(name);
        let out = self.root().join(format!("repodata/{name}.gz"));
        let mut gz =
            flate2::write::GzEncoder::new(File::create(&out)?, flate2::Compression::default());
        let size = io::copy(&mut File::open(&input)?, &mut gz)?;
        let compressed = gz.finish()?.metadata()?.len();
        let checksum = hash(File::open(out)?)?;
        let open_checksum = hash(File::open(input)?)?;
        let repomd = self.root().join("repodata/repomd.xml");
        let xml = fs::read_to_string(&repomd)?;
        let prefix = xml
            .trim_end()
            .strip_suffix("</repomd>")
            .ok_or(Error::Invalid("invalid generated repomd"))?;
        let record = format!(
            r#"  <data type="{kind}">
    <checksum type="sha256">{checksum}</checksum>
    <open-checksum type="sha256">{open_checksum}</open-checksum>
    <location href="repodata/{name}.gz"/>
    <timestamp>{revision}</timestamp>
    <size>{compressed}</size>
    <open-size>{size}</open-size>
  </data>
</repomd>
"#
        );
        fs::write(repomd, format!("{prefix}{record}"))?;
        Ok(())
    }

    /// Rebuild independently from the authenticated RPMs and optional module definitions.
    /// Never hand a DNF reader sender-supplied package locations or unverified metadata.
    pub fn check_metadata(&self, revision: u64) -> Result<()> {
        let mut copy = Self::empty(self.root())?;
        for (path, id) in &self.files {
            if !path.starts_with("repodata/") {
                fs::hard_link(self.root().join(path), copy.root().join(path))?;
                copy.files.insert(path.clone(), id.clone());
            }
        }
        if !copy.files.keys().any(|p| p.starts_with("Packages/")) {
            return Err(Error::Invalid("empty RPM set"));
        }
        copy.generate_metadata(revision)?;
        if copy.files != self.files {
            return Err(Error::Invalid("metadata differs from local RPM headers"));
        }
        Ok(())
    }
}

fn readonly(path: &Path) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o444))?;
    Ok(())
}
