//! APT binary index and top-level Release metadata, after decompression.
use crate::{
    control::{required, stanzas},
    package::Package,
    Error, Fields,
};
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct ArchivePackage {
    pub package: Package,
    pub filename: String,
    pub size: u64,
    pub sha256: Option<String>,
    /// Includes the raw Source field, relationships, and multiline description.
    pub fields: Fields,
}

fn relative_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\n')
        && path.split('/').all(|part| !part.is_empty() && part != "..")
}
fn sha256(value: &str) -> Result<String, &'static str> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid SHA256 digest");
    }
    Ok(value.to_ascii_lowercase())
}

fn size(value: &str) -> Result<u64, &'static str> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid file size");
    }
    value.parse().map_err(|_| "invalid file size")
}

pub fn parse_packages(input: &[u8]) -> impl Iterator<Item = Result<ArchivePackage, Error>> + '_ {
    stanzas(input).map(|stanza| {
        let (offset, fields) = stanza?;
        let error = |reason| Error { offset, reason };
        let package = Package::from_fields(&fields).map_err(error)?;
        let filename = required(&fields, "filename").map_err(error)?;
        if !relative_path(filename) {
            return Err(error("invalid archive path"));
        }
        let size = size(required(&fields, "size").map_err(error)?).map_err(error)?;
        let sha256 = fields
            .get("sha256")
            .map(|v| sha256(v))
            .transpose()
            .map_err(error)?;
        Ok(ArchivePackage {
            package,
            filename: filename.into(),
            size,
            sha256,
            fields,
        })
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct IndexHash {
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug)]
pub struct Release {
    pub suite: Option<String>,
    pub codename: Option<String>,
    pub architectures: Vec<String>,
    pub components: Vec<String>,
    /// SHA256 entries keyed by index path relative to the release.
    pub indexes: BTreeMap<String, IndexHash>,
    pub fields: Fields,
}

pub fn parse_release(input: &[u8]) -> Result<Release, Error> {
    let mut paragraphs = stanzas(input);
    let (offset, fields) = paragraphs.next().ok_or(Error {
        offset: 0,
        reason: "empty Release",
    })??;
    if let Some(extra) = paragraphs.next() {
        return Err(Error {
            offset: extra?.0,
            reason: "expected one Release stanza",
        });
    }
    let error = |reason| Error { offset, reason };
    if !["suite", "codename", "sha256", "sha512", "md5sum", "sha1"]
        .iter()
        .any(|name| required(&fields, name).is_ok())
    {
        return Err(error("missing Release identity or index checksums"));
    }
    let mut indexes = BTreeMap::new();
    if let Some(hashes) = fields.get("sha256") {
        for line in hashes.lines().filter(|s| !s.trim().is_empty()) {
            let mut words = line.split_ascii_whitespace();
            let (Some(digest), Some(bytes), Some(path), None) =
                (words.next(), words.next(), words.next(), words.next())
            else {
                return Err(error("invalid Release SHA256 row"));
            };
            if !relative_path(path) {
                return Err(error("invalid index path"));
            }
            let hash = IndexHash {
                size: size(bytes).map_err(error)?,
                sha256: sha256(digest).map_err(error)?,
            };
            if indexes.insert(path.into(), hash).is_some() {
                return Err(error("duplicate SHA256 index path"));
            }
        }
    }
    let list = |key: &str| {
        fields
            .get(key)
            .into_iter()
            .flat_map(|s| s.split_ascii_whitespace())
            .map(str::to_owned)
            .collect()
    };
    Ok(Release {
        suite: fields.get("suite").cloned(),
        codename: fields.get("codename").cloned(),
        architectures: list("architectures"),
        components: list("components"),
        indexes,
        fields,
    })
}

/// On success return exactly the authenticated Release plaintext, with OpenPGP
/// cleartext escaping removed. The verifier owns key selection and trust policy.
pub trait InReleaseVerifier {
    type Error;
    fn verify(&self, signed_inrelease: &[u8]) -> Result<Vec<u8>, Self::Error>;
}

impl Release {
    /// Verify the exact compressed or plain index named by authenticated Release metadata.
    pub fn verify_index(&self, path: &str, bytes: &[u8]) -> Result<(), Error> {
        use sha2::{Digest, Sha256};
        let expected = self.indexes.get(path).ok_or(Error {
            offset: 0,
            reason: "index absent from Release",
        })?;
        if bytes.len() as u64 != expected.size
            || format!("{:x}", Sha256::digest(bytes)) != expected.sha256
        {
            return Err(Error {
                offset: 0,
                reason: "Release index digest or size mismatch",
            });
        }
        Ok(())
    }
}
