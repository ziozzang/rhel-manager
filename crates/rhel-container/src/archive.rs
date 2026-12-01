use super::{
    layer::{self, Layer, View},
    records::{self, Member},
    *,
};
use flate2::read::MultiGzDecoder;
use serde::{de::DeserializeOwned, Deserialize};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    os::unix::ffi::OsStrExt,
    path::Path,
};

/// Auto prefers the OCI index if a Docker export contains both manifests.
/// An invalid OCI declaration is an error even when a Docker manifest is present.
#[derive(Clone, Copy, Debug)]
pub enum ArchiveFormat {
    Auto,
    Oci,
    DockerSave,
}

#[derive(Deserialize)]
struct Descriptor {
    digest: String,
    size: u64,
    #[serde(rename = "mediaType")]
    media: String,
}
#[derive(Deserialize)]
struct Index {
    #[serde(rename = "schemaVersion")]
    version: u8,
    manifests: Vec<Descriptor>,
}
#[derive(Deserialize)]
struct Manifest {
    #[serde(rename = "schemaVersion")]
    version: u8,
    config: Descriptor,
    layers: Vec<Descriptor>,
}
#[derive(Deserialize)]
struct Layout {
    #[serde(rename = "imageLayoutVersion")]
    version: String,
}
#[derive(Deserialize)]
pub(crate) struct Config {
    pub rootfs: RootFs,
}
#[derive(Deserialize)]
pub(crate) struct RootFs {
    #[serde(rename = "type")]
    pub kind: String,
    pub diff_ids: Vec<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Docker {
    config: String,
    layers: Vec<String>,
}
#[derive(Clone, Copy)]
struct Span {
    offset: u64,
    size: u64,
}
enum Entry {
    File(Span),
    Alias(PathBuf),
    Dir,
}
fn outer_alias(path: &Path, link: &Path, hard: bool) -> Result<PathBuf> {
    let mut out = if hard {
        PathBuf::new()
    } else {
        path.parent().unwrap_or(Path::new("")).to_owned()
    };
    for part in link.components() {
        match part {
            std::path::Component::Normal(n) => out.push(n),
            std::path::Component::CurDir => (),
            std::path::Component::ParentDir if out.pop() => (),
            _ => return Err(Error::Invalid("archive link escapes root")),
        }
    }
    if out.as_os_str().is_empty() {
        return Err(Error::Invalid("empty archive link"));
    }
    Ok(out)
}
struct Catalog<'a, R> {
    input: &'a mut R,
    spans: BTreeMap<PathBuf, Entry>,
}
impl<R: Read + Seek> Catalog<'_, R> {
    fn span(&self, p: &Path) -> Result<Span> {
        let mut next = p;
        for _ in 0..40 {
            match self.spans.get(next) {
                Some(Entry::File(span)) => return Ok(*span),
                Some(Entry::Alias(target)) => next = target,
                _ => return Err(Error::Invalid("missing or non-file archive member")),
            }
        }
        Err(Error::Invalid("archive link cycle or depth"))
    }
    fn descriptor(&self, d: &Descriptor) -> Result<Span> {
        let p = Path::new("blobs/sha256").join(sha_id(&d.digest)?);
        let s = self.span(&p)?;
        if s.size != d.size {
            return Err(Error::Invalid("descriptor size"));
        }
        Ok(s)
    }
    fn json<T: DeserializeOwned>(&mut self, s: Span, hash: Option<&str>) -> Result<T> {
        if s.size > META {
            return Err(Error::Limit("JSON metadata"));
        }
        self.input.seek(SeekFrom::Start(s.offset))?;
        let mut bytes = Vec::new();
        self.input.by_ref().take(s.size).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != s.size {
            return Err(Error::Invalid("truncated metadata"));
        }
        if hash.is_some_and(|h| hex::encode(Sha256::digest(&bytes)) != h) {
            return Err(Error::Digest);
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
}
#[derive(Clone, Copy, PartialEq)]
enum Compression {
    Plain,
    Gzip,
    Zstd,
}
struct Source {
    span: Span,
    compressed_digest: Option<String>,
    compression: Option<Compression>,
}
fn oci<R: Read + Seek>(
    c: &mut Catalog<R>,
    limits: &Limits,
) -> Result<(Vec<Source>, Config, String, String)> {
    let layout: Layout = c.json(c.span(Path::new("oci-layout"))?, None)?;
    if layout.version != "1.0.0" {
        return Err(Error::Unsupported("OCI layout version"));
    }
    let index: Index = c.json(c.span(Path::new("index.json"))?, None)?;
    if index.version != 2 {
        return Err(Error::Invalid("OCI index schema"));
    }
    let [desc] = index.manifests.as_slice() else {
        return Err(Error::Unsupported("expected one image manifest"));
    };
    if !matches!(
        desc.media.as_str(),
        "application/vnd.oci.image.manifest.v1+json"
            | "application/vnd.docker.distribution.manifest.v2+json"
    ) {
        return Err(Error::Unsupported("image descriptor"));
    }
    let m: Manifest = c.json(c.descriptor(desc)?, Some(sha_id(&desc.digest)?))?;
    if m.version != 2 || m.layers.len() > limits.layers {
        return Err(Error::Invalid("manifest version or layer count"));
    }
    if !matches!(
        m.config.media.as_str(),
        "application/vnd.oci.image.config.v1+json"
            | "application/vnd.docker.container.image.v1+json"
    ) {
        return Err(Error::Unsupported("image configuration descriptor"));
    }
    let config = c.json(c.descriptor(&m.config)?, Some(sha_id(&m.config.digest)?))?;
    let mut sources = vec![];
    for d in m.layers {
        let compression = match d.media.as_str() {
            "application/vnd.oci.image.layer.v1.tar"
            | "application/vnd.docker.image.rootfs.diff.tar" => Compression::Plain,
            "application/vnd.oci.image.layer.v1.tar+gzip"
            | "application/vnd.docker.image.rootfs.diff.tar.gzip" => Compression::Gzip,
            "application/vnd.oci.image.layer.v1.tar+zstd" => Compression::Zstd,
            _ => return Err(Error::Unsupported("OCI layer media type")),
        };
        sources.push(Source {
            span: c.descriptor(&d)?,
            compressed_digest: Some(sha_id(&d.digest)?.into()),
            compression: Some(compression),
        });
    }
    Ok((sources, config, desc.digest.clone(), m.config.digest))
}
fn docker<R: Read + Seek>(
    c: &mut Catalog<R>,
    limits: &Limits,
) -> Result<(Vec<Source>, Config, String, String)> {
    let list: Vec<Docker> = c.json(c.span(Path::new("manifest.json"))?, None)?;
    let [m] = list.as_slice() else {
        return Err(Error::Unsupported("expected one Docker image"));
    };
    if m.layers.len() > limits.layers {
        return Err(Error::Limit("layer count"));
    }
    let p = records::clean(m.config.as_bytes())?;
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(Error::Invalid("Docker config filename"))?;
    let hash = check_hex(name.strip_suffix(".json").unwrap_or(name))?;
    let config = c.json(c.span(&p)?, Some(hash))?;
    let mut sources = vec![];
    for name in &m.layers {
        let path = records::clean(name.as_bytes())?;
        sources.push(Source {
            span: c.span(&path)?,
            compressed_digest: None,
            compression: None,
        });
    }
    Ok((
        sources,
        config,
        format!("sha256:{hash}"),
        format!("sha256:{hash}"),
    ))
}
struct HashReader<R> {
    inner: R,
    hash: Sha256,
}
impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash
            .update(buf.get(..n).ok_or(io::ErrorKind::InvalidData)?);
        Ok(n)
    }
}
fn member(
    view: &View,
    layer: &mut Layer,
    m: Member,
    body: &mut impl Read,
    limits: &Limits,
    release: bool,
    budget: &mut u64,
) -> Result<()> {
    let path = &m.path;
    let os_paths = [Path::new("etc/os-release"), Path::new("usr/lib/os-release")];
    let relevant =
        |p: &Path| layer::relevant(p) || (release && os_paths.iter().any(|f| f.starts_with(p)));
    let is_release = release && os_paths.contains(&path.as_path());
    let parent = path.parent().unwrap_or(Path::new(""));
    let name = path.file_name().map(|v| v.as_bytes()).unwrap_or_default();
    if let Some(target) = name.strip_prefix(b".wh.") {
        if !m.kind.is_file() || m.size != 0 || matches!(target, b"" | b"." | b"..") {
            return Err(Error::Invalid("invalid whiteout"));
        }
        let hidden = if name == b".wh..wh..opq" {
            parent.to_owned()
        } else {
            parent.join(std::ffi::OsStr::from_bytes(target))
        };
        if relevant(&hidden) {
            layer.hides.insert(hidden);
        }
    } else if relevant(path) {
        if m.kind.is_dir() {
            if layer::database(path) {
                return Err(Error::Invalid("directory at database path"));
            }
            layer.dirs.insert(path.clone());
        } else {
            if !layer.nondirs.insert(path.clone()) {
                return Err(Error::Invalid("duplicate RPM lookup path"));
            }
            if m.kind.is_symlink() {
                if is_release
                    && path == os_paths[0]
                    && (m.link == Path::new("../usr/lib/os-release")
                        || m.link == Path::new("/usr/lib/os-release"))
                {
                    // The standard alias resolves to a separately captured image path.
                } else {
                    layer::check_alias(path, &m.link)?;
                }
            } else if m.kind.is_file() {
                if (layer::database(path) || is_release) && !view.hides(path) {
                    if is_release && m.size > 64 * 1024 {
                        return Err(Error::Limit("os-release"));
                    }
                    *budget = budget
                        .checked_sub(m.size)
                        .ok_or(Error::Limit("total database bytes"))?;
                    layer.capture(path, body, m.size, limits)?;
                    let stamp = std::time::UNIX_EPOCH
                        .checked_add(std::time::Duration::from_secs(m.mtime))
                        .ok_or(Error::Invalid("invalid tar mtime"))?;
                    if let Some(file) = layer.files.get(path) {
                        file.set_modified(stamp)?;
                    }
                }
            } else {
                return Err(Error::Unsupported("special file on RPM lookup path"));
            }
        }
    }
    Ok(())
}
/// Scan a single-image tar from byte zero. Inputs must remain immutable for the
/// duration of the call. Both compressed blob and uncompressed diff IDs are checked.
pub fn scan_archive<R: Read + Seek>(
    input: &mut R,
    format: ArchiveFormat,
    limits: Limits,
) -> Result<Databases> {
    scan_identified_archive(input, format, limits).map(|(_, db)| db)
}

/// Returns the verified OCI manifest digest or the Docker-save configuration digest.
pub fn scan_identified_archive<R: Read + Seek>(
    input: &mut R,
    format: ArchiveFormat,
    limits: Limits,
) -> Result<(String, Databases)> {
    scan_archive_ids(input, format, limits).map(|(digest, _, files)| (digest, files))
}
/// Include the verified config digest used as the local Docker image identifier.
pub fn scan_archive_ids<R: Read + Seek>(
    input: &mut R,
    format: ArchiveFormat,
    limits: Limits,
) -> Result<(String, String, Databases)> {
    scan_files(input, format, limits, false)
}

/// Include os-release in addition to the databases used by the legacy archive API.
pub fn scan_image_inventory<R: Read + Seek>(
    input: &mut R,
    format: ArchiveFormat,
    limits: Limits,
) -> Result<(String, String, Databases)> {
    scan_files(input, format, limits, true)
}

fn scan_files<R: Read + Seek>(
    input: &mut R,
    format: ArchiveFormat,
    limits: Limits,
    release: bool,
) -> Result<(String, String, Databases)> {
    let mut budget = limits.database_total_bytes;
    if input.seek(SeekFrom::End(0))? > limits.archive_bytes {
        return Err(Error::Limit("outer archive"));
    }
    input.rewind()?;
    let mut spans = BTreeMap::new();
    let mut names_budget = 2usize << 20;
    let mut entries = limits.entries;
    records::walk(
        &mut BufReader::new(&mut *input),
        limits.archive_bytes,
        &mut entries,
        |r, n| {
            r.seek_relative(i64::try_from(n).map_err(|_| Error::Limit("tar seek"))?)?;
            Ok(())
        },
        |m, _| {
            let entry = if m.kind.is_dir() {
                Entry::Dir
            } else if m.kind.is_file() {
                Entry::File(Span {
                    offset: m.offset,
                    size: m.size,
                })
            } else if (m.kind.is_symlink() || m.kind.is_hard_link()) && m.size == 0 {
                Entry::Alias(outer_alias(&m.path, &m.link, m.kind.is_hard_link())?)
            } else {
                return Err(Error::Invalid("special outer archive member"));
            };
            names_budget = names_budget
                .checked_sub(m.path.as_os_str().len() + m.link.as_os_str().len() + 128)
                .ok_or(Error::Limit("archive index"))?;
            if spans.insert(m.path, entry).is_some() {
                return Err(Error::Invalid("duplicate archive member"));
            }
            Ok(())
        },
    )?;
    let mut c = Catalog { input, spans };
    for (p, entry) in &c.spans {
        if p.ancestors()
            .skip(1)
            .any(|a| c.spans.get(a).is_some_and(|e| !matches!(e, Entry::Dir)))
        {
            return Err(Error::Invalid("archive member below non-directory"));
        }
        if matches!(entry, Entry::Alias(_)) {
            c.span(p)?;
        }
    }
    let is_oci = c.spans.contains_key(Path::new("index.json"))
        || c.spans.contains_key(Path::new("oci-layout"));
    let (sources, config, digest, config_digest) = match format {
        ArchiveFormat::DockerSave => docker(&mut c, &limits)?,
        ArchiveFormat::Auto if !is_oci => docker(&mut c, &limits)?,
        _ => oci(&mut c, &limits)?,
    };
    if config.rootfs.kind != "layers" || config.rootfs.diff_ids.len() != sources.len() {
        return Err(Error::Invalid("rootfs layer list"));
    }
    let mut view = View::default();
    let mut remaining = limits.decoded_bytes;
    for (s, id) in sources.into_iter().zip(config.rootfs.diff_ids).rev() {
        let expected = sha_id(&id)?;
        c.input.seek(SeekFrom::Start(s.span.offset))?;
        if s.span.size < 4 {
            return Err(Error::Invalid("short layer"));
        }
        let mut magic = [0; 4];
        c.input.read_exact(&mut magic)?;
        c.input.seek(SeekFrom::Start(s.span.offset))?;
        let compression = match magic {
            [0x1f, 0x8b, _, _] => Compression::Gzip,
            [0x28, 0xb5, 0x2f, 0xfd] | [0x50..=0x5f, 0x2a, 0x4d, 0x18] => Compression::Zstd,
            _ => Compression::Plain,
        };
        let mut raw = HashReader {
            inner: c.input.by_ref().take(s.span.size),
            hash: Sha256::new(),
        };
        let mut buffered = BufReader::new(&mut raw);
        if s.compression.is_some_and(|v| v != compression) {
            return Err(Error::Invalid("compression does not match descriptor"));
        }
        let reader: Box<dyn Read + '_> = match compression {
            Compression::Gzip => Box::new(MultiGzDecoder::new(&mut buffered)),
            Compression::Plain => Box::new(&mut buffered),
            Compression::Zstd => Box::new(crate::zstd::Frames::new(&mut buffered, limits.entries)),
        };
        let mut decoded = HashReader {
            inner: reader,
            hash: Sha256::new(),
        };
        let mut layer = Layer::default();
        let used = records::walk(
            &mut BufReader::new(&mut decoded),
            remaining,
            &mut entries,
            |r, n| {
                if io::copy(&mut r.take(n), &mut io::sink())? != n {
                    return Err(Error::Invalid("truncated tar member"));
                }
                Ok(())
            },
            |m, r| member(&view, &mut layer, m, r, &limits, release, &mut budget),
        )?;
        remaining -= used;
        if hex::encode(decoded.hash.finalize_reset()) != expected {
            return Err(Error::Digest);
        }
        drop(decoded);
        if !buffered.fill_buf()?.is_empty() {
            return Err(Error::Unsupported("trailing compressed frame"));
        }
        if raw.inner.limit() != 0
            || s.compressed_digest
                .is_some_and(|h| hex::encode(raw.hash.finalize()) != h)
        {
            return Err(Error::Digest);
        }
        view.apply(layer)?;
    }
    Ok((digest, config_digest, view.finish()))
}
