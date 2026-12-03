use crate::error::{bytes, word, Error};
use rhel_core::model::InstalledPackage;

// Standard RPM Header Tags (rpmtag.h)
pub const RPMTAG_NAME: u32 = 1000;
pub const RPMTAG_VERSION: u32 = 1001;
pub const RPMTAG_RELEASE: u32 = 1002;
pub const RPMTAG_EPOCH: u32 = 1003;
pub const RPMTAG_INSTALLTIME: u32 = 1008;
pub const RPMTAG_ARCH: u32 = 1022;
pub const RPMTAG_SOURCERPM: u32 = 1044;
pub const RPMTAG_PROVIDENAME: u32 = 1047;
pub const RPMTAG_REQUIREFLAGS: u32 = 1048;
pub const RPMTAG_REQUIRENAME: u32 = 1049;
pub const RPMTAG_REQUIREVERSION: u32 = 1050;
pub const RPMTAG_PROVIDEFLAGS: u32 = 1112;
pub const RPMTAG_PROVIDEVERSION: u32 = 1113;

// Standard RPM Header Data Types
pub const RPM_INT32_TYPE: u32 = 4;
pub const RPM_STRING_TYPE: u32 = 6;
pub const RPM_STRING_ARRAY_TYPE: u32 = 8;
pub const RPM_I18NSTRING_TYPE: u32 = 9;

// RPM Dependency Sense Flags (rpmds.h)
const RPMSENSE_LESS: u32 = 1 << 1;
const RPMSENSE_GREATER: u32 = 1 << 2;
const RPMSENSE_EQUAL: u32 = 1 << 3;

const RPM_HEADER_MAGIC: [u8; 4] = [0x8e, 0xad, 0xe8, 0x01];

/// Decode the legacy inventory projection. Use `parse_header` for lossless dependency flags and paths.
pub fn parse_rpm_header_blob(blob: &[u8]) -> Result<InstalledPackage, Error> {
    Ok(parse_header(blob)?.into_installed())
}

/// Builds an authentic binary RPM header blob (without 8-byte magic, matching `rpmdb.sqlite` `Packages.blob`).
pub fn build_rpm_header_blob(pkg: &InstalledPackage) -> Vec<u8> {
    let mut entries: Vec<(u32, u32, u32, u32)> = Vec::new();
    let mut store: Vec<u8> = Vec::new();

    let push_str =
        |tag: u32, s: &str, entries: &mut Vec<(u32, u32, u32, u32)>, store: &mut Vec<u8>| {
            let off = store.len() as u32;
            store.extend_from_slice(s.as_bytes());
            store.push(0);
            entries.push((tag, RPM_STRING_TYPE, off, 1));
        };

    let push_u32 =
        |tag: u32, val: u32, entries: &mut Vec<(u32, u32, u32, u32)>, store: &mut Vec<u8>| {
            while !store.len().is_multiple_of(4) {
                store.push(0);
            }
            let off = store.len() as u32;
            store.extend_from_slice(&val.to_be_bytes());
            entries.push((tag, RPM_INT32_TYPE, off, 1));
        };

    let push_str_arr = |tag: u32,
                        list: &[String],
                        entries: &mut Vec<(u32, u32, u32, u32)>,
                        store: &mut Vec<u8>| {
        if list.is_empty() {
            return;
        }
        let off = store.len() as u32;
        for s in list {
            store.extend_from_slice(s.as_bytes());
            store.push(0);
        }
        entries.push((tag, RPM_STRING_ARRAY_TYPE, off, list.len() as u32));
    };

    push_str(RPMTAG_NAME, &pkg.name, &mut entries, &mut store);
    push_str(RPMTAG_VERSION, &pkg.version, &mut entries, &mut store);
    push_str(RPMTAG_RELEASE, &pkg.release, &mut entries, &mut store);
    if let Ok(ep) = pkg.epoch.parse() {
        push_u32(RPMTAG_EPOCH, ep, &mut entries, &mut store);
    }
    if let Some(source) = &pkg.source_rpm {
        push_str(RPMTAG_SOURCERPM, source, &mut entries, &mut store);
    }
    push_str(RPMTAG_ARCH, &pkg.arch, &mut entries, &mut store);
    push_str_arr(RPMTAG_PROVIDENAME, &pkg.provides, &mut entries, &mut store);
    push_str_arr(RPMTAG_REQUIRENAME, &pkg.requires, &mut entries, &mut store);

    let mut blob = Vec::with_capacity(8 + entries.len() * 16 + store.len());
    blob.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    blob.extend_from_slice(&(store.len() as u32).to_be_bytes());
    for (tag, rtype, off, cnt) in entries {
        blob.extend_from_slice(&tag.to_be_bytes());
        blob.extend_from_slice(&rtype.to_be_bytes());
        blob.extend_from_slice(&off.to_be_bytes());
        blob.extend_from_slice(&cnt.to_be_bytes());
    }
    blob.extend_from_slice(&store);
    blob
}

fn read_u32_be(input: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(word(input, at, "RPM integer")?))
}

// Validate even unconsumed tags. Bound aggregate work by the declared store length.
fn field_data(
    store: &[u8],
    offset: usize,
    kind: u32,
    count: usize,
    budget: usize,
) -> Result<&[u8], Error> {
    let invalid = |field| Error::Invalid { field, offset };
    let tail = store
        .get(offset..)
        .ok_or_else(|| invalid("RPM tag offset"))?;
    let tail = tail.get(..tail.len().min(budget)).unwrap_or_default();
    if count == 0 {
        return Err(invalid("RPM tag count"));
    }
    let width = match kind {
        1 | 2 | 7 => 1,
        3 => 2,
        4 => 4,
        5 => 8,
        6 | 8 | 9 => {
            if (kind == 6 && count != 1) || count > tail.len() {
                return Err(invalid("RPM string count"));
            }
            // Each remaining string needs at least one byte. Counting NULs in that
            // guaranteed prefix lets large file lists share a vectorized search.
            let mut rest = tail;
            let mut needed = count;
            while needed >= 64 {
                let (prefix, suffix) = rest
                    .split_at_checked(needed)
                    .ok_or_else(|| invalid("RPM string terminator"))?;
                needed -= prefix.iter().filter(|&&byte| byte == 0).count();
                rest = suffix;
            }
            for _ in 0..needed {
                let string = std::ffi::CStr::from_bytes_until_nul(rest)
                    .map_err(|_| invalid("RPM string terminator"))?;
                rest = rest
                    .get(string.to_bytes_with_nul().len()..)
                    .ok_or_else(|| invalid("RPM string terminator"))?;
            }
            let length = tail.len() - rest.len();
            return bytes(tail, 0, length, "RPM string");
        }
        _ => return Err(invalid("RPM tag type")),
    };
    if !offset.is_multiple_of(width) {
        return Err(invalid("RPM tag alignment"));
    }
    let len = count
        .checked_mul(width)
        .ok_or_else(|| invalid("RPM tag length"))?;
    tail.get(..len).ok_or_else(|| invalid("RPM tag length"))
}

fn read_cstr(data: &[u8]) -> String {
    String::from_utf8_lossy(data.split(|b| *b == 0).next().unwrap_or_default()).into_owned()
}

fn read_u32_array(data: &[u8]) -> Vec<u32> {
    data.as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_be_bytes)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_array_ends_at_its_declared_terminator() -> Result<(), Error> {
        for count in [1, 63, 64, 65, 128, 1024] {
            for value in [b"".as_slice(), b"a", b"longer file name"] {
                let mut store = Vec::new();
                for _ in 0..count {
                    store.extend_from_slice(value);
                    store.push(0);
                }
                let end = store.len();
                store.extend_from_slice(b"next field\0");
                assert_eq!(
                    field_data(&store, 0, RPM_STRING_ARRAY_TYPE, count, store.len())?.len(),
                    end
                );
                assert!(field_data(&store, 0, RPM_STRING_ARRAY_TYPE, count, end - 1).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn test_rpm_header_roundtrip() -> Result<(), Error> {
        let orig = InstalledPackage {
            source_rpm: None,
            name: "openssl-libs".to_string(),
            epoch: "1".to_string(),
            version: "3.0.7".to_string(),
            release: "17.el9_2".to_string(),
            arch: "x86_64".to_string(),
            install_time: String::new(),
            provides: vec![
                "libcrypto.so.3()(64bit)".to_string(),
                "openssl-libs".to_string(),
            ],
            requires: vec!["libc.so.6()(64bit)".to_string()],
        };
        let blob = build_rpm_header_blob(&orig);
        let parsed = parse_rpm_header_blob(&blob)?;
        assert_eq!(parsed.name, "openssl-libs");
        assert_eq!(parsed.epoch, "1");
        assert_eq!(parsed.version, "3.0.7");
        assert_eq!(parsed.release, "17.el9_2");
        assert_eq!(parsed.arch, "x86_64");
        assert_eq!(parsed.provides, orig.provides);
        assert_eq!(parsed.requires, orig.requires);
        Ok(())
    }
}

/// Dependency tuple in on-disk order, including rpmlib requirements and all sense bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dependency {
    pub name: String,
    pub flags: u32,
    pub version: String,
}

impl Dependency {
    fn into_display(self) -> String {
        let op = match self.flags & (RPMSENSE_LESS | RPMSENSE_GREATER | RPMSENSE_EQUAL) {
            2 => "<",
            4 => ">",
            8 => "=",
            10 => "<=",
            12 => ">=",
            _ => "",
        };
        if self.version.is_empty() || op.is_empty() {
            self.name
        } else {
            format!("{} {} {}", self.name, op, self.version)
        }
    }
}

/// Directory strings are stored once. Byte paths preserve non-UTF-8 filenames.
#[derive(Debug, PartialEq, Eq)]
pub struct Files {
    dirs: Vec<Vec<u8>>,
    indices: Vec<u32>,
    names: Vec<u8>,
    states: Vec<u8>,
    digests: String,
    /// OpenPGP hash algorithm number. RPM defaults to MD5 (1) when the tag is absent.
    pub digest_algorithm: u32,
}

#[derive(Debug)]
pub struct FileEntry<'a> {
    pub directory: &'a [u8],
    pub basename: &'a [u8],
    pub state: Option<u8>,
    pub digest: Option<&'a str>,
}
impl FileEntry<'_> {
    /// Matches RPMFILE_IS_INSTALLED, used for file owner queries.
    pub fn is_installed(&self) -> bool {
        matches!(self.state, Some(0 | 3))
    }
    pub fn path(&self) -> Vec<u8> {
        [self.directory, self.basename].concat()
    }
}
impl Files {
    pub fn len(&self) -> usize {
        self.indices.len()
    }
    pub fn is_empty(&self) -> bool {
        self.indices.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = FileEntry<'_>> {
        let names = self.names.split(|b| *b == 0);
        let digests = self
            .digests
            .split_terminator('\0')
            .chain(std::iter::repeat(""));
        self.indices
            .iter()
            .zip(names)
            .zip(digests)
            .enumerate()
            .filter_map(|(n, ((index, name), digest))| {
                Some(FileEntry {
                    directory: self.dirs.get(*index as usize)?,
                    basename: name,
                    state: self.states.get(n).copied(),
                    digest: (!digest.is_empty()).then_some(digest),
                })
            })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub epoch: Option<u32>,
    pub version: String,
    pub release: String,
    pub arch: Option<String>,
    pub source_rpm: Option<String>,
    pub install_time: Option<u32>,
    /// Set by Snapshot::load_origins if libdnf history has a matching transaction.
    pub repo_id: Option<String>,
    pub license: Option<String>,
    pub vendor: Option<String>,
    pub modularity_label: Option<String>,
    /// Issuer reported by the signature packet. This field does not authenticate the signature.
    pub signing_key_id: Option<u64>,
    pub files: Files,
    pub provides: Vec<Dependency>,
    pub requires: Vec<Dependency>,
}

impl Package {
    pub(crate) fn retained_bytes(&self) -> usize {
        let files = &self.files;
        let deps = self.provides.iter().chain(&self.requires);
        2 * std::mem::size_of::<Self>()
            + self.name.capacity()
            + self.version.capacity()
            + self.release.capacity()
            + [
                &self.arch,
                &self.source_rpm,
                &self.repo_id,
                &self.license,
                &self.vendor,
                &self.modularity_label,
            ]
            .into_iter()
            .flatten()
            .map(String::capacity)
            .sum::<usize>()
            + (self.provides.capacity() + self.requires.capacity())
                * std::mem::size_of::<Dependency>()
            + deps
                .map(|d| d.name.capacity() + d.version.capacity())
                .sum::<usize>()
            + files.dirs.capacity() * std::mem::size_of::<Vec<u8>>()
            + files.dirs.iter().map(Vec::capacity).sum::<usize>()
            + files.indices.capacity() * 4
            + files.names.capacity()
            + files.states.capacity()
            + files.digests.capacity()
    }
    pub fn into_installed(self) -> InstalledPackage {
        InstalledPackage {
            name: self.name,
            epoch: self.epoch.map(|n| n.to_string()).unwrap_or_default(),
            version: self.version,
            release: self.release,
            arch: self.arch.unwrap_or_default(),
            source_rpm: self.source_rpm,
            install_time: self.install_time.map(|n| n.to_string()).unwrap_or_default(),
            provides: self
                .provides
                .into_iter()
                .map(Dependency::into_display)
                .collect(),
            requires: self
                .requires
                .into_iter()
                .filter(|d| !d.name.starts_with("rpmlib("))
                .map(Dependency::into_display)
                .collect(),
        }
    }
}

use crate::error::invalid;
use std::collections::BTreeMap;

struct Field<'a> {
    kind: u32,
    count: usize,
    data: &'a [u8],
}
struct Tags<'a>(BTreeMap<u32, Field<'a>>);

impl<'a> Tags<'a> {
    fn field(&self, tag: u32, kind: u32) -> Result<Option<&Field<'a>>, Error> {
        let f = self.0.get(&tag);
        if f.is_some_and(|f| f.kind != kind) {
            return Err(invalid("unexpected RPM tag type"));
        }
        Ok(f)
    }
    fn text(&self, tag: u32) -> Result<Option<String>, Error> {
        match self.0.get(&tag) {
            Some(f) if matches!(f.kind, 6 | RPM_I18NSTRING_TYPE) => Ok(Some(read_cstr(f.data))),
            Some(_) => Err(invalid("unexpected RPM tag type")),
            None => Ok(None),
        }
    }
    fn number(&self, tag: u32) -> Result<Option<u32>, Error> {
        self.field(tag, 4)?
            .map(|f| {
                if f.count == 1 {
                    read_u32_be(f.data, 0)
                } else {
                    Err(invalid("scalar RPM integer count"))
                }
            })
            .transpose()
    }
    fn strings(&self, tag: u32) -> Result<Vec<&'a [u8]>, Error> {
        let Some(f) = self.field(tag, 8)? else {
            return Ok(vec![]);
        };
        if f.count > 1 << 20 {
            return Err(Error::Limit {
                field: "RPM list length",
                value: f.count as u64,
            });
        }
        Ok(f.data.split(|b| *b == 0).take(f.count).collect())
    }
    fn numbers(&self, tag: u32) -> Result<Vec<u32>, Error> {
        let Some(f) = self.field(tag, 4)? else {
            return Ok(vec![]);
        };
        if f.count > 1 << 20 {
            return Err(Error::Limit {
                field: "RPM list length",
                value: f.count as u64,
            });
        }
        Ok(read_u32_array(f.data))
    }
    fn deps(&self, name: u32, flags: u32, version: u32) -> Result<Vec<Dependency>, Error> {
        // Measured Rocky kernel headers have at most 23,111 entries per tag
        // and 889,830 bytes of dependency text across all six arrays.
        let mut text_bytes = 0usize;
        for tag in [name, flags, version] {
            if let Some(field) = self.0.get(&tag) {
                if field.count > 65536 {
                    return Err(Error::Limit {
                        field: "RPM dependency count",
                        value: field.count as u64,
                    });
                }
                if field.kind == 8 {
                    text_bytes += field.data.len();
                }
            }
        }
        if text_bytes > 2 << 20 {
            return Err(Error::Limit {
                field: "RPM dependency text",
                value: text_bytes as u64,
            });
        }
        let names = self.strings(name)?;
        let flags = self.numbers(flags)?;
        let versions = self.strings(version)?;
        if (!flags.is_empty() && flags.len() != names.len())
            || (!versions.is_empty() && versions.len() != names.len())
        {
            return Err(invalid("RPM dependency array lengths"));
        }
        Ok(names
            .into_iter()
            .enumerate()
            .map(|(i, n)| Dependency {
                name: String::from_utf8_lossy(n).into_owned(),
                flags: flags.get(i).copied().unwrap_or(0),
                version: versions
                    .get(i)
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .unwrap_or_default(),
            })
            .collect())
    }
    fn files(&self) -> Result<Files, Error> {
        let names = self.field(1117, 8)?;
        if self.0.get(&1118).is_some_and(|f| f.count > 65536) {
            return Err(invalid("RPM directory count"));
        }
        let dirs = self.strings(1118)?;
        let indices = self.numbers(1116)?;
        let digests = self.field(1035, 8)?;
        let states = self.field(1029, 1)?.map(|f| f.data).unwrap_or_default();
        if (!states.is_empty() && states.len() != indices.len())
            || names.map_or(0, |f| f.count) != indices.len()
            || indices.iter().any(|i| *i as usize >= dirs.len())
            || digests.is_some_and(|f| f.count != indices.len())
        {
            return Err(invalid("RPM file array lengths or directory index"));
        }
        Ok(Files {
            states: states.to_vec(),
            dirs: dirs.into_iter().map(<[u8]>::to_vec).collect(),
            indices,
            names: names.map(|f| f.data.to_vec()).unwrap_or_default(),
            digests: std::str::from_utf8(digests.map(|f| f.data).unwrap_or_default())
                .map_err(|_| invalid("RPM file digest encoding"))?
                .to_owned(),
            digest_algorithm: self.number(5011)?.unwrap_or(1),
        })
    }
}

fn read_tags(blob: &[u8]) -> Result<Tags<'_>, Error> {
    if blob.len() > crate::MAX_BLOB {
        return Err(Error::Limit {
            field: "RPM header bytes",
            value: blob.len() as u64,
        });
    }
    let start = if blob.starts_with(&RPM_HEADER_MAGIC) {
        8
    } else {
        0
    };
    let n = read_u32_be(blob, start)? as usize;
    let len = read_u32_be(blob, start + 4)? as usize;
    for (field, value, max) in [
        ("RPM index count", n, 0xffff),
        ("RPM data length", len, 0x0fff_ffff),
    ] {
        if value > max {
            return Err(Error::Limit {
                field,
                value: value as u64,
            });
        }
    }
    let entries = bytes(blob, start + 8, n * 16, "RPM index")?;
    let store = bytes(blob, start + 8 + entries.len(), len, "RPM data")?;
    if start + 8 + entries.len() + len != blob.len() {
        return Err(invalid("trailing RPM header data"));
    }
    let mut tags = BTreeMap::new();
    let mut remaining = len;
    let mut region = None;
    let mut prev_end = 0;
    let mut unordered = false;
    let mut spans = Vec::with_capacity(n);
    for (i, entry) in entries.as_chunks::<16>().0.iter().enumerate() {
        let tag = read_u32_be(entry, 0)?;
        let kind = read_u32_be(entry, 4)?;
        let offset = read_u32_be(entry, 8)? as usize;
        let count = read_u32_be(entry, 12)? as usize;
        let data = field_data(store, offset, kind, count, remaining)?;
        remaining -= data.len();
        if (61..=63).contains(&tag) {
            if i != 0
                || kind != 7
                || count != 16
                || read_u32_be(data, 0)? != tag
                || read_u32_be(data, 4)? != 7
                || read_u32_be(data, 12)? != 16
            {
                return Err(invalid("RPM region descriptor"));
            }
            let signed = i32::from_be_bytes(word(data, 8, "region index size")?);
            let size = signed.unsigned_abs() as usize;
            if signed >= 0 || !size.is_multiple_of(16) || size / 16 > n {
                return Err(invalid("RPM region index size"));
            }
            region = Some((size / 16, offset));
            continue;
        }
        if let Some((sealed, trailer)) = region {
            if (i < sealed && offset + data.len() > trailer)
                || (i >= sealed && offset < trailer + 16)
            {
                return Err(invalid("RPM region boundary"));
            }
        }
        let end = offset + data.len();
        if offset < prev_end {
            if region.is_some_and(|(sealed, _)| i < sealed) {
                return Err(invalid("overlapping immutable RPM fields"));
            }
            unordered = true;
        }
        spans.push((offset, end));
        prev_end = end;
        // Installed headers may append a replacement for an immutable tag (e.g. relocated paths).
        tags.insert(tag, Field { kind, count, data });
    }
    if unordered {
        spans.sort_unstable();
        let mut end = 0;
        for (start, next) in spans {
            if start < end {
                return Err(invalid("overlapping RPM fields"));
            }
            end = next;
        }
    }
    Ok(Tags(tags))
}

/// Decode an RPM database header or a header with the eight-byte RPM magic prefix.
pub fn parse_header(blob: &[u8]) -> Result<Package, Error> {
    let t = read_tags(blob)?;
    let name = t
        .text(RPMTAG_NAME)?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("RPMTAG_NAME"))?;
    let mut signing_key_id = None;
    for tag in [268, 267, 259, 262] {
        if let Some(f) = t.field(tag, 7)? {
            // Issuer metadata is informational. RPM signature verification is a separate operation.
            signing_key_id = crate::signature::issuer(f.data).ok().flatten();
            if signing_key_id.is_some() {
                break;
            }
        }
    }
    Ok(Package {
        name,
        epoch: t.number(RPMTAG_EPOCH)?,
        version: t
            .text(RPMTAG_VERSION)?
            .ok_or_else(|| invalid("RPMTAG_VERSION"))?,
        release: t
            .text(RPMTAG_RELEASE)?
            .ok_or_else(|| invalid("RPMTAG_RELEASE"))?,
        arch: t.text(RPMTAG_ARCH)?,
        source_rpm: t.text(RPMTAG_SOURCERPM)?,
        install_time: t.number(RPMTAG_INSTALLTIME)?,
        repo_id: None,
        license: t.text(1014)?,
        vendor: t.text(1011)?,
        modularity_label: t.text(5096)?,
        signing_key_id,
        files: t.files()?,
        provides: t.deps(
            RPMTAG_PROVIDENAME,
            RPMTAG_PROVIDEFLAGS,
            RPMTAG_PROVIDEVERSION,
        )?,
        requires: t.deps(
            RPMTAG_REQUIRENAME,
            RPMTAG_REQUIREFLAGS,
            RPMTAG_REQUIREVERSION,
        )?,
    })
}
