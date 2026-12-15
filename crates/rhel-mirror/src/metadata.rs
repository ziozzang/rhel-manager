//! Reading and rewriting RPM-MD repository metadata (`repomd.xml`, `primary`,
//! `filelists`, `other`).

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};

use anyhow::{anyhow, bail, Context, Result};
use flate2::read::GzDecoder;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, Writer};
use rhel_repocache::sync::{detect_metadata_compression, MetadataCompression};
use rhel_secdb_core::rpmver::normalize_evr;

/// One `<data>` entry of `repomd.xml`.
#[derive(Debug, Clone)]
pub struct RepomdData {
    pub kind: String,
    pub href: String,
    pub checksum_type: String,
    pub checksum: String,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct Repomd {
    pub revision: String,
    pub data: Vec<RepomdData>,
}

impl Repomd {
    pub fn get(&self, kind: &str) -> Option<&RepomdData> {
        self.data.iter().find(|d| d.kind == kind)
    }
}

/// RPM capability (`provides` / `requires` entry).
#[derive(Debug, Clone)]
pub struct Cap {
    pub name: String,
    pub flag: Option<String>,
    /// Normalized `epoch:version-release`, empty when unversioned.
    pub evr: String,
    pub pre: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Pkg {
    pub name: String,
    pub arch: String,
    pub epoch: String,
    pub ver: String,
    pub rel: String,
    pub checksum_type: String,
    pub pkgid: String,
    pub location: String,
    pub location_base: Option<String>,
    pub size: u64,
    pub provides: Vec<Cap>,
    pub requires: Vec<Cap>,
    pub files: Vec<String>,
}

impl Pkg {
    pub fn evr(&self) -> String {
        normalize_evr(&self.epoch, &self.ver, &self.rel)
    }
    /// Module artifact form: `name-epoch:version-release.arch` (epoch always present).
    pub fn module_nevra(&self) -> String {
        let e = if self.epoch.is_empty() {
            "0"
        } else {
            &self.epoch
        };
        format!("{}-{e}:{}-{}.{}", self.name, self.ver, self.rel, self.arch)
    }

    pub fn nevra(&self) -> String {
        if self.epoch.is_empty() || self.epoch == "0" {
            format!("{}-{}-{}.{}", self.name, self.ver, self.rel, self.arch)
        } else {
            format!(
                "{}-{}:{}-{}.{}",
                self.name, self.epoch, self.ver, self.rel, self.arch
            )
        }
    }
}

pub(crate) fn attr(e: &BytesStart<'_>, key: &[u8]) -> Option<String> {
    for a in e.attributes().flatten() {
        if a.key.local_name().as_ref() == key {
            if let Ok(v) = a.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
                return Some(v.into_owned());
            }
        }
    }
    None
}

/// Opens compressed or plain metadata bytes as a decompressing reader.
pub fn open_metadata(bytes: &[u8]) -> Result<Box<dyn BufRead + '_>> {
    let head = bytes.get(..bytes.len().min(8)).unwrap_or_default();
    let kind = detect_metadata_compression(head)
        .ok_or_else(|| anyhow!("unsupported metadata compression"))?;
    let reader: Box<dyn Read + '_> = match kind {
        MetadataCompression::Gzip => Box::new(GzDecoder::new(bytes)),
        MetadataCompression::Zstd => Box::new(zstd_decoder(bytes)?),
        MetadataCompression::Xz => Box::new(xz_decoder(bytes)),
        MetadataCompression::Bzip2 => Box::new(bz2_decoder(bytes)),
        MetadataCompression::None => Box::new(bytes),
    };
    Ok(Box::new(BufReader::with_capacity(256 * 1024, reader)))
}

fn zstd_decoder(bytes: &[u8]) -> Result<impl Read + '_> {
    zstd::stream::Decoder::new(bytes).context("zstd decoder")
}
fn xz_decoder(bytes: &[u8]) -> impl Read + '_ {
    liblzma::read::XzDecoder::new(bytes)
}
fn bz2_decoder(bytes: &[u8]) -> impl Read + '_ {
    bzip2::read::BzDecoder::new(bytes)
}

/// Decompresses metadata of any supported compression; unknown leading bytes
/// are treated as plain text (YAML documents such as `modules.yaml`).
pub fn decompress_any(bytes: &[u8]) -> Result<Vec<u8>> {
    let head = bytes.get(..bytes.len().min(8)).unwrap_or_default();
    if detect_metadata_compression(head).is_none() {
        return Ok(bytes.to_vec());
    }
    let mut out = Vec::new();
    open_metadata(bytes)?.read_to_end(&mut out)?;
    Ok(out)
}

/// One YAML document of `modules.yaml`, kept verbatim.
#[derive(Debug, Clone)]
pub struct ModuleDoc {
    pub text: String,
    /// Present for `document: modulemd`; other documents (defaults,
    /// obsoletes, translations) carry no package list.
    pub modulemd: Option<ModuleInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleInfo {
    pub name: String,
    pub stream: String,
    pub version: u64,
    pub context: String,
    pub arch: String,
    /// `name-epoch:version-release.arch` of every RPM built for this module version.
    pub artifacts: Vec<String>,
}

fn yaml_scalar(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Splits `modules.yaml` into its documents and reads the module identity and
/// RPM artifacts of each `modulemd` document.
pub fn parse_modules(text: &str) -> Result<Vec<ModuleDoc>> {
    let mut chunks: Vec<String> = Vec::new();
    let mut cur = String::new();
    for line in text.split_inclusive('\n') {
        if line.starts_with("---")
            && cur.lines().any(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#') && !t.starts_with("---") && t != "..."
            })
        {
            chunks.push(std::mem::take(&mut cur));
        }
        cur.push_str(line);
    }
    if cur
        .lines()
        .any(|l| !l.trim().is_empty() && l.trim() != "...")
    {
        chunks.push(cur);
    }
    let mut out = Vec::new();
    for chunk in chunks {
        let v: serde_json::Value = serde_saphyr::from_str(&chunk)
            .map_err(|e| anyhow!("modules.yaml document does not parse: {e}"))?;
        let modulemd = if v.get("document").and_then(|d| d.as_str()) == Some("modulemd") {
            let d = v
                .get("data")
                .ok_or_else(|| anyhow!("modulemd document without data"))?;
            let field = |k: &str| d.get(k).map(yaml_scalar).unwrap_or_default();
            let artifacts = d
                .get("artifacts")
                .and_then(|a| a.get("rpms"))
                .and_then(|r| r.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            Some(ModuleInfo {
                name: field("name"),
                stream: field("stream"),
                version: d.get("version").and_then(|x| x.as_u64()).unwrap_or(0),
                context: field("context"),
                arch: field("arch"),
                artifacts,
            })
        } else {
            None
        };
        out.push(ModuleDoc {
            text: chunk,
            modulemd,
        });
    }
    Ok(out)
}

/// Collects element text (handles entity and character references) until the
/// matching end tag.
fn read_text<R: BufRead>(xml: &mut Reader<R>, buf: &mut Vec<u8>) -> Result<String> {
    let mut out = String::new();
    let mut depth = 0usize;
    loop {
        buf.clear();
        match xml.read_event_into(buf)? {
            Event::Text(t) => out.push_str(&t.decode()?),
            Event::CData(t) => out.push_str(&t.decode()?),
            Event::GeneralRef(r) => {
                if let Some(c) = r.resolve_char_ref()? {
                    out.push(c);
                } else {
                    let name = r.decode()?;
                    out.push_str(
                        quick_xml::escape::resolve_xml_entity(&name)
                            .ok_or_else(|| anyhow!("unknown XML entity &{name};"))?,
                    );
                }
            }
            Event::Start(_) => depth += 1,
            Event::End(_) => {
                if depth == 0 {
                    return Ok(out.trim().to_string());
                }
                depth -= 1;
            }
            Event::Eof => bail!("unexpected end of XML inside text element"),
            _ => {}
        }
    }
}

pub fn parse_repomd(bytes: &[u8]) -> Result<Repomd> {
    let mut xml = Reader::from_reader(bytes);
    let mut buf = Vec::new();
    let mut tbuf = Vec::new();
    let mut out = Repomd::default();
    let mut cur: Option<RepomdData> = None;
    loop {
        buf.clear();
        let ev = xml
            .read_event_into(&mut buf)
            .map_err(|e| anyhow!("repomd.xml parse error: {e}"))?;
        match ev {
            Event::Start(e) => match e.local_name().as_ref() {
                b"data" => {
                    cur = Some(RepomdData {
                        kind: attr(&e, b"type").unwrap_or_default(),
                        href: String::new(),
                        checksum_type: String::new(),
                        checksum: String::new(),
                        size: None,
                    })
                }
                b"revision" if cur.is_none() => out.revision = read_text(&mut xml, &mut tbuf)?,
                b"checksum" => {
                    let ty = attr(&e, b"type").unwrap_or_default();
                    let v = read_text(&mut xml, &mut tbuf)?;
                    if let Some(d) = cur.as_mut() {
                        d.checksum_type = ty;
                        d.checksum = v.to_ascii_lowercase();
                    }
                }
                b"size" => {
                    let v = read_text(&mut xml, &mut tbuf)?;
                    if let Some(d) = cur.as_mut() {
                        d.size = v.parse().ok();
                    }
                }
                b"location" => {
                    if let Some(d) = cur.as_mut() {
                        d.href = attr(&e, b"href").unwrap_or_default();
                    }
                }
                _ => {}
            },
            Event::Empty(e) if e.local_name().as_ref() == b"location" => {
                if let Some(d) = cur.as_mut() {
                    d.href = attr(&e, b"href").unwrap_or_default();
                }
            }
            Event::End(e) if e.local_name().as_ref() == b"data" => {
                if let Some(d) = cur.take() {
                    if d.href.is_empty() || d.checksum.is_empty() {
                        bail!("repomd.xml entry '{}' lacks location or checksum", d.kind);
                    }
                    out.data.push(d);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if out.get("primary").is_none() {
        bail!("repomd.xml has no primary metadata");
    }
    Ok(out)
}

fn cap_from(e: &BytesStart<'_>) -> Option<Cap> {
    let name = attr(e, b"name")?;
    let ver = attr(e, b"ver").unwrap_or_default();
    let evr = if ver.is_empty() {
        String::new()
    } else {
        normalize_evr(
            &attr(e, b"epoch").unwrap_or_else(|| "0".into()),
            &ver,
            &attr(e, b"rel").unwrap_or_default(),
        )
    };
    Some(Cap {
        name,
        flag: attr(e, b"flags"),
        evr,
        pre: attr(e, b"pre").as_deref() == Some("1"),
    })
}

/// Parses every `<package>` of a primary metadata document.
pub fn parse_primary<R: BufRead>(input: R) -> Result<Vec<Pkg>> {
    let mut xml = Reader::from_reader(input);
    let mut buf = Vec::new();
    let mut tbuf = Vec::new();
    let mut out = Vec::new();
    let mut cur: Option<Pkg> = None;
    // 0 = elsewhere, 1 = provides, 2 = requires
    let mut caps = 0u8;
    loop {
        buf.clear();
        let ev = xml
            .read_event_into(&mut buf)
            .map_err(|e| anyhow!("primary.xml parse error: {e}"))?;
        match ev {
            Event::Start(e) => {
                let local = e.local_name();
                let local = local.as_ref();
                if local == b"package" {
                    cur = Some(Pkg::default());
                    continue;
                }
                let Some(p) = cur.as_mut() else { continue };
                match local {
                    b"name" if caps == 0 && p.name.is_empty() => {
                        p.name = read_text(&mut xml, &mut tbuf)?
                    }
                    b"arch" => p.arch = read_text(&mut xml, &mut tbuf)?,
                    b"checksum" => {
                        p.checksum_type = attr(&e, b"type").unwrap_or_default();
                        p.pkgid = read_text(&mut xml, &mut tbuf)?.to_ascii_lowercase();
                    }
                    b"file" => {
                        let f = read_text(&mut xml, &mut tbuf)?;
                        p.files.push(f);
                    }
                    b"provides" if e.name().as_ref() == b"rpm:provides" => caps = 1,
                    b"requires" if e.name().as_ref() == b"rpm:requires" => caps = 2,
                    b"location" => {
                        p.location = attr(&e, b"href").unwrap_or_default();
                        p.location_base = attr(&e, b"base");
                    }
                    _ => {}
                }
            }
            Event::Empty(e) => {
                let Some(p) = cur.as_mut() else { continue };
                match e.local_name().as_ref() {
                    b"version" if caps == 0 => {
                        p.epoch = attr(&e, b"epoch").unwrap_or_else(|| "0".into());
                        p.ver = attr(&e, b"ver").unwrap_or_default();
                        p.rel = attr(&e, b"rel").unwrap_or_default();
                    }
                    b"size" => {
                        p.size = attr(&e, b"package")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0)
                    }
                    b"location" => {
                        p.location = attr(&e, b"href").unwrap_or_default();
                        p.location_base = attr(&e, b"base");
                    }
                    b"entry" => {
                        if let Some(c) = cap_from(&e) {
                            match caps {
                                1 => p.provides.push(c),
                                2 => p.requires.push(c),
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            Event::End(e) => match e.local_name().as_ref() {
                b"package" => {
                    if let Some(p) = cur.take() {
                        if p.name.is_empty() || p.location.is_empty() || p.pkgid.is_empty() {
                            bail!("primary.xml package without name, location or checksum");
                        }
                        out.push(p);
                    }
                }
                b"provides" | b"requires" => caps = 0,
                _ => {}
            },
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(out)
}

/// Rewrites a `primary`, `filelists` or `other` document keeping only the
/// packages whose pkgid is in `keep`. Package bodies are copied event by event,
/// so their content is unchanged. Returns the uncompressed XML and the number
/// of packages written.
pub fn filter_metadata<R: BufRead>(input: R, keep: &HashSet<String>) -> Result<(Vec<u8>, usize)> {
    let mut xml = Reader::from_reader(input);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    let mut root: Option<BytesStart<'static>> = None;
    let mut body: Vec<u8> = Vec::new();
    let mut kept = 0usize;
    let mut written: HashSet<String> = HashSet::new();

    // Per-package capture state.
    let mut pkg: Option<Writer<Vec<u8>>> = None;
    let mut pkg_id = String::new();
    let mut in_pkgid_checksum = false;

    loop {
        buf.clear();
        let ev = xml
            .read_event_into(&mut buf)
            .map_err(|e| anyhow!("metadata parse error: {e}"))?;
        match &ev {
            Event::Eof => break,
            Event::Decl(_) | Event::DocType(_) if depth == 0 => continue,
            Event::Start(e) if depth == 0 => {
                root = Some(e.clone().into_owned());
                depth = 1;
                continue;
            }
            Event::End(_) if depth == 1 => {
                depth = 0;
                continue;
            }
            Event::Start(e) if depth == 1 && e.local_name().as_ref() == b"package" => {
                pkg_id = attr(e, b"pkgid").unwrap_or_default().to_ascii_lowercase();
                let mut w = Writer::new(Vec::new());
                w.write_event(ev.clone())?;
                pkg = Some(w);
                depth += 1;
                continue;
            }
            _ => {}
        }
        if let Some(w) = pkg.as_mut() {
            match &ev {
                Event::Start(e) => {
                    if e.local_name().as_ref() == b"checksum"
                        && attr(e, b"pkgid").as_deref() == Some("YES")
                    {
                        in_pkgid_checksum = true;
                    }
                    depth += 1;
                }
                Event::Text(t) if in_pkgid_checksum => {
                    pkg_id.push_str(t.decode()?.trim());
                    pkg_id.make_ascii_lowercase();
                }
                Event::End(_) => {
                    in_pkgid_checksum = false;
                    depth -= 1;
                }
                _ => {}
            }
            w.write_event(ev.clone())?;
            if depth == 1 {
                if let Some(w) = pkg.take() {
                    // Upstream metadata occasionally lists the same package
                    // twice; write each pkgid once.
                    if keep.contains(&pkg_id) && written.insert(pkg_id.clone()) {
                        body.extend_from_slice(b"\n");
                        body.extend_from_slice(&w.into_inner());
                        kept += 1;
                    }
                }
                pkg_id.clear();
            }
        }
    }

    let root = root.ok_or_else(|| anyhow!("metadata has no root element"))?;
    let mut new_root = BytesStart::new(String::from_utf8_lossy(root.name().as_ref()).into_owned());
    for a in root.attributes().flatten() {
        if a.key.as_ref() != b"packages" {
            new_root.push_attribute(a);
        }
    }
    new_root.push_attribute(("packages", kept.to_string().as_str()));
    let mut out = Writer::new(Vec::with_capacity(body.len() + 512));
    out.get_mut()
        .write_all(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")?;
    out.write_event(Event::Start(new_root.borrow()))?;
    out.get_mut().write_all(&body)?;
    out.get_mut().write_all(b"\n")?;
    out.write_event(Event::End(new_root.to_end()))?;
    out.get_mut().write_all(b"\n")?;
    Ok((out.into_inner(), kept))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIMARY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="2">
<package type="rpm">
  <name>foo</name>
  <arch>x86_64</arch>
  <version epoch="0" ver="1.0" rel="1"/>
  <checksum type="sha256" pkgid="YES">AAAA</checksum>
  <summary>Foo &amp; bar</summary>
  <size package="10" installed="20" archive="30"/>
  <location href="Packages/foo-1.0-1.x86_64.rpm"/>
  <format>
    <rpm:provides><rpm:entry name="foo" flags="EQ" epoch="0" ver="1.0" rel="1"/></rpm:provides>
    <rpm:requires><rpm:entry name="bar" flags="GE" epoch="0" ver="2"/><rpm:entry name="(a or b)"/></rpm:requires>
    <file>/usr/bin/foo</file>
  </format>
</package>
<package type="rpm">
  <name>bar</name>
  <arch>noarch</arch>
  <version epoch="1" ver="2.0" rel="3"/>
  <checksum type="sha256" pkgid="YES">bbbb</checksum>
  <size package="5"/>
  <location href="Packages/bar-2.0-3.noarch.rpm"/>
  <format/>
</package>
</metadata>
"#;

    #[test]
    fn parses_primary_packages() {
        let pkgs = parse_primary(PRIMARY.as_bytes()).expect("parse");
        assert_eq!(pkgs.len(), 2);
        let foo = &pkgs[0];
        assert_eq!(foo.name, "foo");
        assert_eq!(foo.pkgid, "aaaa");
        assert_eq!(foo.size, 10);
        assert_eq!(foo.provides.len(), 1);
        assert_eq!(foo.requires.len(), 2);
        assert_eq!(foo.requires[0].flag.as_deref(), Some("GE"));
        assert_eq!(foo.files, vec!["/usr/bin/foo".to_string()]);
        assert_eq!(pkgs[1].epoch, "1");
    }

    #[test]
    fn filters_primary_and_rewrites_count() {
        let keep: HashSet<String> = ["bbbb".to_string()].into_iter().collect();
        let (xml, n) = filter_metadata(PRIMARY.as_bytes(), &keep).expect("filter");
        assert_eq!(n, 1);
        let s = String::from_utf8(xml).expect("utf8");
        assert!(s.contains(r#"packages="1""#), "{s}");
        assert!(s.contains("<name>bar</name>"));
        assert!(!s.contains("<name>foo</name>"));
        let again = parse_primary(s.as_bytes()).expect("reparse");
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].name, "bar");
    }

    #[test]
    fn duplicate_upstream_entries_are_written_once() {
        let doubled = PRIMARY.replacen(
            "</metadata>",
            "<package type=\"rpm\"><name>bar</name><arch>noarch</arch><version epoch=\"1\" ver=\"2.0\" rel=\"3\"/><checksum type=\"sha256\" pkgid=\"YES\">bbbb</checksum><size package=\"5\"/><location href=\"Packages/bar-2.0-3.noarch.rpm\"/><format/></package>\n</metadata>",
            1,
        );
        let keep: HashSet<String> = ["bbbb".to_string()].into_iter().collect();
        let (xml, n) = filter_metadata(doubled.as_bytes(), &keep).expect("filter");
        assert_eq!(n, 1);
        assert_eq!(
            String::from_utf8(xml)
                .expect("utf8")
                .matches("<name>bar</name>")
                .count(),
            1
        );
    }

    #[test]
    fn filters_filelists_by_pkgid_attribute() {
        let doc = r#"<?xml version="1.0" encoding="UTF-8"?>
<filelists xmlns="http://linux.duke.edu/metadata/filelists" packages="2">
<package pkgid="aaaa" name="foo" arch="x86_64"><version epoch="0" ver="1.0" rel="1"/><file>/a&amp;b</file></package>
<package pkgid="bbbb" name="bar" arch="noarch"><version epoch="1" ver="2.0" rel="3"/></package>
</filelists>"#;
        let keep: HashSet<String> = ["aaaa".to_string()].into_iter().collect();
        let (xml, n) = filter_metadata(doc.as_bytes(), &keep).expect("filter");
        assert_eq!(n, 1);
        let s = String::from_utf8(xml).expect("utf8");
        assert!(s.contains("/a&amp;b"), "{s}");
        assert!(!s.contains("bbbb"));
        assert!(s.contains("xmlns=\"http://linux.duke.edu/metadata/filelists\""));
    }

    #[test]
    fn splits_and_reads_modules_yaml() {
        let doc = "---\ndocument: modulemd\nversion: 2\ndata:\n  name: nodejs\n  stream: 18\n  version: 9040020240101000000\n  context: rhel9\n  arch: x86_64\n  artifacts:\n    rpms:\n    - nodejs-1:18.20.1-1.module+el9.4.0+1.x86_64\n...\n---\ndocument: modulemd-defaults\nversion: 1\ndata:\n  module: nodejs\n  stream: \"18\"\n...\n";
        let docs = parse_modules(doc).expect("parse");
        assert_eq!(docs.len(), 2);
        let m = docs[0].modulemd.as_ref().expect("modulemd");
        assert_eq!((m.name.as_str(), m.stream.as_str()), ("nodejs", "18"));
        assert_eq!(m.version, 9040020240101000000);
        assert_eq!(m.artifacts.len(), 1);
        assert!(docs[1].modulemd.is_none());
        assert_eq!(
            docs.iter().map(|d| d.text.as_str()).collect::<String>(),
            doc
        );
    }

    #[test]
    fn parses_repomd_entries() {
        let doc = r#"<?xml version="1.0"?><repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>42</revision>
<data type="primary"><checksum type="sha256">ABC</checksum><location href="repodata/x-primary.xml.gz"/><size>7</size></data></repomd>"#;
        let r = parse_repomd(doc.as_bytes()).expect("repomd");
        assert_eq!(r.revision, "42");
        let p = r.get("primary").expect("primary");
        assert_eq!(p.checksum, "abc");
        assert_eq!(p.size, Some(7));
    }
}
