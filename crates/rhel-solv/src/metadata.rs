//! Validate decompressed documents before native parsing. When the catalog is
//! shared, retain only installed package records for the second pool repository.
use crate::{Error, Nevra};
use quick_xml::{events::Event, Reader};
use std::collections::BTreeSet;

pub(crate) const XML_BYTES: usize = 128 << 20;
const ELEMENTS: usize = 4_000_000;
const PACKAGES: usize = 100_000;
const DEPTH: usize = 48;
const DEP_TOKENS: usize = 256;

pub(crate) fn inspect(
    bytes: &[u8],
    files: bool,
    selected: Option<&BTreeSet<Nevra>>,
) -> Result<Vec<u8>, Error> {
    let (root, ns) = if files {
        ("filelists", "http://linux.duke.edu/metadata/filelists")
    } else {
        ("metadata", "http://linux.duke.edu/metadata/common")
    };
    let invalid = || Error::Input(format!("invalid RPM-MD {root} document"));
    if bytes.len() > XML_BYTES {
        return Err(Error::Limit);
    }
    std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mut reader = Reader::from_reader(bytes);
    let mut depth = 0;
    let mut seen = false;
    let mut elements = 0;
    let mut packages = 0;
    let mut output = Vec::new();
    let mut package_start = None;
    let mut identity = Nevra {
        name: String::new(),
        arch: String::new(),
        epoch: 0,
        version: String::new(),
        release: String::new(),
    };
    let mut field = None;
    loop {
        let start = reader.buffer_position() as usize;
        let event = reader.read_event().map_err(|_| invalid())?;
        let end = reader.buffer_position() as usize;
        match &event {
            Event::Decl(d) if !seen => {
                if let Some(enc) = d.encoding() {
                    if !enc.map_err(|_| invalid())?.eq_ignore_ascii_case(b"UTF-8") {
                        return Err(invalid());
                    }
                }
            }
            Event::Comment(_) => (),
            Event::Start(e) | Event::Empty(e) => {
                elements += 1;
                if elements > ELEMENTS || depth >= DEPTH || e.len() > 64 * 1024 {
                    return Err(Error::Limit);
                }
                let tag = e.name();
                if depth == 0 {
                    if seen || tag.as_ref() != root.as_bytes() {
                        return Err(invalid());
                    }
                    seen = true;
                }
                let package = depth == 1 && tag.as_ref() == b"package";
                if e.local_name().as_ref() == b"package" {
                    packages += 1;
                    if packages > PACKAGES {
                        return Err(Error::Limit);
                    }
                }
                if package {
                    package_start = Some(start);
                    identity.name.clear();
                    identity.arch.clear();
                    identity.version.clear();
                    identity.release.clear();
                    identity.epoch = 0;
                }
                let mut xmlns = false;
                for (i, a) in e.attributes().enumerate() {
                    let a = a.map_err(|_| invalid())?;
                    if i >= 32 || a.value.len() > 8192 {
                        return Err(Error::Limit);
                    }
                    let v = a
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .map_err(|_| invalid())?;
                    let key = a.key.as_ref();
                    if depth == 0 && key == b"xmlns" && v == ns {
                        xmlns = true;
                    }
                    if e.local_name().as_ref() == b"entry" && key == b"name" {
                        // libsolv recurses on both nested and chained rich expressions.
                        if v.len() > 2048
                            || v.bytes()
                                .filter(|b| matches!(b, b'(' | b')' | b' ' | b'\t' | b'\n' | b'\r'))
                                .count()
                                > DEP_TOKENS
                        {
                            return Err(Error::Limit);
                        }
                    }
                    if package && files {
                        match key {
                            b"name" => identity.name = v.into_owned(),
                            b"arch" => identity.arch = v.into_owned(),
                            _ => (),
                        }
                    } else if depth == 2 && tag.as_ref() == b"version" && package_start.is_some() {
                        match key {
                            b"epoch" => identity.epoch = v.parse().map_err(|_| invalid())?,
                            b"ver" => identity.version = v.into_owned(),
                            b"rel" => identity.release = v.into_owned(),
                            _ => (),
                        }
                    }
                }
                if depth == 0 {
                    if !xmlns {
                        return Err(invalid());
                    }
                    if selected.is_some() {
                        output.extend_from_slice(bytes.get(start..end).ok_or_else(invalid)?);
                    }
                }
                if depth == 2 && !files && package_start.is_some() {
                    field = match tag.as_ref() {
                        b"name" => Some(true),
                        b"arch" => Some(false),
                        _ => None,
                    };
                }
                if matches!(event, Event::Start(_)) {
                    depth += 1;
                } else if package {
                    package_start = None;
                }
            }
            Event::Text(t) => {
                if depth == 0 && !t.iter().all(u8::is_ascii_whitespace) {
                    return Err(invalid());
                }
                if let Some(name) = field {
                    let dst = if name {
                        &mut identity.name
                    } else {
                        &mut identity.arch
                    };
                    dst.push_str(&t.decode().map_err(|_| invalid())?);
                    if dst.len() > 255 {
                        return Err(invalid());
                    }
                }
            }
            Event::GeneralRef(entity) if depth > 0 => {
                let value = entity.decode().map_err(|_| invalid())?;
                let scalar = entity.resolve_char_ref().map_err(|_| invalid())?;
                let mut buffer = [0u8; 4];
                let value = match scalar {
                    Some(c) => c.encode_utf8(&mut buffer),
                    None => {
                        quick_xml::escape::resolve_predefined_entity(&value).ok_or_else(invalid)?
                    }
                };
                if let Some(name) = field {
                    let dst = if name {
                        &mut identity.name
                    } else {
                        &mut identity.arch
                    };
                    dst.push_str(value);
                    if dst.len() > 255 {
                        return Err(invalid());
                    }
                }
            }
            Event::CData(t) if depth > 0 => {
                if let Some(name) = field {
                    let dst = if name {
                        &mut identity.name
                    } else {
                        &mut identity.arch
                    };
                    dst.push_str(std::str::from_utf8(t).map_err(|_| invalid())?);
                    if dst.len() > 255 {
                        return Err(invalid());
                    }
                }
            }
            Event::End(_) => {
                depth = depth.checked_sub(1).ok_or_else(invalid)?;
                if depth == 2 {
                    field = None;
                }
                if depth == 1 {
                    if let Some(pos) = package_start.take() {
                        if selected.is_some_and(|s| s.contains(&identity)) {
                            output.extend_from_slice(bytes.get(pos..end).ok_or_else(invalid)?);
                        }
                    }
                }
                if depth == 0 && selected.is_some() {
                    output.extend_from_slice(bytes.get(start..end).ok_or_else(invalid)?);
                }
            }
            Event::Eof if seen && depth == 0 => return Ok(output),
            _ => return Err(invalid()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: &str = r#"<metadata xmlns="http://linux.duke.edu/metadata/common">"#;
    fn check(fragment: &str) -> Result<Vec<u8>, Error> {
        inspect(
            format!("{ROOT}{fragment}</metadata>").as_bytes(),
            false,
            None,
        )
    }
    #[test]
    fn limits_are_checked_before_native_parsing() {
        // Use bounded, benign counters to exercise rejection at the validation boundary.
        for fragment in [
            "<x>".repeat(DEPTH),
            "<package/>".repeat(PACKAGES + 1),
            "<file/>".repeat(ELEMENTS),
            format!(r#"<entry name="{}"/>"#, "&#32;".repeat(DEP_TOKENS + 1)),
        ] {
            assert!(matches!(check(&fragment), Err(Error::Limit)));
        }
    }
    #[test]
    fn installed_catalog_only_copies_selected_records() -> Result<(), Error> {
        let xml = format!(
            r#"{ROOT}<package><name>a</name><arch>noarch</arch><version ver="1" rel="1"/></package><package><name>b</name></package></metadata>"#
        );
        let selected = [Nevra {
            name: "a".into(),
            arch: "noarch".into(),
            epoch: 0,
            version: "1".into(),
            release: "1".into(),
        }]
        .into();
        let subset = inspect(xml.as_bytes(), false, Some(&selected))?;
        assert!(subset.len() < xml.len());
        assert!(String::from_utf8_lossy(&subset).contains("<name>a</name>"));
        Ok(())
    }
}
