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

/// Parses an authentic binary RPM header blob (as stored in `rpmdb.sqlite` `Packages.blob`
/// or inside a `.rpm` package header section).
pub fn parse_rpm_header_blob(blob: &[u8]) -> Result<InstalledPackage, Error> {
    let start = if blob.starts_with(&RPM_HEADER_MAGIC) {
        8
    } else {
        0
    };
    let nindex = u32::from_be_bytes(word(blob, start, "RPM index count")?);
    let hsize = u32::from_be_bytes(word(blob, start + 4, "RPM data length")?);
    // RPMDB-08. Main-header limits from hdrblobInit, not the signature-header limits.
    if nindex > 0xffff {
        return Err(Error::Limit {
            field: "RPM index count",
            value: nindex.into(),
        });
    }
    if hsize > 0x0fff_ffff {
        return Err(Error::Limit {
            field: "RPM data length",
            value: hsize.into(),
        });
    }
    let index_start = start + 8;
    let entries = bytes(blob, index_start, nindex as usize * 16, "RPM index")?;
    let store = bytes(
        blob,
        index_start + entries.len(),
        hsize as usize,
        "RPM data",
    )?;
    let mut source_rpm = None;
    let mut name = String::new();
    let mut version = String::new();
    let mut release = String::new();
    let mut epoch = String::new();
    let mut arch = String::new();
    let mut install_time = String::new();

    let mut prov_names: Vec<String> = Vec::new();
    let mut prov_flags: Vec<u32> = Vec::new();
    let mut prov_vers: Vec<String> = Vec::new();

    let mut req_names: Vec<String> = Vec::new();
    let mut req_flags: Vec<u32> = Vec::new();
    let mut req_vers: Vec<String> = Vec::new();

    let mut remaining = store.len();
    let mut dependency_budget = DEPENDENCY_BYTES;
    for entry in entries.as_chunks::<16>().0 {
        let tag = read_u32_be(entry, 0)?;
        let rtype = read_u32_be(entry, 4)?;
        let offset = read_u32_be(entry, 8)? as usize;
        let count = read_u32_be(entry, 12)? as usize;
        let data = field_data(store, offset, rtype, count, remaining)?;
        remaining -= data.len();
        match tag {
            RPMTAG_NAME if matches!(rtype, RPM_STRING_TYPE | RPM_I18NSTRING_TYPE) => {
                name = read_cstr(data);
            }
            RPMTAG_VERSION if matches!(rtype, RPM_STRING_TYPE | RPM_I18NSTRING_TYPE) => {
                version = read_cstr(data);
            }
            RPMTAG_RELEASE if matches!(rtype, RPM_STRING_TYPE | RPM_I18NSTRING_TYPE) => {
                release = read_cstr(data);
            }
            RPMTAG_ARCH if matches!(rtype, RPM_STRING_TYPE | RPM_I18NSTRING_TYPE) => {
                arch = read_cstr(data);
            }
            RPMTAG_EPOCH if rtype == RPM_INT32_TYPE && count >= 1 => {
                epoch = read_u32_be(data, 0)?.to_string();
            }
            RPMTAG_INSTALLTIME if rtype == RPM_INT32_TYPE => {
                install_time = read_u32_be(data, 0)?.to_string();
            }
            RPMTAG_SOURCERPM if rtype == RPM_STRING_TYPE => source_rpm = Some(read_cstr(data)),
            RPMTAG_PROVIDENAME if rtype == RPM_STRING_ARRAY_TYPE => {
                prov_names = read_cstr_array(data, count, &mut dependency_budget)?;
            }
            RPMTAG_PROVIDEFLAGS if rtype == RPM_INT32_TYPE => {
                prov_flags = read_u32_array(data)?;
            }
            RPMTAG_PROVIDEVERSION if rtype == RPM_STRING_ARRAY_TYPE => {
                prov_vers = read_cstr_array(data, count, &mut dependency_budget)?;
            }
            RPMTAG_REQUIRENAME if rtype == RPM_STRING_ARRAY_TYPE => {
                req_names = read_cstr_array(data, count, &mut dependency_budget)?;
            }
            RPMTAG_REQUIREFLAGS if rtype == RPM_INT32_TYPE => {
                req_flags = read_u32_array(data)?;
            }
            RPMTAG_REQUIREVERSION if rtype == RPM_STRING_ARRAY_TYPE => {
                req_vers = read_cstr_array(data, count, &mut dependency_budget)?;
            }
            _ => {}
        }
    }

    if name.is_empty() {
        return Err(Error::Invalid {
            field: "RPMTAG_NAME",
            offset: index_start,
        });
    }

    let provides = combine_deps(&prov_names, &prov_flags, &prov_vers);
    let requires = combine_deps(&req_names, &req_flags, &req_vers)
        .into_iter()
        .filter(|r| !r.starts_with("rpmlib("))
        .collect();

    Ok(InstalledPackage {
        name,
        source_rpm,
        epoch,
        version,
        release,
        arch,
        install_time,
        provides,
        requires,
    })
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

fn combine_deps(names: &[String], flags: &[u32], vers: &[String]) -> Vec<String> {
    names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let fl = flags.get(i).copied().unwrap_or(0);
            let ver = vers.get(i).map(|s| s.as_str()).unwrap_or("");
            if ver.is_empty() {
                return n.clone();
            }
            let op = match (
                (fl & RPMSENSE_LESS) != 0,
                (fl & RPMSENSE_GREATER) != 0,
                (fl & RPMSENSE_EQUAL) != 0,
            ) {
                (true, false, true) => "<=",
                (false, true, true) => ">=",
                (true, false, false) => "<",
                (false, true, false) => ">",
                (false, false, true) => "=",
                _ => return n.clone(),
            };
            format!("{} {} {}", n, op, ver)
        })
        .collect()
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
            let length = tail
                .iter()
                .enumerate()
                .filter(|(_, b)| **b == 0)
                .nth(count - 1)
                .map(|(i, _)| i + 1)
                .ok_or_else(|| invalid("RPM string terminator"))?;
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

// Twice the largest measured tag and total string bytes, rounded up to powers of two.
// Eight x86_64 Rocky 8/9/10 kernel-core and kernel-modules(-core) headers:
// kernel-core-4.18.0-553.el8_10 had both maxima (23,111 items, 889,830 bytes).
const DEPENDENCY_ITEMS: usize = (2 * 23_111usize).next_power_of_two();
const DEPENDENCY_BYTES: usize = (2 * 889_830usize).next_power_of_two();

fn check_dependency_count(count: usize) -> Result<(), Error> {
    if count > DEPENDENCY_ITEMS {
        return Err(Error::Limit {
            field: "dependency count",
            value: count as u64,
        });
    }
    Ok(())
}

fn read_cstr_array(data: &[u8], count: usize, budget: &mut usize) -> Result<Vec<String>, Error> {
    check_dependency_count(count)?;
    // Replacement characters can take three bytes per invalid input byte.
    let charge = if std::str::from_utf8(data).is_ok() {
        data.len()
    } else {
        data.len().saturating_mul(3)
    };
    *budget = budget.checked_sub(charge).ok_or(Error::Limit {
        field: "dependency string bytes",
        value: (DEPENDENCY_BYTES - *budget + charge) as u64,
    })?;
    Ok(data
        .split(|b| *b == 0)
        .take(count)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect())
}

fn read_u32_array(data: &[u8]) -> Result<Vec<u32>, Error> {
    check_dependency_count(data.len() / 4)?;
    Ok(data
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_be_bytes)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_dependency_arrays_before_allocation() -> Result<(), Error> {
        let mut budget = 4;
        assert!(read_cstr_array(&[], DEPENDENCY_ITEMS + 1, &mut budget).is_err());
        assert!(read_u32_array(&vec![0; (DEPENDENCY_ITEMS + 1) * 4]).is_err());
        assert_eq!(read_cstr_array(b"a\0b\0", 2, &mut budget)?, ["a", "b"]);
        assert!(read_cstr_array(b"c\0", 1, &mut budget).is_err());
        let mut budget = 2;
        assert!(read_cstr_array(&[0xff, 0], 1, &mut budget).is_err());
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
