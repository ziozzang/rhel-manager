use rhel_core::model::InstalledPackage;

// Standard RPM Header Tags (rpmtag.h)
pub const RPMTAG_NAME: u32 = 1000;
pub const RPMTAG_VERSION: u32 = 1001;
pub const RPMTAG_RELEASE: u32 = 1002;
pub const RPMTAG_EPOCH: u32 = 1003;
pub const RPMTAG_INSTALLTIME: u32 = 1008;
pub const RPMTAG_ARCH: u32 = 1022;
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
pub fn parse_rpm_header_blob(blob: &[u8]) -> Result<InstalledPackage, String> {
    if blob.len() < 8 {
        return Err("rpm header blob too short".to_string());
    }

    // `rpmdb.sqlite` blobs omit the 8-byte magic+reserved header; `.rpm` files include it.
    let start = if blob.starts_with(&RPM_HEADER_MAGIC) {
        if blob.len() < 16 {
            return Err("rpm header with magic too short".to_string());
        }
        8usize
    } else {
        0usize
    };

    let nindex = read_u32_be(blob, start)? as usize;
    let hsize = read_u32_be(blob, start + 4)? as usize;

    let index_start = start + 8;
    let store_start = index_start
        .checked_add(nindex.checked_mul(16).ok_or("index overflow")?)
        .ok_or("store offset overflow")?;

    if store_start > blob.len() || store_start + hsize > blob.len() {
        return Err(format!(
            "rpm header truncated: nindex={}, hsize={}, len={}",
            nindex,
            hsize,
            blob.len()
        ));
    }
    let store = &blob[store_start..store_start + hsize];

    let mut name = String::new();
    let mut version = String::new();
    let mut release = String::new();
    let mut epoch = "0".to_string();
    let mut arch = String::new();
    let mut install_time = String::new();

    let mut prov_names: Vec<String> = Vec::new();
    let mut prov_flags: Vec<u32> = Vec::new();
    let mut prov_vers: Vec<String> = Vec::new();

    let mut req_names: Vec<String> = Vec::new();
    let mut req_flags: Vec<u32> = Vec::new();
    let mut req_vers: Vec<String> = Vec::new();

    for i in 0..nindex {
        let entry_off = index_start + i * 16;
        let tag = read_u32_be(blob, entry_off)?;
        let rtype = read_u32_be(blob, entry_off + 4)?;
        let offset = read_u32_be(blob, entry_off + 8)? as usize;
        let count = read_u32_be(blob, entry_off + 12)? as usize;

        if offset >= store.len() {
            continue;
        }

        match tag {
            RPMTAG_NAME if matches!(rtype, RPM_STRING_TYPE | RPM_I18NSTRING_TYPE) => {
                name = read_cstr(store, offset);
            }
            RPMTAG_VERSION if matches!(rtype, RPM_STRING_TYPE | RPM_I18NSTRING_TYPE) => {
                version = read_cstr(store, offset);
            }
            RPMTAG_RELEASE if matches!(rtype, RPM_STRING_TYPE | RPM_I18NSTRING_TYPE) => {
                release = read_cstr(store, offset);
            }
            RPMTAG_ARCH if matches!(rtype, RPM_STRING_TYPE | RPM_I18NSTRING_TYPE) => {
                arch = read_cstr(store, offset);
            }
            RPMTAG_EPOCH if rtype == RPM_INT32_TYPE && count >= 1 => {
                if let Ok(ep) = read_u32_be(store, offset) {
                    epoch = ep.to_string();
                }
            }
            RPMTAG_INSTALLTIME if rtype == RPM_INT32_TYPE && count >= 1 => {
                if let Ok(ts) = read_u32_be(store, offset) {
                    install_time = ts.to_string();
                }
            }
            RPMTAG_PROVIDENAME if rtype == RPM_STRING_ARRAY_TYPE => {
                prov_names = read_cstr_array(store, offset, count);
            }
            RPMTAG_PROVIDEFLAGS if rtype == RPM_INT32_TYPE => {
                prov_flags = read_u32_array(store, offset, count);
            }
            RPMTAG_PROVIDEVERSION if rtype == RPM_STRING_ARRAY_TYPE => {
                prov_vers = read_cstr_array(store, offset, count);
            }
            RPMTAG_REQUIRENAME if rtype == RPM_STRING_ARRAY_TYPE => {
                req_names = read_cstr_array(store, offset, count);
            }
            RPMTAG_REQUIREFLAGS if rtype == RPM_INT32_TYPE => {
                req_flags = read_u32_array(store, offset, count);
            }
            RPMTAG_REQUIREVERSION if rtype == RPM_STRING_ARRAY_TYPE => {
                req_vers = read_cstr_array(store, offset, count);
            }
            _ => {}
        }
    }

    if name.is_empty() {
        return Err("rpm header missing RPMTAG_NAME".to_string());
    }

    let provides = combine_deps(&prov_names, &prov_flags, &prov_vers);
    let requires = combine_deps(&req_names, &req_flags, &req_vers)
        .into_iter()
        .filter(|r| !r.starts_with("rpmlib("))
        .collect();

    Ok(InstalledPackage {
        name,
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
            while store.len() % 4 != 0 {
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
    let ep: u32 = pkg.epoch.parse().unwrap_or(0);
    push_u32(RPMTAG_EPOCH, ep, &mut entries, &mut store);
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

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32, String> {
    if off + 4 > buf.len() {
        return Err("u32 out of bounds".to_string());
    }
    Ok(u32::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn read_cstr(store: &[u8], off: usize) -> String {
    let slice = &store[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).to_string()
}

fn read_cstr_array(store: &[u8], mut off: usize, count: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if off >= store.len() {
            break;
        }
        let slice = &store[off..];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        out.push(String::from_utf8_lossy(&slice[..end]).to_string());
        off += end + 1;
    }
    out
}

fn read_u32_array(store: &[u8], off: usize, count: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        if let Ok(v) = read_u32_be(store, off + i * 4) {
            out.push(v);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rpm_header_roundtrip() {
        let orig = InstalledPackage {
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
        let parsed = parse_rpm_header_blob(&blob).expect("parse header");
        assert_eq!(parsed.name, "openssl-libs");
        assert_eq!(parsed.epoch, "1");
        assert_eq!(parsed.version, "3.0.7");
        assert_eq!(parsed.release, "17.el9_2");
        assert_eq!(parsed.arch, "x86_64");
        assert_eq!(parsed.provides, orig.provides);
        assert_eq!(parsed.requires, orig.requires);
    }
}
