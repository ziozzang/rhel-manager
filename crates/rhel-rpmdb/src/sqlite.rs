//! Pure-Rust read-only SQLite3 B-tree reader for RHEL 9+ `/var/lib/rpm/rpmdb.sqlite`.
//! Reads the `Packages` table (`hnum INTEGER PRIMARY KEY, blob BLOB`) directly without `libsqlite3`,
//! including multi-page interior B-trees and overflow blob chains.

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

#[derive(Debug, Clone)]
enum SqlVal {
    Null,
    Int(i64),
    Float,
    Text(String),
    Blob(Vec<u8>),
}

/// Extracts all binary RPM header blobs from the `Packages` table of a SQLite3 `rpmdb.sqlite` file.
pub fn read_packages_blobs(db: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if db.len() < 100 || &db[0..16] != SQLITE_MAGIC {
        return Err("not a valid SQLite3 database (missing SQLite format 3 header)".to_string());
    }

    let raw_page_size = u16::from_be_bytes([db[16], db[17]]) as usize;
    let page_size = if raw_page_size == 1 { 65536 } else { raw_page_size };
    if page_size < 512 || page_size > 65536 || !page_size.is_power_of_two() {
        return Err(format!("invalid SQLite page size: {}", page_size));
    }
    let reserved = db[20] as usize;
    let usable_size = page_size.saturating_sub(reserved);

    // 1. Read sqlite_schema (root page 1) to find the rootpage of table "Packages"
    let schema_rows = read_table_rows(db, page_size, usable_size, 1)?;
    let mut packages_root: Option<u32> = None;
    for row in schema_rows {
        // sqlite_schema columns: (type, name, tbl_name, rootpage, sql)
        if row.len() >= 4 {
            let is_table = matches!(&row[0], SqlVal::Text(t) if t == "table");
            let is_packages = matches!(&row[1], SqlVal::Text(n) if n == "Packages");
            if is_table && is_packages {
                if let SqlVal::Int(rp) = row[3] {
                    if rp > 0 {
                        packages_root = Some(rp as u32);
                        break;
                    }
                }
            }
        }
    }

    let root_page = packages_root
        .ok_or_else(|| "SQLite table 'Packages' not found in sqlite_schema".to_string())?;

    // 2. Read all rows from `Packages` table and extract the BLOB column
    let pkg_rows = read_table_rows(db, page_size, usable_size, root_page)?;
    let mut blobs = Vec::with_capacity(pkg_rows.len());
    for row in pkg_rows {
        // In RHEL rpmdb.sqlite: Packages(hnum INTEGER PRIMARY KEY, blob BLOB)
        // `hnum` is stored as rowid (NULL in record) and column 1 is the RPM header BLOB.
        for col in row {
            if let SqlVal::Blob(b) = col {
                if !b.is_empty() {
                    blobs.push(b);
                    break;
                }
            }
        }
    }
    Ok(blobs)
}

fn read_table_rows(
    db: &[u8],
    page_size: usize,
    usable_size: usize,
    page_num: u32,
) -> Result<Vec<Vec<SqlVal>>, String> {
    let mut out = Vec::new();
    let mut stack = vec![page_num];
    let mut visited = std::collections::HashSet::new();

    while let Some(pno) = stack.pop() {
        if pno == 0 || !visited.insert(pno) {
            continue;
        }
        let page_off = ((pno as usize) - 1)
            .checked_mul(page_size)
            .ok_or("page offset overflow")?;
        if page_off + page_size > db.len() {
            return Err(format!("page {} out of bounds", pno));
        }
        let page = &db[page_off..page_off + page_size];
        let hdr_off = if pno == 1 { 100 } else { 0 };
        let page_type = page[hdr_off];
        let cell_count = u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]) as usize;

        match page_type {
            0x05 => {
                // Interior Table B-Tree Page (12-byte header)
                let right_child = u32::from_be_bytes([
                    page[hdr_off + 8],
                    page[hdr_off + 9],
                    page[hdr_off + 10],
                    page[hdr_off + 11],
                ]);
                let ptr_start = hdr_off + 12;
                let mut children = Vec::with_capacity(cell_count + 1);
                for i in 0..cell_count {
                    let cp = u16::from_be_bytes([
                        page[ptr_start + i * 2],
                        page[ptr_start + i * 2 + 1],
                    ]) as usize;
                    if cp + 4 <= page.len() {
                        let child = u32::from_be_bytes([
                            page[cp],
                            page[cp + 1],
                            page[cp + 2],
                            page[cp + 3],
                        ]);
                        children.push(child);
                    }
                }
                children.push(right_child);
                for c in children.into_iter().rev() {
                    stack.push(c);
                }
            }
            0x0d => {
                // Leaf Table B-Tree Page (8-byte header)
                let ptr_start = hdr_off + 8;
                for i in 0..cell_count {
                    let cp = u16::from_be_bytes([
                        page[ptr_start + i * 2],
                        page[ptr_start + i * 2 + 1],
                    ]) as usize;
                    if let Ok(row) = parse_table_leaf_cell(db, page, cp, page_size, usable_size) {
                        out.push(row);
                    }
                }
            }
            other => {
                return Err(format!(
                    "unexpected SQLite B-tree page type 0x{:02x} on page {}",
                    other, pno
                ));
            }
        }
    }

    Ok(out)
}

fn parse_table_leaf_cell(
    db: &[u8],
    page: &[u8],
    cell_off: usize,
    page_size: usize,
    usable_size: usize,
) -> Result<Vec<SqlVal>, String> {
    let (payload_len, n1) = read_varint(page, cell_off)?;
    let (_rowid, n2) = read_varint(page, cell_off + n1)?;
    let payload_start = cell_off + n1 + n2;
    let payload_len = payload_len as usize;

    // SQLite3 table leaf local payload calculation (Section 1.6 of SQLite file format)
    let x = usable_size.saturating_sub(35);
    let m = ((usable_size.saturating_sub(12)) * 32 / 255).saturating_sub(23);

    let payload: Vec<u8> = if payload_len <= x {
        if payload_start + payload_len > page.len() {
            return Err("local payload out of bounds".to_string());
        }
        page[payload_start..payload_start + payload_len].to_vec()
    } else {
        let k = m + ((payload_len - m) % usable_size.saturating_sub(4));
        let local_len = if k <= x { k } else { m };
        if payload_start + local_len + 4 > page.len() {
            return Err("overflow cell pointer out of bounds".to_string());
        }
        let mut assembled = Vec::with_capacity(payload_len);
        assembled.extend_from_slice(&page[payload_start..payload_start + local_len]);

        let mut next_ovf = u32::from_be_bytes([
            page[payload_start + local_len],
            page[payload_start + local_len + 1],
            page[payload_start + local_len + 2],
            page[payload_start + local_len + 3],
        ]);
        while next_ovf != 0 && assembled.len() < payload_len {
            let ovf_off = ((next_ovf as usize) - 1) * page_size;
            if ovf_off + usable_size > db.len() {
                return Err("overflow page out of bounds".to_string());
            }
            let ovf_page = &db[ovf_off..ovf_off + usable_size];
            next_ovf = u32::from_be_bytes([ovf_page[0], ovf_page[1], ovf_page[2], ovf_page[3]]);
            let remaining = payload_len - assembled.len();
            let take = remaining.min(usable_size - 4);
            assembled.extend_from_slice(&ovf_page[4..4 + take]);
        }
        assembled
    };

    parse_record(&payload)
}

fn parse_record(rec: &[u8]) -> Result<Vec<SqlVal>, String> {
    let (hdr_len, mut pos) = read_varint(rec, 0)?;
    let hdr_end = hdr_len as usize;
    if hdr_end > rec.len() {
        return Err("record header out of bounds".to_string());
    }

    let mut serial_types = Vec::new();
    while pos < hdr_end {
        let (st, n) = read_varint(rec, pos)?;
        serial_types.push(st);
        pos += n;
    }

    let mut data_pos = hdr_end;
    let mut vals = Vec::with_capacity(serial_types.len());
    for st in serial_types {
        match st {
            0 => vals.push(SqlVal::Null),
            1 => {
                let v = read_signed_be(rec, data_pos, 1)?;
                data_pos += 1;
                vals.push(SqlVal::Int(v));
            }
            2 => {
                let v = read_signed_be(rec, data_pos, 2)?;
                data_pos += 2;
                vals.push(SqlVal::Int(v));
            }
            3 => {
                let v = read_signed_be(rec, data_pos, 3)?;
                data_pos += 3;
                vals.push(SqlVal::Int(v));
            }
            4 => {
                let v = read_signed_be(rec, data_pos, 4)?;
                data_pos += 4;
                vals.push(SqlVal::Int(v));
            }
            5 => {
                let v = read_signed_be(rec, data_pos, 6)?;
                data_pos += 6;
                vals.push(SqlVal::Int(v));
            }
            6 => {
                let v = read_signed_be(rec, data_pos, 8)?;
                data_pos += 8;
                vals.push(SqlVal::Int(v));
            }
            7 => {
                data_pos += 8;
                vals.push(SqlVal::Float);
            }
            8 => vals.push(SqlVal::Int(0)),
            9 => vals.push(SqlVal::Int(1)),
            n if n >= 12 && n % 2 == 0 => {
                let len = ((n - 12) / 2) as usize;
                if data_pos + len > rec.len() {
                    return Err("blob column out of bounds".to_string());
                }
                vals.push(SqlVal::Blob(rec[data_pos..data_pos + len].to_vec()));
                data_pos += len;
            }
            n if n >= 13 && n % 2 == 1 => {
                let len = ((n - 13) / 2) as usize;
                if data_pos + len > rec.len() {
                    return Err("text column out of bounds".to_string());
                }
                let s = String::from_utf8_lossy(&rec[data_pos..data_pos + len]).to_string();
                vals.push(SqlVal::Text(s));
                data_pos += len;
            }
            _ => vals.push(SqlVal::Null),
        }
    }
    Ok(vals)
}

fn read_varint(buf: &[u8], off: usize) -> Result<(u64, usize), String> {
    let mut val = 0u64;
    for i in 0..9 {
        let b = *buf.get(off + i).ok_or("varint EOF")?;
        if i == 8 {
            val = (val << 8) | (b as u64);
            return Ok((val, 9));
        }
        val = (val << 7) | ((b & 0x7f) as u64);
        if (b & 0x80) == 0 {
            return Ok((val, i + 1));
        }
    }
    Ok((val, 9))
}

fn read_signed_be(buf: &[u8], off: usize, len: usize) -> Result<i64, String> {
    if off + len > buf.len() {
        return Err("int out of bounds".to_string());
    }
    let mut v = if (buf[off] & 0x80) != 0 { -1i64 } else { 0i64 };
    for i in 0..len {
        v = (v << 8) | (buf[off + i] as i64);
    }
    Ok(v)
}
