//! Seeded mutations of small valid inputs exercise the full public parsing paths.
//! Set RPMDB_CASES to change the number of trials per format.
use rhel_core::model::InstalledPackage;
use rhel_rpmdb::{header::build_rpm_header_blob, parse_header, read_snapshot};
use std::io::Cursor;

fn header() -> Vec<u8> {
    build_rpm_header_blob(&InstalledPackage {
        name: "test".into(),
        epoch: "0".into(),
        version: "1.2".into(),
        release: "3".into(),
        arch: "noarch".into(),
        source_rpm: None,
        install_time: String::new(),
        provides: vec!["test".into()],
        requires: vec!["shell".into()],
    })
}

// Keep the seed small enough to fit one BDB overflow page.
fn file_header(signature_tag: u32) -> Vec<u8> {
    let packet = [
        0xc2, 18, 4, 0, 1, 8, 0, 0, 0, 10, 9, 16, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    let fields: &[(u32, u32, u32, &[u8])] = &[
        (1000, 6, 1, b"test\0"),
        (1001, 6, 1, b"1\0"),
        (1002, 6, 1, b"2\0"),
        (1116, 4, 1, &[0; 4]),
        (1117, 8, 1, b"app\0"),
        (1118, 8, 1, b"/bin/\0"),
        (1029, 1, 1, &[0]),
        (1035, 8, 1, b"abcd\0"),
        (5011, 4, 1, &8u32.to_be_bytes()),
        (signature_tag, 7, packet.len() as u32, &packet),
    ];
    let mut index = Vec::new();
    let mut store = Vec::new();
    for &(tag, kind, count, bytes) in fields {
        if kind == 4 {
            store.resize(store.len().next_multiple_of(4), 0);
        }
        for n in [tag, kind, store.len() as u32, count] {
            index.extend(n.to_be_bytes());
        }
        store.extend(bytes);
    }
    let mut blob = Vec::new();
    for n in [fields.len() as u32, store.len() as u32] {
        blob.extend(n.to_be_bytes());
    }
    blob.extend(index);
    blob.extend(store);
    blob
}

fn bdb(blob: &[u8], big: bool) -> Vec<u8> {
    let mut db = vec![0; 1536];
    let int = |x: u32| {
        if big {
            x.to_be_bytes()
        } else {
            x.to_le_bytes()
        }
    };
    let short = |x: u16| {
        if big {
            x.to_be_bytes()
        } else {
            x.to_le_bytes()
        }
    };
    for (at, x) in [
        (12, 0x61561),
        (16, 9),
        (20, 512),
        (32, 2),
        (96, 1),
        (520, 1),
        (1032, 2),
    ] {
        db[at..at + 4].copy_from_slice(&int(x));
    }
    db[25] = 8;
    db[537] = 13;
    db[1049] = 7;
    db[532..534].copy_from_slice(&short(2));
    db[538..540].copy_from_slice(&short(507));
    db[540..542].copy_from_slice(&short(495));
    db[1019..1024].copy_from_slice(&[1, 0, 0, 0, 1]);
    db[1007] = 3;
    db[1011..1015].copy_from_slice(&int(2));
    db[1015..1019].copy_from_slice(&int(blob.len() as u32));
    db[1046..1048].copy_from_slice(&short(blob.len() as u16));
    db[1050..1050 + blob.len()].copy_from_slice(blob);
    db
}
struct Random(u64);
impl Random {
    fn next(&mut self) -> usize {
        let mut s = self.0;
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        self.0 = s;
        s as usize
    }
}
fn mutate(seed: &[u8], out: &mut Vec<u8>, rng: &mut Random) {
    out.clear();
    out.extend_from_slice(seed);
    for _ in 0..1 + rng.next() % 4 {
        let pos = rng.next() % out.len();
        match rng.next() % 4 {
            0 => out[pos] ^= 1 << (rng.next() % 8),
            1 => out[pos] = rng.next() as u8,
            2 => {
                let end = (pos + 4).min(out.len());
                out[pos..end].fill(255);
            }
            _ => {
                out.truncate(pos);
                break;
            }
        }
    }
}
#[test]
fn mutated_and_truncated_inputs_are_total() -> Result<(), Box<dyn std::error::Error>> {
    let seeds = [268, 267, 259, 262].map(file_header);
    for seed in &seeds {
        let p = parse_header(seed)?;
        assert_eq!(p.signing_key_id, Some(0x0102030405060708));
        assert_eq!(
            p.files.iter().next().ok_or("missing file")?.path(),
            b"/bin/app"
        );
    }
    let blob = &seeds[0];
    let hash_little = bdb(blob, false);
    let hash_big = bdb(blob, true);
    let db = include_bytes!("data/tiny-main");
    let wal = include_bytes!("data/tiny-wal");
    for hash in [&hash_little, &hash_big] {
        assert_eq!(read_snapshot(Cursor::new(hash), None)?.packages.len(), 1);
    }
    assert_eq!(read_snapshot(Cursor::new(db), None)?.packages.len(), 1);
    assert_eq!(
        read_snapshot(Cursor::new(db), Some(&mut Cursor::new(wal)))?
            .packages
            .len(),
        2
    );
    let mut rng = Random(0xd8cc0067a4);
    let mut changed = Vec::new();
    let cases = std::env::var("RPMDB_CASES").map_or(Ok(1000), |s| s.parse::<usize>())?;
    for i in 0..cases {
        mutate(&seeds[i % seeds.len()], &mut changed, &mut rng);
        if let Ok(p) = parse_header(&changed) {
            let mut visited = 0;
            for file in p.files.iter() {
                std::hint::black_box(file.path());
                visited += 1;
            }
            assert_eq!(visited, p.files.len());
        }
        mutate(
            if i % 2 == 0 { &hash_little } else { &hash_big },
            &mut changed,
            &mut rng,
        );
        let _ = read_snapshot(Cursor::new(&changed), None);
        mutate(db, &mut changed, &mut rng);
        let _ = read_snapshot(Cursor::new(&changed), None);
        mutate(wal, &mut changed, &mut rng);
        let _ = read_snapshot(Cursor::new(db), Some(&mut Cursor::new(&changed)));
    }
    eprintln!(
        "{} mutations across RPM headers, BDB, SQLite and WAL",
        4 * cases
    );
    Ok(())
}

#[test]
fn bounded_regions_and_page_chains() -> Result<(), Box<dyn std::error::Error>> {
    let base = header();
    let n = u32::from_be_bytes(base[..4].try_into()?) as usize;
    let store = &base[8 + 16 * n..];
    let region = [63u32, 7, store.len() as u32, 16];
    let trailer = [63u32, 7, (-16 * (n as i32 + 1)) as u32, 16];
    let mut sealed = Vec::new();
    for v in [(n + 1) as u32, (store.len() + 16) as u32]
        .into_iter()
        .chain(region)
    {
        sealed.extend(v.to_be_bytes());
    }
    sealed.extend_from_slice(&base[8..]);
    for v in trailer {
        sealed.extend(v.to_be_bytes());
    }
    assert_eq!(parse_header(&sealed)?.name, "test");
    for at in [
        11,
        15,
        19,
        23,
        sealed.len() - 16,
        sealed.len() - 8,
        sealed.len() - 1,
    ] {
        let mut corrupt = sealed.clone();
        corrupt[at] ^= 1;
        assert!(parse_header(&corrupt).is_err(), "byte {at}");
    }
    for end in 0..sealed.len() {
        assert!(parse_header(&sealed[..end]).is_err());
    }
    for big in [false, true] {
        let db = bdb(&base, big);
        for end in [0, 16, 511, 512, 1024, db.len() - 1] {
            assert!(read_snapshot(Cursor::new(&db[..end]), None).is_err());
        }
        for (at, v) in [(528, 1u32), (1040, 2u32), (1011, 17u32), (1015, u32::MAX)] {
            let mut corrupt = db.clone();
            corrupt[at..at + 4].copy_from_slice(&if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            });
            assert!(
                read_snapshot(Cursor::new(corrupt), None).is_err(),
                "BDB byte {at}"
            );
        }
    }
    Ok(())
}

#[test]
fn choose_newest_and_warn_when_both_exist() {
    use rhel_rpmdb::{
        select_backend,
        Backend::{BerkeleyDb, Sqlite},
        Selection,
    };
    for (sql, bdb, want) in [
        (None, None, None),
        (Some(1), None, Some((Sqlite, false))),
        (None, Some(2), Some((BerkeleyDb, false))),
        (Some(1), Some(2), Some((BerkeleyDb, true))),
        (Some(2), Some(1), Some((Sqlite, true))),
        (Some(2), Some(2), Some((Sqlite, true))),
    ] {
        assert_eq!(
            select_backend(sql, bdb),
            want.map(|(backend, both_present)| Selection {
                backend,
                both_present
            })
        );
    }
}

fn big_endian_checksums(wal: &mut [u8]) -> Result<(), Box<dyn std::error::Error>> {
    wal[..4].copy_from_slice(&0x377f0683u32.to_be_bytes());
    let mut a = 0u32;
    let mut b = 0u32;
    let mut checksum = |data: &[u8]| -> Result<[u8; 8], Box<dyn std::error::Error>> {
        for pair in data.as_chunks::<8>().0 {
            a = a
                .wrapping_add(u32::from_be_bytes(pair[..4].try_into()?))
                .wrapping_add(b);
            b = b
                .wrapping_add(u32::from_be_bytes(pair[4..].try_into()?))
                .wrapping_add(a);
        }
        Ok([a.to_be_bytes(), b.to_be_bytes()]
            .concat()
            .try_into()
            .map_err(|_| "checksum width")?)
    };
    let sum = checksum(&wal[..24])?;
    wal[24..32].copy_from_slice(&sum);
    for frame in wal[32..].as_chunks_mut::<536>().0 {
        checksum(&frame[..8])?;
        let sum = checksum(&frame[24..])?;
        frame[16..24].copy_from_slice(&sum);
    }
    Ok(())
}

#[test]
fn big_endian_wal_checksum_and_short_tails() -> Result<(), Box<dyn std::error::Error>> {
    let db = include_bytes!("data/tiny-main");
    let mut wal = include_bytes!("data/tiny-wal").to_vec();
    big_endian_checksums(&mut wal)?;
    for end in 1..32 {
        assert!(read_snapshot(Cursor::new(db), Some(&mut Cursor::new(&wal[..end]))).is_err());
    }
    for (end, expected) in [(0, 1), (32, 1), (wal.len() - 1, 1), (wal.len(), 2)] {
        assert_eq!(
            read_snapshot(Cursor::new(db), Some(&mut Cursor::new(&wal[..end])))?
                .packages
                .len(),
            expected
        );
    }
    Ok(())
}

#[test]
fn interrupted_checkpoint_keeps_good_rows() -> Result<(), Box<dyn std::error::Error>> {
    let main = include_bytes!("data/partial-main");
    let wal = include_bytes!("data/partial-wal");
    assert!(read_snapshot(Cursor::new(main), None).is_err());
    let snapshot = read_snapshot(Cursor::new(main), Some(&mut Cursor::new(wal)))?;
    assert_eq!((snapshot.packages.len(), snapshot.bad_blobs), (21, 1));
    assert!(snapshot.packages.iter().all(|p| p.name == "base"));
    Ok(())
}

#[test]
fn bdb_keeps_good_row_next_to_bad_header() -> Result<(), Box<dyn std::error::Error>> {
    let mut db = bdb(&header(), false);
    db[532..534].copy_from_slice(&4u16.to_le_bytes());
    db[542..544].copy_from_slice(&490u16.to_le_bytes());
    db[544..546].copy_from_slice(&488u16.to_le_bytes());
    db[1000..1007].copy_from_slice(&[1, 0xff, 1, 0, 0, 0, 2]);
    let snapshot = read_snapshot(Cursor::new(db), None)?;
    assert_eq!((snapshot.packages.len(), snapshot.bad_blobs), (1, 1));
    assert_eq!(snapshot.packages[0].name, "test");
    Ok(())
}

#[test]
fn reused_frame_slot_changes_during_row_visit() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        fs::{self, OpenOptions},
        io::{Seek, SeekFrom, Write},
    };
    let db = include_bytes!("data/tiny-main");
    let wal = include_bytes!("data/tiny-wal");
    let path = std::env::temp_dir().join(format!("rpmdb-boundary-{}", std::process::id()));
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    let mut reader = std::fs::File::open(&path)?;
    fs::remove_file(path)?;
    writer.write_all(wal)?;
    writer.write_all(&[0; 536])?;
    writer.seek(SeekFrom::Start(wal.len() as u64 + 24))?;
    let mut write_result = Ok(());
    let result = rhel_rpmdb::visit_snapshot(Cursor::new(db), Some(&mut reader), |_| {
        if write_result.is_ok() {
            write_result = writer.write_all(&[1]);
        }
    });
    write_result?;
    assert!(matches!(result, Err(rhel_rpmdb::Error::SnapshotChanged)));
    Ok(())
}

#[test]
fn committed_page_one_cannot_declare_more_than_commit_size(
) -> Result<(), Box<dyn std::error::Error>> {
    let main = include_bytes!("data/tiny-main");
    let mut wal = include_bytes!("data/partial-wal").to_vec();
    // The captured growth transaction includes a new header on page one.
    let frame = wal[32..]
        .as_chunks_mut::<536>()
        .0
        .iter_mut()
        .find(|f| f[..4] == 1u32.to_be_bytes())
        .ok_or("missing page one")?;
    frame[24 + 28..24 + 32].copy_from_slice(&7u32.to_be_bytes());
    big_endian_checksums(&mut wal)?;
    assert!(matches!(
        read_snapshot(Cursor::new(main), Some(&mut Cursor::new(wal))),
        Err(rhel_rpmdb::Error::Invalid {
            field: "truncated SQLite database",
            ..
        })
    ));
    Ok(())
}

#[test]
fn reordered_legacy_fields_and_unrecognized_issuer_keep_the_package() {
    let mut blob = file_header(268);
    let (start, end) = (8, 8 + 32);
    blob[start..end].rotate_left(16);
    let at = blob.len() - 20;
    blob[at] = 0xff;
    let p = parse_header(&blob).unwrap();
    assert_eq!(p.name, "test");
    assert_eq!(p.signing_key_id, None);
    let mut i18n = header();
    i18n[12..16].copy_from_slice(&9u32.to_be_bytes());
    assert!(parse_header(&i18n).is_ok());
}
