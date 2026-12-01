#![no_main]
use libfuzzer_sys::fuzz_target;
use rhel_rpmdb::{Backend, Snapshot};
use std::io::Cursor;
fuzz_target!(|bytes: &[u8]| {
    let _ = rhel_rpmdb::parse_header(bytes);
    let _ = rhel_rpmdb::visit_snapshot(Cursor::new(bytes), None, |_| {});
    let mut snapshot = Snapshot {
        backend: Backend::Sqlite,
        packages: vec![],
        bad_blobs: 0,
    };
    let _ = snapshot.load_origins(Cursor::new(bytes), None);
});
