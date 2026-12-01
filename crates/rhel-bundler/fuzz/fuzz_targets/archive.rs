#![no_main]
use libfuzzer_sys::fuzz_target;
use rhel_bundler::airgap::{import, Clock, Error, Limits, Manifest, RpmTrust, Validity, Verifier};
use rhel_cas::Store;
use std::{collections::BTreeSet, sync::OnceLock};

struct Fixture;
impl Clock for Fixture {
    fn now(&self) -> Result<u64, Error> {
        Ok(2)
    }
}
impl Verifier for Fixture {
    fn authenticate(&self, bytes: &[u8], _: u64) -> Result<Manifest, Error> {
        if bytes != b"seed" {
            return Err(Error::Signature("fixture".into()));
        }
        Ok(Manifest {
            snapshot_id: "0".repeat(64),
            sequence_number: 1,
            validity: Validity {
                created_at: 1,
                expires_at: 3,
            },
            blobs: BTreeSet::from(["0".repeat(64)]),
        })
    }
}
fuzz_target!(|input: &[u8]| {
    static ENV: OnceLock<(tempfile::TempDir, Store, RpmTrust)> = OnceLock::new();
    let (_, store, rpms) = ENV.get_or_init(|| {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(tmp.path()).unwrap();
        let rpms = RpmTrust::new(tmp.path()).unwrap();
        (tmp, store, rpms)
    });
    let Some((mode, data)) = input.split_first() else {
        return;
    };
    // Exercise malformed zstd frames and mutation of tar headers behind a valid frame.
    let compressed;
    let input = if mode & 1 == 0 {
        data
    } else {
        let Ok(encoded) = zstd::encode_all(data, 1) else {
            return;
        };
        compressed = encoded;
        compressed.as_slice()
    };
    let _ = import(
        input,
        store,
        &Fixture,
        rpms,
        &Fixture,
        Limits {
            compressed_bytes: 8192,
            entries: 8,
            file_bytes: 8192,
            total_bytes: 16384,
        },
    );
});
