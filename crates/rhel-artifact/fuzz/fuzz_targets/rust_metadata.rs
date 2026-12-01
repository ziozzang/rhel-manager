#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

// Q-04, ART-06. Seed with both valid ELF metadata and damaged prefixes.
fuzz_target!(|data: &[u8]| {
    let _ = rhel_artifact::rust_metadata(Cursor::new(data));
});
