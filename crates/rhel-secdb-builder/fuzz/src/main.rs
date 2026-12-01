#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|input: &[u8]| {
    rhel_secdb_builder::sources::exercise_parser(input);
});
