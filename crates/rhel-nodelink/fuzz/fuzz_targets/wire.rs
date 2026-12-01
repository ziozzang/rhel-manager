#![no_main]
use libfuzzer_sys::fuzz_target;
use rhel_nodelink::{decode, Enrollment, Invitation, Request, Response};
fuzz_target!(|data: &[u8]| {
    let _ = decode::<Invitation>(data);
    let _ = decode::<Enrollment>(data);
    let _ = decode::<Request>(data);
    let _ = decode::<Response>(data);
    let _ = rhel_nodelink::ca_pin(data);
    let _ = rhel_nodelink::verify_csr(data);
});
