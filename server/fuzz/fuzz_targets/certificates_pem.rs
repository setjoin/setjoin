#![no_main]

use libfuzzer_sys::fuzz_target;
use setjoin_certificates::{
    certificate, first_certificate_dates, first_certificate_email,
    first_certificate_encrypt_capable, first_pem_bytes, parse_chain, validate_chain,
};

fuzz_target!(|data: &[u8]| {
    let _ = certificate::parse(data);
    let _ = certificate::accepts_der(data);
    let _ = first_certificate_dates(data);
    let _ = first_certificate_encrypt_capable(data);
    let _ = first_certificate_email(data);
    let _ = first_pem_bytes(data);
    let _ = parse_chain(data);
    let _ = validate_chain(data, 1_700_000_000);
});
