#![no_main]

use libfuzzer_sys::fuzz_target;
use setjoin_smtp::smime::{
    decode_enveloped_der, decrypt_multi, is_signed_message, parse_cert_pem, parse_decrypt_candidate,
};

fuzz_target!(|data: &[u8]| {
    let _ = is_signed_message(data);
    let _ = decode_enveloped_der(data);
    let _ = decrypt_multi(data, &[]);

    let text = String::from_utf8_lossy(data);
    let _ = parse_cert_pem(&text);
    let _ = parse_decrypt_candidate(&text, &text);
});
