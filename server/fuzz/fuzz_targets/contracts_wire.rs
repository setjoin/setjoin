#![no_main]

use libfuzzer_sys::fuzz_target;
use setjoin_contracts::{
    csv::{escape_formula, record},
    go_quote::quote,
    ids::parse_uuid,
    rfc3339::{is_strict, parse_strict},
};

fuzz_target!(|data: &[u8]| {
    let _ = quote(data);

    let text = String::from_utf8_lossy(data);
    let _ = parse_uuid(&text);
    let _ = parse_strict(&text);
    let _ = is_strict(&text);
    let escaped = escape_formula(&text);
    let _ = record(&[escaped]);
});
