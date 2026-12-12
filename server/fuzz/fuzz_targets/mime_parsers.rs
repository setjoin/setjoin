#![no_main]

use libfuzzer_sys::fuzz_target;
use setjoin_mime::{
    decode_charset, decode_quoted_printable, decode_transfer_encoding, decode_word, extract_addr,
    extract_header, parse_address, parse_address_list, parse_address_list_raw, parse_from,
    parse_http_time, parse_media_type, rewrite_parts, unfold_headers, walk_parts,
};

fuzz_target!(|data: &[u8]| {
    let split = data
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(data.len().min(64));
    let (head, body) = data.split_at(split);

    let _ = unfold_headers(data);
    let _ = extract_header(data, "Content-Type");
    let _ = extract_addr(data);
    let _ = parse_from(data);
    let _ = parse_address(data);
    let _ = parse_address_list_raw(data);
    let _ = parse_address_list(data);
    let _ = decode_transfer_encoding(body, head);
    let _ = decode_quoted_printable(data);
    let _ = parse_media_type(head);
    let _ = decode_word(data);
    let _ = decode_charset(body, head);
    let _ = parse_http_time(data);
    let _ = walk_parts(head, body, &mut |_, _| {});
    let _ = rewrite_parts(head, body, &mut |_, _| None);
    let _ = setjoin_mime::rewrite_text_parts(data, &mut |_, _| Ok(None));
});
