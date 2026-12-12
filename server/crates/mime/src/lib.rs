//! Port of Go's `mailserver/internal/mimeutil` (header extraction, `net/mail`
//! addresses, RFC 2047 words, charset decoding and the fail-closed multipart
//! walk) as far as message import reads it. Go strings are bytes, so every
//! function here takes and returns bytes and matches Go's results exactly,
//! including its quirks (see the crate DOX). The mailbox import route uses it
//! now; the migration runner's `importMailItem` uses the same calls.
// Go's errors carry no text any caller reads: `Err(())` is the whole answer.
#![forbid(unsafe_code)]
#![allow(clippy::result_unit_err)]
mod addr;
mod date;
mod gostr;
mod media;
mod walk;

pub use addr::{parse_address, parse_address_list as parse_address_list_raw, Address};
pub use date::{parse_http_time, Instant};
pub use gostr::{decode_rune, to_lower, trim_space};
pub use media::{decode_charset, decode_word, parse_media_type, WordError};
pub use walk::{rewrite_parts, walk_parts, WalkError};

use gostr::{contains, equal_fold_ascii, find, trim_right_cr};

/// Encode a system mail body, retaining CRLF lines and soft wrapping after 75 columns.
pub fn quoted_printable(text: &str) -> String {
    let mut out = String::new();
    let mut column = 0;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            out.push_str("\r\n");
            column = 0;
            i += 2;
            continue;
        }
        let trailing =
            matches!(b, b' ' | b'\t') && matches!(bytes.get(i + 1), None | Some(b'\r' | b'\n'));
        let piece =
            if ((33..=126).contains(&b) && b != b'=') || (matches!(b, b' ' | b'\t') && !trailing) {
                (b as char).to_string()
            } else {
                format!("={b:02X}")
            };
        if column + piece.len() > 75 {
            out.push_str("=\r\n");
            column = 0
        }
        out.push_str(&piece);
        column += piece.len();
        i += 1;
    }
    out
}

/// `mimeutil.UnfoldHeaders`.
pub fn unfold_headers(headers: &[u8]) -> Vec<u8> {
    let mut unfolded: Vec<Vec<u8>> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    for line in headers.split(|c| *c == b'\n') {
        let line = trim_right_cr(line);
        if !line.is_empty() && (line[0] == b' ' || line[0] == b'\t') {
            let mut joined = trim_right_cr(&buf).to_vec();
            joined.push(b' ');
            joined.extend_from_slice(trim_space(line));
            buf = joined;
        } else {
            if !buf.is_empty() {
                unfolded.push(std::mem::take(&mut buf));
            }
            buf = line.to_vec();
        }
    }
    if !buf.is_empty() {
        unfolded.push(buf);
    }
    unfolded.join(&b'\n')
}

/// `mimeutil.ExtractHeader`: the first header named `name` (any case), its
/// folds joined, decoded only when the whole value is one encoded word.
pub fn extract_header(body: &[u8], name: &str) -> Vec<u8> {
    let name = name.to_ascii_lowercase();
    let header_end = find(body, b"\r\n\r\n").or_else(|| find(body, b"\n\n"));
    let headers = header_end.map_or(body, |end| &body[..end]);
    let headers = unfold_headers(headers);
    for line in headers.split(|c| *c == b'\n') {
        let line = trim_right_cr(line);
        let Some(i) = line.iter().position(|c| *c == b':').filter(|i| *i > 0) else {
            continue;
        };
        if equal_fold_ascii(trim_space(&line[..i]), &name) {
            let val = trim_space(&line[i + 1..]);
            return decode_word(val).unwrap_or_else(|_| val.to_vec());
        }
    }
    Vec::new()
}

/// `mimeutil.ExtractAddr`.
pub fn extract_addr(s: &[u8]) -> Vec<u8> {
    let s = trim_space(s);
    if s.is_empty() {
        return Vec::new();
    }
    if s[0] == b'<' {
        if let Some(idx) = s.iter().position(|c| *c == b'>').filter(|i| *i > 0) {
            return s[1..idx].to_vec();
        }
    }
    if let Some(idx) = s.iter().position(|c| *c == b'<') {
        if let Some(end) = s[idx..].iter().position(|c| *c == b'>').filter(|e| *e > 0) {
            return s[idx + 1..idx + end].to_vec();
        }
    }
    let is_angle = |c: &u8| *c == b'<' || *c == b'>';
    let start = s.iter().position(|c| !is_angle(c)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|c| !is_angle(c))
        .map_or(start, |e| e + 1);
    s[start..end.max(start)].to_vec()
}

/// `mimeutil.ParseFrom`: `(name, address)`.
pub fn parse_from(s: &[u8]) -> (Vec<u8>, Vec<u8>) {
    if s.is_empty() {
        return (Vec::new(), Vec::new());
    }
    match parse_address(s) {
        Ok(a) => (a.name, a.address),
        Err(()) => (Vec::new(), extract_addr(s)),
    }
}

/// A Go string put through `encoding/json`: every invalid byte is one U+FFFD.
pub fn go_lossy(b: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = b;
    while !rest.is_empty() {
        let (r, n) = gostr::decode_rune(rest);
        let invalid = n == 1 && r == gostr::RUNE_ERROR;
        out.push(if invalid {
            '\u{fffd}'
        } else {
            char::from_u32(r).unwrap_or('\u{fffd}')
        });
        rest = &rest[n..];
    }
    out
}

fn format_address(name: &[u8], email: &[u8]) -> String {
    let json = |b: &[u8]| serde_json::to_string(&go_lossy(b)).unwrap_or_else(|_| "\"\"".to_owned());
    if name.is_empty() {
        format!("{{\"email\":{}}}", json(email))
    } else {
        format!("{{\"name\":{},\"email\":{}}}", json(name), json(email))
    }
}

/// `mimeutil.ParseAddressList`: the JSON array text of `{name, email}`.
pub fn parse_address_list(s: &[u8]) -> String {
    if s.is_empty() {
        return "[]".into();
    }
    let out: Vec<String> = match addr::parse_address_list(s) {
        Ok(list) => list
            .iter()
            .map(|a| format_address(&a.name, &a.address))
            .collect(),
        Err(()) => s
            .split(|c| *c == b',')
            .map(trim_space)
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (name, email) = parse_from(p);
                format_address(&name, &email)
            })
            .collect(),
    };
    format!("[{}]", out.join(","))
}

/// The header block end and separator length the body extractors use.
fn header_split(msg: &[u8]) -> Option<(usize, usize)> {
    find(msg, b"\r\n\r\n")
        .map(|i| (i, 4))
        .or_else(|| find(msg, b"\n\n").map(|i| (i, 2)))
}

/// Decode Content-Transfer-Encoding (`base64` / `quoted-printable`) on a leaf
/// body before charset conversion (#325). Invalid encoded payloads fall back to
/// the original bytes so callers never lose undecodable bodies.
pub fn decode_transfer_encoding(body: &[u8], cte_header: &[u8]) -> Vec<u8> {
    let cte = to_lower(trim_space(cte_header));
    let cte = cte
        .split(|b| matches!(b, b' ' | b'\t' | b';'))
        .next()
        .unwrap_or(&[]);
    match cte {
        b"base64" => {
            use base64::{
                alphabet,
                engine::{
                    general_purpose::GeneralPurposeConfig, DecodePaddingMode, GeneralPurpose,
                },
                Engine,
            };
            let cleaned: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .collect();
            let engine = GeneralPurpose::new(
                &alphabet::STANDARD,
                GeneralPurposeConfig::new()
                    .with_decode_allow_trailing_bits(true)
                    .with_decode_padding_mode(DecodePaddingMode::Indifferent),
            );
            engine.decode(cleaned).unwrap_or_else(|_| body.to_vec())
        }
        b"quoted-printable" => decode_quoted_printable_lossless(body),
        _ => body.to_vec(),
    }
}

/// RFC 2045 quoted-printable decoder that preserves raw high bytes (0x80..=0xFF)
/// and passes malformed `=` sequences through verbatim (#325).
pub fn decode_quoted_printable_lossless(input: &[u8]) -> Vec<u8> {
    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'=' {
            // Soft line break: `=` followed by optional LWSP and `\r\n` or `\n`.
            let mut j = i + 1;
            while j < input.len() && matches!(input[j], b' ' | b'\t') {
                j += 1;
            }
            if j < input.len() && input[j] == b'\n' {
                i = j + 1;
                continue;
            }
            if j + 1 < input.len() && input[j] == b'\r' && input[j + 1] == b'\n' {
                i = j + 2;
                continue;
            }
            if i + 2 < input.len() {
                if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn multipart_body(msg: &[u8], ct: &[u8], kind: &str) -> Vec<u8> {
    let Some((end, sep)) = header_split(msg) else {
        return Vec::new();
    };
    let mut found: Vec<u8> = Vec::new();
    let needle = format!("content-type: {kind}");
    let _ = walk_parts(ct, &msg[end + sep..], &mut |headers, body| {
        if found.is_empty() && walk::headers_say(headers, &needle) {
            let part_ct = extract_header(headers, "Content-Type");
            let part_cte = extract_header(headers, "Content-Transfer-Encoding");
            let decoded = decode_transfer_encoding(body, &part_cte);
            found = decode_charset(trim_space(&decoded), &part_ct);
        }
    });
    found
}

/// `mimeutil.ExtractBodyText` (decodes Content-Transfer-Encoding and charset, #325).
pub fn extract_body_text(msg: &[u8]) -> Vec<u8> {
    let Some((end, sep)) = header_split(msg) else {
        return Vec::new();
    };
    let ct = extract_header(msg, "Content-Type");
    if contains(&to_lower(&ct), "multipart") {
        return multipart_body(msg, &ct, "text/plain");
    }
    let cte = extract_header(msg, "Content-Transfer-Encoding");
    let decoded = decode_transfer_encoding(&msg[end + sep..], &cte);
    decode_charset(trim_space(&decoded), &ct)
}

/// `mimeutil.ExtractBodyHTML` (decodes Content-Transfer-Encoding and charset, #325).
pub fn extract_body_html(msg: &[u8]) -> Vec<u8> {
    let ct = extract_header(msg, "Content-Type");
    let lower = to_lower(&ct);
    if contains(&lower, "multipart") {
        return multipart_body(msg, &ct, "text/html");
    }
    if contains(&lower, "text/html") {
        if let Some((end, sep)) = header_split(msg) {
            let cte = extract_header(msg, "Content-Transfer-Encoding");
            let decoded = decode_transfer_encoding(&msg[end + sep..], &cte);
            return decode_charset(trim_space(&decoded), &ct);
        }
    }
    Vec::new()
}

/// Everything message import derives from a raw message, as Go's
/// `importRawMessage` does before its writes. Text fields are Go strings
/// (bytes); `to_json`/`cc_json`/`bcc_json` are JSON text.
pub struct ImportFields {
    pub message_id: Vec<u8>,
    pub subject: Vec<u8>,
    pub from_addr: Vec<u8>,
    pub from_name: Vec<u8>,
    pub to_json: String,
    pub cc_json: String,
    pub bcc_json: String,
    pub in_reply_to: Vec<u8>,
    pub references: Vec<u8>,
    pub body_text: Vec<u8>,
    pub body_html: Vec<u8>,
    pub date: Option<Instant>,
}

impl ImportFields {
    pub fn parse(raw: &[u8]) -> Self {
        // #221: `parse_from` returns `(name, address)`. Store the email address
        // in `from_addr` and the display name in `from_name`.
        let (from_name, from_addr) = parse_from(&extract_header(raw, "From"));
        ImportFields {
            message_id: extract_header(raw, "Message-ID"),
            subject: extract_header(raw, "Subject"),
            from_addr,
            from_name,
            to_json: parse_address_list(&extract_header(raw, "To")),
            cc_json: parse_address_list(&extract_header(raw, "Cc")),
            bcc_json: parse_address_list(&extract_header(raw, "Bcc")),
            in_reply_to: extract_header(raw, "In-Reply-To"),
            references: extract_header(raw, "References"),
            body_text: extract_body_text(raw),
            body_html: extract_body_html(raw),
            date: Some(extract_header(raw, "Date"))
                .filter(|d| !d.is_empty())
                .and_then(|d| parse_http_time(&d)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_fields_stores_address_in_from_addr_and_display_name_in_from_name() {
        let raw = b"From: \"Doe, John\" <john@example.com>\r\nSubject: Hi\r\n\r\nhello";
        let fields = ImportFields::parse(raw);
        assert_eq!(fields.from_addr, b"john@example.com");
        assert_eq!(fields.from_name, b"Doe, John");

        let bare = b"From: carol@example.com\r\n\r\nbody";
        let fields = ImportFields::parse(bare);
        assert_eq!(fields.from_addr, b"carol@example.com");
        assert_eq!(fields.from_name, b"");
    }

    #[test]
    fn decodes_base64_and_qp_body_fields() {
        // #325: stored body_text / body_html must decode Content-Transfer-Encoding.
        let b64_msg = concat!(
            "From: a@example.test\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "SGVsbG8gQ2Fmw6kh\r\n"
        );
        assert_eq!(
            extract_body_text(b64_msg.as_bytes()),
            "Hello Café!".as_bytes()
        );

        let qp_html = concat!(
            "From: a@example.test\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "Content-Transfer-Encoding: quoted-printable\r\n\r\n",
            "<p>Hello=20Caf=C3=A9=\r\n!</p>\r\n"
        );
        assert_eq!(
            extract_body_html(qp_html.as_bytes()),
            "<p>Hello Café!</p>".as_bytes()
        );

        // Lossless QP preserves raw high bytes (0x80..=0xFF) so ISO-8859-1 charset decoding works.
        let mut raw_latin1 = Vec::from(
            b"From: a@example.test\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf"
                .as_slice(),
        );
        raw_latin1.push(0xE9);
        raw_latin1.extend_from_slice(b"=21\r\n");
        assert_eq!(extract_body_text(&raw_latin1), "Café!".as_bytes());
    }
}

#[cfg(test)]
mod proptest_test;
