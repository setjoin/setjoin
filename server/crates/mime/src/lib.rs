//! Mail header parsing, MIME traversal, charset and transfer conversion.
//! Preserve raw octets on input. Only validated addresses become JSON.
#![forbid(unsafe_code)]
#![allow(clippy::result_unit_err)]
mod addr;
pub mod attachment_filename_guard;
pub mod boundary_nest_cap_guard;
mod bytes;
pub mod calendar_invite_ics_guard;
pub mod content_disp_param_guard;
pub mod content_type_param_guard;
mod date;
pub mod encoded_word_charset_guard;
pub mod exchange_dn_reply;
pub mod header_dup_critical_guard;
pub mod header_folding_abuse_guard;
pub mod header_param_inject_guard;
pub mod inline_cid_ref_cap_guard;
pub mod inline_image_svg_guard;
pub mod journal_envelope;
mod media;
pub mod mime_boundary_collision_guard;
pub mod mime_boundary_nesting_guard;
pub mod mime_charset_confusable_guard;
pub mod mime_cte_smuggle_ban_guard;
pub mod mime_encoded_word_depth_guard;
pub mod mime_encoded_word_len_guard;
pub mod mime_encoded_word_spoof_guard;
pub mod mime_filename_ext_double_guard;
pub mod mime_filename_spoof_ext_guard;
pub mod mime_filename_spoof_rlo_guard;
pub mod mime_header_line_fold_guard;
pub mod mime_inline_cid_spoof_guard;
pub mod mime_nested_multipart_depth_guard;
pub mod mime_nested_rfc822_depth_guard;
pub mod mime_rtf_winmail_cap_guard;
pub mod mime_transfer_enc_downgrade_guard;
pub mod mime_uuencode_inline_ban_guard;
pub mod multipart_boundary_cap_guard;
pub mod nested_multipart_depth_guard;
pub mod office;
pub mod pdf;
mod rewrite;
pub mod rfc2047_encoded_word_cap_guard;
pub mod rfc2231_param_decode_guard;
pub mod rfc5322_journal_guard;
mod transfer;
pub mod transfer_enc_smuggle_guard;
mod walk;

pub use addr::{parse_address, parse_address_list as parse_address_list_raw, Address};
pub use bytes::{decode_rune, to_lower, trim_space};
pub use date::{parse_http_time, Instant};
pub use media::{
    decode_charset, decode_word, parse_content_disposition, parse_media_type, WordError,
};
pub use rewrite::{rewrite_text_parts, RewriteError, TextPart};
pub use transfer::{
    decode_quoted_printable, decode_transfer_encoding, TransferEncoding, TransferError,
};
pub use walk::{rewrite_parts, walk_parts, WalkError};

use header_folding_abuse_guard::MAX_HEADER_BYTES;
use nested_multipart_depth_guard::Policy as MimeLimits;

/// Encode a system mail body, retaining CRLF lines and soft wrapping after 75 columns.
pub fn quoted_printable(text: &str) -> String {
    encode_quoted_printable(text.as_bytes())
}
fn encode_quoted_printable(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut column = 0;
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

fn strip_eol(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line)
}

fn header_lines(headers: &[u8]) -> impl Iterator<Item = &[u8]> {
    headers.split_inclusive(|&b| b == b'\n').map(strip_eol)
}

/// Unfold continuation lines up to the first empty line, retaining field order.
pub fn unfold_headers(headers: &[u8]) -> Vec<u8> {
    unfold(headers, true)
}

fn unfold(headers: &[u8], collapse_whitespace: bool) -> Vec<u8> {
    if headers.len() > MAX_HEADER_BYTES {
        return Vec::new();
    }
    let mut unfolded = Vec::with_capacity(headers.len());
    for line in header_lines(headers) {
        if line.is_empty() {
            break;
        } else if matches!(line.first(), Some(b' ' | b'\t')) {
            if collapse_whitespace {
                unfolded.push(b' ');
                unfolded.extend_from_slice(line.trim_ascii());
            } else {
                unfolded.extend_from_slice(line);
            }
        } else {
            if !unfolded.is_empty() {
                unfolded.push(b'\n');
            }
            unfolded.extend_from_slice(line);
        }
    }
    unfolded
}

fn field_values<'a>(fields: &'a [u8], name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    fields.split(|&b| b == b'\n').filter_map(move |line| {
        let i = line.iter().position(|&b| b == b':')?;
        (i > 0 && line[..i].eq_ignore_ascii_case(name.as_bytes()))
            .then(|| line[i + 1..].trim_ascii())
    })
}

fn first_field<'a>(fields: &'a [u8], name: &'a str) -> &'a [u8] {
    field_values(fields, name).next().unwrap_or_default()
}

fn content_id(fields: &[u8]) -> Result<Option<&[u8]>, WordError> {
    let mut ids = field_values(fields, "Content-ID");
    let Some(id) = ids.next() else {
        return Ok(None);
    };
    // Compare literal IDs throughout the tree. An encoded word could otherwise
    // yield a second spelling of the same ID after the walk.
    let max = inline_cid_ref_cap_guard::Policy::MAX.max_id_bytes + 2;
    if ids.next().is_some() || id.is_empty() || id.len() > max || id.starts_with(b"=?") {
        return Err(WordError::Invalid);
    }
    Ok(Some(id))
}

// A second declaration must not change whether we descend into a container.
fn entity_content_type(fields: &[u8]) -> Result<&[u8], WordError> {
    let mut types = field_values(fields, "Content-Type");
    // Only an absent declaration can inherit the entity's default type.
    let content = match types.next() {
        Some([]) => return Err(WordError::Invalid),
        Some(value) => value,
        None => &[],
    };
    let mut encodings = field_values(fields, "Content-Transfer-Encoding");
    let encoding = encodings.next();
    if types.next().is_some() || encodings.next().is_some() {
        return Err(WordError::Invalid);
    }
    if encoding.is_some_and(|value| {
        value.is_empty()
            || (is_multipart(content)
                && TransferEncoding::parse(value) != Ok(TransferEncoding::Identity))
    }) {
        return Err(WordError::Invalid);
    }
    Ok(content)
}

// Validate physical lines before unfolding can hide controls or an invalid
// field name such as "Content-ID " next to a valid singleton.
fn checked_fields(headers: &[u8]) -> Result<Vec<u8>, WordError> {
    if headers.len() > MAX_HEADER_BYTES {
        return Err(WordError::Invalid);
    }
    let mut changed_fold = false;
    for (number, line) in header_lines(headers).enumerate() {
        if line.iter().any(|b| (*b < 32 && *b != b'\t') || *b == 127) {
            return Err(WordError::Invalid);
        }
        if number > 0 && matches!(line.first(), Some(b' ' | b'\t')) {
            changed_fold |= line.strip_prefix(b" ") != Some(line.trim_ascii());
            continue;
        }
        let end = line
            .iter()
            .position(|b| *b == b':')
            .ok_or(WordError::Invalid)?;
        if end == 0 || !line[..end].iter().all(u8::is_ascii_graphic) {
            return Err(WordError::Invalid);
        }
    }
    let fields = unfold_headers(headers);
    if changed_fold {
        let content = first_field(&fields, "Content-Type");
        if is_multipart(content) {
            // RFC 5322 removes only the line break. Collapsing whitespace
            // inside a quoted parameter must not select a different boundary.
            let literal = unfold(headers, false);
            let original = first_field(&literal, "Content-Type");
            if original != content
                && walk::boundary_strict(original).map_err(|_| WordError::Invalid)?
                    != walk::boundary_strict(content).map_err(|_| WordError::Invalid)?
            {
                return Err(WordError::Invalid);
            }
        }
    }
    Ok(fields)
}

fn header_block(message: &[u8]) -> &[u8] {
    header_split(message).map_or(message, |(end, _)| &message[..end])
}

/// Unfolded, undecoded bytes of the first matching ASCII field. An ambiguous
/// Content-ID cannot identify a part.
pub fn header_value(body: &[u8], name: &str) -> Vec<u8> {
    let headers = header_block(body);
    if name.eq_ignore_ascii_case("Content-ID") {
        let Ok(fields) = checked_fields(headers) else {
            return Vec::new();
        };
        return content_id(&fields)
            .ok()
            .flatten()
            .unwrap_or_default()
            .to_vec();
    }
    let fields = unfold_headers(headers);
    first_field(&fields, name).to_vec()
}

fn decode_header_word(raw: &[u8]) -> Result<Vec<u8>, WordError> {
    use encoded_word_charset_guard::{validate_word, Error};
    match validate_word(raw) {
        Ok(()) | Err(Error::UnsupportedCharset) => decode_word(raw),
        Err(_) => Err(WordError::Invalid),
    }
}

// RFC 2047 §5 permits words in display names and comments. Decoding the
// whole field before parsing would let encoded text supply mailbox syntax.
fn address_field(name: &str) -> bool {
    let name = match name.split_once('-') {
        Some((prefix, field)) if prefix.eq_ignore_ascii_case("Resent") => field,
        _ => name,
    };
    ["From", "Sender", "Reply-To", "To", "Cc", "Bcc"]
        .iter()
        .any(|field| name.eq_ignore_ascii_case(field))
}

/// Imports retain unrecognized words and leave address fields for the address parser.
pub fn extract_header(body: &[u8], name: &str) -> Vec<u8> {
    let raw = header_value(body, name);
    if address_field(name) {
        return raw;
    }
    decode_header_word(&raw).unwrap_or(raw)
}

// RFC 2047 §6.2 ignores whitespace between adjacent encoded words. Preflight
// bounds the entire run but allows plain tokens, so decode every token or none.
fn decode_subject_words(raw: &[u8]) -> Option<Vec<u8>> {
    use rfc2047_encoded_word_cap_guard::{inspect, Input, Policy};

    let report = inspect(Input::UnfoldedHeader(raw), Policy::MAX).ok()?;
    let mut decoded = Vec::with_capacity(report.decoded_bytes);
    for word in raw.split(|byte| matches!(byte, b' ' | b'\t')) {
        if !word.is_empty() {
            decoded.extend(decode_word(word).ok()?);
        }
    }
    Some(decoded)
}

/// Live SMTP refuses a malformed single word or one used as an entire
/// address field. Only Subject joins complete runs of supported words.
/// Mixed text, unsupported charsets and unrecognized runs stay literal.
pub fn checked_header(body: &[u8], name: &str) -> Result<Vec<u8>, WordError> {
    let fields = checked_fields(header_block(body))?;
    content_id(&fields)?;
    let raw = first_field(&fields, name).to_vec();
    if !raw.starts_with(b"=?") || !raw.ends_with(b"?=") {
        return Ok(raw);
    }
    if raw.iter().filter(|b| **b == b'?').count() != 4
        && raw.iter().any(|b| matches!(b, b' ' | b'\t'))
    {
        if name.eq_ignore_ascii_case("Subject") {
            return Ok(decode_subject_words(&raw).unwrap_or(raw));
        }
        return Ok(raw);
    }
    match decode_header_word(&raw) {
        Ok(_) if address_field(name) => Err(WordError::Invalid),
        Err(WordError::Charset) => Ok(raw),
        result => result,
    }
}

/// Isolate an SMTP envelope path from surrounding angle brackets and options.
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

/// A single parsed author (name, address). Missing or invalid authors
/// have no usable identity.
pub fn parse_from(s: &[u8]) -> (Vec<u8>, Vec<u8>) {
    parse_address(s)
        .map(|a| (a.name, a.address))
        .unwrap_or_default()
}

/// A malformed recipient header supplies no identities. Never split a failed
/// parse at commas, which may occur inside a quoted display name or a group.
pub fn parse_address_list(s: &[u8]) -> String {
    let Ok(list) = parse_address_list_raw(s) else {
        return "[]".to_owned();
    };
    let mut recipients = Vec::with_capacity(list.len());
    for address in list {
        let (Ok(name), Ok(email)) = (
            std::str::from_utf8(&address.name),
            std::str::from_utf8(&address.address),
        ) else {
            return "[]".to_owned();
        };
        let mut item = serde_json::json!({"email":email});
        if !name.is_empty() {
            item["name"] = serde_json::json!(name);
        }
        recipients.push(item);
    }
    serde_json::Value::Array(recipients).to_string()
}

/// Return the header length and separator length without scanning past the header budget.
/// Missing or oversized header blocks have no usable separator.
pub fn header_split(msg: &[u8]) -> Option<(usize, usize)> {
    let window = msg.get(..MAX_HEADER_BYTES + 2).unwrap_or(msg);
    let mut offset = 0;
    for wire in window.split_inclusive(|&b| b == b'\n') {
        if wire == b"\n" || wire == b"\r\n" {
            let end = strip_eol(&msg[..offset]).len();
            return (offset <= MAX_HEADER_BYTES).then_some((end, offset + wire.len() - end));
        }
        offset += wire.len();
    }
    None
}

fn body_part(headers: &[u8], body: &[u8], kind: &[u8]) -> Vec<u8> {
    let encoding = header_value(headers, "Content-Transfer-Encoding");
    let Ok(decoded) = decode_transfer_encoding(body, &encoding) else {
        return Vec::new();
    };
    trim_space(&decode_charset(&decoded, kind)).to_vec()
}

fn is_multipart(content: &[u8]) -> bool {
    content
        .get(..b"multipart/".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"multipart/"))
}

fn body(msg: &[u8], wanted: &[u8]) -> Vec<u8> {
    if msg.len() > MimeLimits::MAX.max_wire_bytes {
        return Vec::new();
    }
    let Some((end, sep)) = header_split(msg) else {
        return Vec::new();
    };
    let headers = &msg[..end];
    let body = &msg[end + sep..];
    let fields = unfold_headers(headers);
    let Ok(id) = content_id(&fields) else {
        return Vec::new();
    };
    let Ok(content) = entity_content_type(&fields) else {
        return Vec::new();
    };
    // Legacy single-part imports retain text despite malformed unrelated
    // headers or an unparseable media type. Only HTML needs a positive match.
    if !is_multipart(content) {
        if wanted == b"text/html"
            && !parse_media_type(content).is_ok_and(|(kind, _)| kind == wanted)
        {
            return Vec::new();
        }
        return body_part(headers, body, content);
    }
    // Enforce physical-line validation on multipart outer headers before walk.
    if checked_fields(headers).is_err() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let walked = walk::walk_with_id(id, content, body, &mut |headers, part, content| {
        if !found.is_empty() {
            return;
        }
        if parse_media_type(content).is_ok_and(|(kind, _)| kind == wanted) {
            found = body_part(headers, part, content);
        }
    });
    if walked.is_err() {
        return Vec::new();
    }
    found
}

/// Single body or the first nonempty text/plain leaf of a complete multipart.
pub fn extract_body_text(msg: &[u8]) -> Vec<u8> {
    body(msg, b"text/plain")
}
/// HTML body or first nonempty text/html leaf of a complete multipart.
pub fn extract_body_html(msg: &[u8]) -> Vec<u8> {
    body(msg, b"text/html")
}

/// Fields for mailbox import. Text remains byte-oriented until the database
/// adapter validates UTF-8 and NUL. Recipients are serialized JSON arrays.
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
    fn smtp_subject_joins_only_adjacent_encoded_words() {
        // RFC 2047 §6.2 ignores inter-word folding and whitespace. The space
        // represented by the underscore is part of the decoded subject.
        for gap in [" ", " \t  ", "\r\n\t"] {
            let words = format!("=?ISO-8859-1?Q?Caf=E9_?={gap}=?UTF-8?B?5piO5aSp?=");
            let wire = format!("sUbJeCt: {words}\r\nContent-Type: {words}\r\n\r\n");
            let raw = words.replace("\r\n\t", " ").into_bytes();
            assert_eq!(
                checked_header(wire.as_bytes(), "subject").unwrap(),
                "Café 明天".as_bytes()
            );
            assert_eq!(
                checked_header(wire.as_bytes(), "Content-Type").unwrap(),
                raw
            );
            assert_eq!(ImportFields::parse(wire.as_bytes()).subject, raw);
        }
    }

    #[test]
    fn smtp_subject_keeps_the_entire_unrecognized_run_literal() {
        for value in [
            "",
            "=?UTF-8?Q?one?= and =?UTF-8?Q?two?=",
            "=?UTF-8?Q?one?= =?unknown?Q?two?=",
            "=?UTF-8?Q?one?= =?UTF-8?Q?bad=G0?=",
            "=?UTF-8?Q?one?= =?UTF-8?B?YQ?=",
            "=?UTF-8?Q?=3D?= =?US-ASCII?Q?=3F?=",
        ] {
            let wire = format!("Subject: {value}\r\n\r\n");
            assert_eq!(
                checked_header(wire.as_bytes(), "Subject").unwrap(),
                value.as_bytes()
            );
        }
        assert_eq!(
            checked_header(b"Subject: =?UTF-8?Q?bad=G0?=\r\n\r\n", "Subject"),
            Err(WordError::Invalid)
        );
    }

    #[test]
    fn smtp_subject_respects_the_encoded_word_limit_across_folds() {
        let limit = rfc2047_encoded_word_cap_guard::Policy::MAX.max_words;
        let words = vec!["=?UTF-8?Q?a?="; limit];
        let wire = format!("Subject: {}\r\n\r\n", words.join("\r\n "));
        assert_eq!(
            checked_header(wire.as_bytes(), "Subject").unwrap(),
            vec![b'a'; limit]
        );

        let wire = format!("Subject: {}\r\n =?UTF-8?Q?b?=\r\n\r\n", words.join("\r\n "));
        let literal = format!("{} =?UTF-8?Q?b?=", words.join(" "));
        assert_eq!(
            checked_header(wire.as_bytes(), "Subject").unwrap(),
            literal.as_bytes()
        );
    }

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
            b"From: a@example.test\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\
              Content-Transfer-Encoding: quoted-printable\r\n\r\nCaf"
                .as_slice(),
        );
        raw_latin1.push(0xE9);
        raw_latin1.extend_from_slice(b"=21\r\n");
        assert_eq!(extract_body_text(&raw_latin1), "Café!".as_bytes());
    }

    #[test]
    fn parses_content_disposition_types_and_filenames() {
        let (kind, params) =
            parse_content_disposition(b"attachment; filename=\"payload.exe\"").unwrap();
        assert_eq!(kind, b"attachment");
        assert_eq!(params.get(b"filename".as_slice()).unwrap(), b"payload.exe");

        let (bare, bare_params) = parse_content_disposition(b"  Attachment ").unwrap();
        assert_eq!(bare, b"attachment");
        assert!(bare_params.is_empty());

        let (inline, inline_params) =
            parse_content_disposition(b"inline; filename=doc.pdf").unwrap();
        assert_eq!(inline, b"inline");
        assert_eq!(
            inline_params.get(b"filename".as_slice()).unwrap(),
            b"doc.pdf"
        );

        let (rfc2231, rfc2231_params) =
            parse_content_disposition(b"attachment; filename*=UTF-8''secret%20doc.exe").unwrap();
        assert_eq!(rfc2231, b"attachment");
        assert_eq!(
            rfc2231_params.get(b"filename".as_slice()).unwrap(),
            b"secret doc.exe"
        );

        assert!(parse_content_disposition(b"").is_err());
        assert!(parse_content_disposition(b"; filename=\"a.txt\"").is_err());
        assert!(parse_content_disposition(b"attachment; filename=bad\x00.txt").is_err());
    }
}

#[cfg(test)]
mod proptest_test;
