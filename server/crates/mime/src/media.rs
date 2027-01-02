//! MIME media types and parameters, RFC 2047 words and body charsets.
use super::bytes::to_lower;
fn trim_left_space(v: &[u8]) -> &[u8] {
    v.trim_ascii_start()
}
use std::collections::BTreeMap;

fn is_tspecial(c: u8) -> bool {
    b"()<>@,;:\\\"/[]?=".contains(&c)
}
fn is_token_char(c: u8) -> bool {
    c > 0x20 && c < 0x7f && !is_tspecial(c)
}

fn consume_token(v: &[u8]) -> (&[u8], &[u8]) {
    match v.iter().position(|c| !is_token_char(*c)) {
        Some(i) => (&v[..i], &v[i..]),
        None => (v, &[]),
    }
}

fn consume_value(v: &[u8]) -> (Vec<u8>, &[u8]) {
    if v.is_empty() {
        return (Vec::new(), v);
    }
    if v[0] != b'"' {
        let (t, rest) = consume_token(v);
        return (t.to_vec(), rest);
    }
    let mut buf = Vec::new();
    let mut i = 1;
    while i < v.len() {
        let r = v[i];
        if r == b'"' {
            return (buf, &v[i + 1..]);
        }
        if r == b'\\' && i + 1 < v.len() {
            buf.push(v[i + 1]);
            i += 2;
            continue;
        }
        if r == b'\r' || r == b'\n' {
            return (Vec::new(), v);
        }
        buf.push(r);
        i += 1;
    }
    (Vec::new(), v)
}

type Param<'a> = (Vec<u8>, Vec<u8>, &'a [u8]);

fn consume_media_param(v: &[u8]) -> Option<Param<'_>> {
    let rest = trim_left_space(v);
    let rest = rest.strip_prefix(b";")?;
    let rest = trim_left_space(rest);
    let (param, rest) = consume_token(rest);
    let param = to_lower(param);
    if param.is_empty() {
        return None;
    }
    let rest = trim_left_space(rest);
    let rest = rest.strip_prefix(b"=")?;
    let rest = trim_left_space(rest);
    let (value, rest2) = consume_value(rest);
    if value.is_empty() && rest2.len() == rest.len() {
        return None;
    }
    Some((param, value, rest2))
}

fn ishex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}
fn unhex(c: u8) -> u8 {
    (c as char).to_digit(16).unwrap_or(0) as u8
}

fn percent_hex_unescape(s: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0;
    let mut out = Vec::new();
    while i < s.len() {
        if s[i] != b'%' {
            out.push(s[i]);
            i += 1;
            continue;
        }
        if i + 2 >= s.len() || !ishex(s[i + 1]) || !ishex(s[i + 2]) {
            return None;
        }
        out.push(unhex(s[i + 1]) << 4 | unhex(s[i + 2]));
        i += 3;
    }
    Some(out)
}

pub type Params = BTreeMap<Vec<u8>, Vec<u8>>;

/// Interpret a complete RFC 2231 parameter, decoding percent escapes before
/// validating the concatenated character sequence. A UTF-8 character may span
/// adjacent fragments.
fn parameter(key: &[u8], mut parts: Params) -> Result<Vec<u8>, ()> {
    let mut charset = None;
    let mut value = vec![];
    let single = [key, b"*"].concat();
    if parts.contains_key(&single) && parts.len() != 1 {
        return Err(());
    }
    for index in 0..parts.len() {
        let simple = [key, format!("*{index}").as_bytes()].concat();
        if let Some(segment) = parts.remove(&simple) {
            value.extend(segment);
            continue;
        }
        let encoded = if parts.contains_key(&single) {
            single.clone()
        } else {
            [simple.as_slice(), b"*"].concat()
        };
        let part = parts.remove(&encoded).ok_or(())?;
        let text = if index == 0 {
            let mut fields = part.splitn(3, |b| *b == b'\'');
            charset = Some(fields.next().ok_or(())?.to_ascii_lowercase());
            fields.next().ok_or(())?;
            fields.next().ok_or(())?
        } else {
            &part
        };
        value.extend(percent_hex_unescape(text).ok_or(())?);
    }
    match charset.as_deref() {
        Some(b"us-ascii") if value.is_ascii() => {}
        Some(b"utf-8") | None => {}
        _ => return Err(()),
    }
    let text = std::str::from_utf8(&value).map_err(|_| ())?;
    if text.chars().any(char::is_control) {
        return Err(());
    }
    Ok(value)
}

fn parse_params(mut rest: &[u8]) -> Result<Params, ()> {
    let mut params = Params::new();
    let mut pieces = BTreeMap::<Vec<u8>, Params>::new();
    while !rest.is_empty() {
        if rest.trim_ascii() == b";" || rest.trim_ascii().is_empty() {
            break;
        }
        let (name, value, tail) = consume_media_param(rest).ok_or(())?;
        let target = if let Some(i) = name.iter().position(|b| *b == b'*') {
            if i == 0 {
                return Err(());
            }
            pieces.entry(name[..i].to_vec()).or_default()
        } else {
            &mut params
        };
        if target.insert(name, value).is_some() {
            return Err(());
        }
        rest = tail;
    }
    for (name, parts) in pieces {
        let value = parameter(&name, parts)?;
        if params.insert(name, value).is_some() {
            return Err(());
        }
    }
    Ok(params)
}

fn check_header_ascii(input: &[u8]) -> Result<(), ()> {
    if input
        .iter()
        .any(|b| !b.is_ascii() || (*b != b'\t' && b.is_ascii_control()))
    {
        return Err(());
    }
    Ok(())
}

/// Return an ASCII type/subtype with normalized parameter names. Both
/// repeated keys and conflicting continuation forms are ambiguous.
pub fn parse_media_type(input: &[u8]) -> Result<(Vec<u8>, Params), ()> {
    check_header_ascii(input)?;
    let (major, tail) = consume_token(input.trim_ascii());
    let (minor, rest) = consume_token(tail.strip_prefix(b"/").ok_or(())?);
    if major.is_empty() || minor.is_empty() {
        return Err(());
    }
    let kind = [major, b"/", minor].concat().to_ascii_lowercase();
    let params = parse_params(rest)?;
    Ok((kind, params))
}

/// Return an ASCII disposition type (`attachment`, `inline`, etc.) with normalized
/// parameter names (including RFC 2231 continuations such as `filename*`).
pub fn parse_content_disposition(input: &[u8]) -> Result<(Vec<u8>, Params), ()> {
    check_header_ascii(input)?;
    let (kind, rest) = consume_token(input.trim_ascii());
    if kind.is_empty() {
        return Err(());
    }
    let params = parse_params(rest)?;
    Ok((kind.to_ascii_lowercase(), params))
}

/// Invalid encoded syntax or a charset outside the supported set.
#[derive(Debug, PartialEq, Eq)]
pub enum WordError {
    Invalid,
    Charset,
}

fn q_decode(s: &[u8]) -> Result<Vec<u8>, WordError> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'_' => out.push(b' '),
            b'=' => {
                if i + 2 >= s.len() || !ishex(s[i + 1]) || !ishex(s[i + 2]) {
                    return Err(WordError::Invalid);
                }
                out.push(unhex(s[i + 1]) << 4 | unhex(s[i + 2]));
                i += 2;
            }
            c if c.is_ascii_graphic() => out.push(c),
            _ => return Err(WordError::Invalid),
        }
        i += 1;
    }
    Ok(out)
}

/// Decode a single RFC 2047 word in UTF-8, ISO-8859-1 or US-ASCII.
/// Bound codec allocation by the field limit. Header readers also enforce
/// the 75-octet wire limit before decoding.
pub fn decode_word(word: &[u8]) -> Result<Vec<u8>, WordError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    if word.len() < 8
        || word.len() > crate::header_folding_abuse_guard::MAX_FIELD_BYTES
        || !word.starts_with(b"=?")
        || !word.ends_with(b"?=")
        || word.iter().filter(|c| **c == b'?').count() != 4
    {
        return Err(WordError::Invalid);
    }
    let word = &word[2..word.len() - 2];
    let q = word
        .iter()
        .position(|c| *c == b'?')
        .ok_or(WordError::Invalid)?;
    let (charset, text) = (&word[..q], &word[q + 1..]);
    if charset.is_empty() || !charset.iter().copied().all(is_token_char) {
        return Err(WordError::Invalid);
    }
    let q = text
        .iter()
        .position(|c| *c == b'?')
        .ok_or(WordError::Invalid)?;
    let (encoding, text) = (&text[..q], &text[q + 1..]);
    if encoding.len() != 1 || text.is_empty() {
        return Err(WordError::Invalid);
    }
    let content = match encoding[0] {
        b'B' | b'b' => STANDARD.decode(text).map_err(|_| WordError::Invalid)?,
        b'Q' | b'q' => q_decode(text)?,
        _ => return Err(WordError::Invalid),
    };
    if content.iter().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(WordError::Invalid);
    }
    let lower = charset.to_ascii_lowercase();
    match lower.as_slice() {
        b"utf-8" if std::str::from_utf8(&content).is_ok() => Ok(content),
        b"utf-8" => Err(WordError::Invalid),
        b"iso-8859-1" => Ok(content
            .iter()
            .map(|b| char::from(*b))
            .collect::<String>()
            .into_bytes()),
        b"us-ascii" if content.is_ascii() => Ok(content),
        b"us-ascii" => Err(WordError::Invalid),
        _ => Err(WordError::Charset),
    }
}

/// Missing, UTF-8 and unknown charset labels leave bytes for the caller's
/// UTF-8 validation. Failed conversions never produce substituted text.
pub fn decode_charset(body: &[u8], content_type: &[u8]) -> Vec<u8> {
    let Ok((_, params)) = parse_media_type(content_type) else {
        return body.to_vec();
    };
    let Some(label) = params.get(b"charset".as_slice()) else {
        return body.to_vec();
    };
    if label.eq_ignore_ascii_case(b"us-ascii") {
        return if body.is_ascii() {
            body.to_vec()
        } else {
            Vec::new()
        };
    }
    let Some(encoding) = encoding_rs::Encoding::for_label_no_replacement(label) else {
        return body.to_vec();
    };
    if encoding == encoding_rs::UTF_8 {
        return body.to_vec();
    }
    encoding
        .decode_without_bom_handling_and_without_replacement(body)
        .map(|text| text.into_owned().into_bytes())
        .unwrap_or_default()
}
