//! Go `url.ParseQuery` and percent-decoding primitives (#681).

use crate::go_utf8;

/// Decode valid percent escapes in a gateway path. Malformed escapes and plus signs stay literal.
pub fn unescape_percent(segment: &str) -> Vec<u8> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(a), Some(b)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push((a * 16 + b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Decode the mounted path used in audit records and Problem instances.
/// Strip only an actual `/api` mount, before interpreting percent escapes.
pub fn segment_path(path: &str) -> String {
    let path = path
        .strip_prefix("/api")
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        .unwrap_or(path);
    go_utf8(&unescape_percent(path))
}

/// Go's `r.PathValue` splits the raw path before decoding the selected segment.
pub fn segment(path: &str, index: usize) -> String {
    go_utf8(&unescape_percent(path.split('/').nth(index).unwrap_or("")))
}

/// Decode one URL query component (`+` -> space, `%XX` -> byte), returning `None`
/// on invalid `%` escapes.
pub fn decode_query_component_bytes(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let hi = (*bytes.get(i + 1)? as char).to_digit(16)?;
                let lo = (*bytes.get(i + 2)? as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(out)
}

/// Decode one URL query component into a `String` using Go's `go_utf8` replacement
/// for invalid UTF-8 bytes; returns `None` on invalid `%` escapes.
pub fn decode_query_component(value: &str) -> Option<String> {
    decode_query_component_bytes(value).map(|bytes| go_utf8(&bytes))
}

/// Strictly decode one URL query component into valid UTF-8, returning `Err(())`
/// on invalid `%` escapes or invalid UTF-8.
#[expect(
    clippy::result_unit_err,
    reason = "The chat query parser maps malformed escapes and invalid UTF-8 to the same unit error."
)]
pub fn decode_query_component_strict(raw: &str) -> Result<String, ()> {
    let bytes = decode_query_component_bytes(raw).ok_or(())?;
    String::from_utf8(bytes).map_err(|_| ())
}

/// Decode the key and value of a nonempty pair. A literal semicolon invalidates
/// the whole pair under Go's url.ParseQuery contract.
fn pair(raw: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    if raw.contains(';') {
        return None;
    }
    let (key, value) = raw.split_once('=').unwrap_or((raw, ""));
    Some((
        decode_query_component_bytes(key)?,
        decode_query_component_bytes(value)?,
    ))
}

/// Return decoded pairs in encounter order and whether any pair was malformed.
pub fn parse_query(raw: Option<&str>) -> (Vec<(String, String)>, bool) {
    let mut pairs = Vec::new();
    let mut malformed = false;
    for field in raw.unwrap_or("").split('&').filter(|f| !f.is_empty()) {
        match pair(field) {
            Some((key, value)) => pairs.push((go_utf8(&key), go_utf8(&value))),
            None => malformed = true,
        }
    }
    (pairs, malformed)
}

/// Return the first matching decoded field, replacing invalid UTF-8 bytes.
pub fn query_param(raw: Option<&str>, name: &str) -> Option<String> {
    raw?.split('&')
        .filter(|f| !f.is_empty())
        .filter_map(pair)
        .find(|(key, _)| go_utf8(key) == name)
        .map(|(_, value)| go_utf8(&value))
}

/// Return the first matching field as raw bytes, including non-UTF-8 values.
pub fn query_param_bytes(raw: &str, name: &str) -> Option<Vec<u8>> {
    raw.split('&')
        .filter(|f| !f.is_empty())
        .filter_map(pair)
        .find(|(key, _)| key == name.as_bytes())
        .map(|(_, value)| value)
}

/// `strconv.Atoi`/`ParseInt` with the error ignored: syntax errors give 0 and
/// range errors saturate.
pub fn atoi(text: &str) -> i64 {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    match digits.parse::<i64>() {
        Ok(n) if negative => -n,
        Ok(n) => n,
        Err(_) if negative => i64::MIN,
        Err(_) => i64::MAX,
    }
}
