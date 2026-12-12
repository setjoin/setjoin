//! Percent decoding for HTTP path segments and query pairs.

pub use setjoin_edge_contract::routes::unescape_percent;

/// Decode the mounted path used in audit records and Problem instances.
/// Strip only an actual `/api` mount, before interpreting percent escapes.
pub fn segment_path(path: &str) -> String {
    let path = path
        .strip_prefix("/api")
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        .unwrap_or(path);
    path_text(path)
}

/// The router rejects invalid text before invoking a handler. If formatting
/// an unvalidated path for diagnostics, retain its literal escapes on failure.
pub fn path_text(raw: &str) -> String {
    String::from_utf8(unescape_percent(raw)).unwrap_or_else(|_| raw.to_owned())
}

/// Validate a textual path or query before route dispatch. Opaque byte
/// consumers can still opt into the byte-oriented helpers below.
pub fn valid_url_text(raw: &str) -> bool {
    !raw.contains('%') || decode_query_component(raw).is_some()
}

/// Split the raw path before decoding the selected segment.
pub fn segment(path: &str, index: usize) -> String {
    path_text(path.split('/').nth(index).unwrap_or(""))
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

/// Percent escapes and decoded UTF-8 must both be valid.
pub fn decode_query_component(value: &str) -> Option<String> {
    String::from_utf8(decode_query_component_bytes(value)?).ok()
}

/// Strictly decode one URL query component into valid UTF-8, returning `Err(())`
/// on invalid `%` escapes or invalid UTF-8.
#[expect(
    clippy::result_unit_err,
    reason = "The chat query parser maps malformed escapes and invalid UTF-8 to the same unit error."
)]
pub fn decode_query_component_strict(raw: &str) -> Result<String, ()> {
    decode_query_component(raw).ok_or(())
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
        match pair(field).and_then(|(key, value)| {
            Some((String::from_utf8(key).ok()?, String::from_utf8(value).ok()?))
        }) {
            Some(pair) => pairs.push(pair),
            None => malformed = true,
        }
    }
    (pairs, malformed)
}

/// Return the first matching field only if its value is valid UTF-8.
pub fn query_param(raw: Option<&str>, name: &str) -> Option<String> {
    String::from_utf8(query_param_bytes(raw?, name)?).ok()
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
