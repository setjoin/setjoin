//! Go `url.ParseQuery` and percent-decoding primitives (#681).

use crate::gojson::go_utf8;

/// Percent-decode a URL path segment (Go `url.PathUnescape` permissive byte decode:
/// leaves invalid `%` sequences literal).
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
pub fn decode_query_component_strict(raw: &str) -> Result<String, ()> {
    let bytes = decode_query_component_bytes(raw).ok_or(())?;
    String::from_utf8(bytes).map_err(|_| ())
}

/// Go's `url.ParseQuery`: pairs in order, pairs containing `;` or invalid escapes
/// are dropped and set the `bad` flag to `true`.
pub fn parse_query(raw: Option<&str>) -> (Vec<(String, String)>, bool) {
    let (mut pairs, mut bad) = (Vec::new(), false);
    for pair in raw.unwrap_or("").split('&') {
        if pair.is_empty() {
            continue;
        }
        if pair.contains(';') {
            bad = true;
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let (Some(key), Some(value)) = (decode_query_component(key), decode_query_component(value))
        else {
            bad = true;
            continue;
        };
        pairs.push((key, value));
    }
    (pairs, bad)
}

/// Go's `r.URL.Query().Get(name)` returning the first matching decoded `String`.
pub fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    for pair in query?.split('&') {
        if pair.is_empty() || pair.contains(';') {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let (Some(key), Some(value)) = (decode_query_component(key), decode_query_component(value))
        else {
            continue;
        };
        if key == name {
            return Some(value);
        }
    }
    None
}

/// Go's `r.URL.Query().Get(name)` returning raw decoded bytes (preserves non-UTF8).
pub fn query_param_bytes(query: &str, name: &str) -> Option<Vec<u8>> {
    for pair in query.split('&') {
        if pair.is_empty() || pair.contains(';') {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let (Some(key), Some(value)) = (
            decode_query_component_bytes(key),
            decode_query_component_bytes(value),
        ) else {
            continue;
        };
        if key == name.as_bytes() {
            return Some(value);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_query_and_query_param_match_go_url_parse_query() {
        let (pairs, bad) = parse_query(Some("a=1;b&token=x%2By+z&token=2"));
        assert!(bad);
        assert_eq!(
            pairs,
            vec![
                ("token".into(), "x+y z".into()),
                ("token".into(), "2".into())
            ]
        );
        assert_eq!(
            query_param(Some("a=1;b&token=x%2By+z&token=2"), "token").as_deref(),
            Some("x+y z")
        );
        assert_eq!(
            query_param_bytes("token=%zz&token=ok", "token"),
            Some(b"ok".to_vec())
        );
        assert_eq!(decode_query_component_strict("a+b%20c"), Ok("a b c".into()));
        assert_eq!(decode_query_component_strict("%zz"), Err(()));
        assert_eq!(unescape_percent("a%2Fb%zz"), b"a/b%zz".to_vec());
    }
}
