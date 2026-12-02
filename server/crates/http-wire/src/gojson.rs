//! Go `encoding/json` and `html` wire escaping, compaction, and key folding (#681).

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt};

/// `encoding/json`'s HTML-safe escaping of an already serialized JSON document or string content.
pub fn go_escape(text: &str) -> String {
    text.replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Go's `json.Encoder` output for a `serde_json::Value` (HTML-escaped + trailing newline).
pub fn go_json(value: &serde_json::Value) -> String {
    go_escape(&serde_json::to_string(value).unwrap_or_else(|_| "null".into())) + "\n"
}

/// What Go's `json.Encoder` writes for a `json.RawMessage`: compacted without
/// reordering or re-escaping existing escapes, with `<`, `>`, `&`, U+2028, U+2029
/// inside strings written as `\u003c`, `\u003e`, `\u0026`, `\u2028`, `\u2029`.
/// Returns `None` when `raw` is not valid JSON.
pub fn go_compact(raw: &str) -> Option<String> {
    serde_json::from_str::<&serde_json::value::RawValue>(raw).ok()?;
    let (mut out, mut in_str, mut esc) = (String::with_capacity(raw.len()), false, false);
    for ch in raw.chars() {
        if !in_str {
            if ch == '"' {
                in_str = true;
                out.push(ch);
            } else if !ch.is_ascii_whitespace() {
                out.push(ch);
            }
            continue;
        }
        if esc {
            esc = false;
            out.push(ch);
            continue;
        }
        match ch {
            '\\' => {
                esc = true;
                out.push(ch);
            }
            '"' => {
                in_str = false;
                out.push(ch);
            }
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    Some(out)
}

/// Go's `encoding/json` UTF-8 sanitization: replaces each malformed UTF-8 byte
/// with U+FFFD (Go's byte-by-byte replacement rune behavior).
pub fn go_utf8(mut input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len());
    loop {
        match std::str::from_utf8(input) {
            Ok(s) => {
                out.push_str(s);
                return out;
            }
            Err(e) => {
                let at = e.valid_up_to();
                out.push_str(std::str::from_utf8(&input[..at]).expect("validated prefix"));
                out.push('\u{fffd}');
                input = &input[at + 1..];
            }
        }
    }
}

/// Go's `encoding/json` input byte preprocessing: replaces each malformed UTF-8
/// byte and unpaired UTF-16 `\uD800`..`\uDFFF` escape with U+FFFD while
/// leaving JSON syntax errors intact for the strict decoder.
pub fn go_json_bytes(input: &[u8]) -> Vec<u8> {
    fn escape(bytes: &[u8], at: usize) -> Option<u16> {
        if bytes.get(at..at + 2)? != b"\\u" {
            return None;
        }
        u16::from_str_radix(std::str::from_utf8(bytes.get(at + 2..at + 6)?).ok()?, 16).ok()
    }
    let text = go_utf8(input);
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let (mut i, mut quoted) = (0, false);
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            quoted = !quoted;
            out.push(b);
            i += 1;
            continue;
        }
        if quoted && b == b'\\' {
            if let Some(code) = escape(bytes, i) {
                if (0xd800..=0xdbff).contains(&code) {
                    if escape(bytes, i + 6).is_some_and(|n| (0xdc00..=0xdfff).contains(&n)) {
                        out.extend_from_slice(&bytes[i..i + 12]);
                        i += 12;
                        continue;
                    } else {
                        out.extend_from_slice(b"\\ufffd");
                        i += 6;
                        continue;
                    }
                } else if (0xdc00..=0xdfff).contains(&code) {
                    out.extend_from_slice(b"\\ufffd");
                    i += 6;
                    continue;
                }
            }
            out.push(b);
            i += 1;
            if let Some(next) = bytes.get(i) {
                out.push(*next);
                i += 1;
            }
            continue;
        }
        out.push(b);
        i += 1;
    }
    out
}

/// Go's `encoding/json` case-folding for struct field matching (`ſ` -> `s`, `K` -> `k`, ASCII lowercase).
pub fn fold(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'ſ' => 's',
            'K' => 'k',
            _ => c.to_ascii_lowercase(),
        })
        .collect()
}

/// Go's `html.EscapeString` (`&`, `<`, `>`, `"`, `'`).
pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

/// Go's `html/template` HTML escaper (text and quoted-attribute contexts; also escapes `\0` and `+`).
pub fn html_template_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\0' => out.push('\u{FFFD}'),
            '"' => out.push_str("&#34;"),
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '+' => out.push_str("&#43;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

/// Read up to `cap` bytes from a streaming `hyper::Request` body and deserialize
/// with `go_json_bytes` preprocessing.
pub async fn read_json_body<E, T: serde::de::DeserializeOwned>(
    r: &mut hyper::Request<BoxBody<Bytes, E>>,
    cap: usize,
) -> Result<T, ()> {
    let mut bytes = Vec::new();
    while let Some(frame) = r.body_mut().frame().await {
        let frame = frame.map_err(|_| ())?;
        if let Ok(data) = frame.into_data() {
            if data.len() > cap.saturating_sub(bytes.len()) {
                return Err(());
            }
            bytes.extend_from_slice(&data);
        }
    }
    serde_json::from_slice(&go_json_bytes(&bytes)).map_err(|_| ())
}

/// Read up to `cap` bytes from a streaming `hyper::Request` body and decode only
/// the first JSON value (trailing bytes ignored, matching `json.NewDecoder(r.Body).Decode`).
pub async fn read_json_first<E, T: serde::de::DeserializeOwned>(
    r: &mut hyper::Request<BoxBody<Bytes, E>>,
    cap: usize,
) -> Result<T, ()> {
    let mut bytes = Vec::new();
    while let Some(frame) = r.body_mut().frame().await {
        let frame = frame.map_err(|_| ())?;
        if let Ok(data) = frame.into_data() {
            if data.len() > cap.saturating_sub(bytes.len()) {
                return Err(());
            }
            bytes.extend_from_slice(&data);
        }
    }
    let fixed = go_json_bytes(&bytes);
    match serde_json::Deserializer::from_slice(&fixed)
        .into_iter::<T>()
        .next()
    {
        Some(Ok(value)) => Ok(value),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_escape_and_compact_match_encoding_json() {
        assert_eq!(
            go_escape("a<b>&c\u{2028}\u{2029}"),
            "a\\u003cb\\u003e\\u0026c\\u2028\\u2029"
        );
        assert_eq!(
            go_compact(r#"{"type": "x", "description": "a <b> & \"c\"   d"}"#).as_deref(),
            Some(r#"{"type":"x","description":"a \u003cb\u003e \u0026 \"c\"   d"}"#)
        );
        assert_eq!(go_compact("{bad"), None);
    }

    #[test]
    fn go_json_bytes_and_fold_match_go_decoder() {
        assert_eq!(go_utf8(&[b'a', 0xff, 0xfe, b'b']), "a\u{fffd}\u{fffd}b");
        assert_eq!(
            String::from_utf8(go_json_bytes(br#"{"k":"\ud800\ud83d\ude00"}"#)).unwrap(),
            r#"{"k":"\ufffd\ud83d\ude00"}"#
        );
        assert_eq!(fold("ſomeKey"), "somekey");
    }

    #[test]
    fn html_escapers_match_go_stdlib_and_template() {
        assert_eq!(
            html_escape("a&b<c>\"d'e+f\0"),
            "a&amp;b&lt;c&gt;&#34;d&#39;e+f\0"
        );
        assert_eq!(
            html_template_escape("a&b<c>\"d'e+f\0"),
            "a&amp;b&lt;c&gt;&#34;d&#39;e&#43;f\u{fffd}"
        );
    }
}
