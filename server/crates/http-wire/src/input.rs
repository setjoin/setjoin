//! Go-compatible request JSON and field matching.

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{body::Body, Request};

use crate::go_utf8;

/// Replace isolated UTF-16 escape sequences inside JSON strings. Preserve paired
/// surrogates, escaped backslashes and malformed syntax for the JSON decoder.
pub fn go_json_text(input: &[u8]) -> String {
    let text = go_utf8(input);
    let bytes = text.as_bytes();
    let code_unit = |at: usize| -> Option<u16> {
        if bytes.get(at..at + 2)? != b"\\u" {
            return None;
        }
        let digits = bytes.get(at + 2..at + 6)?;
        u16::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
    };
    let mut out = String::new();
    let (mut i, mut start, mut quoted) = (0, 0, false);
    while i < bytes.len() {
        match bytes[i] {
            b'"' => quoted = !quoted,
            b'\\' if quoted => {
                if let Some(unit) = code_unit(i) {
                    if (0xd800..=0xdbff).contains(&unit)
                        && code_unit(i + 6).is_some_and(|next| (0xdc00..=0xdfff).contains(&next))
                    {
                        i += 12;
                        continue;
                    }
                    if (0xd800..=0xdfff).contains(&unit) {
                        out.push_str(&text[start..i]);
                        out.push_str("\\ufffd");
                        i += 6;
                        start = i;
                        continue;
                    }
                }
                i += 2;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    if start == 0 {
        text
    } else {
        out.push_str(&text[start..]);
        out
    }
}

pub fn go_json_bytes(input: &[u8]) -> Vec<u8> {
    go_json_text(input).into_bytes()
}

async fn bounded_json_text(
    request: &mut Request<impl Body<Data = Bytes> + Unpin>,
    cap: usize,
) -> Result<String, ()> {
    let mut bytes = Vec::new();
    while let Some(frame) = request.body_mut().frame().await {
        if let Ok(data) = frame.map_err(|_| ())?.into_data() {
            if data.len() > cap - bytes.len() {
                return Err(());
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(go_json_text(&bytes))
}

/// Read one complete JSON document. Trailing non-whitespace is invalid.
#[expect(
    clippy::result_unit_err,
    reason = "Gateway callers expose a single invalid-body result for transport, size and JSON failures."
)]
pub async fn read_json_body<T: serde::de::DeserializeOwned>(
    request: &mut Request<impl Body<Data = Bytes> + Unpin>,
    cap: usize,
) -> Result<T, ()> {
    serde_json::from_str(&bounded_json_text(request, cap).await?).map_err(|_| ())
}

/// Read and bound the entire transport body, then decode only its first JSON value.
#[expect(
    clippy::result_unit_err,
    reason = "The admin decoders expose a single invalid-body result for transport, size and first-value failures."
)]
pub async fn read_first_json<T: serde::de::DeserializeOwned>(
    request: &mut Request<impl Body<Data = Bytes> + Unpin>,
    cap: usize,
) -> Result<T, ()> {
    let text = bounded_json_text(request, cap).await?;
    serde_json::Deserializer::from_str(&text)
        .into_iter::<T>()
        .next()
        .ok_or(())?
        .map_err(|_| ())
}

/// Compact a valid raw JSON document with Go escaping and preserve numeric literals.
pub fn go_compact(raw: &str) -> Option<String> {
    // Go compacts RawMessage lexically; valid PostgreSQL numeric values may
    // exceed every machine-number range. Validate without materializing them.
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

/// Fold a struct field against its ASCII names using Go's case equivalences.
pub fn fold(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'ſ' => 's',
            'K' => 'k',
            _ => c.to_ascii_lowercase(),
        })
        .collect()
}
