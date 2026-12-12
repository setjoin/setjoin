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
    let bytes = read_body(request, cap).await.map_err(|_| ())?;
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
    first_json(&bounded_json_text(request, cap).await?)
}

fn first_json<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, ()> {
    serde_json::Deserializer::from_str(text)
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

pub mod time;

pub fn lower(value: &str) -> String {
    value
        .chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}
pub fn domain(value: &str) -> Result<(), &'static str> {
    if value.is_empty() {
        return Err("domain must not be empty");
    }
    if value.len() > 253 {
        return Err("domain exceeds 253 characters");
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("domain contains control character");
    }
    if !value.contains('.') {
        return Err("domain must contain at least one dot");
    }
    for label in value.split('.') {
        if label.is_empty() {
            return Err("domain label must not be empty");
        }
        if label.len() > 63 {
            return Err("domain label exceeds 63 characters");
        }
        if label.starts_with('-') {
            return Err("domain label starts with hyphen");
        }
        if label.ends_with('-') {
            return Err("domain label ends with hyphen");
        }
        if !label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err("domain label contains invalid character");
        }
    }
    Ok(())
}

/// Collect data frames up to the supplied byte limit, rejecting transport and size errors.
pub async fn read_body(
    r: &mut Request<impl Body<Data = Bytes> + Unpin>,
    cap: usize,
) -> Result<Vec<u8>, u16> {
    let mut out = Vec::new();
    while let Some(frame) = r.body_mut().frame().await {
        if let Ok(data) = frame.map_err(|_| 400u16)?.into_data() {
            if data.len() > cap - out.len() {
                return Err(413);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

/// Return the first value without trimming. Callers decide which headers
/// accept surrounding whitespace and how to handle an absent value.
pub fn header_text<B>(request: &Request<B>, name: &str) -> String {
    request
        .headers()
        .get(name)
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .unwrap_or_default()
}

async fn read_prefix(
    request: &mut Request<impl Body<Data = Bytes> + Unpin>,
    limit: usize,
) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    while out.len() < limit {
        let Some(frame) = request.body_mut().frame().await else {
            break;
        };
        if let Ok(data) = frame.map_err(|_| ())?.into_data() {
            out.extend_from_slice(&data[..data.len().min(limit - out.len())]);
        }
    }
    Ok(out)
}

/// Read through one byte past the cap so a handler can distinguish an
/// incomplete first object from trailing data after a complete object.
#[expect(
    clippy::result_unit_err,
    reason = "The cap result distinguishes excess data. The only error is a transport failure."
)]
pub async fn read_capped(
    request: &mut Request<impl Body<Data = Bytes> + Unpin>,
    cap: usize,
) -> Result<(Vec<u8>, bool), ()> {
    let mut bytes = read_prefix(request, cap.saturating_add(1)).await?;
    let over = bytes.len() > cap;
    bytes.truncate(cap);
    Ok((bytes, over))
}

/// Decode one value from a limited reader. Legacy endpoints using Go's
/// `io.LimitReader` stop at the cap even when additional frames follow.
#[expect(
    clippy::result_unit_err,
    reason = "Legacy handlers report malformed and interrupted first values identically."
)]
pub async fn read_prefix_json<T: serde::de::DeserializeOwned>(
    request: &mut Request<impl Body<Data = Bytes> + Unpin>,
    cap: usize,
) -> Result<T, ()> {
    let bytes = read_prefix(request, cap).await?;
    first_json(&go_json_text(&bytes))
}

/// Parse a bounded multipart form after validating its declared boundary.
#[cfg(feature = "multipart")]
#[expect(
    clippy::result_unit_err,
    reason = "Malformed forms, oversized bodies and transport failures all reject the upload."
)]
pub async fn read_multipart(
    request: &mut Request<impl Body<Data = Bytes> + Unpin>,
    cap: usize,
) -> Result<multer::Multipart<'static>, ()> {
    let content_type = request
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .ok_or(())?;
    let boundary = multer::parse_boundary(content_type).map_err(|_| ())?;
    let bytes = read_body(request, cap).await.map_err(|_| ())?;
    let stream =
        futures_util::stream::once(
            async move { Ok::<_, std::convert::Infallible>(Bytes::from(bytes)) },
        );
    Ok(multer::Multipart::new(stream, boundary))
}

/// A Go JSON object keeps repeated keys in input order and accepts null as empty.
pub struct Fields(pub Vec<(String, Box<serde_json::value::RawValue>)>);
impl<'de> serde::Deserialize<'de> for Fields {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> serde::de::Visitor<'de> for Object {
            type Value = Fields;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object or null")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Fields, E> {
                Ok(Fields(Vec::new()))
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Fields, M::Error> {
                let mut fields = Vec::new();
                while let Some(k) = map.next_key::<String>()? {
                    fields.push((k, map.next_value()?));
                }
                Ok(Fields(fields))
            }
        }
        d.deserialize_any(Object)
    }
}

/// Uppercase spelling for receivers using Go's folded field names as map keys.
pub fn fold_upper(key: &str) -> String {
    let mut folded = fold(key);
    folded.make_ascii_uppercase();
    folded
}

/// Non-null scalar updates are applied in input order, including type checks.
fn scalar<T: serde::de::DeserializeOwned + Default>(fields: &Fields, key: &str) -> Result<T, ()> {
    let mut value = T::default();
    for (k, v) in &fields.0 {
        if fold_upper(k) == key && v.get() != "null" {
            value = serde_json::from_str(v.get()).map_err(|_| ())?;
        }
    }
    Ok(value)
}

#[expect(
    clippy::result_unit_err,
    reason = "Typed field decoders expose one invalid-value result to callers."
)]
pub fn text_field(fields: &Fields, key: &str) -> Result<String, ()> {
    scalar(fields, key)
}

#[expect(
    clippy::result_unit_err,
    reason = "Typed field decoders expose one invalid-value result to callers."
)]
pub fn number_field(fields: &Fields, key: &str) -> Result<i64, ()> {
    scalar(fields, key)
}
