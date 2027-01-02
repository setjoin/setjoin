//! Bounded HTTP JSON requests with exact field names.

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{body::Body, Request};
use serde::de::{Deserialize, Error};
use setjoin_contracts::json::Document;
pub use setjoin_contracts::json::{json_text, parse_json, Object};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsonBodyError {
    Invalid,
    TooLarge,
    Trailing,
}

/// Read one complete document. Some endpoints distinguish a size violation or
/// a second value from a malformed body in their public error contract.
pub async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    request: &mut Request<impl Body<Data = Bytes> + Unpin>,
    cap: usize,
) -> Result<T, JsonBodyError> {
    use JsonBodyError::{Invalid, TooLarge, Trailing};
    let bytes =
        read_body(request, cap).await.map_err(
            |status| {
                if status == 413 {
                    TooLarge
                } else {
                    Invalid
                }
            },
        )?;
    let mut decoder = serde_json::Deserializer::from_slice(&bytes);
    Document::deserialize(&mut decoder).map_err(|_| Invalid)?;
    decoder.end().map_err(|_| Trailing)?;
    serde_json::from_slice(&bytes).map_err(|_| Invalid)
}

#[expect(
    clippy::result_unit_err,
    reason = "These callers expose the same invalid-body response for size, framing and JSON errors."
)]
pub async fn read_json_body<T: serde::de::DeserializeOwned>(
    request: &mut Request<impl Body<Data = Bytes> + Unpin>,
    cap: usize,
) -> Result<T, ()> {
    read_bounded_json(request, cap).await.map_err(|_| ())
}

/// Read a command with named fields. Use `read_json_body` for endpoints
/// whose API explicitly takes a list or a scalar.
#[expect(
    clippy::result_unit_err,
    reason = "These handlers report a single invalid request body response."
)]
pub async fn read_json_object<T: serde::de::DeserializeOwned>(
    request: &mut Request<impl Body<Data = Bytes> + Unpin>,
    cap: usize,
) -> Result<T, ()> {
    read_json_body::<Object<T>>(request, cap).await.map(|o| o.0)
}

/// Compact JSON without rounding large PostgreSQL numbers or rewriting strings.
pub fn compact_json(raw: &str) -> Option<String> {
    if serde_json::from_str::<Document>(raw).is_err() {
        // RawValue accepts numbers outside f64 range but skips decoded key
        // and Unicode checks. Verify syntax first, then recheck the document
        // with only number tokens replaced. Always emit the original spelling.
        serde_json::from_str::<&serde_json::value::RawValue>(raw).ok()?;
        let masked = compact_tokens(raw, true);
        serde_json::from_str::<Document>(&masked).ok()?;
    }
    Some(compact_jsonb(raw))
}

/// Strip whitespace outside strings in already valid PostgreSQL JSONB text.
/// This does no validation. Use compact_json for unverified text.
pub fn compact_jsonb(raw: &str) -> String {
    compact_tokens(raw, false)
}

fn compact_tokens(raw: &str, mask_numbers: bool) -> String {
    let (mut out, mut in_str, mut esc) = (String::with_capacity(raw.len()), false, false);
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if !in_str {
            if ch == '"' {
                in_str = true;
                out.push(ch);
            } else if mask_numbers && matches!(ch, '-' | '0'..='9') {
                out.push('0');
                chars = chars
                    .as_str()
                    .trim_start_matches(|c| matches!(c, '0'..='9' | '.' | 'e' | 'E' | '+' | '-'))
                    .chars();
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
            _ => out.push(ch),
        }
    }
    out
}

pub mod time;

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
        .and_then(|value| std::str::from_utf8(value.as_bytes()).ok())
        .map(str::to_owned)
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
    let mut types = request
        .headers()
        .get_all(hyper::header::CONTENT_TYPE)
        .iter();
    let content_type = types.next().ok_or(())?.to_str().map_err(|_| ())?;
    if types.next().is_some() {
        return Err(());
    }
    let boundary = multer::parse_boundary(content_type).map_err(|_| ())?;
    // RFC 2046 section 5.1.1 applies to the unquoted delimiter value.
    if !(1..=70).contains(&boundary.len())
        || boundary.ends_with(' ')
        || !boundary
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b))
    {
        return Err(());
    }
    let bytes = read_body(request, cap).await.map_err(|_| ())?;
    let stream =
        futures_util::stream::once(
            async move { Ok::<_, std::convert::Infallible>(Bytes::from(bytes)) },
        );
    Ok(multer::Multipart::new(stream, boundary))
}

/// An object of exact, unique field names in input order with raw JSON values.
pub struct Fields(pub Vec<(String, Box<serde_json::value::RawValue>)>);
impl<'de> serde::Deserialize<'de> for Fields {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> serde::de::Visitor<'de> for Object {
            type Value = Fields;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Fields, M::Error> {
                let mut fields = Vec::new();
                let mut seen = HashSet::new();
                while let Some(k) = map.next_key::<String>()? {
                    if !seen.insert(k.clone()) {
                        return Err(M::Error::custom("duplicate object key"));
                    }
                    fields.push((k, map.next_value()?));
                }
                Ok(Fields(fields))
            }
        }
        d.deserialize_any(Object)
    }
}

/// An omitted scalar uses the endpoint default. Explicit null is a type error.
fn scalar<T: serde::de::DeserializeOwned + Default>(fields: &Fields, key: &str) -> Result<T, ()> {
    match fields.0.iter().find(|(name, _)| name == key) {
        Some((_, value)) => serde_json::from_str(value.get()).map_err(|_| ()),
        None => Ok(T::default()),
    }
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
