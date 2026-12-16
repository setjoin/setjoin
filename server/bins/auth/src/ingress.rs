//! Authentication input is validated in full before a handler sees its fields.

use serde::de::Error;
use serde_json::{Map, Value};
use setjoin_http_wire::input::{parse_json, Object};
use std::collections::BTreeMap;

/// Federation requests must not discard malformed fields or collapse repeated names.
pub fn federation_query(uri: &hyper::Uri) -> Option<BTreeMap<String, String>> {
    setjoin_identity::issuance::form(uri.query().unwrap_or_default().as_bytes()).ok()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub email: String,
    pub password: String,
    #[serde(default, rename = "dpop_jwk")]
    pub dpop: Value,
    #[serde(default, rename = "stay_signed_in")]
    pub stay: bool,
    // Accepted independently of the persistent access cookie.
    #[serde(default, rename = "remember_device")]
    _remember_device: bool,
}

pub fn login(raw: &[u8]) -> serde_json::Result<Login> {
    let Object(input): Object<Login> = parse_json(raw)?;
    if !input.dpop.is_null() && !input.dpop.is_object() {
        return Err(serde_json::Error::custom("expected dpop_jwk object"));
    }
    Ok(input)
}

/// Refresh admission and rotation must agree on the entire request.
pub fn refresh_token(raw: &[u8]) -> serde_json::Result<String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Refresh {
        #[serde(default)]
        refresh_token: String,
    }

    let Object(input): Object<Refresh> = parse_json(raw)?;
    Ok(input.refresh_token)
}

/// Extract the string fields used by a route. Additional fields can belong
/// to a subsequent handler (e.g. the email projection before MFA).
pub fn fields(raw: &[u8], names: &[&str]) -> serde_json::Result<BTreeMap<String, String>> {
    let mut values = parse_json::<Map<String, Value>>(raw)?;
    let mut selected = BTreeMap::new();
    for &name in names {
        if let Some(value) = values.remove(name) {
            let Value::String(text) = value else {
                return Err(serde_json::Error::custom("expected string"));
            };
            selected.insert(name.to_owned(), text);
        }
    }
    Ok(selected)
}

#[derive(Clone, Copy)]
pub enum Field {
    Text,
    Integer,
    Object,
    Bool,
}

/// A projection (e.g. PushSubscription endpoint or device id) may have
/// other members. The full document must still be valid and unambiguous.
pub fn typed_fields(raw: &[u8], known: &[(&str, Field)]) -> serde_json::Result<Map<String, Value>> {
    typed_fields_impl(raw, known, false)
}

pub fn closed_fields(
    raw: &[u8],
    known: &[(&str, Field)],
) -> serde_json::Result<Map<String, Value>> {
    typed_fields_impl(raw, known, true)
}

fn typed_fields_impl(
    raw: &[u8],
    known: &[(&str, Field)],
    closed: bool,
) -> serde_json::Result<Map<String, Value>> {
    let mut values = parse_json::<Map<String, Value>>(raw)?;
    let mut selected = Map::new();
    for &(name, kind) in known {
        let Some(value) = values.remove(name) else {
            continue;
        };
        let valid = match kind {
            Field::Text => value.is_string(),
            Field::Integer => value.is_i64(),
            Field::Object => value.is_object() || value.is_null(),
            Field::Bool => value.is_boolean(),
        };
        if !valid {
            return Err(serde_json::Error::custom("invalid field type"));
        }
        selected.insert(name.to_owned(), value);
    }
    if closed && !values.is_empty() {
        return Err(serde_json::Error::custom("unknown field"));
    }
    Ok(selected)
}

pub fn exact(raw: &[u8]) -> bool {
    setjoin_http_wire::input::json_text(raw).is_ok()
}
