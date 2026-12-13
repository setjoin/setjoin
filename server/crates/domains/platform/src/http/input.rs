//! Platform system feature request documents.

use setjoin_http_wire::input::Object;
use std::collections::BTreeMap;

pub(crate) const BOUNDED: &str = "request must be bounded JSON with only documented fields";
pub(crate) const ONE_OBJECT: &str = "request must contain one JSON object";

pub(crate) async fn strict<T: serde::de::DeserializeOwned>(
    r: &mut hyper::Request<super::Body>,
    cap: usize,
) -> Result<T, &'static str> {
    setjoin_http_wire::input::read_bounded_json::<Object<T>>(r, cap)
        .await
        .map(|Object(body)| body)
        .map_err(|error| match error {
            setjoin_http_wire::input::JsonBodyError::Trailing => ONE_OBJECT,
            _ => BOUNDED,
        })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnabledBody {
    pub enabled: Option<bool>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModeBody {
    pub mode: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sod {
    pub enabled: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Jit {
    #[serde(rename = "defaultMaxDurationMinutes")]
    pub minutes: i32,
    #[serde(rename = "defaultRequireJustification")]
    pub required: bool,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WelcomeTest {
    pub locale: String,
    pub subject: String,
    pub body_text: String,
    pub body_html: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct LocaleBody {
    pub subject: String,
    pub body_text: String,
    pub body_html: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WelcomeBody {
    pub enabled: bool,
    #[serde(default)]
    pub default_locale: String,
    pub locales: Option<BTreeMap<String, Object<LocaleBody>>>,
}

/// Preserve a supplied literal null as a configuration reset, distinct
/// from omitting the field when patching an authentication method.
fn raw_config<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let raw: Box<serde_json::value::RawValue> = serde::Deserialize::deserialize(d)?;
    Ok(Some(raw.get().to_owned()))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthPatch {
    pub enabled: Option<bool>,
    pub priority: Option<i32>,
    #[serde(default, deserialize_with = "raw_config")]
    pub config: Option<String>,
}
