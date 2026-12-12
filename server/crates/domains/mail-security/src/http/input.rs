//! Mail security JSON request types. Field names are exact.

use setjoin_http_wire::input::read_json_object;

fn pattern_id<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<(), D::Error> {
    let id: i64 = serde::Deserialize::deserialize(decoder)?;
    if id <= 0 {
        return Err(serde::de::Error::custom("expected a positive pattern id"));
    }
    Ok(())
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SenderList {
    pub safe: Option<Vec<String>>,
    pub blocked: Option<Vec<String>>,
    #[serde(rename = "expectedGeneration")]
    pub expected_generation: String,
    #[serde(rename = "operationId")]
    pub operation_id: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sender {
    pub sender: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct External {
    pub enabled: Option<bool>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Report {
    #[serde(rename = "emailId")]
    pub email_id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub note: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsPolicy {
    #[serde(rename = "enforce_domains")]
    pub enforce: Option<Vec<String>>,
    #[serde(rename = "skip_domains")]
    pub skip: Option<Vec<String>>,
    pub pqc_enabled: Option<bool>,
    #[serde(rename = "global_mode")]
    pub mode: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DlpPattern {
    // The full replacement allocates fresh IDs. Validate a returned ID but never use it as authority.
    #[serde(rename = "id", default, deserialize_with = "pattern_id")]
    _id: (),
    pub name: String,
    pub regex: String,
    pub severity: String,
    pub enabled: bool,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AntiPhishBody {
    #[serde(rename = "display_name_enabled")]
    pub display_name: bool,
    #[serde(rename = "lookalike_enabled")]
    pub lookalike: bool,
    #[serde(rename = "contact_graph_enabled")]
    pub contact_graph: bool,
    pub strict_mode: bool,
    #[serde(rename = "exclusion_domains")]
    pub domains: Option<Vec<String>>,
    #[serde(rename = "exclusion_users")]
    pub users: Option<Vec<String>>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LinkClaims {
    #[serde(rename = "u")]
    pub url: String,
    #[serde(rename = "m")]
    pub message_id: String,
    #[serde(rename = "b")]
    pub mailbox: i64,
    #[serde(rename = "e")]
    pub expires: i64,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IpRule {
    pub cidr: String,
    pub action: String,
    pub description: String,
    #[serde(rename = "expiresAt")]
    pub expires: Option<String>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ControlAction {
    #[serde(rename = "mailboxId")]
    pub mailbox_id: String,
    #[serde(rename = "messageId")]
    pub message_id: String,
    #[serde(rename = "receivedAt")]
    pub received_at: String,
    #[serde(rename = "operationId")]
    pub operation_id: String,
    pub action: String,
    #[serde(rename = "expectedGeneration")]
    pub expected_generation: String,
    #[serde(rename = "targetOperationId")]
    pub target_operation_id: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SpamTrain {
    pub user_id: i64,
    pub message_id: i64,
    pub is_spam: bool,
}

pub(super) async fn request<T: serde::de::DeserializeOwned>(
    r: &mut hyper::Request<super::Body>,
) -> Result<T, ()> {
    read_json_object(r, 1 << 20).await
}

pub async fn strict_one<T: serde::de::DeserializeOwned>(
    r: &mut hyper::Request<super::Body>,
) -> Result<T, bool> {
    one_capped(r, 64 << 10).await
}

pub async fn one_capped<T: serde::de::DeserializeOwned>(
    r: &mut hyper::Request<super::Body>,
    cap: usize,
) -> Result<T, bool> {
    setjoin_http_wire::input::read_bounded_json::<setjoin_http_wire::input::Object<T>>(r, cap)
        .await
        .map(|v| v.0)
        .map_err(|error| match error {
            setjoin_http_wire::input::JsonBodyError::Trailing => false,
            _ => true,
        })
}

pub fn normalize_sender(raw: &str) -> String {
    let value = raw.trim().to_lowercase();
    if valid_email(&value) {
        value
    } else {
        String::new()
    }
}

fn valid_email(email: &str) -> bool {
    if email.is_empty() || email.len() > 254 {
        return false;
    }
    if email.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if let Some(at) = email.rfind('@').filter(|at| *at >= 1) {
        let local = &email[..at];
        if local.contains("..") || local.starts_with('.') || local.ends_with('.') {
            return false;
        }
    }
    let parse = |text: &str| -> Option<String> {
        match mailparse::addrparse(text).ok()?.as_slice() {
            [mailparse::MailAddr::Single(a)] => Some(a.addr.clone()),
            _ => None,
        }
    };
    let address = match parse(email) {
        Some(a) => a,
        None if !email.starts_with('<') => match parse(&format!("<{email}>")) {
            Some(a) => a,
            None => return false,
        },
        None => return false,
    };
    let Some(at) = address.rfind('@') else {
        return false;
    };
    if at < 1 || at == address.len() - 1 {
        return false;
    }
    let domain = &address[at + 1..];
    domain.len() <= 255
        && !(domain.starts_with('[') && domain.ends_with(']'))
        && domain.contains('.')
        && !domain.contains('_')
}

pub use setjoin_http_wire::json_string;

pub fn string_list_json(items: &Option<Vec<String>>) -> String {
    serde_json::json!(items).to_string()
}

/// Go's `time.Parse(time.RFC3339, raw)`.
pub use setjoin_http_wire::input::time::{rfc3339, timestamptz};
