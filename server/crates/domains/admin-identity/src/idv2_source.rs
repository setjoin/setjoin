//! Validate source documents and persist their configurations and secrets
//! in one sealed envelope. Reducers only receive the ciphertext.
use super::idv2::{compact, valid_source_key};
use super::idv2_writes::BODY_MAX;
use super::{deadline, envelope, invalid, s, sql};
use serde_json::value::RawValue;
use serde_json::Value;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_http_wire::input::{parse_json, Object};
use setjoin_pg::{CommandOutcome, StatementFailure};
use std::collections::BTreeMap;

/// A validated source document.
pub struct Document {
    pub key: String,
    pub display_name: String,
    pub source_type: String,
    /// Compact source JSON used for planning and storage.
    pub canonical: String,
}

pub enum Validation {
    Valid(Document),
    /// A client-facing validation error.
    Refuse(String),
}

fn refuse(text: &str) -> Validation {
    Validation::Refuse(text.to_owned())
}

pub fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value == value.trim()
        && value.len() <= max
        && value.chars().all(|c| c >= '\u{20}' && c != '\u{7f}')
}

fn allowed_fields(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "local" => &[
            "type",
            "capabilities",
            "passwordPolicy",
            "passkeyPolicy",
            "mfaPolicy",
        ],
        "ad" | "ldap" => &[
            "type",
            "capabilities",
            "endpoint",
            "subjectAttribute",
            "baseDN",
            "bindDN",
            "userFilter",
            "groupFilter",
            "mapping",
            "deletionPolicy",
        ],
        "scim" => &[
            "type",
            "capabilities",
            "deletionPolicy",
            "mapping",
            "tokenLabel",
            "tokenExpiry",
        ],
        "saml" => &[
            "type",
            "capabilities",
            "registrationKey",
            "idpEntityId",
            "metadataUrl",
            "ssoUrl",
            "certificateRef",
            "spEntityId",
            "persistentNameId",
            "attributeMapping",
            "groupMapping",
            "jitPolicy",
        ],
        "oidc" => &[
            "type",
            "capabilities",
            "providerKey",
            "issuer",
            "clientId",
            "redirectUri",
            "scopes",
            "claimMapping",
            "subjectClaim",
            "jitPolicy",
        ],
        _ => return None,
    })
}

fn string_of<T: AsRef<RawValue>>(raw: Option<T>) -> Option<String> {
    serde_json::from_str(raw?.as_ref().get()).ok()
}

fn validate_kind(kind: &str, spec: &BTreeMap<String, Box<RawValue>>) -> Result<(), String> {
    let text = |name: &str, max: usize| -> Result<String, String> {
        match string_of(spec.get(name)) {
            Some(v) if bounded(&v, max) => Ok(v),
            _ => Err(format!(
                "identity source spec.{name} is required and must be bounded text"
            )),
        }
    };
    match kind {
        "ad" | "ldap" => {
            text("baseDN", 2048)?;
            let subject = text("subjectAttribute", 128)?;
            if kind == "ad" && subject != "objectGUID" && subject != "msDS-ConsistencyGuid" {
                return Err(
                    "AD subjectAttribute must be objectGUID or msDS-ConsistencyGuid".into(),
                );
            }
            validate_endpoint(spec.get("endpoint"))?;
            for name in ["bindDN", "userFilter", "groupFilter"] {
                if spec
                    .get(name)
                    .is_some_and(|raw| serde_json::from_str::<Option<String>>(raw.get()).is_err())
                {
                    return Err(format!("identity source spec.{name} must be text or null"));
                }
            }
        }
        "saml" => {
            text("registrationKey", 255)?;
            text("idpEntityId", 2048)?;
        }
        "oidc" => {
            text("providerKey", 255)?;
            text("issuer", 2048)?;
            text("clientId", 1024)?;
            if string_of(spec.get("subjectClaim")).as_deref() != Some("sub") {
                return Err("OIDC subjectClaim must be sub".into());
            }
        }
        _ => {}
    }
    if let Some(raw) = spec.get("capabilities") {
        let capabilities: Option<BTreeMap<String, Box<RawValue>>> = serde_json::from_str(raw.get())
            .map_err(|_| "identity source capabilities must be an object".to_owned())?;
        let Some(capabilities) = capabilities else {
            return Err("identity source capabilities must be an object".into());
        };
        let allowed = [
            "authenticate",
            "provisionLifecycle",
            "passwordWriteback",
            "profileFields",
            "entitlements",
            "deltaCursor",
            "suspendDelete",
            "immutableSubject",
        ];
        if let Some(key) = capabilities.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(format!("unsupported identity source capability {}", s(key)));
        }
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    host: String,
    port: u16,
    tls: String,
}
fn validate_endpoint<T: AsRef<RawValue>>(raw: Option<T>) -> Result<(), String> {
    const FAIL: &str = "identity source endpoint requires bounded host, port, and tls";
    let Object(endpoint): Object<Endpoint> =
        serde_json::from_str(raw.ok_or(FAIL)?.as_ref().get()).map_err(|_| FAIL)?;
    if !bounded(&endpoint.host, 253)
        || endpoint.port == 0
        || !matches!(endpoint.tls.as_str(), "ldaps" | "starttls")
    {
        return Err(FAIL.into());
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Source {
    api_version: String,
    kind: String,
    metadata: Object<Metadata>,
    spec: Box<RawValue>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Metadata {
    source_key: String,
    display_name: String,
}

/// Check the entire document before retaining the type-specific spec.
pub fn validate(raw: &str) -> Validation {
    if raw.is_empty() || raw.len() > BODY_MAX {
        return refuse("identity source document must be 1..65536 bytes");
    }
    let Ok(Object(source)) = parse_json::<Object<Source>>(raw.as_bytes()) else {
        return refuse("invalid identity source document");
    };
    let Metadata {
        source_key: key,
        display_name: display,
    } = source.metadata.0;
    let Source {
        api_version,
        kind,
        spec: spec_raw,
        ..
    } = source;
    if api_version != "setjoin.io/v1" || kind != "IdentitySource" {
        return refuse("unsupported identity source apiVersion or kind");
    }
    if !valid_source_key(&key) || !bounded(&display, 128) {
        return refuse("invalid identity source metadata");
    }
    let spec_text = spec_raw.get();
    let spec: BTreeMap<String, Box<RawValue>> =
        match serde_json::from_str::<Option<BTreeMap<String, Box<RawValue>>>>(spec_text) {
            Ok(Some(map)) => map,
            _ => return refuse("identity source spec must be an object"),
        };
    let Some(source_type) = string_of(spec.get("type")) else {
        return refuse("identity source spec.type is required");
    };
    let Some(allowed) = allowed_fields(&source_type) else {
        return refuse("unsupported identity source type");
    };
    if let Some(name) = spec.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Validation::Refuse(format!(
            "unsupported identity source spec field {}",
            s(name)
        ));
    }
    if let Err(detail) = validate_kind(&source_type, &spec) {
        return Validation::Refuse(detail);
    }
    let canonical = format!(
        "{{\"apiVersion\":\"setjoin.io/v1\",\"kind\":\"IdentitySource\",\"metadata\":{{\"sourceKey\":{},\"displayName\":{}}},\"spec\":{}}}",
        s(&key),
        s(&display),
        compact(spec_text)
    );
    Validation::Valid(Document {
        key,
        display_name: display,
        source_type,
        canonical,
    })
}

/// `identitySourceCapabilities`: the fixed capability map for a kind (sorted keys).
pub fn capabilities(kind: &str) -> String {
    let authn = matches!(kind, "local" | "saml" | "oidc");
    let provision = matches!(kind, "local" | "ad" | "ldap" | "scim");
    format!(
        "{{\"authenticate\":{authn},\"provision_lifecycle\":{provision},\"stable_immutable_subject\":true}}"
    )
}

/// The sealed plaintext: `{"document":<canonical>,"secrets":{...}}`.
pub fn stored_plaintext(document: &str, secrets: &BTreeMap<String, String>) -> String {
    let items: Vec<String> = secrets
        .iter()
        .map(|(k, v)| format!("{}:{}", s(k), s(v)))
        .collect();
    format!(
        "{{\"document\":{},\"secrets\":{{{}}}}}",
        compact(document),
        items.join(",")
    )
}

/// Everything `identity_source_config_apply` takes besides the actor.
pub struct Apply<'a> {
    pub document: &'a Document,
    pub envelope: &'a [u8],
    pub key_version: i64,
    pub expected: Option<i64>,
    pub idempotency: &'a str,
    pub reason: &'a str,
}

/// `POST /sources` and `PUT /sources/{key}`: one call to `identity_source_config_apply`.
pub async fn apply(
    factory: &TxFactory,
    user: &UserPrincipal,
    _admin: &AdminPermissionProof,
    input: &Apply<'_>,
    operation: [u8; 16],
) -> CommandOutcome<Option<String>, StatementFailure> {
    let actor = user.user().get();
    let capabilities = capabilities(&input.document.source_type);
    let mapping: i64 = 1;
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &format!(
            "{}:{}:{:?}:{}",
            input.document.key, input.document.canonical, input.expected, input.idempotency
        ),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::IDV2_SOURCE_APPLY,
            &[
                &actor,
                &input.document.key,
                &input.document.display_name,
                &input.document.source_type,
                &capabilities,
                &input.envelope,
                &input.key_version,
                &mapping,
                &input.expected,
                &input.idempotency,
                &input.reason,
            ],
            |rows| {
                rows.first()
                    .ok_or_else(invalid)?
                    .try_get::<_, Option<String>>(0)
                    .map_err(|_| invalid())
            },
        )
        .await
}

/// `PUT .../secrets/{name}` and `POST .../secrets/{name}/rotate`.
#[allow(clippy::too_many_arguments)]
pub async fn set_secret(
    factory: &TxFactory,
    user: &UserPrincipal,
    _admin: &AdminPermissionProof,
    key: &str,
    name: &str,
    envelope_bytes: &[u8],
    key_version: i64,
    expected: i64,
    rotate: bool,
    idempotency: &str,
    reason: &str,
    operation: [u8; 16],
) -> CommandOutcome<Option<String>, StatementFailure> {
    let actor = user.user().get();
    let grace: i32 = if rotate { 3600 } else { 0 };
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &format!("{key}:{name}:{expected}:{rotate}:{idempotency}"),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::IDV2_SOURCE_SECRET_SET,
            &[
                &actor,
                &key,
                &name,
                &envelope_bytes,
                &key_version,
                &expected,
                &rotate,
                &grace,
                &idempotency,
                &reason,
            ],
            |rows| {
                rows.first()
                    .ok_or_else(invalid)?
                    .try_get::<_, Option<String>>(0)
                    .map_err(|_| invalid())
            },
        )
        .await
}

/// `admin.IdentitySourceRuntimeConfig`: the decrypted runtime projection of an
/// active AD or LDAP source, handed to the directory-sync catalog runtime.
#[derive(Clone, Default)]
pub struct RuntimeConfig {
    pub source_key: String,
    pub kind: String,
    pub host: String,
    pub port: i64,
    pub transport: String,
    pub base_dn: String,
    pub bind_dn: String,
    pub subject_attribute: String,
    pub user_filter: String,
    pub group_filter: String,
    pub password: String,
}

/// Open the sealed envelope, revalidate the
/// stored document with the same validator plan/apply uses, and project the
/// connector fields plus the base64 `bindPassword`. Any failure keeps the source
/// out of the runtime; the text is only ever logged.
pub fn decode_runtime(
    codec: Option<&setjoin_config_secret::ConfigSecretCodec>,
    source_key: &str,
    row_kind: &str,
    envelope: &[u8],
) -> Result<RuntimeConfig, String> {
    use base64::Engine;
    let Some(codec) = codec.filter(|_| !envelope.is_empty()) else {
        return Err("identity source secret codec or envelope is unavailable".into());
    };
    let stored = super::idv2_ops::decode_stored(codec, source_key, envelope)
        .ok_or("decrypt identity source runtime: envelope cannot be opened or decoded")?;
    let document = match validate(&stored.raw) {
        Validation::Valid(document) => document,
        Validation::Refuse(detail) => {
            return Err(format!(
                "validate identity source runtime document: {detail}"
            ))
        }
    };
    if document.key != source_key {
        return Err("identity source runtime key does not match catalog row".into());
    }
    let spec: Value = serde_json::from_str::<Value>(&stored.raw)
        .ok()
        .and_then(|top| {
            top.as_object().and_then(|map| {
                map.iter()
                    .find(|(name, _)| *name == "spec")
                    .map(|(_, v)| v.clone())
            })
        })
        .ok_or("decode identity source runtime spec: missing")?;
    let text = |object: &Value, name: &str| -> Result<String, String> {
        match object.get(name) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(format!("decode identity source runtime spec: {name}")),
        }
    };
    let kind = text(&spec, "type")?;
    if kind != row_kind || (kind != "ad" && kind != "ldap") {
        return Err("identity source runtime kind does not match catalog row".into());
    }
    let endpoint = spec.get("endpoint").cloned().unwrap_or(Value::Null);
    let port = match endpoint.get("port") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_i64()
            .ok_or("decode identity source runtime spec: endpoint.port")?,
    };
    let encoded = stored
        .secrets
        .get("bindPassword")
        .filter(|v| !v.is_empty())
        .ok_or("identity source bind password is not configured")?;
    let password = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
        .filter(|bytes| !bytes.is_empty())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or("identity source bind password encoding is invalid")?;
    Ok(RuntimeConfig {
        source_key: source_key.to_owned(),
        kind,
        host: text(&endpoint, "host")?,
        port,
        transport: text(&endpoint, "tls")?,
        base_dn: text(&spec, "baseDN")?,
        bind_dn: text(&spec, "bindDN")?,
        subject_attribute: text(&spec, "subjectAttribute")?,
        user_filter: text(&spec, "userFilter")?,
        group_filter: text(&spec, "groupFilter")?,
        password,
    })
}

#[cfg(test)]
mod tests {
    use super::{validate, Validation};

    #[test]
    fn malformed_documents_are_refused_before_decoding_raw_policy_fields() {
        let valid = r#"{"apiVersion":"setjoin.io/v1","kind":"IdentitySource","metadata":{"sourceKey":"s1","displayName":"S1"},"spec":{"type":"local","passwordPolicy":{"minLength":13}}}"#;
        assert!(matches!(validate(valid), Validation::Valid(_)));
        for raw in [
            r#"{"\uD800":1}"#.to_string(),
            r#"{"metadata":{"\uD800":1}}"#.into(),
            r#"{"apiVersion":"\uD800"}"#.into(),
            r#"{"apiVersion":1e999}"#.into(),
            valid.replace(":13", ":1e999"),
            valid.replace(":13", r#":5,"minLength":7"#),
            valid.replace("apiVersion", "ApiVersion"),
            valid.replace("sourceKey", "sourcekey"),
            valid.replace("S1", r#"\uDFFF"#),
            valid.replace("S1", r#"S1","bogus":"x"#),
        ] {
            assert!(
                matches!(validate(&raw),Validation::Refuse(msg) if msg=="invalid identity source document"),
                "malformed source accepted or inconsistent refusal"
            );
        }
    }
    #[test]
    fn unsupported_spec_fields_and_capabilities_fail_in_deterministic_sorted_order() {
        let spec_a = r#"{"apiVersion":"setjoin.io/v1","kind":"IdentitySource","metadata":{"sourceKey":"s1","displayName":"S1"},"spec":{"type":"local","zebra":1,"alpha":2}}"#;
        let spec_b = r#"{"apiVersion":"setjoin.io/v1","kind":"IdentitySource","metadata":{"sourceKey":"s1","displayName":"S1"},"spec":{"type":"local","alpha":2,"zebra":1}}"#;
        for raw in [spec_a, spec_b] {
            match validate(raw) {
                Validation::Refuse(msg) => {
                    assert_eq!(msg, r#"unsupported identity source spec field "alpha""#);
                }
                Validation::Valid(_) => panic!("expected refusal for {raw}"),
            }
        }

        let cap_a = r#"{"apiVersion":"setjoin.io/v1","kind":"IdentitySource","metadata":{"sourceKey":"s1","displayName":"S1"},"spec":{"type":"local","capabilities":{"zCap":true,"aCap":true}}}"#;
        let cap_b = r#"{"apiVersion":"setjoin.io/v1","kind":"IdentitySource","metadata":{"sourceKey":"s1","displayName":"S1"},"spec":{"type":"local","capabilities":{"aCap":true,"zCap":true}}}"#;
        for raw in [cap_a, cap_b] {
            match validate(raw) {
                Validation::Refuse(msg) => {
                    assert_eq!(msg, r#"unsupported identity source capability "aCap""#);
                }
                Validation::Valid(_) => panic!("expected refusal for {raw}"),
            }
        }
    }
}
