//! Stage B admission for a single scoped Edge envelope. The caller supplies
//! current authorization independently and must recheck it at any later write.
//! The payload is opaque text. Its contents never supply identity or authority.

#![forbid(unsafe_code)]

use serde::Deserialize;
use std::fmt;

/// Envelope schema, independent of the OpenAPI document format.
pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_ENVELOPE_BYTES: usize = 64 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 32 * 1024;

/// Live grant for the intended operation. Never populate this from the envelope.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AuthorizedScope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub resource_id: i64,
    pub generation: i64,
    pub required_schema_version: u32,
}

impl fmt::Debug for AuthorizedScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizedScope([redacted])")
    }
}

/// Only validation can bind the decoded payload to the caller's grant.
pub struct ValidatedEnvelope {
    scope: AuthorizedScope,
    payload: String,
}

impl ValidatedEnvelope {
    pub fn scope(&self) -> &AuthorizedScope {
        &self.scope
    }

    pub fn payload(&self) -> &str {
        &self.payload
    }
}

impl fmt::Debug for ValidatedEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ValidatedEnvelope([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Unauthorized,
    EnvelopeTooLarge,
    InvalidEnvelope,
    Downgrade,
    UnsupportedVersion,
    InvalidPayload,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireEnvelope<'a> {
    schema_version: u32,
    tenant_id: &'a str,
    owner_id: &'a str,
    resource_id: &'a str,
    generation: &'a str,
    payload: String,
}

/// Admit one complete JSON object. All IDs and the generation are unescaped
/// positive decimal strings. Only the exact locally supported and currently
/// required schema is valid. A denial must never trigger a legacy decoder.
pub fn validate(
    input: &[u8],
    grant: Option<&AuthorizedScope>,
) -> Result<ValidatedEnvelope, Denial> {
    let scope = *grant.ok_or(Denial::Unauthorized)?;
    if input.len() > MAX_ENVELOPE_BYTES {
        return Err(Denial::EnvelopeTooLarge);
    }
    // Serde's derived struct decoder also accepts positional arrays.
    if input.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Denial::InvalidEnvelope);
    }
    let wire: WireEnvelope<'_> =
        serde_json::from_slice(input).map_err(|_| Denial::InvalidEnvelope)?;
    if wire.schema_version < SCHEMA_VERSION || wire.schema_version < scope.required_schema_version {
        return Err(Denial::Downgrade);
    }
    if wire.schema_version != SCHEMA_VERSION || wire.schema_version != scope.required_schema_version
    {
        return Err(Denial::UnsupportedVersion);
    }

    // Compare the canonical spelling directly. No signs, padding, overflow or
    // normalization can turn a different wire value into an authorized ID.
    for (actual, expected) in [
        (wire.tenant_id, scope.tenant_id),
        (wire.owner_id, scope.owner_id),
        (wire.resource_id, scope.resource_id),
        (wire.generation, scope.generation),
    ] {
        if expected <= 0 || actual != expected.to_string() {
            return Err(Denial::Unauthorized);
        }
    }
    if wire.payload.len() > MAX_PAYLOAD_BYTES || wire.payload.trim().is_empty() {
        return Err(Denial::InvalidPayload);
    }
    Ok(ValidatedEnvelope {
        scope,
        payload: wire.payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const GRANT: AuthorizedScope = AuthorizedScope {
        tenant_id: 11,
        owner_id: 22,
        resource_id: 33,
        generation: 44,
        required_schema_version: 1,
    };

    const VALID: &str = r#"{"schemaVersion":1,"tenantId":"11","ownerId":"22",
        "resourceId":"33","generation":"44","payload":"sample"}"#;

    fn document(scope: AuthorizedScope) -> Value {
        json!({
            "schemaVersion": scope.required_schema_version,
            "tenantId": scope.tenant_id.to_string(),
            "ownerId": scope.owner_id.to_string(),
            "resourceId": scope.resource_id.to_string(),
            "generation": scope.generation.to_string(),
            "payload": "sample"
        })
    }

    fn denial(input: &str) -> Denial {
        validate(input.as_bytes(), Some(&GRANT)).unwrap_err()
    }

    #[test]
    fn binds_payload_to_live_scope_and_redacts_debug() -> Result<(), Denial> {
        let input = VALID.replace("sample", r#"  sample\n\u2603  "#);
        let admitted = validate(input.as_bytes(), Some(&GRANT))?;
        assert_eq!(admitted.scope(), &GRANT);
        assert_eq!(admitted.payload(), "  sample\n☃  ");
        assert_eq!(format!("{GRANT:?}"), "AuthorizedScope([redacted])");
        assert_eq!(format!("{admitted:#?}"), "ValidatedEnvelope([redacted])");
        Ok(())
    }

    #[test]
    fn requires_independent_authorization_and_exact_scope() {
        assert_eq!(
            validate(VALID.as_bytes(), None).unwrap_err(),
            Denial::Unauthorized
        );
        for field in ["tenantId", "ownerId", "resourceId", "generation"] {
            for different in ["1", "43", "45"] {
                let mut input = document(GRANT);
                input[field] = json!(different);
                assert_eq!(denial(&input.to_string()), Denial::Unauthorized);
            }
        }
    }

    #[test]
    fn matching_nonpositive_grant_and_wire_values_still_fail() {
        for bad in [i64::MIN, -1, 0] {
            for scope in [
                AuthorizedScope {
                    tenant_id: bad,
                    ..GRANT
                },
                AuthorizedScope {
                    owner_id: bad,
                    ..GRANT
                },
                AuthorizedScope {
                    resource_id: bad,
                    ..GRANT
                },
                AuthorizedScope {
                    generation: bad,
                    ..GRANT
                },
            ] {
                let input = document(scope).to_string();
                assert_eq!(
                    validate(input.as_bytes(), Some(&scope)).unwrap_err(),
                    Denial::Unauthorized
                );
            }
        }
    }

    #[test]
    fn accepts_full_positive_bigint_range() -> Result<(), Denial> {
        for id in [1, i64::MAX] {
            let scope = AuthorizedScope {
                tenant_id: id,
                owner_id: id,
                resource_id: id,
                generation: id,
                ..GRANT
            };
            let input = document(scope).to_string();
            assert_eq!(validate(input.as_bytes(), Some(&scope))?.scope(), &scope);
        }
        Ok(())
    }

    #[test]
    fn rejects_noncanonical_ids_and_generations() {
        for (field, digits) in [
            ("tenantId", "11"),
            ("ownerId", "22"),
            ("resourceId", "33"),
            ("generation", "44"),
        ] {
            for spelling in [
                format!("0{digits}"),
                format!("+{digits}"),
                format!("-{digits}"),
                format!("{digits} "),
                format!(" {digits}"),
                format!("{digits}.0"),
                format!("{digits}e0"),
                "9223372036854775808".to_owned(),
                "１１".to_owned(),
                String::new(),
            ] {
                let mut input = document(GRANT);
                input[field] = json!(spelling);
                assert_eq!(denial(&input.to_string()), Denial::Unauthorized);
            }
            let numeric = VALID.replace(&format!(r#""{digits}""#), digits);
            assert_eq!(denial(&numeric), Denial::InvalidEnvelope);
        }
        assert_eq!(
            denial(&VALID.replace("11", r#"\u00311"#)),
            Denial::InvalidEnvelope
        );
    }

    #[test]
    fn neither_peer_nor_policy_can_negotiate_another_schema() {
        for (required, sent, expected) in [
            (1, 0, Denial::Downgrade),
            (0, 0, Denial::Downgrade),
            (2, 1, Denial::Downgrade),
            (0, 1, Denial::UnsupportedVersion),
            (1, 2, Denial::UnsupportedVersion),
            (2, 2, Denial::UnsupportedVersion),
            (1, u32::MAX, Denial::UnsupportedVersion),
        ] {
            let scope = AuthorizedScope {
                required_schema_version: required,
                ..GRANT
            };
            let mut input = document(GRANT);
            input["schemaVersion"] = json!(sent);
            assert_eq!(
                validate(input.to_string().as_bytes(), Some(&scope)).unwrap_err(),
                expected
            );
        }
        for value in ["-1", "01", "1.0", "1e0", "4294967296", r#""1""#, "true"] {
            let input = VALID.replace("Version\":1", &format!("Version\":{value}"));
            assert_eq!(denial(&input), Denial::InvalidEnvelope);
        }
    }

    #[test]
    fn requires_each_field_exactly_once_and_no_extensions() -> Result<(), serde_json::Error> {
        let fields: serde_json::Map<String, Value> = serde_json::from_str(VALID)?;
        for (name, value) in &fields {
            let mut changed = fields.clone();
            changed.remove(name);
            assert_eq!(
                denial(&Value::Object(changed.clone()).to_string()),
                Denial::InvalidEnvelope
            );
            changed.insert(name.clone(), Value::Null);
            assert_eq!(
                denial(&Value::Object(changed).to_string()),
                Denial::InvalidEnvelope
            );
            let repeated = VALID.replacen('{', &format!(r#"{{"{name}":{value},"#), 1);
            assert_eq!(denial(&repeated), Denial::InvalidEnvelope);
        }
        for extra in [
            r#""allowDowngrade":true"#,
            r#""schema_version":1"#,
            r#""ownerID":"22""#,
            r#""extension":null"#,
            r#""\u0070ayload":"other""#,
            r#""schemaVersion":0"#,
        ] {
            let input = VALID.replacen('{', &format!("{{{extra},"), 1);
            assert_eq!(denial(&input), Denial::InvalidEnvelope);
        }
        Ok(())
    }

    #[test]
    fn rejects_positional_incomplete_and_trailing_documents() {
        for input in [
            "",
            " ",
            "null",
            "{}",
            r#" [1,"11","22","33","44","sample"]"#,
        ] {
            assert_eq!(denial(input), Denial::InvalidEnvelope);
        }
        for end in 0..VALID.len() {
            assert_eq!(denial(&VALID[..end]), Denial::InvalidEnvelope);
        }
        for tail in [VALID, " null", "\0", "x"] {
            assert_eq!(denial(&format!("{VALID}{tail}")), Denial::InvalidEnvelope);
        }
        let invalid = VALID.replace("sample", r#"\ud800"#);
        assert_eq!(denial(&invalid), Denial::InvalidEnvelope);
        let mut bytes = VALID.as_bytes().to_vec();
        bytes[VALID.find("sample").unwrap()] = 0xff;
        assert_eq!(
            validate(&bytes, Some(&GRANT)).unwrap_err(),
            Denial::InvalidEnvelope
        );
    }

    #[test]
    fn checks_decoded_payload_bytes_and_requires_nonblank_text() -> Result<(), Denial> {
        for invalid in ["{}", "[]", "true", "42", r#""""#, r#"" \t\n""#] {
            let input = VALID.replace(r#""sample""#, invalid);
            assert!(validate(input.as_bytes(), Some(&GRANT)).is_err());
        }
        for payload in ["x".to_owned(), "é".repeat(MAX_PAYLOAD_BYTES / 2)] {
            let input = VALID.replace("sample", &payload);
            assert_eq!(validate(input.as_bytes(), Some(&GRANT))?.payload(), payload);
        }
        let oversized = format!("{}x", "é".repeat(MAX_PAYLOAD_BYTES / 2));
        assert_eq!(
            denial(&VALID.replace("sample", &oversized)),
            Denial::InvalidPayload
        );
        Ok(())
    }

    #[test]
    fn bounds_the_entire_wire_document_before_decoding() -> Result<(), Denial> {
        let mut input = VALID.as_bytes().to_vec();
        input.resize(MAX_ENVELOPE_BYTES, b' ');
        validate(&input, Some(&GRANT))?;
        input.push(b' ');
        assert_eq!(
            validate(&input, Some(&GRANT)).unwrap_err(),
            Denial::EnvelopeTooLarge
        );
        input.fill(0xff);
        assert_eq!(
            validate(&input, Some(&GRANT)).unwrap_err(),
            Denial::EnvelopeTooLarge
        );
        Ok(())
    }
}
