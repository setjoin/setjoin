//! Only the client offline-update trust domain is accepted here.
use base64::Engine;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;
use setjoin_contracts::json::{parse_json, Object};
use std::collections::BTreeMap;

/// Go encoding/json field order and HTML/JavaScript escaping are signed bytes.
pub(super) fn marshal_go<T: serde::Serialize>(value: &T) -> serde_json::Result<Vec<u8>> {
    Ok(serde_json::to_string(value)?
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
        .into_bytes())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootDocument {
    schema_version: i64,
    purpose: String,
    keys: Vec<Object<RootKey>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootKey {
    id: String,
    algorithm: String,
    public_key: String,
    #[serde(default)]
    test_only: bool,
}

pub(super) struct TrustStore(BTreeMap<String, [u8; 32]>);

impl TrustStore {
    pub(super) fn parse_roots(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > 1 << 20 {
            return Err("oversized trust roots");
        }
        let Object(document): Object<RootDocument> =
            parse_json(bytes).map_err(|_| "invalid offline trust roots")?;
        if document.purpose != "offline-update"
            || document.schema_version != 1
            || !(1..=16).contains(&document.keys.len())
        {
            return Err("invalid offline root schema or key count");
        }
        let mut keys = BTreeMap::new();
        for Object(key) in document.keys {
            if key.test_only
                || key.algorithm != "ed25519"
                || key.id.len() > 128
                || !key
                    .id
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                || !key
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err("invalid production offline key");
            }
            let bytes: [u8; 32] = decode_base64(&key.public_key)
                .ok()
                .and_then(|k| k.try_into().ok())
                .ok_or("invalid Ed25519 key")?;
            if keys.insert(key.id, bytes).is_some() {
                return Err("duplicate offline key id");
            }
        }
        Ok(Self(keys))
    }

    pub(super) fn verify_detached(
        &self,
        id: &str,
        message: &[u8],
        signature: &str,
    ) -> Result<(), &'static str> {
        let key = self.0.get(id).ok_or("untrusted signing key")?;
        let signature = decode_base64(signature).map_err(|_| "invalid signature")?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(message, &signature)
            .map_err(|_| "invalid signature")
    }
}

// Go RawStdEncoding permits CR/LF and nonzero unused trailing bits, but no padding.
// The standard library decoder handles those via an explicit compatible config.
fn decode_base64(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::{
        alphabet,
        engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    };
    let engine = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone),
    );
    engine.decode(s.replace(['\r', '\n'], ""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detached_signature_binds_key_and_exact_message() {
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let pair = Ed25519KeyPair::from_seed_unchecked(&[17; 32]).unwrap();
        let roots = serde_json::json!({"schema_version":1,"purpose":"offline-update","keys":[{
            "id":"client","algorithm":"ed25519","public_key":STANDARD_NO_PAD.encode(pair.public_key())
        }]});
        let store = TrustStore::parse_roots(roots.to_string().as_bytes()).unwrap();
        let sig = STANDARD_NO_PAD.encode(pair.sign(b"target").as_ref());
        assert!(store.verify_detached("client", b"target", &sig).is_ok());
        assert!(store.verify_detached("client", b"target ", &sig).is_err());
        assert!(store.verify_detached("unknown", b"target", &sig).is_err());
    }

    #[test]
    fn signed_go_bytes_and_offline_roots_only() {
        assert_eq!(
            marshal_go(&"<>&\u{2028}\u{2029}").unwrap(),
            br#""\u003c\u003e\u0026\u2028\u2029""#
        );
        let roots = r#"{"schema_version":1,"purpose":"offline-update","keys":[{"id":"client","algorithm":"ed25519","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","test_only":false}]}"#;
        assert!(TrustStore::parse_roots(roots.as_bytes()).is_ok());
        for bad in [
            roots.replace("offline-update", "release"),
            roots.replace(r#""offline-update""#, r#"{"offline-update":null}"#),
            roots.replace("false", "true"),
            roots.replace("ed25519", "rsa"),
            roots.replace(r#""id":"client""#, r#""id":"other","id":"client""#),
        ] {
            assert!(TrustStore::parse_roots(bad.as_bytes()).is_err());
        }
    }
}
