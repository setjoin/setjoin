//! Only the client offline-update trust domain is accepted here.
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde::Deserialize;
use setjoin_config_secret::artifact_signing::{PublicKey, SigningAlgorithm};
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
    algorithm: SigningAlgorithm,
    public_key: String,
    #[serde(default)]
    test_only: bool,
}

pub(super) struct TrustStore(BTreeMap<String, PublicKey>);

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
            let width = key.algorithm.public_key_len();
            let bytes = match key.algorithm {
                SigningAlgorithm::Ed25519 => decode_go(&key.public_key, width),
                SigningAlgorithm::MlDsa65 => decode_base64(&key.public_key, width),
            }
            .ok_or("invalid offline public key")?;
            let public =
                PublicKey::new(key.algorithm, &bytes).map_err(|_| "invalid offline public key")?;
            if keys.insert(key.id, public).is_some() {
                return Err("duplicate offline key id");
            }
        }
        Ok(Self(keys))
    }

    pub(super) fn verify_detached(
        &self,
        id: &str,
        tag: Option<SigningAlgorithm>,
        message: &[u8],
        signature: &str,
    ) -> Result<(), &'static str> {
        let algorithm = tag.unwrap_or(SigningAlgorithm::Ed25519);
        let key = self
            .0
            .get(id)
            .filter(|key| key.algorithm() == algorithm)
            .ok_or("untrusted signing key")?;
        let width = algorithm.signature_len();
        let signature = match tag {
            None => decode_go(signature, width),
            Some(_) => decode_base64(signature, width),
        }
        .ok_or("invalid signature")?;
        key.verify(message, &signature)
            .map_err(|_| "invalid signature")
    }
}

// Go RawStdEncoding ignores CR/LF and unused bits, but rejects padding.
// Bound the copy to a single Ed25519 key or signature, plus one excess byte.
fn decode_go(value: &str, expected: usize) -> Option<Vec<u8>> {
    use base64::{
        alphabet,
        engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    };
    let width = (4 * expected).div_ceil(3);
    let raw: Vec<_> = value
        .bytes()
        .filter(|b| !matches!(b, b'\r' | b'\n'))
        .take(width + 1)
        .collect();
    if raw.len() != width {
        return None;
    }
    GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone),
    )
    .decode(raw)
    .ok()
}

fn decode_base64(value: &str, expected: usize) -> Option<Vec<u8>> {
    if value.len() != (4 * expected).div_ceil(3) {
        return None;
    }
    STANDARD_NO_PAD.decode(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detached_signature_binds_key_and_exact_message() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let pair = Ed25519KeyPair::from_seed_unchecked(&[17; 32]).unwrap();
        let roots = serde_json::json!({"schema_version":1,"purpose":"offline-update","keys":[{
            "id":"client","algorithm":"ed25519","public_key":STANDARD_NO_PAD.encode(pair.public_key())
        }]});
        let store = TrustStore::parse_roots(roots.to_string().as_bytes()).unwrap();
        let sig = STANDARD_NO_PAD.encode(pair.sign(b"target").as_ref());
        let verify = |id, message: &[u8], signature: &str| {
            store.verify_detached(id, Some(SigningAlgorithm::Ed25519), message, signature)
        };
        verify("client", b"target", &sig).unwrap();
        assert!(verify("client", b"target ", &sig).is_err());
        assert!(verify("unknown", b"target", &sig).is_err());
        assert!(verify("client", b"target", &format!("{sig}=")).is_err());
        assert!(verify("client", b"target", &format!("{sig}\n")).is_err());
        assert!(store
            .verify_detached("client", Some(SigningAlgorithm::MlDsa65), b"target", &sig)
            .is_err());
    }

    #[test]
    fn ml_root_requires_exact_nonzero_canonical_public_bytes() {
        use aws_lc_rs::signature::{self as aws, KeyPair};

        let pair = aws::PqdsaKeyPair::from_seed(&aws::ML_DSA_65_SIGNING, &[29; 32]).unwrap();
        let public = pair.public_key().as_ref();
        assert_eq!(public.len(), 1952);
        let valid = STANDARD_NO_PAD.encode(public);
        let accepts = |pin: &str| {
            let document = serde_json::json!({"schema_version":1,"purpose":"offline-update","keys":[{
                "id":"ml-client","algorithm":"ml-dsa-65","public_key":pin
            }]});
            TrustStore::parse_roots(document.to_string().as_bytes()).is_ok()
        };
        assert!(accepts(&valid));
        let mut trailing = valid.clone();
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let last = trailing.pop().unwrap() as u8;
        let index = alphabet.iter().position(|&c| c == last).unwrap();
        trailing.push(alphabet[index | 1] as char);
        assert_ne!(trailing, valid);
        for bad in [
            trailing,
            format!("{}\r\n{}", &valid[..76], &valid[76..]),
            format!("{valid}="),
            STANDARD_NO_PAD.encode([0; 1952]),
            STANDARD_NO_PAD.encode(&public[..1951]),
        ] {
            assert!(!accepts(&bad));
        }
    }

    #[test]
    fn signed_go_bytes_and_offline_roots_only() {
        assert_eq!(
            marshal_go(&"<>&\u{2028}\u{2029}").unwrap(),
            br#""\u003c\u003e\u0026\u2028\u2029""#
        );
        let roots = r#"{"schema_version":1,"purpose":"offline-update","keys":[{"id":"client","algorithm":"ed25519","public_key":"11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo","test_only":false}]}"#;
        assert!(TrustStore::parse_roots(roots.as_bytes()).is_ok());
        assert!(TrustStore::parse_roots(roots.replace("URo", "URp").as_bytes()).is_ok());
        for bad in [
            roots.replace("offline-update", "release"),
            roots.replace(r#""offline-update""#, r#"{"offline-update":null}"#),
            roots.replace("false", "true"),
            roots.replace("ed25519", "rsa"),
            roots.replace("ed25519", "ml-dsa-65"),
            roots.replace("URo", "URo="),
            roots.replace("URo", "URoo"),
            roots.replace("URo", "UR"),
            roots.replace(r#""ed25519""#, "null"),
            roots.replace(r#""id":"client""#, r#""id":"other","id":"client""#),
        ] {
            assert!(TrustStore::parse_roots(bad.as_bytes()).is_err());
        }
    }
}
