//! Startup snapshot of the EK01 keystore. Only the active key can sign.
use super::{
    es256::{EcAlgorithm, VerifyingKey},
    jwks::{jwk, parse_key},
    profile_jwt::registered,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::{
    elliptic_curve::sec1::ToSec1Point,
    pkcs8::{DecodePrivateKey, EncodePublicKey},
};
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair},
};
use serde_json::{json, Map, Value};
use setjoin_config_secret::{open_column, seal_column, CryptoProfile};
use setjoin_contracts::json::parse_json;
use setjoin_pg::{AppPool, Type};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub struct KeySet {
    active: String,
    algorithm: EcAlgorithm,
    signer: EcdsaKeyPair,
    keys: BTreeMap<String, VerifyingKey>,
}

impl KeySet {
    pub async fn load(
        pool: &AppPool,
        secret: &[u8],
        profile: CryptoProfile,
    ) -> Result<Self, String> {
        Self::load_with_algorithm(pool, secret, profile, None).await
    }

    /// Omission preserves the current signer. Only an explicit choice can rotate it.
    pub async fn load_with_algorithm(
        pool: &AppPool,
        secret: &[u8],
        profile: CryptoProfile,
        selected: Option<EcAlgorithm>,
    ) -> Result<Self, String> {
        if profile == CryptoProfile::Smx && selected.is_some() {
            return Err("explicit EC signing requires standard or hybrid profile".into());
        }
        // SM2 profiles still need a separate EC signer for agent tokens.
        let required = if profile == CryptoProfile::Smx {
            Some(EcAlgorithm::Es256)
        } else {
            selected
        };
        let previous = match Self::read(pool, secret).await? {
            Some((keys, version)) => {
                if required.is_none_or(|alg| alg == keys.algorithm) {
                    return Ok(keys);
                }
                if selected.is_none() {
                    return Err("incompatible agent signing key for SMX".into());
                }
                Some((keys.active, version))
            }
            None => None,
        };

        let algorithm = selected.unwrap_or(EcAlgorithm::Es256);
        let der = EcdsaKeyPair::generate_pkcs8(algorithm.signing_algorithm(), &SystemRandom::new())
            .map_err(|_| "generate signing key")?;
        let (_, public) = decode_key(algorithm, der.as_ref())?;
        let kid = key_id(public)?;
        let alg = algorithm.as_str();
        let jwk = jwk(&kid, &public).to_string();
        let enc = seal_column(der.as_ref(), secret, profile).map_err(|_| "seal signing key")?;
        if let Some((old_kid, version)) = previous {
            pool.run_autocommit_statement(
                "WITH previous AS (
                    UPDATE signing_keys SET status='retiring', rotated_at=clock_timestamp()
                     WHERE status='active' AND kid=$5 AND xmin::text=$6 AND alg<>$2
                     RETURNING kid
                 )
                 INSERT INTO signing_keys(kid,alg,public_jwk,private_key_enc,status)
                 SELECT $1,$2,$3::text::jsonb,$4,'active' FROM previous",
                &[
                    (&kid, Type::TEXT),
                    (&alg, Type::TEXT),
                    (&jwk, Type::TEXT),
                    (&enc, Type::BYTEA),
                    (&old_kid, Type::TEXT),
                    (&version, Type::TEXT),
                ],
            )
            .await
            .map_err(|_| "rotate signing key")?;
        } else {
            pool.run_autocommit_statement(
                "INSERT INTO signing_keys(kid,alg,public_jwk,private_key_enc,status)
                 SELECT $1,$2,$3::text::jsonb,$4,'active'
                  WHERE NOT EXISTS (SELECT 1 FROM signing_keys WHERE status='active')
                 ON CONFLICT (status) WHERE status='active' DO NOTHING",
                &[
                    (&kid, Type::TEXT),
                    (&alg, Type::TEXT),
                    (&jwk, Type::TEXT),
                    (&enc, Type::BYTEA),
                ],
            )
            .await
            .map_err(|_| "store signing key")?;
        }
        let (keys, _) = Self::read(pool, secret)
            .await?
            .ok_or("keystore has no active key after generation")?;
        if required.is_some_and(|alg| alg != keys.algorithm) {
            return Err("active signing algorithm changed during startup".into());
        }
        Ok(keys)
    }

    pub fn from_sealed(kid: &str, enc: &[u8], secret: &[u8]) -> Result<Self, String> {
        Self::from_sealed_for(EcAlgorithm::Es256, kid, enc, secret)
    }

    pub fn from_sealed_for(
        algorithm: EcAlgorithm,
        kid: &str,
        enc: &[u8],
        secret: &[u8],
    ) -> Result<Self, String> {
        if kid.is_empty() {
            return Err("missing signing key id".into());
        }
        let der = Zeroizing::new(open_column(enc, secret).map_err(|_| "open signing key")?);
        let (signer, public) = decode_key(algorithm, &der)?;
        Ok(Self {
            active: kid.to_owned(),
            algorithm,
            signer,
            keys: BTreeMap::from([(kid.to_owned(), public)]),
        })
    }

    async fn read(pool: &AppPool, secret: &[u8]) -> Result<Option<(Self, String)>, String> {
        let rows = pool
            .run_public_read_pipelined(
                "SELECT kid,alg,private_key_enc,status,public_jwk::text,xmin::text
                   FROM signing_keys WHERE status IN ('active','retiring')",
                &[],
            )
            .await
            .map_err(|_| "read signing keys")?;
        let mut keys = BTreeMap::new();
        let mut active = None;
        for row in rows {
            let kid: String = row.try_get(0).map_err(|_| "read signing key id")?;
            let alg: &str = row.try_get(1).map_err(|_| "read signing algorithm")?;
            let enc: &[u8] = row.try_get(2).map_err(|_| "read sealed signing key")?;
            let status: &str = row.try_get(3).map_err(|_| "read signing key status")?;
            let raw: &str = row.try_get(4).map_err(|_| "read signing JWK")?;
            let algorithm = EcAlgorithm::from_alg(alg).ok_or("unsupported signing algorithm")?;
            let der = Zeroizing::new(open_column(enc, secret).map_err(|_| "open signing key")?);
            let (signer, public) = decode_key(algorithm, &der)?;
            let stored: Value = serde_json::from_str(raw).map_err(|_| "invalid signing JWK")?;
            if kid.is_empty() || stored["kid"] != kid || parse_key(&stored) != Some(public) {
                return Err("inconsistent signing JWK".into());
            }
            if keys.insert(kid.clone(), public).is_some() {
                return Err("duplicate signing key id".into());
            }
            if status == "active" {
                let version: String = row.try_get(5).map_err(|_| "read signing key version")?;
                if active.replace((kid, algorithm, signer, version)).is_some() {
                    return Err("multiple active signing keys".into());
                }
            }
        }
        Ok(active.map(|(active, algorithm, signer, version)| {
            (
                Self {
                    active,
                    algorithm,
                    signer,
                    keys,
                },
                version,
            )
        }))
    }

    pub fn active_kid(&self) -> &str {
        &self.active
    }

    pub fn active_algorithm(&self) -> EcAlgorithm {
        self.algorithm
    }

    pub fn jwks(&self) -> Value {
        json!({"keys":self.keys.iter().map(|(kid,k)|jwk(kid,k)).collect::<Vec<_>>()})
    }

    pub fn jwks_json(&self) -> String {
        let keys = self
            .keys
            .iter()
            .map(|(kid, k)| {
                format!(
                    r#"{{"use":"sig","kty":"EC","kid":{},"crv":"{}","alg":"{}","x":"{}","y":"{}"}}"#,
                    Value::String(kid.clone()),
                    k.algorithm().curve(),
                    k.algorithm().as_str(),
                    URL_SAFE_NO_PAD.encode(k.x()),
                    URL_SAFE_NO_PAD.encode(k.y())
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!("{{\"keys\":[{keys}]}}")
    }

    pub fn sign(&self, claims: &str) -> Result<String, String> {
        let header = format!(
            r#"{{"alg":"{}","kid":{},"typ":"JWT"}}"#,
            self.algorithm.as_str(),
            Value::String(self.active.clone())
        );
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let sig = self
            .signer
            .sign(&SystemRandom::new(), signed.as_bytes())
            .map_err(|_| "EC signing failed")?;
        Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref())))
    }

    pub fn validate(&self, token: &str, issuer: &str, now: f64) -> Option<Map<String, Value>> {
        let mut parts = token.split('.');
        let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let header: Value = parse_json(&URL_SAFE_NO_PAD.decode(h).ok()?).ok()?;
        let key = self.keys.get(header["kid"].as_str()?)?;
        if header["alg"] != key.algorithm().as_str()
            || !key.verify(
                &token.as_bytes()[..h.len() + 1 + p.len()],
                &URL_SAFE_NO_PAD.decode(s).ok()?,
            )
        {
            return None;
        }
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
        let mut claims = claims.as_object()?.clone();
        crate::numeric_date::normalize_token_claims(token, &mut claims)?;
        registered(&claims, issuer, "mailserver-gateway", now).then_some(claims)
    }
}

// Legacy Go keys use PKCS#8 v1. Derive and validate their public point from
// the private scalar before passing both to ring.
fn decode_key(algorithm: EcAlgorithm, der: &[u8]) -> Result<(EcdsaKeyPair, VerifyingKey), String> {
    let make_pair = |scalar: &[u8], point: &[u8]| {
        EcdsaKeyPair::from_private_key_and_public_key(
            algorithm.signing_algorithm(),
            scalar,
            point,
            &SystemRandom::new(),
        )
        .map_err(|_| "invalid EC signer")
    };
    let signer = match algorithm {
        EcAlgorithm::Es256 => {
            let key = p256::SecretKey::from_pkcs8_der(der).map_err(|_| "parse P-256 PKCS8")?;
            make_pair(
                Zeroizing::new(key.to_bytes()).as_slice(),
                key.public_key().to_sec1_point(false).as_bytes(),
            )?
        }
        EcAlgorithm::Es384 => {
            let key = p384::SecretKey::from_pkcs8_der(der).map_err(|_| "parse P-384 PKCS8")?;
            make_pair(
                Zeroizing::new(key.to_bytes()).as_slice(),
                key.public_key().to_sec1_point(false).as_bytes(),
            )?
        }
    };
    let public = VerifyingKey::from_sec1_for(algorithm, signer.public_key().as_ref())
        .ok_or("invalid signing public point")?;
    Ok((signer, public))
}

fn key_id(key: VerifyingKey) -> Result<String, String> {
    let spki = match key.algorithm() {
        EcAlgorithm::Es256 => p256::PublicKey::from_sec1_bytes(key.sec1())
            .map_err(|_| "invalid public key")?
            .to_public_key_der(),
        EcAlgorithm::Es384 => p384::PublicKey::from_sec1_bytes(key.sec1())
            .map_err(|_| "invalid public key")?
            .to_public_key_der(),
    }
    .map_err(|_| "marshal SPKI")?;
    let hash = Sha256::digest(spki.as_bytes());
    Ok(format!(
        "{}-{}",
        key.algorithm().as_str().to_ascii_lowercase(),
        hash[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}

impl super::token::KeySource for KeySet {
    async fn key(&self, kid: &str) -> Option<VerifyingKey> {
        self.keys.get(kid).copied()
    }
}
