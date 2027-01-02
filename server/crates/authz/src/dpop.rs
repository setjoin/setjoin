//! RFC 9449 DPoP proof and recovery verification with ES256 or ES384.
use crate::es256::{EcAlgorithm, VerifyingKey};
use base64::{
    alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    Engine,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
};
const URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);
/// Entries live at least the whole acceptance window of a proof (`iat` within 60 s
/// either way, so 120 s end to end); 300 s keeps clear margin for clock skew.
const RETAIN_SECS: f64 = 300.0;
const DEFAULT_CAPACITY: usize = 65536;
pub struct ReplayCache {
    seen: Mutex<(HashMap<String, f64>, VecDeque<String>)>,
    capacity: usize,
}
impl Default for ReplayCache {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }
}
impl ReplayCache {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            seen: Mutex::default(),
            capacity,
        }
    }
    /// Claim `jti` once. Owner-approved security fix 2026-11-05 (#499): a live entry
    /// is never evicted to make room; a full cache refuses the new proof instead
    /// (frozen Go evicted the oldest entry, so a flood could replay a live proof).
    pub fn add(&self, jti: &str, now: f64) -> bool {
        let mut cache = self.seen.lock().expect("DPoP replay cache");
        while let Some(first) = cache.1.front() {
            if cache.0.get(first).is_none_or(|at| now - *at > RETAIN_SECS) {
                let first = cache.1.pop_front().expect("front");
                cache.0.remove(&first);
            } else {
                break;
            }
        }
        if cache.0.contains_key(jti) {
            return false;
        }
        if cache.0.len() >= self.capacity {
            return false;
        }
        cache.0.insert(jti.into(), now);
        cache.1.push_back(jti.into());
        true
    }
}
/// RFC 7638 thumbprint of an EC public signing key.
pub fn thumbprint(jwk: &Value) -> Option<String> {
    Some(key_thumbprint(&crate::jwks::parse_key(jwk)?))
}

fn key_thumbprint(key: &VerifyingKey) -> String {
    let canonical = json!({
        "crv": key.algorithm().curve(), "kty": "EC",
        "x": URL.encode(key.x()), "y": URL.encode(key.y()),
    })
    .to_string();
    URL.encode(Sha256::digest(canonical.as_bytes()))
}

/// RFC 9449 `ath`: the unpadded base64url SHA-256 of the access token.
pub fn access_token_hash(access_token: &str) -> String {
    URL.encode(Sha256::digest(access_token.as_bytes()))
}
/// Verifies a DPoP proof for `access_token`. Owner-approved security fix
/// 2026-11-05 (#499): the proof must carry `ath` equal to the access token's
/// hash. Frozen Go's runtime verifier omitted it, so a proof captured for any
/// request was accepted with any token bound to the same key.
pub fn verify(
    proof: &str,
    method: &str,
    uri: &str,
    expected_jkt: &str,
    now: f64,
    replay: &ReplayCache,
    access_token: &str,
) -> bool {
    checked(
        proof,
        method,
        uri,
        expected_jkt,
        now,
        replay,
        Some(access_token),
    )
    .is_some()
}

/// Verifies a DPoP proof without requiring `ath`, for admission recovery
/// (`GET/HEAD /auth/session/token`, #281) where a tab holds the bound cookie/key
/// but does not yet know the access token string to hash into `ath`. All other
/// checks (`htm`, `htu`, `jti` replay, `iat`, `exp`/`nbf`, EC signature, and
/// `jwk` thumbprint == `expected_jkt`) still run.
pub fn verify_without_ath(
    proof: &str,
    method: &str,
    uri: &str,
    expected_jkt: &str,
    now: f64,
    replay: &ReplayCache,
) -> bool {
    checked(proof, method, uri, expected_jkt, now, replay, None).is_some()
}

fn checked(
    proof: &str,
    method: &str,
    uri: &str,
    expected_jkt: &str,
    now: f64,
    replay: &ReplayCache,
    access_token: Option<&str>,
) -> Option<()> {
    let mut parts = proof.split('.');
    let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let header: Value = setjoin_contracts::json::parse_json(&URL.decode(h).ok()?).ok()?;
    let algorithm = EcAlgorithm::from_alg(header["alg"].as_str()?)?;
    if header["typ"] != "dpop+jwt" {
        return None;
    }
    let signature = URL.decode(s).ok()?;
    if signature.len() != algorithm.signature_len() {
        return None;
    }
    let key = crate::jwks::parse_key(&header["jwk"])?;
    if key.algorithm() != algorithm
        || key_thumbprint(&key) != expected_jkt
        || !key.verify(&proof.as_bytes()[..h.len() + 1 + p.len()], &signature)
    {
        return None;
    }
    let claims: Value = setjoin_contracts::json::parse_json(&URL.decode(p).ok()?).ok()?;
    claims.as_object()?;
    // jwt.MapClaims validates registered exp/nbf when nonzero, without requiring exp.
    for (field, expiry) in [("exp", true), ("nbf", false)] {
        if let Some(value) = claims.get(field).filter(|v| !v.is_null()) {
            let time = value.as_f64()?;
            if time != 0.0 && ((expiry && now >= time) || (!expiry && now < time)) {
                return None;
            }
        }
    }
    if claims["htm"] != method || claims["htu"] != uri {
        return None;
    }
    if let Some(access_token) = access_token {
        if claims["ath"].as_str() != Some(access_token_hash(access_token).as_str()) {
            return None;
        }
    }
    let iat = claims["iat"].as_f64()? as i64;
    if !now.is_finite() || (now - iat as f64).abs() > 60.0 {
        return None;
    }
    let jti = claims["jti"].as_str().filter(|s| !s.is_empty())?;
    if !replay.add(jti, now) {
        return None;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::tests::{es384_fixture, public_key, sign, sign_es384, signing_key};

    // RFC 9449 §§4.2, 4.3, 6.1. The proof uses SHA-384, but both the token
    // hash and RFC 7638 thumbprint still use SHA-256.
    #[test]
    fn es384_proof_binds_public_key_and_token_before_claiming_replay() {
        let (key, jwk) = es384_fixture();
        let canonical = format!(
            r#"{{"crv":"P-384","kty":"EC","x":{},"y":{}}}"#,
            jwk["x"], jwk["y"]
        );
        let digest =
            |s: &str| URL.encode(ring::digest::digest(&ring::digest::SHA256, s.as_bytes()));
        let jkt = digest(&canonical);
        assert_eq!(thumbprint(&jwk), Some(jkt.clone()));
        let header = json!({"alg":"ES384", "typ":"dpop+jwt", "jwk":jwk});
        let uri = "https://mail.example/auth/me";
        let claims =
            json!({"htm":"GET","htu":uri,"jti":"proof-384","iat":100,"ath":digest("access")});
        let cache = ReplayCache::default();
        let accepts = |proof: &str| verify(proof, "GET", uri, &jkt, 100.0, &cache, "access");
        let proof = sign_es384(&key, &header, &claims);
        assert!(!verify(
            &proof, "GET", uri, "other", 100.0, &cache, "access"
        ));
        assert!(!verify(&proof, "GET", uri, &jkt, 100.0, &cache, "other"));
        assert!(!verify(&proof, "GET", uri, &jkt, 161.0, &cache, "access"));
        let mut mismatched = header.clone();
        mismatched["alg"] = json!("ES256");
        assert!(!accepts(&sign_es384(&key, mismatched, &claims)));
        let mut invalid = header.clone();
        for (field, value) in [
            ("alg", json!("ES256")),
            ("crv", json!("P-256")),
            ("kty", json!("RSA")),
            ("d", json!("private")),
            ("x", json!(URL.encode([0; 48]))),
        ] {
            invalid["jwk"] = jwk.clone();
            invalid["jwk"][field] = value;
            assert_eq!(thumbprint(&invalid["jwk"]), None);
            assert!(!accepts(&sign_es384(&key, &invalid, &claims)));
        }
        let (input, _) = proof.rsplit_once('.').unwrap();
        assert!(!accepts(&format!("{input}.{}", URL.encode([0; 96]))));
        assert!(accepts(&proof));
        assert!(!accepts(&proof));
        assert!(!verify_without_ath(&proof, "GET", uri, &jkt, 100.0, &cache));
    }

    #[test]
    fn es384_recovery_accepts_a_public_jwk_without_alg_once() {
        let (key, mut jwk) = es384_fixture();
        jwk.as_object_mut().unwrap().remove("alg");
        let header = json!({"alg":"ES384","typ":"dpop+jwt","jwk":jwk});
        let jkt = thumbprint(&jwk).unwrap();
        let uri = "https://mail.example/auth/session/token";
        let claims = json!({"htm":"GET","htu":uri,"jti":"recovery-384","iat":100});
        let proof = sign_es384(&key, header, &claims);
        let cache = ReplayCache::default();
        assert!(!verify(&proof, "GET", uri, &jkt, 100.0, &cache, "access"));
        assert!(!verify_without_ath(
            &proof, "POST", uri, &jkt, 100.0, &cache
        ));
        assert!(verify_without_ath(&proof, "GET", uri, &jkt, 100.0, &cache));
        assert!(!verify_without_ath(&proof, "GET", uri, &jkt, 100.0, &cache));
    }

    #[test]
    fn proof_requires_public_jwk_and_numeric_iat_before_replay_claim() {
        let key = signing_key(9);
        let public = public_key(&key);
        let jwk = json!({
            "kty": "EC", "crv": "P-256",
            "x": URL.encode(public.x()), "y": URL.encode(public.y())
        });
        let jkt = thumbprint(&jwk).unwrap();
        let header = json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": jwk});
        let uri = "https://mail.example/auth/session/token";
        let mut claims = json!({"htm": "GET", "htu": uri, "jti": "proof-1"});
        let cache = ReplayCache::default();
        let accepts = |h: &Value, c: &Value, now| {
            verify_without_ath(&sign(&key, h, c), "GET", uri, &jkt, now, &cache)
        };
        // A missing or malformed iat must stay invalid even within 60 seconds of epoch.
        assert!(!accepts(&header, &claims, 30.0));
        claims["iat"] = json!("30");
        assert!(!accepts(&header, &claims, 30.0));
        claims["iat"] = json!(30);
        assert!(!accepts(&header, &claims, f64::NAN));
        let mut invalid = header.clone();
        invalid["jwk"]["d"] = json!("invalid");
        assert!(!accepts(&invalid, &claims, 30.0));
        assert!(accepts(&header, &claims, 30.0));
        assert!(!accepts(&header, &claims, 30.0));
    }
}
