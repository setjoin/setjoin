//! Profile-scoped SM2 (GuoMi `smx`/`hybrid`) and Drive-native (`mailserver-drive-native-1`)
//! token verification (`ARCH-005`, `ARCH-041`, `#758`).
//!
//! User session `HS256` (`authserver-hmac-1`) is retired; keys come strictly from
//! deployment configuration and never fall back from `ES256` JWKS headers.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::hmac;
use serde_json::{Map, Value};
use sm2::dsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use sm3::{Digest, Sm3};

pub const DRIVE_NATIVE_KID: &str = "mailserver-drive-native-1";
pub const SM2_KID: &str = "authserver-sm2-1";

#[derive(Clone)]
pub struct ProfileKeys {
    drive_native_hmac: Option<hmac::Key>,
    sm2: Option<VerifyingKey>,
    configured: bool,
}

impl ProfileKeys {
    pub fn empty() -> Self {
        Self {
            drive_native_hmac: None,
            sm2: None,
            configured: false,
        }
    }

    pub fn drive_native(secret: &[u8]) -> Self {
        Self::empty().with_drive_native(secret)
    }

    pub fn from_pem(
        sm2_pem: Option<&str>,
        drive_secret: Option<&[u8]>,
    ) -> Result<Self, &'static str> {
        let signer = sm2_pem.map(sm2_signer).transpose()?;
        let point = signer.as_ref().map(|s| s.verifying_key().to_sec1_bytes());
        Self::from_sm2_point(point.as_deref(), drive_secret)
    }

    /// Construct verification material from an optional SPKI public SM2 PEM
    /// (never a private key) and optional Drive-native HMAC secret.
    pub fn from_sm2_public_pem(
        public_pem: Option<&str>,
        drive_secret: Option<&[u8]>,
    ) -> Result<Self, &'static str> {
        let point = public_pem.map(sm2_public_point).transpose()?;
        Self::from_sm2_point(point.as_deref(), drive_secret)
    }

    pub fn from_sm2_point(
        sm2_point: Option<&[u8]>,
        drive_secret: Option<&[u8]>,
    ) -> Result<Self, &'static str> {
        let drive_native_hmac = drive_secret
            .filter(|s| !s.is_empty())
            .map(|s| hmac::Key::new(hmac::HMAC_SHA256, s));
        // The distinguishing id is unused by verify_prehash: Go signs
        // SM3(JWS signing input) directly, with no ZA prefix.
        let sm2 = sm2_point
            .map(|p| VerifyingKey::from_sec1_bytes("1234567812345678", p))
            .transpose()
            .map_err(|_| "invalid SM2 point")?;
        let configured = drive_native_hmac.is_some() || sm2.is_some();
        Ok(Self {
            drive_native_hmac,
            sm2,
            configured,
        })
    }

    /// Bind an explicit HMAC secret strictly to `mailserver-drive-native-1`.
    /// Empty secrets are ignored so an empty secret can never verify HS256.
    pub fn with_drive_native(mut self, secret: &[u8]) -> Self {
        if !secret.is_empty() {
            self.drive_native_hmac = Some(hmac::Key::new(hmac::HMAC_SHA256, secret));
            self.configured = true;
        }
        self
    }

    pub fn verify_signature(
        &self,
        token: &str,
        allow_drive_native: bool,
    ) -> Option<Map<String, Value>> {
        if !self.configured {
            return None;
        }
        let mut parts = token.split('.');
        let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let header: Value = serde_json::from_slice(&decode(h)?).ok()?;
        let kid = header["kid"].as_str()?;
        let sig = decode(s)?;
        let signed = &token[..h.len() + 1 + p.len()];
        let is_drive_native = match header["alg"].as_str()? {
            "HS256" if allow_drive_native && kid == DRIVE_NATIVE_KID => {
                let hmac_key = self.drive_native_hmac.as_ref()?;
                hmac::verify(hmac_key, signed.as_bytes(), &sig).ok()?;
                true
            }
            "SM2" if kid == SM2_KID => {
                let sig = Signature::from_der(&sig).ok()?;
                self.sm2
                    .as_ref()?
                    .verify_prehash(&Sm3::digest(signed.as_bytes()), &sig)
                    .ok()?;
                false
            }
            _ => return None,
        };
        let claims = serde_json::from_slice::<Value>(&decode(p)?)
            .ok()?
            .as_object()
            .cloned()?;
        if is_drive_native && claims.get("scp").and_then(Value::as_str) != Some("drive") {
            return None;
        }
        Some(claims)
    }

    pub fn validate(
        &self,
        token: &str,
        issuer: &str,
        audience: &str,
        now: f64,
        allow_drive_native: bool,
    ) -> Option<Map<String, Value>> {
        let mut claims = self.verify_signature(token, allow_drive_native)?;
        crate::numeric_date::normalize_token_claims(token, &mut claims)?;
        registered(&claims, issuer, audience, now).then_some(claims)
    }
}

/// Go `base64.RawURLEncoding` as jwt/v5 decodes a segment; also the payload source for
/// [`crate::numeric_date::normalize_token_claims`].
pub(crate) fn decode_segment(s: &str) -> Option<Vec<u8>> {
    decode(s)
}

fn decode(s: &str) -> Option<Vec<u8>> {
    // Go RawURLEncoding ignores CR/LF and noncanonical trailing pad bits.
    use base64::{
        alphabet,
        engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    };
    let engine = GeneralPurpose::new(
        &alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    );
    engine.decode(s.replace(['\r', '\n'], "")).ok()
}

pub fn registered(c: &Map<String, Value>, issuer: &str, audience: &str, now: f64) -> bool {
    if issuer.is_empty()
        || audience.is_empty()
        || c.get("iss").and_then(Value::as_str) != Some(issuer)
    {
        return false;
    }
    let aud = match c.get("aud") {
        Some(Value::String(a)) => a == audience,
        Some(Value::Array(a)) => {
            a.iter().all(Value::is_string) && a.iter().any(|a| a.as_str() == Some(audience))
        }
        _ => false,
    };
    // Go's NumericDate and validator (crate::numeric_date); iat is not validated by Go.
    use crate::numeric_date::{claim_seconds, expired, not_yet_valid};
    aud && c
        .get("exp")
        .and_then(claim_seconds)
        .is_some_and(|e| !expired(now, e))
        && c.get("nbf")
            .filter(|v| !v.is_null())
            .is_none_or(|v| claim_seconds(v).is_some_and(|n| !not_yet_valid(now, n)))
}

fn sm2_public_point(pem: &str) -> Result<Box<[u8]>, &'static str> {
    use sm2::elliptic_curve::sec1::ToSec1Point;
    use sm2::pkcs8::DecodePublicKey;
    if pem.contains("PRIVATE KEY") {
        return Err("SM2 public key PEM must not contain a private key");
    }
    let public =
        sm2::PublicKey::from_public_key_pem(pem).map_err(|_| "invalid SM2 SPKI public key PEM")?;
    Ok(public.to_sec1_point(false).as_bytes().into())
}

fn sm2_signer(pem: &str) -> Result<sm2::dsa::SigningKey, &'static str> {
    use sm2::pkcs8::DecodePrivateKey;
    let key = if pem.contains("BEGIN EC PRIVATE KEY") {
        sm2::SecretKey::from_sec1_pem(pem).map_err(|_| "invalid SM2 SEC1 key")?
    } else {
        sm2::SecretKey::from_pkcs8_pem(pem).map_err(|_| "invalid SM2 PKCS8 key")?
    };
    sm2::dsa::SigningKey::new("1234567812345678", &key).map_err(|_| "invalid SM2 signing key")
}

pub fn sign_sm2(pem: &str, claims_json: &str) -> Result<String, &'static str> {
    use sm2::dsa::signature::hazmat::PrehashSigner;
    let key = sm2_signer(pem)?;
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"SM2","kid":"authserver-sm2-1","typ":"JWT"}"#);
    let signed = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims_json));
    let sig: Signature = key
        .sign_prehash(&Sm3::digest(signed.as_bytes()))
        .map_err(|_| "SM2 signing failed")?;
    Ok(format!(
        "{signed}.{}",
        URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes())
    ))
}
