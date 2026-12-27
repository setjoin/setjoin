//! Compact JWS guard for one server-configured issuer key generation.
//! Serialize checks and trusted events through one guard per binding. Restore
//! terminal state and the clock watermark after restart or retire the generation.
//! Never use a token to select a guard, fetch a key or create a tenant bucket.
//!
//! This profile requires signed numeric tenant_id, issuer_id and generation,
//! exact iss, a nonempty sub and integral Unix seconds for nbf and exp.
//! Success grants no principal or route access. The caller still checks the
//! audience, token purpose, subject eligibility and live authorization.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::pkcs8::{AlgorithmIdentifierRef, ObjectIdentifier, SubjectPublicKeyInfoRef};
use ring::signature;
use serde_json::{Map, Value};
use setjoin_contracts::{ids::Generation, json::parse_json};
use sha2::{digest::CtOutput, Digest, Sha256};
use subtle::ConstantTimeEq;

pub const MAX_TTL_SECS: i64 = 3600;
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MAX_HEADER_BYTES: usize = 1024;
const MAX_CLAIMS_BYTES: usize = 8192;
const MAX_SIGNATURE_BYTES: usize = 1024;
const MAX_SPKI_BYTES: usize = 2048;
const MAX_KID_BYTES: usize = 128;
const MAX_ISSUER_BYTES: usize = 2048;
const MAX_JSON_DEPTH: usize = 16;

type Fingerprint = CtOutput<Sha256>;

/// Internal reasons only. Return the same refusal on the wire for every failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    InvalidPolicy,
    InvalidClock,
    InvalidToken,
    Unavailable,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub issuer_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
}

impl Policy {
    fn validate(self, ceiling: i64) -> Result<(), Denial> {
        if !(1..=ceiling).contains(&self.max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Unavailable,
    Revoked,
    Compromised,
}

/// Current authority snapshot, independent of the presented token.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Exactly one algorithm per key. EdDSA here means Ed25519.
#[derive(Clone, Copy)]
pub enum Algorithm {
    Rs256,
    Rs384,
    Rs512,
    Es256,
    Es384,
    EdDsa,
}

impl Algorithm {
    fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
        }
    }

    // Check the SPKI algorithm and parameters before passing the inner
    // public key to ring. Only the configured pin selects the verifier.
    fn verifier(
        self,
        id: AlgorithmIdentifierRef<'_>,
    ) -> Result<&'static dyn signature::VerificationAlgorithm, Denial> {
        let oid = |s| ObjectIdentifier::new(s).map_err(|_| Denial::InvalidToken);
        let matches_key = match self {
            Self::Rs256 | Self::Rs384 | Self::Rs512 => {
                id.oid == oid("1.2.840.113549.1.1.1")?
                    && id.parameters.is_some_and(|param| param.is_null())
            }
            Self::Es256 | Self::Es384 => {
                let curve = match self {
                    Self::Es256 => oid("1.2.840.10045.3.1.7")?,
                    _ => oid("1.3.132.0.34")?,
                };
                id.assert_oids(oid("1.2.840.10045.2.1")?, curve).is_ok()
            }
            Self::EdDsa => id.oid == oid("1.3.101.112")? && id.parameters.is_none(),
        };
        if !matches_key {
            return Err(Denial::InvalidToken);
        }
        Ok(match self {
            Self::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
            Self::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
            Self::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
            Self::Es256 => &signature::ECDSA_P256_SHA256_FIXED,
            Self::Es384 => &signature::ECDSA_P384_SHA384_FIXED,
            Self::EdDsa => &signature::ED25519,
        })
    }
}

/// Provision independently. Hash the exact UTF-8 kid and complete DER
/// SubjectPublicKeyInfo. Changing any pin requires a new generation.
pub struct Pin<'a> {
    pub issuer: &'a str,
    pub algorithm: Algorithm,
    pub kid_sha256: [u8; 32],
    pub spki_sha256: [u8; 32],
}

pub struct JwtAlgConfusionGuard {
    binding: Binding,
    algorithm: Algorithm,
    issuer: Fingerprint,
    kid: Fingerprint,
    spki: Fingerprint,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl JwtAlgConfusionGuard {
    pub fn new(binding: Binding, pin: Pin<'_>, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.issuer_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(MAX_TTL_SECS)?;
        let kid = Fingerprint::new(pin.kid_sha256.into());
        let spki = Fingerprint::new(pin.spki_sha256.into());
        let zero = Fingerprint::new([0; 32].into());
        let empty = fingerprint(&[]);
        if !identifier(pin.issuer, MAX_ISSUER_BYTES)
            || kid == zero
            || spki == zero
            || kid == empty
            || spki == empty
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            algorithm: pin.algorithm,
            issuer: fingerprint(pin.issuer.as_bytes()),
            kid,
            spki,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Feed trusted events even without a request, policy or usable clock.
    /// Report simultaneous revocation and compromise as Compromised.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let reason = match (self.terminal, status) {
            (_, Status::Compromised) => Denial::Compromised,
            (Some(reason), _) => return Err(reason),
            (None, Status::Revoked) => Denial::Revoked,
            (None, Status::Unavailable) => return Err(Denial::Unavailable),
            (None, Status::Active) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply the authority's DER key for this binding. No header value
    /// participates in key lookup. A denial never permits fallback.
    pub fn check(
        &mut self,
        live: Live,
        token: &str,
        spki_der: &[u8],
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        live.policy.validate(self.ceiling.max_ttl_secs)?;
        if now < 0 || now < self.last_now || now.checked_add(MAX_TTL_SECS).is_none() {
            return Err(Denial::InvalidClock);
        }
        if token.len() > MAX_TOKEN_BYTES || !(1..=MAX_SPKI_BYTES).contains(&spki_der.len()) {
            return Err(Denial::InvalidToken);
        }
        let (signed, sig) = token.rsplit_once('.').ok_or(Denial::InvalidToken)?;
        let (header, payload) = signed.split_once('.').ok_or(Denial::InvalidToken)?;
        self.check_header(header, spki_der)?;
        let key = SubjectPublicKeyInfoRef::try_from(spki_der).map_err(|_| Denial::InvalidToken)?;
        let verifier = self.algorithm.verifier(key.algorithm)?;
        let bytes = key
            .subject_public_key
            .as_bytes()
            .ok_or(Denial::InvalidToken)?;
        let mut signature_buf = [0; MAX_SIGNATURE_BYTES];
        let signature = decode(sig, &mut signature_buf)?;
        signature::UnparsedPublicKey::new(verifier, bytes)
            .verify(signed.as_bytes(), signature)
            .map_err(|_| Denial::InvalidToken)?;

        let claims = object::<MAX_CLAIMS_BYTES>(payload)?;
        self.check_identity(&claims)?;
        let (nbf, exp) = validity(&claims, live.policy, now)?;
        // Remember observed expiry too. A clock rollback must never reopen it.
        self.last_now = now;
        if !(nbf..exp).contains(&now) {
            return Err(Denial::InvalidToken);
        }
        Ok(())
    }

    fn check_header(&self, encoded: &str, spki_der: &[u8]) -> Result<(), Denial> {
        let header = object::<MAX_HEADER_BYTES>(encoded)?;
        // Closed JOSE profile excludes jwk, jku, x5u, x5c, crit and b64,
        // including null values, escaped names and unrecognized extensions.
        if header
            .keys()
            .any(|k| !matches!(k.as_str(), "alg" | "kid" | "typ"))
            || header.get("typ").is_some_and(|v| v != "JWT")
            || header.get("alg").and_then(Value::as_str) != Some(self.algorithm.name())
        {
            return Err(Denial::InvalidToken);
        }
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .ok_or(Denial::InvalidToken)?;
        if !(1..=MAX_KID_BYTES).contains(&kid.len())
            || !kid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidToken);
        }
        let matched =
            self.kid.ct_eq(&fingerprint(kid.as_bytes())) & self.spki.ct_eq(&fingerprint(spki_der));
        if !bool::from(matched) {
            return Err(Denial::InvalidToken);
        }
        Ok(())
    }

    fn check_identity(&self, claims: &Map<String, Value>) -> Result<(), Denial> {
        let issuer = claims
            .get("iss")
            .and_then(Value::as_str)
            .ok_or(Denial::InvalidToken)?;
        if !identifier(issuer, MAX_ISSUER_BYTES)
            || self.issuer != fingerprint(issuer.as_bytes())
            || !claims
                .get("sub")
                .and_then(Value::as_str)
                .is_some_and(|s| identifier(s, 512))
            || claims.get("tenant_id").and_then(Value::as_i64) != Some(self.binding.tenant_id)
            || claims.get("issuer_id").and_then(Value::as_i64) != Some(self.binding.issuer_id)
            || claims.get("generation").and_then(Value::as_u64) != Some(self.binding.generation.0)
        {
            return Err(Denial::InvalidToken);
        }
        Ok(())
    }
}

fn fingerprint(bytes: &[u8]) -> Fingerprint {
    Fingerprint::new(Sha256::digest(bytes))
}

// Opaque identifiers only. No normalization, URL resolution or dereferencing.
fn identifier(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn decode<'a>(segment: &str, buf: &'a mut [u8]) -> Result<&'a [u8], Denial> {
    let len = URL_SAFE_NO_PAD
        .decode_slice(segment, &mut *buf)
        .map_err(|_| Denial::InvalidToken)?;
    buf.get(..len)
        .filter(|v| !v.is_empty())
        .ok_or(Denial::InvalidToken)
}

fn object<const N: usize>(segment: &str) -> Result<Map<String, Value>, Denial> {
    let mut buf = [0; N];
    let raw = decode(segment, &mut buf)?;
    check_structure(raw)?;
    // Validate unique decoded member names at every depth before map conversion.
    parse_json(raw).map_err(|_| Denial::InvalidToken)
}

// Bound recursion before decoding. With serde_json's raw_value feature, a
// reserved key can make a nested object deserialize as another JSON value.
// Leave syntax, UTF-8 and duplicate checking to the contracts decoder.
fn check_structure(raw: &[u8]) -> Result<(), Denial> {
    let mut depth = 0usize;
    let mut bytes = raw.iter().copied().enumerate().peekable();
    while let Some((start, byte)) = bytes.next() {
        match byte {
            b'{' | b'[' => {
                depth = depth.checked_add(1).ok_or(Denial::InvalidToken)?;
                if depth > MAX_JSON_DEPTH {
                    return Err(Denial::InvalidToken);
                }
            }
            b'}' | b']' => depth = depth.checked_sub(1).ok_or(Denial::InvalidToken)?,
            b'"' => loop {
                let (end, ch) = bytes.next().ok_or(Denial::InvalidToken)?;
                match ch {
                    b'\\' => {
                        bytes.next().ok_or(Denial::InvalidToken)?;
                    }
                    b'"' => {
                        while bytes.next_if(|(_, b)| b.is_ascii_whitespace()).is_some() {}
                        if matches!(bytes.peek(), Some((_, b':'))) {
                            let key = raw.get(start..=end).ok_or(Denial::InvalidToken)?;
                            if key.contains(&b'$') || key.contains(&b'\\') {
                                let name: String = serde_json::from_slice(key)
                                    .map_err(|_| Denial::InvalidToken)?;
                                if name.starts_with("$serde_json::") {
                                    return Err(Denial::InvalidToken);
                                }
                            }
                        }
                        break;
                    }
                    _ => {}
                }
            },
            _ => {}
        }
    }
    Ok(())
}

fn validity(claims: &Map<String, Value>, policy: Policy, now: i64) -> Result<(i64, i64), Denial> {
    // Match the shared JWT rule against alternate spellings of date claims.
    if claims.keys().any(|name| {
        ["exp", "nbf", "iat"]
            .iter()
            .any(|&key| name != key && name.eq_ignore_ascii_case(key))
    }) {
        return Err(Denial::InvalidToken);
    }
    let date = |name: &str| {
        claims
            .get(name)
            .and_then(Value::as_i64)
            .filter(|&v| v >= 0)
            .ok_or(Denial::InvalidToken)
    };
    let nbf = date("nbf")?;
    let exp = date("exp")?;
    let start = if claims.contains_key("iat") {
        let iat = date("iat")?;
        if iat > now {
            return Err(Denial::InvalidToken);
        }
        iat.min(nbf)
    } else {
        nbf
    };
    let ttl = exp.checked_sub(start).ok_or(Denial::InvalidToken)?;
    if nbf >= exp || !(1..=policy.max_ttl_secs).contains(&ttl) {
        return Err(Denial::InvalidToken);
    }
    Ok((nbf, exp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 3,
        issuer_id: 7,
        generation: Generation(4),
    };
    const CEILING: Policy = Policy {
        max_ttl_secs: MAX_TTL_SECS,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        status: Status::Active,
        policy: Policy { max_ttl_secs: 60 },
    };
    const HEADER: &str = r#"{"alg":"EdDSA","kid":"k_1-a","typ":"JWT"}"#;
    const CLAIMS: &str = r#"{"iss":"issuer-a","sub":"user-a","tenant_id":3,"issuer_id":7,"generation":4,"nbf":100,"exp":160}"#;

    struct Fixture {
        key: Ed25519KeyPair,
        spki: Vec<u8>,
    }

    fn fixture() -> Fixture {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        // RFC 8410 Ed25519 AlgorithmIdentifier and 32-byte public key bit string.
        let mut spki = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00".to_vec();
        spki.extend_from_slice(key.public_key().as_ref());
        Fixture { key, spki }
    }

    fn pin(spki: &[u8]) -> Pin<'static> {
        Pin {
            issuer: "issuer-a",
            algorithm: Algorithm::EdDsa,
            kid_sha256: Sha256::digest(b"k_1-a").into(),
            spki_sha256: Sha256::digest(spki).into(),
        }
    }

    fn signed_input(header: &str, claims: &str) -> String {
        format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        )
    }

    impl Fixture {
        fn sign(&self, header: &str, claims: &str) -> String {
            let input = signed_input(header, claims);
            let sig = self.key.sign(input.as_bytes());
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }

        fn guard(&self) -> JwtAlgConfusionGuard {
            JwtAlgConfusionGuard::new(BINDING, pin(&self.spki), CEILING).unwrap()
        }

        fn check(&self, header: &str, claims: &str) -> Result<(), Denial> {
            self.guard()
                .check(LIVE, &self.sign(header, claims), &self.spki, 100)
        }
    }

    #[test]
    fn exact_algorithm_even_with_a_valid_signature() {
        let f = fixture();
        assert_eq!(f.check(HEADER, CLAIMS), Ok(()));
        for alg in [
            "none", "None", "NONE", "", "eddsa", "EdDSA ", "HS256", "HS384", "HS512", "RS256",
            "ES256", "PS256",
        ] {
            assert_eq!(
                f.check(&HEADER.replace("EdDSA", alg), CLAIMS),
                Err(InvalidToken)
            );
        }
        for algorithm in [
            Algorithm::Rs256,
            Algorithm::Rs384,
            Algorithm::Rs512,
            Algorithm::Es256,
            Algorithm::Es384,
            Algorithm::EdDsa,
        ] {
            let pin = Pin {
                algorithm,
                ..pin(&f.spki)
            };
            let guard = JwtAlgConfusionGuard::new(BINDING, pin, CEILING).unwrap();
            for alg in ["none", "HS256", "HS384", "HS512"] {
                let h = URL_SAFE_NO_PAD.encode(HEADER.replace("EdDSA", alg));
                assert_eq!(guard.check_header(&h, &f.spki), Err(InvalidToken));
            }
            if !matches!(algorithm, Algorithm::EdDsa) {
                let id = SubjectPublicKeyInfoRef::try_from(f.spki.as_slice())
                    .unwrap()
                    .algorithm;
                assert!(algorithm.verifier(id).is_err());
            }
        }
    }

    #[test]
    fn es256_verifies_the_original_bytes_with_the_pinned_curve() {
        use p256::pkcs8::EncodePublicKey;
        use signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let der = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, der.as_ref(), &rng).unwrap();
        let spki = p256::PublicKey::from_sec1_bytes(key.public_key().as_ref())
            .unwrap()
            .to_public_key_der()
            .unwrap();
        let pin = Pin {
            algorithm: Algorithm::Es256,
            ..pin(spki.as_bytes())
        };
        let mut guard = JwtAlgConfusionGuard::new(BINDING, pin, CEILING).unwrap();
        let header = HEADER.replace("EdDSA", "ES256");
        let input = signed_input(&header, CLAIMS);
        let sig = URL_SAFE_NO_PAD.encode(key.sign(&rng, input.as_bytes()).unwrap());
        assert_eq!(
            guard.check(LIVE, &format!("{input}.{sig}"), spki.as_bytes(), 100),
            Ok(())
        );
        let changed = signed_input(&header, &CLAIMS.replace("user-a", "user-b"));
        assert_eq!(
            guard.check(LIVE, &format!("{changed}.{sig}"), spki.as_bytes(), 100),
            Err(InvalidToken)
        );
        let id = SubjectPublicKeyInfoRef::try_from(spki.as_bytes())
            .unwrap()
            .algorithm;
        assert!(Algorithm::Es384.verifier(id).is_err());
    }

    #[test]
    fn denies_extensions_and_duplicate_decoded_keys_at_any_depth() {
        let f = fixture();
        for name in [
            "jwk",
            "jku",
            "x5u",
            "x5c",
            "crit",
            "b64",
            "JKU",
            r"j\u0077k",
            "alg",
            r"\u006bid",
        ] {
            let header = HEADER.replacen('{', &format!(r#"{{"{name}":null,"#), 1);
            assert_eq!(f.check(&header, CLAIMS), Err(InvalidToken));
        }
        for member in [
            r#""exp":0"#,
            r#""\u006ebf":0"#,
            r#""Exp":0"#,
            r#""NBF":200"#,
            r#""IAT":200"#,
            r#""iss":"other""#,
            r#""extra":[{"a":0,"\u0061":1}]"#,
        ] {
            let claims = CLAIMS.replacen('{', &format!("{{{member},"), 1);
            assert_eq!(f.check(HEADER, &claims), Err(InvalidToken));
        }
        for raw in [
            "[]",
            "null",
            "{}",
            r#"{"alg":"EdDSA"}"#,
            r#"{"kid":"k_1-a"}"#,
        ] {
            assert_eq!(f.check(raw, CLAIMS), Err(InvalidToken));
            assert_eq!(f.check(HEADER, raw), Err(InvalidToken));
        }
        assert_eq!(f.check(&format!("{HEADER}{{}}"), CLAIMS), Err(InvalidToken));
        assert_eq!(f.check(HEADER, &format!("{CLAIMS}{{}}")), Err(InvalidToken));
    }

    #[test]
    fn decoder_directives_and_excessive_nesting_are_refused_before_projection() {
        let f = fixture();
        for name in [
            r"$serde_json::private::RawValue",
            r"\u0024serde_json::private::RawValue",
        ] {
            let claims = CLAIMS.replace("160", &format!(r#"{{"{name}" : "160"}}"#));
            assert_eq!(f.check(HEADER, &claims), Err(InvalidToken));
            let header = HEADER.replace(r#""EdDSA""#, &format!(r#"{{"{name}":"\"EdDSA\""}}"#));
            assert_eq!(f.check(&header, CLAIMS), Err(InvalidToken));
        }
        let deep = format!(
            "{}0{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        let claims = CLAIMS.replacen('{', &format!(r#"{{"nested":{deep},"#), 1);
        assert_eq!(f.check(HEADER, &claims), Err(InvalidToken));
        let escaped = CLAIMS.replacen('{', r#"{"extra":{"message":"\"[[[$"},"#, 1);
        assert_eq!(f.check(HEADER, &escaped), Ok(()));
    }

    #[test]
    fn unsafe_kids_are_rejected_even_when_the_digest_matches() {
        let f = fixture();
        for kid in [
            "",
            ".",
            "..",
            "../k",
            r"..\k",
            "%2e%2e",
            "/k",
            "k:k",
            "k k",
            "k\u{c}",
            "k\u{85}",
            "k\u{a0}",
            "k\u{200b}",
            "k\u{202e}",
            "k\u{115f}",
            "k\u{1160}",
            "k\u{3164}",
            "k\u{ffa0}",
            "k\u{fe0f}",
            "k\u{e0100}",
            &"k".repeat(MAX_KID_BYTES + 1),
        ] {
            let p = Pin {
                kid_sha256: Sha256::digest(kid).into(),
                ..pin(&f.spki)
            };
            if kid.is_empty() {
                assert!(matches!(
                    JwtAlgConfusionGuard::new(BINDING, p, CEILING),
                    Err(InvalidPolicy)
                ));
                continue;
            }
            let header = serde_json::json!({"alg":"EdDSA","kid":kid}).to_string();
            let mut guard = JwtAlgConfusionGuard::new(BINDING, p, CEILING).unwrap();
            assert_eq!(
                guard.check(LIVE, &f.sign(&header, CLAIMS), &f.spki, 100),
                Err(InvalidToken)
            );
        }
    }

    #[test]
    fn both_nonzero_pins_are_required_and_the_key_must_verify() {
        let f = fixture();
        for p in [
            Pin {
                kid_sha256: [0; 32],
                ..pin(&f.spki)
            },
            Pin {
                spki_sha256: [0; 32],
                ..pin(&f.spki)
            },
            pin(&[]),
            Pin {
                issuer: "",
                ..pin(&f.spki)
            },
        ] {
            assert!(matches!(
                JwtAlgConfusionGuard::new(BINDING, p, CEILING),
                Err(InvalidPolicy)
            ));
        }
        assert_eq!(
            f.check(&HEADER.replace("k_1-a", "k_1-b"), CLAIMS),
            Err(InvalidToken)
        );
        let other = fixture();
        let other_token = other.sign(HEADER, CLAIMS);
        assert_eq!(
            f.guard().check(LIVE, &other_token, &other.spki, 100),
            Err(InvalidToken)
        );
        assert_eq!(
            f.guard().check(LIVE, &other_token, &f.spki, 100),
            Err(InvalidToken)
        );
        let mut bad = JwtAlgConfusionGuard::new(BINDING, pin(b"invalid"), CEILING).unwrap();
        assert_eq!(
            bad.check(LIVE, &other_token, b"invalid", 100),
            Err(InvalidToken)
        );
    }

    #[test]
    fn authority_and_signed_binding_must_agree_exactly() {
        let f = fixture();
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                issuer_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                JwtAlgConfusionGuard::new(binding, pin(&f.spki), CEILING),
                Err(InvalidBinding)
            ));
        }
        for (key, value) in [
            ("tenant_id", Value::from(4)),
            ("issuer_id", Value::from(8)),
            ("generation", Value::from(0)),
            ("generation", Value::from(5)),
            ("iss", Value::from("Issuer-a")),
            ("sub", Value::from("")),
            ("sub", Value::from("user\u{200b}")),
            ("sub", Value::Null),
        ] {
            let mut claims: Value = serde_json::from_str(CLAIMS).unwrap();
            claims[key] = value;
            assert_eq!(f.check(HEADER, &claims.to_string()), Err(InvalidToken));
        }
    }

    #[test]
    fn strict_window_includes_nbf_excludes_exp_and_remembers_expiry() {
        let f = fixture();
        let mut guard = f.guard();
        let token = f.sign(HEADER, CLAIMS);
        for (now, expected) in [
            (99, Err(InvalidToken)),
            (100, Ok(())),
            (159, Ok(())),
            (160, Err(InvalidToken)),
            (159, Err(InvalidClock)),
        ] {
            assert_eq!(guard.check(LIVE, &token, &f.spki, now), expected);
        }
        let hour = Live {
            policy: CEILING,
            ..LIVE
        };
        for (end, expected) in [("3700", Ok(())), ("3701", Err(InvalidToken))] {
            let token = f.sign(HEADER, &CLAIMS.replace("160", end));
            assert_eq!(f.guard().check(hour, &token, &f.spki, 100), expected);
        }
        assert_eq!(
            f.check(HEADER, &CLAIMS.replace("160", "161")),
            Err(InvalidToken)
        );
    }

    #[test]
    fn integral_dates_and_issuance_bound() {
        let f = fixture();
        for field in ["nbf", "exp", "iat"] {
            for invalid in [
                "null",
                "true",
                "-1",
                "-0.0",
                "1e2",
                "100.5",
                r#""100""#,
                "9223372036854775808",
            ] {
                let mut claims: Value = serde_json::from_str(CLAIMS).unwrap();
                claims[field] = serde_json::from_str(invalid).unwrap();
                assert_eq!(f.check(HEADER, &claims.to_string()), Err(InvalidToken));
            }
        }
        for raw in [
            CLAIMS.replace(r#""nbf":100,"#, ""),
            CLAIMS.replace(r#","exp":160"#, ""),
            CLAIMS.replace("160", "100"),
            CLAIMS.replace("160", "9223372036854775807"),
            CLAIMS.replace("160", r#"160,"iat":99"#),
            CLAIMS.replace("160", r#"160,"iat":101"#),
        ] {
            assert_eq!(f.check(HEADER, &raw), Err(InvalidToken));
        }
        assert_eq!(
            f.check(HEADER, &CLAIMS.replace("160", r#"160,"iat":100"#)),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_and_unrepresentable_clocks_never_advance_time() {
        let f = fixture();
        let mut guard = JwtAlgConfusionGuard::new(BINDING, pin(&f.spki), LIVE.policy).unwrap();
        let token = f.sign(HEADER, CLAIMS);
        for max_ttl_secs in [0, -1, 3601, i64::MAX] {
            let policy = Policy { max_ttl_secs };
            assert!(matches!(
                JwtAlgConfusionGuard::new(BINDING, pin(&f.spki), policy),
                Err(InvalidPolicy)
            ));
        }
        for max_ttl_secs in [0, -1, 61, 3601, i64::MAX] {
            let live = Live {
                policy: Policy { max_ttl_secs },
                ..LIVE
            };
            assert_eq!(guard.check(live, &token, &f.spki, 159), Err(InvalidPolicy));
        }
        for now in [-1, i64::MIN, i64::MAX] {
            assert_eq!(guard.check(LIVE, &token, &f.spki, now), Err(InvalidClock));
        }
        assert_eq!(guard.check(LIVE, &token, &f.spki, 100), Ok(()));
    }

    #[test]
    fn binding_precedes_latches_and_compromise_dominates_revocation() {
        let f = fixture();
        let mut guard = f.guard();
        let mismatches = [
            Binding {
                tenant_id: 5,
                ..BINDING
            },
            Binding {
                issuer_id: 10,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ];
        for other in mismatches {
            assert_eq!(guard.observe(other, Status::Compromised), Err(WrongBinding));
        }
        assert_eq!(
            guard.observe(BINDING, Status::Unavailable),
            Err(Unavailable)
        );
        assert_eq!(guard.observe(BINDING, Status::Active), Ok(()));
        let mut bad = Live {
            status: Status::Revoked,
            policy: Policy { max_ttl_secs: 0 },
            ..LIVE
        };
        assert_eq!(guard.check(bad, "", &[], -1), Err(Revoked));
        assert_eq!(guard.observe(BINDING, Status::Unavailable), Err(Revoked));
        bad.status = Status::Compromised;
        assert_eq!(guard.check(bad, "", &[], i64::MAX), Err(Compromised));
        assert_eq!(guard.observe(BINDING, Status::Revoked), Err(Compromised));
        assert_eq!(
            guard.check(LIVE, &f.sign(HEADER, CLAIMS), &f.spki, 100),
            Err(Compromised)
        );
        for other in mismatches {
            assert_eq!(guard.observe(other, Status::Active), Err(WrongBinding));
        }
        let mut fresh = f.guard();
        assert_eq!(
            fresh.observe(BINDING, Status::Compromised),
            Err(Compromised)
        );
        assert_eq!(fresh.check(LIVE, "", &[], -1), Err(Compromised));
    }

    #[test]
    fn bounded_compact_encoding_and_uniform_token_errors() {
        let f = fixture();
        let token = f.sign(HEADER, CLAIMS);
        let (signed, _) = token.rsplit_once('.').unwrap();
        for malformed in [
            String::new(),
            "..".into(),
            format!("{signed}."),
            format!("{token}."),
            format!("{token}="),
            "a".repeat(MAX_TOKEN_BYTES + 1),
            f.sign(&format!("{HEADER}{}", " ".repeat(MAX_HEADER_BYTES)), CLAIMS),
            f.sign(HEADER, &format!("{CLAIMS}{}", " ".repeat(MAX_CLAIMS_BYTES))),
            format!(
                "{signed}.{}",
                URL_SAFE_NO_PAD.encode([0; MAX_SIGNATURE_BYTES + 1])
            ),
        ] {
            let result = f.guard().check(LIVE, &malformed, &f.spki, 100);
            assert_eq!(format!("{result:?}"), "Err(InvalidToken)");
        }
        assert_eq!(
            f.guard().check(LIVE, &token, &[0; MAX_SPKI_BYTES + 1], 100),
            Err(InvalidToken)
        );
    }
}
