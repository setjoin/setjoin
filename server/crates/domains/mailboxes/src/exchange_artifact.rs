//! Portable Exchange artifact envelope, frozen Go `shared/exchangeartifact`.
//! EK01 framing is protocol glue. AEADs, HKDF and randomness are audited crates.
use base64::{
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    Engine,
};
use ring::{aead, hkdf, rand::SecureRandom};
use serde::{Deserialize, Serialize};
use setjoin_config_secret::artifact_signing::{
    deserialize_signing_algorithm, PublicKey, SigningAlgorithm, SigningKey,
};
use setjoin_contracts::json::{parse_json, Object};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

// The v1 artifact format authenticates the byte representation as AAD and
// signs the receipt. Changing this encoding invalidates existing artifacts.
fn artifact_json_v1(json: &str) -> String {
    json.replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Standard,
    Smx,
    Hybrid,
}
impl Profile {
    pub fn parse(s: &str) -> Self {
        match s {
            "smx" => Self::Smx,
            "hybrid" => Self::Hybrid,
            _ => Self::Standard,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Smx => "smx",
            Self::Hybrid => "hybrid",
        }
    }
    fn key_len(self) -> usize {
        if self == Self::Smx {
            16
        } else {
            32
        }
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding<'a> {
    pub installation_id: &'a str,
    pub tenant_id: i64,
    pub project_id: i64,
    pub kind: &'a str,
    pub plain_sha256: &'a str,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Envelope<'a> {
    schema_version: &'static str,
    profile: &'static str,
    binding: Binding<'a>,
    wrapped_dek: String,
    ciphertext: String,
}
/// The encoded object and exactly the metadata Go persists with it.
pub struct Sealed {
    pub bytes: Vec<u8>,
    pub ciphertext_size: i64,
    pub nonce: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub aad_sha256: String,
}
#[derive(Debug)]
pub struct SealError;
impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("artifact operation failed")
    }
}
impl std::error::Error for SealError {}
struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}
fn derive(secret: &[u8], salt: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(secret);
    let okm = prk.expand(&[], Len(len)).map_err(|_| SealError)?;
    let mut key = Zeroizing::new(vec![0u8; len]);
    okm.fill(key.as_mut_slice()).map_err(|_| SealError)?;
    Ok(key)
}
fn raw_seal(profile: Profile, key: &[u8], plain: &[u8], aad: &[u8]) -> Result<Vec<u8>, SealError> {
    let mut nonce = [0u8; 12];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| SealError)?;
    let payload = if profile == Profile::Smx {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        type Sm4Gcm = aes_gcm::AesGcm<sm4::Sm4, aes_gcm::aead::consts::U12>;
        Sm4Gcm::new_from_slice(key)
            .map_err(|_| SealError)?
            .encrypt((&nonce).into(), Payload { msg: plain, aad })
            .map_err(|_| SealError)?
    } else {
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| SealError)?;
        let mut payload = plain.to_vec();
        aead::LessSafeKey::new(key)
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                &mut payload,
            )
            .map_err(|_| SealError)?;
        payload
    };
    let mut frame = Vec::with_capacity(25 + payload.len());
    frame.extend_from_slice(b"EK01");
    frame.push(if profile == Profile::Smx { 1 } else { 0 });
    frame.extend_from_slice(&(key.len() as u32).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&12u16.to_be_bytes());
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&payload);
    Ok(frame)
}
/// Go uses the purpose string as HKDF *salt*, with empty info, twice for the DEK.
pub fn seal(
    plain: &[u8],
    master: &[u8],
    profile: Profile,
    binding: Binding<'_>,
) -> Result<Sealed, SealError> {
    if binding.installation_id.is_empty()
        || binding.tenant_id < 1
        || binding.project_id < 1
        || binding.kind.is_empty()
        || format!("{:x}", Sha256::digest(plain)) != binding.plain_sha256
    {
        return Err(SealError);
    }
    let aad = artifact_json_v1(&serde_json::to_string(&binding).map_err(|_| SealError)?);
    let mut dek = Zeroizing::new(vec![0u8; profile.key_len()]);
    ring::rand::SystemRandom::new()
        .fill(dek.as_mut_slice())
        .map_err(|_| SealError)?;
    let ciphertext = raw_seal(profile, &dek, plain, aad.as_bytes())?;
    let wrapping = derive(
        master,
        b"exchange-assessment-artifact-dek/v1",
        profile.key_len(),
    )?;
    let column = derive(&wrapping, b"mailserver-db-encryption-v1", profile.key_len())?;
    let wrapped_dek = raw_seal(profile, &column, &dek, aad.as_bytes())?;
    let envelope = Envelope {
        schema_version: "setjoin.exchange.artifact-envelope/v1",
        profile: profile.name(),
        binding,
        wrapped_dek: STANDARD_NO_PAD.encode(&wrapped_dek),
        ciphertext: STANDARD_NO_PAD.encode(&ciphertext),
    };
    Ok(Sealed {
        bytes: artifact_json_v1(&serde_json::to_string(&envelope).map_err(|_| SealError)?)
            .into_bytes(),
        ciphertext_size: ciphertext.len() as i64,
        nonce: ciphertext[13..25].to_vec(),
        wrapped_dek,
        aad_sha256: format!("{:x}", Sha256::digest(aad.as_bytes())),
    })
}

const MAX_RECEIPT_BYTES: usize = 256 * 1024;

pub struct ReceiptSigner {
    key: SigningKey,
    key_id: String,
}

#[derive(Clone, Copy)]
pub struct ReceiptSubject<'a> {
    pub kind: &'a str,
    pub sha256: &'a str,
    pub installation: &'a str,
    pub tenant: i64,
    pub project: i64,
    pub disposition: &'a str,
}
pub struct SignedReceipt {
    pub bytes: String,
    pub algorithm: SigningAlgorithm,
    pub signature: Vec<u8>,
    pub key_id: String,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReceiptClaims {
    schema_version: String,
    #[serde(
        rename = "signing_algorithm",
        default,
        deserialize_with = "deserialize_signing_algorithm",
        skip_serializing_if = "Option::is_none"
    )]
    signing_algorithm: Option<SigningAlgorithm>,
    receipt_id: String,
    kind: String,
    subject_sha256: String,
    installation_id: String,
    tenant_id: i64,
    project_id: i64,
    key_id: String,
    issued_at: String,
    disposition: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt<T> {
    claims: T,
    algorithm: SigningAlgorithm,
    signature: String,
}

fn receipt_json(value: &impl Serialize) -> Result<String, SealError> {
    let json = artifact_json_v1(&serde_json::to_string(value).map_err(|_| SealError)?);
    if json.len() > MAX_RECEIPT_BYTES {
        return Err(SealError);
    }
    Ok(json)
}

fn valid_key_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

impl ReceiptClaims {
    fn new(
        algorithm: SigningAlgorithm,
        key_id: &str,
        s: ReceiptSubject<'_>,
        issued_at: &str,
    ) -> Result<Self, SealError> {
        if s.kind.is_empty()
            || s.installation.is_empty()
            || s.tenant < 1
            || s.project < 1
            || s.disposition.is_empty()
            || s.sha256.len() != 64
            || !s
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            || issued_at.len() != 20
            || !issued_at.ends_with('Z')
            || setjoin_contracts::rfc3339::parse_strict(issued_at).is_none()
        {
            return Err(SealError);
        }
        let (schema_version, signing_algorithm) = match algorithm {
            SigningAlgorithm::Ed25519 => ("setjoin.exchange.receipt/v1", None),
            SigningAlgorithm::MlDsa65 => ("setjoin.exchange.receipt/v2", Some(algorithm)),
        };
        let mut claims = Self {
            schema_version: schema_version.into(),
            signing_algorithm,
            receipt_id: String::new(),
            kind: s.kind.into(),
            subject_sha256: s.sha256.into(),
            installation_id: s.installation.into(),
            tenant_id: s.tenant,
            project_id: s.project,
            key_id: key_id.into(),
            issued_at: issued_at.into(),
            disposition: s.disposition.into(),
        };
        let canonical = receipt_json(&claims)?;
        claims.receipt_id = format!("{:x}", Sha256::digest(canonical.as_bytes()));
        Ok(claims)
    }
}

impl ReceiptSigner {
    pub fn from_pkcs8(der: &[u8], key_id: &str) -> Result<Self, SealError> {
        if !valid_key_id(key_id) {
            return Err(SealError);
        }
        Ok(Self {
            key: SigningKey::from_pkcs8_der(der).map_err(|_| SealError)?,
            key_id: key_id.into(),
        })
    }

    /// Caller supplies its UTC clock truncated to seconds, matching continuity service.
    pub fn sign(&self, s: ReceiptSubject<'_>, issued_at: &str) -> Result<SignedReceipt, SealError> {
        let algorithm = self.key.algorithm();
        let claims = ReceiptClaims::new(algorithm, &self.key_id, s, issued_at)?;
        let canonical = receipt_json(&claims)?;
        let signature = self.key.sign(canonical.as_bytes()).map_err(|_| SealError)?;
        let receipt = Receipt {
            claims,
            algorithm,
            signature: URL_SAFE_NO_PAD.encode(&signature),
        };
        Ok(SignedReceipt {
            bytes: receipt_json(&receipt)?,
            algorithm,
            signature,
            key_id: self.key_id.clone(),
        })
    }
}

/// JSONB can reorder fields. Recreate the ordered claims from the expected
/// action and an independent key pin, including the blank-ID digest step.
pub fn verify_receipt(
    bytes: &[u8],
    trusted: &PublicKey,
    key_id: &str,
    subject: ReceiptSubject<'_>,
    issued_at: &str,
) -> Result<(), SealError> {
    if bytes.len() > MAX_RECEIPT_BYTES || !valid_key_id(key_id) {
        return Err(SealError);
    }
    let Object(receipt): Object<Receipt<Object<ReceiptClaims>>> =
        parse_json(bytes).map_err(|_| SealError)?;
    let expected = ReceiptClaims::new(trusted.algorithm(), key_id, subject, issued_at)?;
    if receipt.algorithm != trusted.algorithm() || receipt.claims.0 != expected {
        return Err(SealError);
    }
    let signature = URL_SAFE_NO_PAD
        .decode(receipt.signature)
        .map_err(|_| SealError)?;
    trusted
        .verify(receipt_json(&expected)?.as_bytes(), &signature)
        .map_err(|_| SealError)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{
        KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
    };
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use SigningAlgorithm::{Ed25519, MlDsa65};

    const ISSUED: &str = "2026-12-31T01:02:03Z";
    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn subject() -> ReceiptSubject<'static> {
        ReceiptSubject {
            kind: "publication",
            sha256: DIGEST,
            installation: "<A&B>\u{2028}\u{2029}",
            tenant: 42,
            project: 9,
            disposition: "published_evidence_snapshot",
        }
    }

    #[test]
    fn receipt_encryption_keeps_the_original_binding_bytes() {
        let plain = b"receipt";
        let digest = format!("{:x}", Sha256::digest(plain));
        let sealed = seal(
            plain,
            &[0x22; 32],
            Profile::Standard,
            Binding {
                installation_id: subject().installation,
                tenant_id: 42,
                project_id: 9,
                kind: "exchange-assessment-receipt",
                plain_sha256: &digest,
            },
        )
        .unwrap();
        let aad = format!(
            r#"{{"installationId":"\u003cA\u0026B\u003e\u2028\u2029","tenantId":42,"projectId":9,"kind":"exchange-assessment-receipt","plainSha256":"{digest}"}}"#
        );
        assert_eq!(
            sealed.aad_sha256,
            format!("{:x}", Sha256::digest(aad.as_bytes()))
        );
    }

    // Frozen Go field order and escaping, including the blank receiptId hash.
    fn claims(version: &str, tag: &str) -> String {
        let blank = format!(
            r#"{{"schemaVersion":"setjoin.exchange.receipt/{version}",{tag}"receiptId":"","kind":"publication","subjectSha256":"{DIGEST}","installationId":"\u003cA\u0026B\u003e\u2028\u2029","tenantId":42,"projectId":9,"keyId":"k1","issuedAt":"{ISSUED}","disposition":"published_evidence_snapshot"}}"#
        );
        let id = format!("{:x}", Sha256::digest(blank.as_bytes()));
        blank.replace(r#""receiptId":"""#, &format!(r#""receiptId":"{id}""#))
    }

    fn check_receipt(receipt: &SignedReceipt, pin: &PublicKey) {
        let verify = |raw: &str| verify_receipt(raw.as_bytes(), pin, "k1", subject(), ISSUED);
        let raw = &receipt.bytes;
        verify(raw).unwrap();
        let persisted: serde_json::Value = serde_json::from_str(raw).unwrap();
        verify(&persisted.to_string()).unwrap();
        assert!(verify_receipt(raw.as_bytes(), pin, "k2", subject(), ISSUED).is_err());
        let other = ReceiptSubject {
            tenant: 41,
            ..subject()
        };
        assert!(verify_receipt(raw.as_bytes(), pin, "k1", other, ISSUED).is_err());
        assert!(
            verify_receipt(raw.as_bytes(), pin, "k1", subject(), "2026-12-31T01:02:04Z").is_err()
        );
        let mut corrupt = receipt.signature.clone();
        corrupt[0] ^= 1;
        let encoded = URL_SAFE_NO_PAD.encode(&receipt.signature);
        for bad in [
            raw.replace(DIGEST, &"a".repeat(64)),
            raw.replace(r#""receiptId":""#, r#""receiptId":"d"#),
            raw.replace("publication", "deletion"),
            raw.replace(r#""algorithm":"#, r#""algorithm":"ed25519","algorithm":"#),
            raw.replace(
                r#""algorithm":"#,
                r#""signing_algorithm":"ed25519","algorithm":"#,
            ),
            raw.replace(&encoded, &URL_SAFE_NO_PAD.encode(&corrupt)),
            raw.replace(&encoded, &URL_SAFE_NO_PAD.encode(&corrupt[1..])),
            raw.replace(&encoded, &format!("{encoded}=")),
        ] {
            assert!(verify(&bad).is_err());
        }
    }

    #[test]
    fn historical_ed25519_receipt_is_byte_exact_and_requires_a_pin() {
        let seed = [0x22; 32];
        let mut der = vec![
            0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
        ];
        der.extend_from_slice(&seed);
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let pin = PublicKey::new(Ed25519, pair.public_key().as_ref()).unwrap();
        let claims = claims("v1", "");
        let sig = URL_SAFE_NO_PAD.encode(pair.sign(claims.as_bytes()).as_ref());
        let old = format!(r#"{{"claims":{claims},"algorithm":"ed25519","signature":"{sig}"}}"#);
        verify_receipt(old.as_bytes(), &pin, "k1", subject(), ISSUED).unwrap();
        let signer = ReceiptSigner::from_pkcs8(&der, "k1").unwrap();
        let signed = signer.sign(subject(), ISSUED).unwrap();
        assert_eq!(signed.bytes, old);
        assert_eq!(signed.algorithm, Ed25519);
        assert_eq!(signed.signature.len(), 64);
        check_receipt(&signed, &pin);
        let other = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let other_pin = PublicKey::new(Ed25519, other.public_key().as_ref()).unwrap();
        assert!(verify_receipt(old.as_bytes(), &other_pin, "k1", subject(), ISSUED).is_err());
        for added in [r#""ed25519""#, "null", r#""unknown""#] {
            let modified = old.replace(
                r#""receiptId":"#,
                &format!(r#""signing_algorithm":{added},"receiptId":"#),
            );
            assert!(verify_receipt(modified.as_bytes(), &pin, "k1", subject(), ISSUED).is_err());
        }
        assert!(ReceiptSigner::from_pkcs8(&seed, "k1").is_err());
        assert!(ReceiptSigner::from_pkcs8(&der, "-invalid").is_err());
        assert!(signer.sign(subject(), "2026-02-29T00:00:00Z").is_err());
    }

    #[test]
    fn ml_receipt_binds_the_literal_algorithm_and_reopens_with_the_pinned_key() {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[23; 32]).unwrap();
        let der = pair.to_pkcs8v1().unwrap();
        let sign = || {
            ReceiptSigner::from_pkcs8(der.as_ref(), "k1")
                .unwrap()
                .sign(subject(), ISSUED)
                .unwrap()
        };
        let signed = sign();
        assert_eq!(signed.algorithm, MlDsa65);
        assert_eq!(signed.signature.len(), 3309);
        let tag = r#""signing_algorithm":"ml-dsa-65","#;
        let canonical = claims("v2", tag);
        let public = pair.public_key().as_ref();
        UnparsedPublicKey::new(&ML_DSA_65, public)
            .verify(canonical.as_bytes(), &signed.signature)
            .unwrap();
        let pin = PublicKey::new(MlDsa65, public).unwrap();
        check_receipt(&signed, &pin);
        verify_receipt(sign().bytes.as_bytes(), &pin, "k1", subject(), ISSUED).unwrap();

        let other = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[24; 32]).unwrap();
        let ed = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        for wrong in [
            PublicKey::new(MlDsa65, other.public_key().as_ref()).unwrap(),
            PublicKey::new(Ed25519, ed.public_key().as_ref()).unwrap(),
        ] {
            assert!(
                verify_receipt(signed.bytes.as_bytes(), &wrong, "k1", subject(), ISSUED).is_err()
            );
        }
        let raw = &signed.bytes;
        for bad in [
            raw.replace(tag, ""),
            raw.replace(tag, &tag.repeat(2)),
            raw.replace(tag, r#""signing_algorithm":null,"#),
            raw.replace(tag, r#""signing_algorithm":"ed25519","#),
            raw.replace("signing_algorithm", "signingAlgorithm"),
            raw.replace("ml-dsa-65", "unknown"),
            raw.replace(r#""algorithm":"ml-dsa-65""#, r#""algorithm":"ed25519""#),
            raw.replace("receipt/v2", "receipt/v1"),
            raw.replace(tag, &" ".repeat(MAX_RECEIPT_BYTES)),
        ] {
            assert!(verify_receipt(bad.as_bytes(), &pin, "k1", subject(), ISSUED).is_err());
        }
    }
}
