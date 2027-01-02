//! Sign exact artifact bytes. The format owner binds the algorithm tag into
//! those bytes and selects a public key from its own trusted configuration.

use aws_lc_rs::signature::{
    KeyPair as _, ParsedPublicKey, PqdsaKeyPair, ML_DSA_65, ML_DSA_65_SIGNING,
};
use pkcs8::{
    der::{
        asn1::{OctetStringRef, SequenceRef},
        Decode, Reader, SliceReader,
    },
    AlgorithmIdentifierRef, ObjectIdentifier, Version,
};
use ring::signature::{Ed25519KeyPair, KeyPair as _, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, str::FromStr};

/// Upper bound for one DER document, including expanded ML-DSA-65 keys.
pub const MAX_PKCS8_LEN: usize = 8192;

const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const ML_DSA_65_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SigningAlgorithm {
    Ed25519,
    MlDsa65,
}

impl SigningAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa65 => "ml-dsa-65",
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa65 => 1952,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::MlDsa65 => 3309,
        }
    }
}

impl fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SigningAlgorithm {
    type Err = SigningError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "ed25519" => Ok(Self::Ed25519),
            "ml-dsa-65" => Ok(Self::MlDsa65),
            _ => Err(SigningError::InvalidAlgorithm),
        }
    }
}

impl Serialize for SigningAlgorithm {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SigningAlgorithm {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Use on an optional field with serde's default. Only an absent field yields
/// None, so an explicit null cannot select the legacy Ed25519 message format.
pub fn deserialize_signing_algorithm<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<SigningAlgorithm>, D::Error> {
    SigningAlgorithm::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningError {
    InvalidAlgorithm,
    InvalidSigningKey,
    InvalidPublicKey,
    SigningFailed,
    InvalidSignature,
}

impl fmt::Display for SigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidAlgorithm => "unsupported artifact signing algorithm",
            Self::InvalidSigningKey => "invalid artifact signing key",
            Self::InvalidPublicKey => "invalid artifact verification key",
            Self::SigningFailed => "artifact signing failed",
            Self::InvalidSignature => "invalid artifact signature",
        })
    }
}

impl std::error::Error for SigningError {}

enum PrivateKey {
    Ed25519(Ed25519KeyPair),
    MlDsa65(PqdsaKeyPair),
}

/// Library-owned signing key. Callers retain and zeroize their input buffers.
pub struct SigningKey {
    private: PrivateKey,
    public: PublicKey,
}

impl SigningKey {
    pub fn from_ed25519_seed(seed: &[u8]) -> Result<Self, SigningError> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| SigningError::InvalidSigningKey)?;
        Self::new(PrivateKey::Ed25519(pair))
    }

    /// Parse one unencrypted PKCS#8 DER key for the configured algorithm.
    pub fn from_pkcs8(algorithm: SigningAlgorithm, der: &[u8]) -> Result<Self, SigningError> {
        Self::load_pkcs8(Some(algorithm), der)
    }

    /// Select the signing algorithm solely from the private key's PKCS#8 identifier.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, SigningError> {
        Self::load_pkcs8(None, der)
    }

    fn load_pkcs8(expected: Option<SigningAlgorithm>, der: &[u8]) -> Result<Self, SigningError> {
        let invalid = SigningError::InvalidSigningKey;
        if der.is_empty() || der.len() > MAX_PKCS8_LEN {
            return Err(invalid);
        }
        // Decode the common fields first. Ring handles both encodings of the
        // Ed25519 v2 public key, including its older explicit ASN.1 tag.
        let sequence = <&SequenceRef>::from_der(der).map_err(|_| invalid)?;
        let mut fields = SliceReader::new(sequence.as_bytes()).map_err(|_| invalid)?;
        let version = fields.decode::<Version>().map_err(|_| invalid)?;
        let id = fields
            .decode::<AlgorithmIdentifierRef<'_>>()
            .map_err(|_| invalid)?;
        let algorithm = if id.oid == ED25519_OID {
            SigningAlgorithm::Ed25519
        } else if id.oid == ML_DSA_65_OID && version == Version::V1 {
            SigningAlgorithm::MlDsa65
        } else {
            return Err(invalid);
        };
        if id.parameters.is_some() || expected.is_some_and(|value| value != algorithm) {
            return Err(invalid);
        }
        let private = match algorithm {
            SigningAlgorithm::Ed25519 => {
                let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).map_err(|_| invalid)?;
                PrivateKey::Ed25519(pair)
            }
            SigningAlgorithm::MlDsa65 => {
                // AWS-LC can parse a prefix. Require the key to consume the
                // remaining fields before handing it to the library.
                fields.decode::<&OctetStringRef>().map_err(|_| invalid)?;
                fields.finish().map_err(|_| invalid)?;
                let pair =
                    PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, der).map_err(|_| invalid)?;
                PrivateKey::MlDsa65(pair)
            }
        };
        Self::new(private)
    }

    fn new(private: PrivateKey) -> Result<Self, SigningError> {
        let public = match &private {
            PrivateKey::Ed25519(pair) => {
                PublicKey::new(SigningAlgorithm::Ed25519, pair.public_key().as_ref())?
            }
            PrivateKey::MlDsa65(pair) => {
                PublicKey::new(SigningAlgorithm::MlDsa65, pair.public_key().as_ref())?
            }
        };
        Ok(Self { private, public })
    }

    pub fn algorithm(&self) -> SigningAlgorithm {
        self.public.algorithm()
    }

    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SigningError> {
        match &self.private {
            PrivateKey::Ed25519(pair) => Ok(pair.sign(message).as_ref().to_vec()),
            PrivateKey::MlDsa65(pair) => {
                let mut signature = vec![0; self.algorithm().signature_len()];
                let written = pair
                    .sign(message, &mut signature)
                    .map_err(|_| SigningError::SigningFailed)?;
                if written != signature.len() {
                    return Err(SigningError::SigningFailed);
                }
                Ok(signature)
            }
        }
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
enum Verifier {
    Ed25519([u8; 32]),
    MlDsa65(ParsedPublicKey),
}

/// One trusted algorithm and raw public key. Never take the trust pin from
/// the artifact being verified.
#[derive(Clone)]
pub struct PublicKey(Verifier);

impl PublicKey {
    pub fn new(algorithm: SigningAlgorithm, bytes: &[u8]) -> Result<Self, SigningError> {
        if bytes.len() != algorithm.public_key_len() || bytes.iter().all(|&byte| byte == 0) {
            return Err(SigningError::InvalidPublicKey);
        }
        let verifier = match algorithm {
            SigningAlgorithm::Ed25519 => Verifier::Ed25519(
                bytes
                    .try_into()
                    .map_err(|_| SigningError::InvalidPublicKey)?,
            ),
            SigningAlgorithm::MlDsa65 => Verifier::MlDsa65(
                ParsedPublicKey::new(&ML_DSA_65, bytes)
                    .map_err(|_| SigningError::InvalidPublicKey)?,
            ),
        };
        Ok(Self(verifier))
    }

    pub fn algorithm(&self) -> SigningAlgorithm {
        match &self.0 {
            Verifier::Ed25519(_) => SigningAlgorithm::Ed25519,
            Verifier::MlDsa65(_) => SigningAlgorithm::MlDsa65,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            Verifier::Ed25519(bytes) => bytes,
            Verifier::MlDsa65(key) => key.as_ref(),
        }
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SigningError> {
        if signature.len() != self.algorithm().signature_len() {
            return Err(SigningError::InvalidSignature);
        }
        match &self.0 {
            Verifier::Ed25519(bytes) => UnparsedPublicKey::new(&ED25519, bytes)
                .verify(message, signature)
                .map_err(|_| SigningError::InvalidSignature),
            Verifier::MlDsa65(key) => key
                .verify_sig(message, signature)
                .map_err(|_| SigningError::InvalidSignature),
        }
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm() == other.algorithm() && self.as_bytes() == other.as_bytes()
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::SigningAlgorithm::{Ed25519, MlDsa65};
    use super::{
        deserialize_signing_algorithm, PublicKey, SigningAlgorithm, SigningError, SigningKey,
        MAX_PKCS8_LEN,
    };
    use aws_lc_rs::signature::{self as aws, KeyPair as _};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ring::signature::{self as ring_sig, KeyPair as _};
    use serde::{Deserialize, Serialize};
    use zeroize::Zeroizing;

    #[derive(Serialize, Deserialize)]
    struct Envelope {
        #[serde(
            default,
            deserialize_with = "deserialize_signing_algorithm",
            skip_serializing_if = "Option::is_none"
        )]
        signing_algorithm: Option<SigningAlgorithm>,
    }

    #[test]
    fn only_a_missing_tag_selects_legacy_bytes() {
        let legacy: Envelope = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.signing_algorithm, None);
        assert_eq!(serde_json::to_string(&legacy).unwrap(), "{}");
        for (name, algorithm) in [("ed25519", Ed25519), ("ml-dsa-65", MlDsa65)] {
            let input = format!(r#"{{"signing_algorithm":"{name}"}}"#);
            let envelope: Envelope = serde_json::from_str(&input).unwrap();
            assert_eq!(envelope.signing_algorithm, Some(algorithm));
            assert_eq!(serde_json::to_string(&envelope).unwrap(), input);
            assert_eq!(algorithm.to_string(), name);
            assert_eq!(name.parse(), Ok(algorithm));
        }
        for invalid in [
            "null",
            "true",
            "0",
            "[]",
            r#"{"ed25519":null}"#,
            r#""""#,
            r#""ED25519""#,
            r#""ml-dsa-44""#,
            r#""ed25519 ""#,
            r#""ml_dsa_65""#,
            r#""ed25519","signing_algorithm":"ml-dsa-65""#,
            r#""ed25519","signing_algorithm":"ed25519""#,
        ] {
            let input = format!(r#"{{"signing_algorithm":{invalid}}}"#);
            assert!(serde_json::from_str::<Envelope>(&input).is_err(), "{input}");
        }
    }

    #[test]
    fn rfc8032_section_7_1_test_1_keeps_ed25519_bytes() {
        let seed = Zeroizing::new(
            STANDARD
                .decode("nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=")
                .unwrap(),
        );
        let public = STANDARD
            .decode("11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=")
            .unwrap();
        let signature = STANDARD
            .decode(concat!(
                "5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVf",
                "uIIVkKM7rMYeOXAc+bRr0lv18FlbviRlUUFDjnoQCw=="
            ))
            .unwrap();
        let key = SigningKey::from_ed25519_seed(&seed).unwrap();
        assert_eq!(key.public_key().as_bytes(), public);
        assert_eq!(key.sign(b"").unwrap(), signature);
        // The same RFC key encoded with the explicit public key tag used by early ring releases.
        let legacy = Zeroizing::new(
            STANDARD
                .decode(concat!(
                    "MFMCAQEwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g",
                    "oSMDIQDXWpgBgrEKt9VL/tPJZAc6DuFy89qmIyWvAhpo9wdRGg=="
                ))
                .unwrap(),
        );
        let reopened = SigningKey::from_pkcs8_der(&legacy).unwrap();
        assert_eq!(reopened.sign(b"").unwrap(), signature);
        PublicKey::new(Ed25519, &public)
            .unwrap()
            .verify(b"", &signature)
            .unwrap();
    }

    const MESSAGE: &[u8] = b"artifact\n\x00\xff\n";

    #[test]
    fn ed25519_pkcs8_v1_and_v2_interoperate_with_ring_and_aws_lc() {
        let oracle = aws::Ed25519KeyPair::from_seed_unchecked(&[17; 32]).unwrap();
        let public = oracle.public_key().as_ref();
        let expected = oracle.try_sign(MESSAGE).unwrap();
        let pin = PublicKey::new(Ed25519, public).unwrap();
        pin.verify(MESSAGE, expected.as_ref()).unwrap();
        let v1 = oracle.to_pkcs8v1().unwrap();
        let key = SigningKey::from_pkcs8(Ed25519, v1.as_ref()).unwrap();
        assert_eq!(key.public_key(), pin);
        assert_eq!(
            SigningKey::from_pkcs8_der(v1.as_ref())
                .unwrap()
                .public_key(),
            pin
        );
        let signature = key.sign(MESSAGE).unwrap();
        assert_eq!(signature.as_slice(), expected.as_ref());
        aws::UnparsedPublicKey::new(&aws::ED25519, public)
            .verify(MESSAGE, &signature)
            .unwrap();

        let v2 =
            ring_sig::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let ring_pair = ring_sig::Ed25519KeyPair::from_pkcs8(v2.as_ref()).unwrap();
        let key = SigningKey::from_pkcs8(Ed25519, v2.as_ref()).unwrap();
        assert_eq!(
            SigningKey::from_pkcs8_der(v2.as_ref())
                .unwrap()
                .public_key(),
            key.public_key()
        );
        assert_eq!(key.public_key().as_bytes(), ring_pair.public_key().as_ref());
        assert_eq!(
            key.sign(MESSAGE).unwrap().as_slice(),
            ring_pair.sign(MESSAGE).as_ref()
        );
        let mut inconsistent = Zeroizing::new(v2.as_ref().to_vec());
        *inconsistent.last_mut().unwrap() ^= 1;
        assert_eq!(
            SigningKey::from_pkcs8(Ed25519, &inconsistent).unwrap_err(),
            SigningError::InvalidSigningKey
        );
    }

    #[test]
    fn ml_dsa_65_pkcs8_reopens_and_verifies_in_both_directions() {
        let oracle = aws::PqdsaKeyPair::from_seed(&aws::ML_DSA_65_SIGNING, &[23; 32]).unwrap();
        let public = oracle.public_key().as_ref();
        let pin = PublicKey::new(MlDsa65, public).unwrap();
        let mut external = [0u8; 3309];
        assert_eq!(oracle.sign(MESSAGE, &mut external).unwrap(), 3309);
        pin.verify(MESSAGE, &external).unwrap();

        let der = oracle.to_pkcs8v1().unwrap();
        let key = SigningKey::from_pkcs8(MlDsa65, der.as_ref()).unwrap();
        assert_eq!(key.public_key(), pin);
        let signature = key.sign(MESSAGE).unwrap();
        drop(key);
        aws::UnparsedPublicKey::new(&aws::ML_DSA_65, public)
            .verify(MESSAGE, &signature)
            .unwrap();
        let reopened = SigningKey::from_pkcs8_der(der.as_ref()).unwrap();
        assert_eq!(reopened.algorithm(), MlDsa65);
        reopened.public_key().verify(MESSAGE, &signature).unwrap();
        pin.verify(MESSAGE, &reopened.sign(MESSAGE).unwrap())
            .unwrap();
    }

    fn ml_key(byte: u8) -> SigningKey {
        let pair = aws::PqdsaKeyPair::from_seed(&aws::ML_DSA_65_SIGNING, &[byte; 32]).unwrap();
        SigningKey::from_pkcs8(MlDsa65, pair.to_pkcs8v1().unwrap().as_ref()).unwrap()
    }

    #[test]
    fn signatures_require_exact_bytes_widths_and_independent_pins() {
        let ed = SigningKey::from_ed25519_seed(&[13; 32]).unwrap();
        let other_ed = SigningKey::from_ed25519_seed(&[14; 32]).unwrap();
        let ml = ml_key(13);
        let other_ml = ml_key(14);
        for (key, other, wrong_algorithm, algorithm, public_len, signature_len) in [
            (&ed, &other_ed, &ml, Ed25519, 32, 64),
            (&ml, &other_ml, &ed, MlDsa65, 1952, 3309),
        ] {
            assert_eq!(key.algorithm(), algorithm);
            let public = key.public_key();
            assert_eq!(public.algorithm(), algorithm);
            assert_eq!(public.as_bytes().len(), public_len);
            let pin = PublicKey::new(algorithm, public.as_bytes()).unwrap();
            let mut sig = key.sign(MESSAGE).unwrap();
            assert_eq!(sig.len(), signature_len);
            pin.verify(MESSAGE, &sig).unwrap();

            for bad_pin in [other.public_key(), wrong_algorithm.public_key()] {
                assert_ne!(bad_pin, pin);
                assert_eq!(
                    bad_pin.verify(MESSAGE, &sig),
                    Err(SigningError::InvalidSignature)
                );
            }
            assert_eq!(
                PublicKey::new(wrong_algorithm.algorithm(), public.as_bytes()).unwrap_err(),
                SigningError::InvalidPublicKey
            );
            assert_eq!(
                PublicKey::new(algorithm, &vec![0; public_len]).unwrap_err(),
                SigningError::InvalidPublicKey
            );
            for n in [0, public_len - 1, public_len + 1] {
                assert_eq!(
                    PublicKey::new(algorithm, &vec![1; n]).unwrap_err(),
                    SigningError::InvalidPublicKey
                );
            }
            for n in [0, signature_len - 1, signature_len + 1] {
                let mut bad = sig.clone();
                bad.resize(n, 0);
                assert_eq!(
                    pin.verify(MESSAGE, &bad),
                    Err(SigningError::InvalidSignature)
                );
            }
            assert_eq!(
                pin.verify(b"artifact\n\x00\xff", &sig),
                Err(SigningError::InvalidSignature)
            );
            sig[signature_len - 1] ^= 1;
            assert_eq!(
                pin.verify(MESSAGE, &sig),
                Err(SigningError::InvalidSignature)
            );
            assert_eq!(format!("{key:?}"), format!("{other:?}"));
            assert_eq!(format!("{pin:?}"), format!("{:?}", other.public_key()));
        }
    }

    #[test]
    fn pkcs8_rejects_raw_seeds_other_algorithms_and_incomplete_or_extra_data() {
        let ed = aws::Ed25519KeyPair::from_seed_unchecked(&[17; 32])
            .unwrap()
            .to_pkcs8v1()
            .unwrap();
        let ml = aws::PqdsaKeyPair::from_seed(&aws::ML_DSA_65_SIGNING, &[7; 32])
            .unwrap()
            .to_pkcs8v1()
            .unwrap();
        let ml44 = aws::PqdsaKeyPair::from_seed(&aws::ML_DSA_44_SIGNING, &[7; 32])
            .unwrap()
            .to_pkcs8v1()
            .unwrap();
        assert_eq!(
            SigningKey::from_pkcs8_der(ml44.as_ref()).unwrap_err(),
            SigningError::InvalidSigningKey
        );
        assert_eq!(&ml.as_ref()[2..5], &[2, 1, 0]);
        let mut version_two = Zeroizing::new(ml.as_ref().to_vec());
        version_two[4] = 1;
        let mut unsupported = Zeroizing::new(ml.as_ref().to_vec());
        unsupported[4] = 2;
        let mut extra_field = Zeroizing::new(ml.as_ref().to_vec());
        extra_field[1] += 2;
        extra_field.extend_from_slice(&[0x05, 0x00]);
        for invalid in [version_two, unsupported, extra_field] {
            assert_eq!(
                SigningKey::from_pkcs8_der(&invalid).unwrap_err(),
                SigningError::InvalidSigningKey
            );
        }
        for n in [0, 31, 33, 64] {
            assert_eq!(
                SigningKey::from_ed25519_seed(&vec![1; n]).unwrap_err(),
                SigningError::InvalidSigningKey
            );
        }
        for (algorithm, valid, wrong) in [(Ed25519, &ed, &ml), (MlDsa65, &ml, &ed)] {
            let der = valid.as_ref();
            let mut extra = Zeroizing::new(der.to_vec());
            extra.push(0);
            assert_eq!(
                SigningKey::from_pkcs8_der(&extra).unwrap_err(),
                SigningError::InvalidSigningKey
            );
            for invalid in [
                &[][..],
                &[42; 32],
                &[42; MAX_PKCS8_LEN + 1],
                wrong.as_ref(),
                ml44.as_ref(),
                &der[..der.len() - 1],
                extra.as_slice(),
            ] {
                assert_eq!(
                    SigningKey::from_pkcs8(algorithm, invalid).unwrap_err(),
                    SigningError::InvalidSigningKey
                );
            }
        }
    }
}
