//! First-party ECDSA verification on ring (RFC 7518 §3.4).
//! The public point is validated once when a JWK is parsed. The key fixes
//! both the permitted JWS algorithm and the width of the raw r || s signature.

use ring::agreement::{self, EphemeralPrivateKey, ECDH_P256, ECDH_P384};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaSigningAlgorithm, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING,
};

/// Length of a JWS ES256 signature (`r || s`, 32 bytes each).
pub const SIGNATURE_LEN: usize = EcAlgorithm::Es256.signature_len();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcAlgorithm {
    Es256,
    Es384,
}

impl EcAlgorithm {
    pub fn from_alg(alg: &str) -> Option<Self> {
        match alg {
            "ES256" => Some(Self::Es256),
            "ES384" => Some(Self::Es384),
            _ => None,
        }
    }

    pub fn from_curve(curve: &str) -> Option<Self> {
        match curve {
            "P-256" => Some(Self::Es256),
            "P-384" => Some(Self::Es384),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
        }
    }

    pub const fn curve(self) -> &'static str {
        match self {
            Self::Es256 => "P-256",
            Self::Es384 => "P-384",
        }
    }

    pub const fn coordinate_len(self) -> usize {
        match self {
            Self::Es256 => 32,
            Self::Es384 => 48,
        }
    }

    pub const fn signature_len(self) -> usize {
        2 * self.coordinate_len()
    }

    pub fn signing_algorithm(self) -> &'static EcdsaSigningAlgorithm {
        match self {
            Self::Es256 => &ECDSA_P256_SHA256_FIXED_SIGNING,
            Self::Es384 => &ECDSA_P384_SHA384_FIXED_SIGNING,
        }
    }
}

const MAX_POINT_LEN: usize = 1 + 2 * EcAlgorithm::Es384.coordinate_len();

/// A validated public key, stored as an uncompressed SEC1 point.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey {
    algorithm: EcAlgorithm,
    point: [u8; MAX_POINT_LEN],
}

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VerifyingKey({})", self.algorithm.curve())
    }
}

impl VerifyingKey {
    /// The P-256 key at JWK affine coordinates `x` and `y` (32 bytes each).
    pub fn from_affine(x: &[u8], y: &[u8]) -> Option<Self> {
        Self::from_affine_for(EcAlgorithm::Es256, x, y)
    }

    pub(crate) fn from_affine_for(algorithm: EcAlgorithm, x: &[u8], y: &[u8]) -> Option<Self> {
        let width = algorithm.coordinate_len();
        if x.len() != width || y.len() != width {
            return None;
        }
        let mut point = [0u8; MAX_POINT_LEN];
        point[0] = 0x04;
        point[1..1 + width].copy_from_slice(x);
        point[1 + width..1 + 2 * width].copy_from_slice(y);
        Self::from_sec1_for(algorithm, &point[..1 + 2 * width])
    }

    /// A P-256 key from an uncompressed SEC1 point (`0x04 || x || y`).
    pub fn from_sec1(point: &[u8]) -> Option<Self> {
        Self::from_sec1_for(EcAlgorithm::Es256, point)
    }

    /// ring exposes its public-point validation through ECDH peer keys.
    /// Discard the result of the ephemeral agreement.
    pub fn from_sec1_for(algorithm: EcAlgorithm, point: &[u8]) -> Option<Self> {
        if point.len() != 1 + 2 * algorithm.coordinate_len() || point[0] != 0x04 {
            return None;
        }
        let curve = match algorithm {
            EcAlgorithm::Es256 => &ECDH_P256,
            EcAlgorithm::Es384 => &ECDH_P384,
        };
        let ephemeral = EphemeralPrivateKey::generate(curve, &SystemRandom::new()).ok()?;
        let peer = agreement::UnparsedPublicKey::new(curve, point);
        agreement::agree_ephemeral(ephemeral, &peer, |_| ()).ok()?;
        let mut key = Self {
            algorithm,
            point: [0; MAX_POINT_LEN],
        };
        key.point[..point.len()].copy_from_slice(point);
        Some(key)
    }

    pub fn algorithm(&self) -> EcAlgorithm {
        self.algorithm
    }

    /// The uncompressed SEC1 point (`0x04 || x || y`).
    pub fn sec1(&self) -> &[u8] {
        &self.point[..1 + 2 * self.algorithm.coordinate_len()]
    }

    pub fn x(&self) -> &[u8] {
        &self.sec1()[1..1 + self.algorithm.coordinate_len()]
    }

    pub fn y(&self) -> &[u8] {
        &self.sec1()[1 + self.algorithm.coordinate_len()..]
    }

    /// Verify the fixed-width JWS signature under this key's algorithm.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let verifier = match self.algorithm {
            EcAlgorithm::Es256 => &ECDSA_P256_SHA256_FIXED,
            EcAlgorithm::Es384 => &ECDSA_P384_SHA384_FIXED,
        };
        signature.len() == self.algorithm.signature_len()
            && UnparsedPublicKey::new(verifier, self.sec1())
                .verify(message, signature)
                .is_ok()
    }
}
