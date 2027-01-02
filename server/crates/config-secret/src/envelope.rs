//! EK01 column envelope: 13-byte header
//! (`EK01`, algorithm, key length u32 BE, two zero bytes, nonce length u16 BE),
//! then the nonce, then ciphertext plus the 16-byte GCM tag.
//!
//! The column key is `HKDF-SHA256(secret = master, salt =
//! "mailserver-db-encryption-v1", info = empty)`, 32 bytes for AES-256-GCM and 16 for
//! SM4-GCM.
//! Errors omit key and input bytes.

use crate::sm4;
use ring::{aead, hkdf, rand::SecureRandom};
use std::fmt;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"EK01";
const HEADER_LEN: usize = 13;
const HKDF_SALT: &[u8] = b"mailserver-db-encryption-v1";
/// HKDF-SHA256 cannot expand beyond 255 blocks.
const HKDF_MAX: usize = 255 * 32;

/// Crypto profile (`CRYPTO_ALGORITHM_PROFILE`). `Hybrid` seals with AES like `Standard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoProfile {
    Standard,
    Smx,
    Hybrid,
}

impl CryptoProfile {
    /// Anything but `smx`/`hybrid` is `standard`.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "smx" => Self::Smx,
            "hybrid" => Self::Hybrid,
            _ => Self::Standard,
        }
    }

    pub(crate) fn key_len(self) -> usize {
        if self == Self::Smx {
            16
        } else {
            32
        }
    }

    fn algorithm(self) -> u8 {
        if self == Self::Smx {
            1
        } else {
            0
        }
    }
}

/// Failure to encode or open an EK01 value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeError(pub(crate) String);

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EnvelopeError {}

fn err<T>(msg: impl Into<String>) -> Result<T, EnvelopeError> {
    Err(EnvelopeError(msg.into()))
}

// SP 800-38D §5.2.1.1 limits plaintext to 2^39 - 256 bits, excluding the tag.
pub(crate) fn check_gcm_size(plaintext_bytes: u64) -> Result<(), EnvelopeError> {
    if plaintext_bytes > (1u64 << 36) - 32 {
        return err("envelope: GCM payload too large");
    }
    Ok(())
}

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn derive(master: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    if master.is_empty() {
        return err("cryptokey: missing master key");
    }
    if len > HKDF_MAX {
        return err("cryptokey: key derivation failed: hkdf: entropy limit reached");
    }
    // The domain string is the HKDF *salt*; the info input is empty.
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, HKDF_SALT).extract(master);
    let failed = |_| EnvelopeError("cryptokey: key derivation failed".into());
    let okm = prk.expand(&[], Len(len)).map_err(failed)?;
    let mut out = Zeroizing::new(vec![0u8; len]);
    okm.fill(&mut out).map_err(failed)?;
    Ok(out)
}

/// Seal with a fresh random 12-byte nonce.
pub(crate) fn seal(
    profile: CryptoProfile,
    master: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    let mut nonce = [0u8; 12];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| EnvelopeError("envelope: nonce generation failed".into()))?;
    seal_with_nonce(profile, master, &nonce, plaintext, aad)
}

pub(crate) fn seal_with_nonce(
    profile: CryptoProfile,
    master: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    check_gcm_size(plaintext.len() as u64)?;
    let key_len = profile.key_len();
    let key = derive(master, key_len)?;
    let algo = profile.algorithm();
    let sealed = if algo == 1 {
        let cipher = sm4::Sm4::new(&key)
            .ok_or_else(|| EnvelopeError("envelope: cipher init failed".into()))?;
        sm4::seal(&cipher, nonce, plaintext, aad)
            .ok_or_else(|| EnvelopeError("envelope: encryption failed".into()))?
    } else {
        let mut buf = plaintext.to_vec();
        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &key)
            .map_err(|_| EnvelopeError("envelope: cipher init failed".into()))?;
        aead::LessSafeKey::new(unbound)
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(*nonce),
                aead::Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| EnvelopeError("envelope: encryption failed".into()))?;
        buf
    };
    let mut out = Vec::with_capacity(HEADER_LEN + 12 + sealed.len());
    out.extend_from_slice(MAGIC);
    out.push(algo);
    out.extend_from_slice(&(key_len as u32).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&12u16.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// The header names the algorithm and key length, and
/// the column key is re-derived from the master secret at that length.
pub(crate) fn open(envelope: &[u8], master: &[u8], aad: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    if envelope.len() < HEADER_LEN {
        return err(format!(
            "cryptokey: column ciphertext too short ({} bytes)",
            envelope.len()
        ));
    }
    let key_len = u32::from_be_bytes([envelope[5], envelope[6], envelope[7], envelope[8]]) as usize;
    // Reject oversized inputs before allocation.
    let key = derive(master, key_len)?;
    if &envelope[0..4] != MAGIC {
        return err("envelope: bad magic");
    }
    if envelope[9] != 0 || envelope[10] != 0 {
        return err("envelope: reserved bytes must be zero");
    }
    let nonce_len = u16::from_be_bytes([envelope[11], envelope[12]]) as usize;
    let algo = envelope[4];
    enum Cipher<'a> {
        Aes(&'a aead::LessSafeKey),
        Sm4(&'a sm4::Sm4),
    }
    let aes_key;
    let sm4_key;
    let cipher = match algo {
        0 => {
            let algorithm = match key.len() {
                32 => &aead::AES_256_GCM,
                // The column profile does not support AES-192.
                24 => {
                    return err("envelope: cipher init failed: crypto/aes: unsupported key size 24")
                }
                n => {
                    return err(format!(
                        "envelope: cipher init failed: crypto/aes: invalid key size {n}"
                    ))
                }
            };
            let unbound = aead::UnboundKey::new(algorithm, &key)
                .map_err(|_| EnvelopeError("envelope: cipher init failed".into()))?;
            aes_key = aead::LessSafeKey::new(unbound);
            Cipher::Aes(&aes_key)
        }
        1 => match sm4::Sm4::new(&key) {
            Some(c) => {
                sm4_key = c;
                Cipher::Sm4(&sm4_key)
            }
            None => {
                return err(format!(
                    "envelope: cipher init failed: sm4: invalid key size {}",
                    key.len()
                ))
            }
        },
        n => return err(format!("envelope: unknown algorithm tag {n}")),
    };
    if nonce_len != 12 {
        return err(format!("envelope: nonce length {nonce_len} != required 12"));
    }
    if envelope.len() < HEADER_LEN + nonce_len + sm4::TAG_LEN {
        return err("envelope: ciphertext is shorter than authentication tag");
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&envelope[HEADER_LEN..HEADER_LEN + 12]);
    let sealed = &envelope[HEADER_LEN + 12..];
    check_gcm_size((sealed.len() - sm4::TAG_LEN) as u64)?;
    let auth_failed = || {
        EnvelopeError("envelope: decryption failed: cipher: message authentication failed".into())
    };
    match cipher {
        Cipher::Aes(key) => {
            let mut buf = sealed.to_vec();
            let plain = key
                .open_in_place(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::from(aad),
                    &mut buf,
                )
                .map_err(|_| auth_failed())?;
            Ok(plain.to_vec())
        }
        Cipher::Sm4(c) => sm4::open(c, &nonce, sealed, aad).ok_or_else(auth_failed),
    }
}
