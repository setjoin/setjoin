//! Vault subkey derivation (Model M: OS-keystore root key -> HKDF-SHA256 subkeys).
//!
//! Passphrase KDF (Argon2id) has been retired per ARCH-016 Model M: the vault's
//! 256-bit root key is hardware/OS-keystore wrapped (`SecureStore`) and domain
//! subkeys (DB cipher, offline store, blob cipher) are derived with HKDF-SHA256.

use hkdf::Hkdf;
use sha2::Sha256;

/// Derive a domain-separated 32-byte subkey from the vault's 256-bit root key.
pub fn derive_subkey(root: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, root);
    let mut okm = [0u8; 32];
    // HKDF-Expand with 32-byte output (`<= 255 * 32`) cannot fail.
    hk.expand(info, &mut okm)
        .expect("hkdf expand 32 bytes cannot fail");
    okm
}
