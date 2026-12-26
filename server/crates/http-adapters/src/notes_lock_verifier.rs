//! Constant-time MAC verification for a Notes section's pre-derived credential.
//! Pass a KDF/HMAC digest to the lock, never a plaintext password. This check
//! does not replace salted Argon2 or PBKDF2 password stretching at rest.
#![forbid(unsafe_code)]

use ring::hmac;
use setjoin_notes::section_password_lock::{PasswordVerifier, MAX_PASSWORD_BYTES};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"setjoin:notes:section-password-lock:v1\0";
const MAX_MESSAGE_BYTES: usize = DOMAIN.len() + MAX_PASSWORD_BYTES;

/// Bound to one section's stored HMAC-SHA256 tag for the lifetime of the lock.
pub struct RingHmacPasswordVerifier {
    key: hmac::Key,
    expected_tag: [u8; 32],
}

impl RingHmacPasswordVerifier {
    /// Supply a dedicated random key and the section's trusted 32-byte tag.
    /// The tag covers `b"setjoin:notes:section-password-lock:v1\0"` followed
    /// by the raw digest derived with the section's salt and KDF parameters.
    pub fn new(key_bytes: &[u8], expected_tag: &[u8]) -> Option<Self> {
        if !(32..=4096).contains(&key_bytes.len())
            || key_bytes.iter().fold(0, |acc, &byte| acc | byte) == 0
        {
            return None;
        }
        let expected_tag = expected_tag.try_into().ok()?;
        Some(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key_bytes),
            expected_tag,
        })
    }
}

impl PasswordVerifier for RingHmacPasswordVerifier {
    fn verify_constant_time(&self, candidate: &[u8]) -> bool {
        if !(1..=MAX_PASSWORD_BYTES).contains(&candidate.len()) {
            return false;
        }
        // Allocate once so no reallocation leaves behind a copy of the digest.
        let mut message = Zeroizing::new(Vec::new());
        if message.try_reserve_exact(MAX_MESSAGE_BYTES).is_err() {
            return false;
        }
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(candidate);
        hmac::verify(&self.key, &message, &self.expected_tag).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_notes::section_password_lock::{LockError, SectionPasswordLock};
    use std::time::Duration;

    const KEY: [u8; 32] = [0x11; 32];
    const DIGEST: [u8; 32] = [0x22; 32];
    // Independently computed HMAC-SHA256 over the v1 prefix and DIGEST.
    const TAG: [u8; 32] = [
        0xa4, 0x63, 0x0d, 0xb3, 0x65, 0xa5, 0xfe, 0x14, 0x2f, 0xd3, 0xde, 0x7c, 0x58, 0x26, 0xdc,
        0xf0, 0x7c, 0xf3, 0x7a, 0x69, 0x3a, 0x62, 0xfc, 0x7a, 0x4f, 0x7e, 0xfa, 0xae, 0x8d, 0x0e,
        0x0e, 0xb8,
    ];

    #[test]
    fn rejects_invalid_keys_and_tag_lengths() {
        assert!(RingHmacPasswordVerifier::new(&[1; 31], &TAG).is_none());
        assert!(RingHmacPasswordVerifier::new(&[1; 4097], &TAG).is_none());
        assert!(RingHmacPasswordVerifier::new(&[0; 32], &TAG).is_none());
        assert!(RingHmacPasswordVerifier::new(&[0; 4096], &TAG).is_none());
        assert!(RingHmacPasswordVerifier::new(&[1; 4096], &TAG).is_some());
        assert!(RingHmacPasswordVerifier::new(&KEY, &[1; 31]).is_none());
        assert!(RingHmacPasswordVerifier::new(&KEY, &[1; 33]).is_none());
    }

    #[test]
    fn verifies_v1_vector_and_rejects_tampering_wrong_key_and_unprefixed_tag() {
        let verifier = RingHmacPasswordVerifier::new(&KEY, &TAG).unwrap();
        assert!(verifier.verify_constant_time(&DIGEST));
        let mut changed = DIGEST;
        changed[0] ^= 1;
        assert!(!verifier.verify_constant_time(&changed));

        let mut tampered = TAG;
        tampered[31] ^= 1;
        let bare = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &KEY), &DIGEST);
        for other in [
            RingHmacPasswordVerifier::new(&KEY, &tampered),
            RingHmacPasswordVerifier::new(&[2; 32], &TAG),
            RingHmacPasswordVerifier::new(&KEY, bare.as_ref()),
        ] {
            assert!(!other.unwrap().verify_constant_time(&DIGEST));
        }
    }

    #[test]
    fn enforces_candidate_bounds_even_with_matching_tags() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &KEY);
        for (len, allowed) in [
            (0, false),
            (1, true),
            (MAX_PASSWORD_BYTES, true),
            (MAX_PASSWORD_BYTES + 1, false),
        ] {
            let candidate = vec![3; len];
            let mut mac = hmac::Context::with_key(&key);
            mac.update(DOMAIN);
            mac.update(&candidate);
            let verifier = RingHmacPasswordVerifier::new(&KEY, mac.sign().as_ref()).unwrap();
            assert_eq!(verifier.verify_constant_time(&candidate), allowed);
        }
    }

    #[test]
    fn section_lock_enforces_backoff_manual_relock_and_expiry() {
        let verifier = RingHmacPasswordVerifier::new(&KEY, &TAG).unwrap();
        let seconds = Duration::from_secs;
        let mut lock = SectionPasswordLock::new(1, [3; 16], 2, seconds(10), verifier).unwrap();
        assert!(lock.is_locked(seconds(0)));
        assert_eq!(lock.unlock(seconds(0), &[4; 32]), Err(LockError::Denied));
        lock.lock();
        assert_eq!(
            lock.unlock(seconds(0), &DIGEST),
            Err(LockError::RetryAfter(seconds(1)))
        );
        assert_eq!(lock.unlock(seconds(1), &[4; 32]), Err(LockError::Denied));
        assert_eq!(
            lock.unlock(seconds(1), &DIGEST),
            Err(LockError::RetryAfter(seconds(2)))
        );
        assert_eq!(lock.unlock(seconds(3), &DIGEST), Ok(()));
        assert!(!lock.is_locked(seconds(3)));
        lock.lock();
        assert!(lock.is_locked(seconds(3)));
        assert_eq!(lock.unlock(seconds(4), &DIGEST), Ok(()));
        assert!(!lock.is_locked(seconds(13)));
        assert!(lock.is_locked(seconds(14)));
        lock.revoke();
        assert_eq!(lock.unlock(seconds(14), &DIGEST), Err(LockError::Revoked));
    }
}
