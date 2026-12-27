//! HMAC-SHA256 for the LDAP paged search guard's complete, domain-separated message.
#![forbid(unsafe_code)]

use ring::hmac;
use setjoin_ldap::paged_cookie_guard::CookieSigner;

const MIN_KEY_BYTES: usize = 32;
const MAX_KEY_BYTES: usize = 4096;
// The v1 guard encodes a domain, fixed-width search fields and up to 256 ABP bytes.
const MAX_MESSAGE_BYTES: usize = 512;

pub(super) struct RingHmacCookieSigner {
    key: hmac::Key,
}

impl RingHmacCookieSigner {
    /// Supply a dedicated random key for LDAP paging only.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "LDAP paging is not enabled yet")
    )]
    pub(super) fn new(key_bytes: &[u8]) -> Option<Self> {
        if !(MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&key_bytes.len())
            || key_bytes.iter().all(|&b| b == 0)
        {
            return None;
        }
        Some(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key_bytes),
        })
    }
}

impl CookieSigner for RingHmacCookieSigner {
    fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
        if message.len() > MAX_MESSAGE_BYTES {
            return None;
        }
        hmac::sign(&self.key, message).as_ref().try_into().ok()
    }

    fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
        message.len() <= MAX_MESSAGE_BYTES && hmac::verify(&self.key, message, tag).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_ldap::paged_cookie_guard::{
        CookieBinding, CookieError, PagedCookieGuard, MAX_SEGMENT_BYTES,
    };

    #[test]
    fn rejects_all_zero_keys_at_valid_lengths() {
        assert!(RingHmacCookieSigner::new(&[0; MIN_KEY_BYTES]).is_none());
        assert!(RingHmacCookieSigner::new(&[0; MAX_KEY_BYTES]).is_none());
    }

    #[test]
    fn key_and_message_limits_fail_closed() {
        for len in 0..MIN_KEY_BYTES {
            assert!(RingHmacCookieSigner::new(&vec![1; len]).is_none());
        }
        assert!(RingHmacCookieSigner::new(&[1; MAX_KEY_BYTES + 1]).is_none());
        let signer = RingHmacCookieSigner::new(&[1; MAX_KEY_BYTES]).unwrap();
        let message = [2; MAX_MESSAGE_BYTES + 1];
        let prefix = &message[..MAX_MESSAGE_BYTES];
        let tag = signer.sign(prefix).unwrap();
        assert!(signer.verify(prefix, &tag));
        assert!(signer.sign(&message).is_none());
        assert!(!signer.verify(&message, &tag));
        let full = hmac::sign(&signer.key, &message);
        assert!(!signer.verify(&message, &full.as_ref().try_into().unwrap()));
    }

    #[test]
    fn rfc_4231_sha256_cases_6_and_7() {
        // Both published vectors meet the minimum key length without padding.
        let signer = RingHmacCookieSigner::new(&[0xaa; 131]).unwrap();
        let cases: &[(&[u8], [u8; 32])] = &[
            (
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                [
                    0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb,
                    0xf5, 0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46,
                    0x04, 0x0f, 0x0e, 0xe3, 0x7f, 0x54,
                ],
            ),
            (
                b"This is a test using a larger than block-size key and a larger than block-size \
                  data. The key needs to be hashed before being used by the HMAC algorithm.",
                [
                    0x9b, 0x09, 0xff, 0xa7, 0x1b, 0x94, 0x2f, 0xcb, 0x27, 0x63, 0x5f, 0xbc, 0xd5,
                    0xb0, 0xe9, 0x44, 0xbf, 0xdc, 0x63, 0x64, 0x4f, 0x07, 0x13, 0x93, 0x8a, 0x7f,
                    0x51, 0x53, 0x5c, 0x3a, 0x35, 0xe2,
                ],
            ),
        ];
        for (message, expected) in cases {
            assert_eq!(signer.sign(message), Some(*expected));
            assert!(signer.verify(message, expected));
        }
    }

    #[test]
    fn round_trip_rejects_tampering_and_wrong_key() {
        let signer = RingHmacCookieSigner::new(&[1; 32]).unwrap();
        let other = RingHmacCookieSigner::new(&[2; 32]).unwrap();
        let message = b"search\0page";
        let tag = signer.sign(message).unwrap();
        assert!(signer.verify(message, &tag));
        assert!(!other.verify(message, &tag));
        assert!(!signer.verify(b"search\0Page", &tag));
        for i in 0..tag.len() {
            let mut modified = tag;
            modified[i] ^= 1;
            assert!(!signer.verify(message, &modified));
        }
    }

    #[test]
    fn cookies_cannot_cross_tenant_or_abp_boundaries() {
        let signer = RingHmacCookieSigner::new(&[3; 32]).unwrap();
        let binding = CookieBinding {
            tenant_id: 1,
            viewer_id: 7,
            abp_segment: "north",
            filter_digest: [4; 32],
            page_size: 50,
        };
        // Match ID, sequence and expiry so only the signed binding can reject a transplant.
        let mut guard = PagedCookieGuard::new([5; 16], binding, 100, 30).unwrap();
        let cookie = guard.issue(&signer, 100).unwrap();
        let longest_segment = "a".repeat(MAX_SEGMENT_BYTES);
        for other in [
            CookieBinding {
                tenant_id: 2,
                ..binding
            },
            CookieBinding {
                abp_segment: "North",
                ..binding
            },
            CookieBinding {
                abp_segment: &longest_segment,
                ..binding
            },
        ] {
            assert_eq!(
                guard.validate_and_consume(&signer, other, &cookie, 101),
                Err(CookieError::InvalidCookie)
            );
            let mut foreign = PagedCookieGuard::new([5; 16], other, 100, 30).unwrap();
            let transplant = foreign.issue(&signer, 100).unwrap();
            assert_eq!(
                guard.validate_and_consume(&signer, binding, &transplant, 101),
                Err(CookieError::InvalidCookie)
            );
        }
        assert_eq!(
            guard.validate_and_consume(&signer, binding, &cookie, 101),
            Ok(1)
        );
    }
}
