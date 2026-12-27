//! HMAC-SHA256 for the SRS envelope rewriter's complete, domain-separated message.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use ring::hmac;
use setjoin_smtp::srs_envelope_rewrite::{SrsMac, Tag};

const MIN_KEY_BYTES: usize = 32;
const MAX_KEY_BYTES: usize = 4096;
// SRS binds the version, return domain, full UTC day and body of a 254-byte address.
const MAX_MESSAGE_BYTES: usize = 512;
const MAC_BYTES: usize = 12;

pub(super) struct RingHmacSrsSigner {
    key: hmac::Key,
}

impl RingHmacSrsSigner {
    /// Supply a dedicated random key for SRS only.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "SRS envelope rewriting is not enabled yet")
    )]
    pub(super) fn new(key_bytes: &[u8]) -> Option<Self> {
        if !(MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&key_bytes.len())
            || key_bytes.iter().fold(0, |acc, &b| acc | b) == 0
        {
            return None;
        }
        Some(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key_bytes),
        })
    }

    fn digest(&self, message: &[u8]) -> Option<[u8; 32]> {
        if message.len() > MAX_MESSAGE_BYTES {
            return None;
        }
        hmac::sign(&self.key, message).as_ref().try_into().ok()
    }
}

impl SrsMac for RingHmacSrsSigner {
    fn sign(&self, message: &[u8]) -> Option<Tag> {
        let digest = self.digest(message)?;
        let mut tag = Tag::default();
        let len = STANDARD_NO_PAD
            .encode_slice(digest.get(..MAC_BYTES)?, &mut tag)
            .ok()?;
        (len == tag.len()).then_some(tag)
    }

    fn verify(&self, message: &[u8], tag: &Tag) -> bool {
        // ring verifies only full SHA-256 tags. Keep the locally computed suffix
        // and replace all 96 transmitted bits for ring's constant-time comparison.
        let Some(mut candidate) = self.digest(message) else {
            return false;
        };
        let Some(prefix) = candidate.get_mut(..MAC_BYTES) else {
            return false;
        };
        STANDARD_NO_PAD.decode_slice(tag, prefix) == Ok(MAC_BYTES)
            && hmac::verify(&self.key, message, &candidate).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_smtp::srs_envelope_rewrite::{Srs, SrsError};

    #[test]
    fn rejects_all_zero_keys_at_valid_lengths() {
        assert!(RingHmacSrsSigner::new(&[0; MIN_KEY_BYTES]).is_none());
        assert!(RingHmacSrsSigner::new(&[0; MAX_KEY_BYTES]).is_none());
    }

    #[test]
    fn key_and_message_limits_fail_closed() {
        for len in 0..MIN_KEY_BYTES {
            assert!(RingHmacSrsSigner::new(&vec![1; len]).is_none());
        }
        assert!(RingHmacSrsSigner::new(&[1; MAX_KEY_BYTES + 1]).is_none());
        let signer = RingHmacSrsSigner::new(&[1; MAX_KEY_BYTES]).unwrap();
        let message = [2; MAX_MESSAGE_BYTES + 1];
        let prefix = &message[..MAX_MESSAGE_BYTES];
        let tag = signer.sign(prefix).unwrap();
        assert!(signer.verify(prefix, &tag));
        assert!(signer.sign(&message).is_none());
        assert!(!signer.verify(&message, &tag));
        let full = hmac::sign(&signer.key, &message);
        let encoded = STANDARD_NO_PAD.encode(&full.as_ref()[..MAC_BYTES]);
        assert!(!signer.verify(&message, encoded.as_bytes().try_into().unwrap()));
    }

    #[test]
    fn rfc_4231_sha256_cases_6_and_7() {
        // Both vectors meet the key minimum. Encode the first 12 digest bytes as SRS tags.
        let signer = RingHmacSrsSigner::new(&[0xaa; 131]).unwrap();
        let cases: &[(&[u8], Tag)] = &[
            (
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                *b"YOQxWR7gtn8Niiaq",
            ),
            (
                b"This is a test using a larger than block-size key and a larger than block-size \
                  data. The key needs to be hashed before being used by the HMAC algorithm.",
                *b"mwn/pxuUL8snY1+8",
            ),
        ];
        for (message, expected) in cases {
            assert_eq!(signer.sign(message), Some(*expected));
            assert!(signer.verify(message, expected));
        }
    }

    #[test]
    fn round_trip_rejects_tampering_and_wrong_key() {
        let signer = RingHmacSrsSigner::new(&[1; 32]).unwrap();
        let other = RingHmacSrsSigner::new(&[2; 32]).unwrap();
        let message = b"sender\0domain";
        let tag = signer.sign(message).unwrap();
        assert!(signer.verify(message, &tag));
        assert!(!other.verify(message, &tag));
        assert!(!signer.verify(b"sender\0Domain", &tag));
        for i in 0..tag.len() {
            let mut modified = tag;
            modified[i] = if tag[i] == b'A' { b'B' } else { b'A' };
            assert!(!signer.verify(message, &modified));
        }
        let mut padded = tag;
        padded[15] = b'=';
        assert!(!signer.verify(message, &padded));
    }

    #[test]
    fn two_forwarders_reverse_one_hop_each() {
        let first_key = RingHmacSrsSigner::new(&[1; 32]).unwrap();
        let second_key = RingHmacSrsSigner::new(&[2; 32]).unwrap();
        let first = Srs::new("FWD.test", 2, &first_key).unwrap();
        let second = Srs::new("next.test", 2, &second_key).unwrap();
        let sender = "A+=.b@X.test";
        let one = first.rewrite(sender, 1023).unwrap();
        assert_eq!(one, "SRS0=ySb6UUbPYR2zBXL9=77=X.test=A+=.b@fwd.test");
        let two = second.rewrite(&one, 1024).unwrap();
        assert_eq!(
            two,
            "SRS1=SIc3iQd2DUJ6BxjH=fwd.test==ySb6UUbPYR2zBXL9=77=X.test=A+=.b@next.test"
        );
        assert_eq!(second.reverse("<>", &two, 1025).unwrap(), one);
        assert_eq!(first.reverse("", &one, 1025).unwrap(), sender);

        let wrong = Srs::new("fwd.test", 2, &second_key).unwrap();
        assert_eq!(wrong.reverse("", &one, 1025), Err(SrsError::InvalidMac));
        let tampered = two.replace("X.test", "Y.test");
        assert_eq!(
            second.reverse("", &tampered, 1025),
            Err(SrsError::InvalidMac)
        );
    }
}
