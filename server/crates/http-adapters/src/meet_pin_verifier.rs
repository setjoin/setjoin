//! HMAC-SHA256 verification for Meet dial-in. The policy owns PIN validation,
//! padding, admission and lockouts.
#![forbid(unsafe_code)]

use ring::hmac;
use setjoin_meet::dial_in_pstn_policy::{ConferencePinVerifier, Denial};
use setjoin_meet::rtc_session_policy::RoomId;
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"setjoin/meet/dial-in/v1\0";
const MESSAGE_LEN: usize = DOMAIN.len() + std::mem::size_of::<RoomId>() + 12;

/// One conference's provisioned tag and dedicated server key. Keep both private.
pub struct RingPinVerifier {
    key: hmac::Key,
    tag: [u8; 32],
}

impl RingPinVerifier {
    /// Reject missing, undersized, oversized or all-zero key material at setup.
    pub fn new(key: &[u8], tag: [u8; 32]) -> Result<Self, Denial> {
        if !(32..=4096).contains(&key.len()) || key.iter().fold(0, |acc, byte| acc | byte) == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
            tag,
        })
    }
}

impl ConferencePinVerifier for RingPinVerifier {
    fn verify_constant_time(&self, room: RoomId, candidate: &[u8; 12]) -> bool {
        // Match the domain's HmacPinVerifier transcript, including every padding byte.
        let room = room.to_be_bytes();
        let bytes = DOMAIN.iter().chain(&room).chain(candidate);
        let mut message = Zeroizing::new([0u8; MESSAGE_LEN]);
        for (slot, byte) in message.iter_mut().zip(bytes) {
            *slot = *byte;
        }
        hmac::verify(&self.key, message.as_slice(), &self.tag).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_meet::dial_in_pstn_policy::{
        Attempt, Caller, Decision, DialInPolicy, HmacPinVerifier,
    };
    use setjoin_meet::rtc_session_policy::{
        Admission, Identity, Lobby, Refusal, Role, RtcSessionPolicy,
    };

    const KEY: [u8; 32] = [0x5a; 32];
    const ROOM: RoomId = 0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0f;
    const PIN: &str = "012340";
    const PADDED: &[u8; 12] = b"012340\0\0\0\0\0\0";
    // Independently computed over the v1 separator, bytes 00..0f and PADDED.
    const TAG: [u8; 32] = [
        0x6d, 0xae, 0x4b, 0xe3, 0xb7, 0xbe, 0x1b, 0xeb, 0x5c, 0x8e, 0x01, 0x1b, 0x69, 0x2c, 0x4c,
        0x20, 0x91, 0x62, 0xd1, 0x2e, 0xbf, 0x1b, 0xa5, 0xc3, 0x30, 0x06, 0x30, 0xe2, 0xd0, 0xe1,
        0xd5, 0x94,
    ];

    #[test]
    fn key_bounds_and_all_zero_keys() {
        for key in [&[][..], &[1; 31], &[0; 32], &[0; 4096], &[1; 4097]] {
            assert!(matches!(
                RingPinVerifier::new(key, TAG),
                Err(Denial::InvalidPolicy)
            ));
        }
        assert!(RingPinVerifier::new(&KEY, TAG).is_ok());
    }

    #[test]
    fn maximum_key_and_pin_lengths_preserve_the_last_byte() {
        let mut longest = [0; 4096];
        longest[4095] = 1;
        let tag = [
            0x61, 0x5c, 0xee, 0x45, 0xe8, 0x72, 0x12, 0x61, 0xd3, 0x9e, 0xc7, 0xb2, 0xac, 0xde,
            0x64, 0x43, 0x52, 0x81, 0x12, 0x38, 0x39, 0x35, 0x40, 0x89, 0xcd, 0x2b, 0x31, 0x8b,
            0x75, 0x0e, 0xa3, 0x1c,
        ];
        let verifier = RingPinVerifier::new(&longest, tag).unwrap();
        assert!(verifier.verify_constant_time(ROOM, b"012340567890"));
        assert!(!verifier.verify_constant_time(ROOM, b"012340567891"));
    }

    #[test]
    fn rfc_4231_case_6_uses_the_entire_long_key() {
        // The RFC message has no Meet framing. Check the configured key and tag directly.
        let tag = [
            0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5,
            0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f,
            0x0e, 0xe3, 0x7f, 0x54,
        ];
        let verifier = RingPinVerifier::new(&[0xaa; 131], tag).unwrap();
        let message = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert!(hmac::verify(&verifier.key, message, &verifier.tag).is_ok());
    }

    #[test]
    fn matches_domain_tag_and_rejects_wrong_room_key_or_tampering() {
        let reference = HmacPinVerifier {
            key: &KEY,
            tag: &TAG,
        };
        let verifier = RingPinVerifier::new(&KEY, TAG).unwrap();
        assert!(reference.verify_constant_time(ROOM, PADDED));
        assert!(verifier.verify_constant_time(ROOM, PADDED));
        assert!(!verifier.verify_constant_time(ROOM ^ (1 << 127), PADDED));
        assert!(!verifier.verify_constant_time(ROOM, b"112340\0\0\0\0\0\0"));
        assert!(!verifier.verify_constant_time(ROOM, b"0123400\0\0\0\0\0"));
        assert!(!verifier.verify_constant_time(ROOM, b"012340\0\0\0\0\0X"));

        let wrong_key = RingPinVerifier::new(&[0x5b; 32], TAG).unwrap();
        assert!(!wrong_key.verify_constant_time(ROOM, PADDED));
        let mut tampered = TAG;
        tampered[31] ^= 1;
        let wrong_tag = RingPinVerifier::new(&KEY, tampered).unwrap();
        assert!(!wrong_tag.verify_constant_time(ROOM, PADDED));
    }

    const HOST: i64 = 7;
    const GUEST: Identity = Identity::Guest(21);
    const NUMBER: &str = "+12025550123";

    fn policy() -> DialInPolicy<'static, RingPinVerifier> {
        let verifier = RingPinVerifier::new(&KEY, TAG).unwrap();
        DialInPolicy::new(ROOM, HOST, &["+1"], &[], verifier).unwrap()
    }

    fn approved<'a>(caller: Caller<'a>, pin: &'a str) -> Attempt<'a> {
        Attempt {
            caller,
            pin,
            approved_by: Some(HOST),
            grant: Admission {
                room: ROOM,
                identity: GUEST,
                role: Role::PublicGuest,
                granted: true,
                ended: false,
                banned: false,
                locked: false,
                existing_participant: false,
                guest_access: true,
                guest_allowed: true,
                lobby: Lobby::Admitted {
                    room: ROOM,
                    identity: GUEST,
                    first_mint_secs: 100,
                },
                recording_active: false,
            },
        }
    }

    #[test]
    fn correct_pin_still_requires_host_approval_and_current_rtc_grant() {
        let mut policy = policy();
        let mut rtc = RtcSessionPolicy::default();
        let call = || approved(Caller::Pstn(NUMBER), PIN);
        let mut pending = call();
        pending.approved_by = None;
        pending.grant.lobby = Lobby::Pending;
        assert_eq!(
            policy.admit(&mut rtc, pending, 100),
            Ok(Decision::HoldInLobby)
        );
        assert_eq!(rtc.recording(ROOM), None);
        let mut impostor = call();
        impostor.approved_by = Some(8);
        assert_eq!(
            policy.admit(&mut rtc, impostor, 101),
            Err(Denial::Forbidden)
        );
        let Decision::Admitted(session) = policy.admit(&mut rtc, call(), 102).unwrap() else {
            panic!("expected a guest seat");
        };
        rtc.activate(session).unwrap();
        rtc.leave(session).unwrap();
        rtc.revoke_global(GUEST).unwrap();
        assert_eq!(
            policy.admit(&mut rtc, call(), 103),
            Err(Denial::Rtc(Refusal::Revoked))
        );
    }

    fn locked(retry_after_secs: u64) -> Result<Decision, Denial> {
        Err(Denial::Locked { retry_after_secs })
    }

    #[test]
    fn caller_lock_spans_pstn_and_sip_and_resets_after_success() {
        let mut policy = policy();
        let mut rtc = RtcSessionPolicy::default();
        let miss = || approved(Caller::Pstn(NUMBER), "012341");
        let valid = || approved(Caller::SipUser(NUMBER), PIN);
        for now in [100, 101] {
            assert_eq!(policy.admit(&mut rtc, miss(), now), Err(Denial::InvalidPin));
        }
        assert_eq!(policy.admit(&mut rtc, miss(), 102), locked(30));
        assert_eq!(policy.admit(&mut rtc, valid(), 131), locked(1));
        assert_eq!(policy.admit(&mut rtc, miss(), 132), locked(60));
        assert!(matches!(
            policy.admit(&mut rtc, valid(), 192),
            Ok(Decision::Admitted(_))
        ));
        assert_eq!(policy.admit(&mut rtc, miss(), 193), Err(Denial::InvalidPin));
    }

    #[test]
    fn rotating_numbers_lock_the_conference_until_the_deadline() {
        let mut policy = policy();
        let mut rtc = RtcSessionPolicy::default();
        for i in 0..12 {
            let number = format!("+120255501{i:02}");
            let miss = approved(Caller::SipUser(&number), "012341");
            let expected = if i == 11 {
                locked(30)
            } else {
                Err(Denial::InvalidPin)
            };
            assert_eq!(policy.admit(&mut rtc, miss, 100), expected);
        }
        let valid = || approved(Caller::Pstn(NUMBER), PIN);
        assert_eq!(policy.admit(&mut rtc, valid(), 101), locked(29));
        assert!(matches!(
            policy.admit(&mut rtc, valid(), 130),
            Ok(Decision::Admitted(_))
        ));
    }
}
