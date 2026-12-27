//! PSTN and SIP admission for one conference. Serialize attempts from all trunks
//! through the same policy and use the meeting's existing RTC roster. Supply
//! committed guest and host facts bound to this call and trusted server time.
//! Caller ID and SIP headers never establish identity or host authority.
//!
//! This in-memory policy does no I/O and issues no media grants. A deployment
//! must preserve lockouts across workers and restarts before enabling dial-in.
#![forbid(unsafe_code)]

use crate::rtc_session_policy::{
    Admission, Identity, Lobby, Recording, Refusal, Role, RoomId, RtcSessionPolicy, Session,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::BTreeMap;

const MAX_PREFIXES: usize = 256;
const MAX_CALLERS: usize = 256;
const CALLER_LIMIT: u8 = 3;
const CONFERENCE_LIMIT: u8 = 12;
const FAILURE_TTL_SECS: u64 = 3600;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidNumber,
    PrefixDenied,
    Forbidden,
    InvalidTime,
    Capacity,
    InvalidPin,
    Locked { retry_after_secs: u64 },
    Rtc(Refusal),
}

/// Accept only the canonical international form. This service requires at
/// least seven digits. Never guess a country, trim, or strip an extension.
pub fn normalize_e164(number: &str) -> Result<&str, Denial> {
    if (8..=16).contains(&number.len()) && international_digits(number) {
        Ok(number)
    } else {
        Err(Denial::InvalidNumber)
    }
}

fn international_digits(value: &str) -> bool {
    matches!(value.as_bytes(), [b'+', b'1'..=b'9', rest @ ..] if rest.iter().all(u8::is_ascii_digit))
}

/// From a verified trunk. For SIP pass only the parsed telephone user part.
/// URI decoding, domain authentication and trunk routing belong upstream.
pub enum Caller<'a> {
    Pstn(&'a str),
    SipUser(&'a str),
}

/// No Debug or serialization of the number or PIN. The server binds the guest
/// request to the call. Only a committed host approval supplies `approved_by`.
pub struct Attempt<'a> {
    pub caller: Caller<'a>,
    pub pin: &'a str,
    pub grant: Admission,
    pub approved_by: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// No seat or media. Re-evaluate with fresh facts after host approval.
    HoldInLobby,
    /// A public guest seat, still subject to the normal activation fence.
    Admitted(Session),
}

/// Compare a fixed-width candidate in constant time. The six to twelve ASCII
/// digits are right-padded with NUL, preserving leading and trailing zeroes.
/// A missing verifier or verification error must never yield true.
pub trait ConferencePinVerifier {
    fn verify_constant_time(&self, room: RoomId, candidate: &[u8; 12]) -> bool;
}

/// Use a dedicated server secret and a provisioned tag for this conference.
/// Tag input is the domain separator, big-endian room UUID and padded digits.
pub struct HmacPinVerifier<'a> {
    pub key: &'a [u8; 32],
    pub tag: &'a [u8; 32],
}

impl ConferencePinVerifier for HmacPinVerifier<'_> {
    fn verify_constant_time(&self, room: RoomId, candidate: &[u8; 12]) -> bool {
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(self.key) else {
            return false;
        };
        mac.update(b"setjoin/meet/dial-in/v1\0");
        mac.update(&room.to_be_bytes());
        mac.update(candidate);
        mac.verify_slice(self.tag).is_ok()
    }
}

#[derive(Default)]
struct Failures {
    count: u8,
    last_secs: u64,
    delay_secs: u64,
}

impl Failures {
    fn record(&mut self, now: u64, limit: u8) {
        self.last_secs = now;
        self.count = self.count.saturating_add(1);
        if self.count >= limit {
            self.delay_secs = self.delay_secs.saturating_mul(2).clamp(30, 900);
        }
    }

    // Compare elapsed times so a deadline near u64::MAX cannot wrap open.
    fn remaining(&self, now: u64) -> u64 {
        self.delay_secs
            .saturating_sub(now.saturating_sub(self.last_secs))
    }

    fn expired(&self, now: u64) -> bool {
        now.saturating_sub(self.last_secs) >= FAILURE_TTL_SECS
    }
}

pub struct DialInPolicy<'a, V> {
    room: RoomId,
    host: i64,
    allow: &'a [&'a str],
    block: &'a [&'a str],
    verifier: V,
    last_secs: u64,
    conference: Failures,
    callers: BTreeMap<String, Failures>,
}

impl<'a, V: ConferencePinVerifier> DialInPolicy<'a, V> {
    /// Allow explicit country codes (+ and 1-3 digits) only. Blocks may also
    /// cover subranges such as premium services within a shared calling code.
    /// One malformed entry invalidates the entire configuration.
    pub fn new(
        room: RoomId,
        host: i64,
        allow: &'a [&'a str],
        block: &'a [&'a str],
        verifier: V,
    ) -> Result<Self, Denial> {
        if room == 0
            || host <= 0
            || allow.is_empty()
            || allow.len() > MAX_PREFIXES
            || block.len() > MAX_PREFIXES
            || allow
                .iter()
                .any(|p| p.len() > 4 || !international_digits(p))
            || block
                .iter()
                .any(|p| p.len() > 16 || !international_digits(p))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            room,
            host,
            allow,
            block,
            verifier,
            last_secs: 0,
            conference: Failures::default(),
            callers: BTreeMap::new(),
        })
    }

    /// Only a current host decision for the exact guest and room can release
    /// the hold. RTC validates the approval window, revocations and recording
    /// fence and keeps public guests out of every subsequent consent round.
    pub fn admit(
        &mut self,
        rtc: &mut RtcSessionPolicy,
        attempt: Attempt<'_>,
        now_secs: u64,
    ) -> Result<Decision, Denial> {
        let grant = attempt.grant;
        if grant.room != self.room
            || !matches!(grant.identity, Identity::Guest(id) if id > 0)
            || grant.role != Role::PublicGuest
            || !grant.granted
            || !grant.guest_access
            || !grant.guest_allowed
            || grant.ended
            || grant.banned
            || grant.locked
        {
            return Err(Denial::Forbidden);
        }
        if grant.recording_active
            || !matches!(rtc.recording(self.room), None | Some(Recording::Off))
        {
            return Err(Denial::Rtc(Refusal::RecordingInProgress));
        }
        let number = normalize_e164(match attempt.caller {
            Caller::Pstn(number) | Caller::SipUser(number) => number,
        })?;
        if self.block.iter().any(|p| number.starts_with(p))
            || !self.allow.iter().any(|p| number.starts_with(p))
        {
            return Err(Denial::PrefixDenied);
        }
        let approved = match (grant.lobby, attempt.approved_by) {
            (Lobby::Pending | Lobby::Direct, None) => false,
            (Lobby::Admitted { .. }, Some(actor)) if actor == self.host => true,
            _ => return Err(Denial::Forbidden),
        };
        self.check_pin(number, attempt.pin, now_secs)?;
        if !approved {
            return Ok(Decision::HoldInLobby);
        }
        rtc.admit(grant, now_secs)
            .map(Decision::Admitted)
            .map_err(Denial::Rtc)
    }

    // Three misses per number or twelve consecutive misses across the room.
    // A failed retry doubles the 30s delay up to 15 minutes. Early retries
    // never run the verifier, extend a lock or evict another caller's history.
    fn check_pin(&mut self, number: &str, pin: &str, now: u64) -> Result<(), Denial> {
        if now == 0 || now < self.last_secs {
            return Err(Denial::InvalidTime);
        }
        self.last_secs = now;
        self.callers.retain(|_, failures| !failures.expired(now));
        if self.conference.expired(now) {
            self.conference = Failures::default();
        }
        let caller = self.callers.get(number);
        let retry_after_secs = self
            .conference
            .remaining(now)
            .max(caller.map_or(0, |f| f.remaining(now)));
        if retry_after_secs > 0 {
            return Err(Denial::Locked { retry_after_secs });
        }
        if caller.is_none() && self.callers.len() >= MAX_CALLERS {
            return Err(Denial::Capacity);
        }
        if (6..=12).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit()) {
            let mut candidate = [0; 12];
            for (slot, digit) in candidate.iter_mut().zip(pin.bytes()) {
                *slot = digit;
            }
            if self.verifier.verify_constant_time(self.room, &candidate) {
                self.callers.remove(number);
                self.conference = Failures::default();
                return Ok(());
            }
        }
        self.conference.record(now, CONFERENCE_LIMIT);
        let failures = self.callers.entry(number.to_owned()).or_default();
        failures.record(now, CALLER_LIMIT);
        let retry_after_secs = self.conference.delay_secs.max(failures.delay_secs);
        if retry_after_secs > 0 {
            Err(Denial::Locked { retry_after_secs })
        } else {
            Err(Denial::InvalidPin)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtc_session_policy::{Consent, RecordingAccess};
    use std::cell::Cell;

    const ROOM: RoomId = 42;
    const HOST: i64 = 7;
    const NUMBER: &str = "+12025550123";
    const GUEST: Identity = Identity::Guest(21);
    const HOLD: Result<Decision, Denial> = Ok(Decision::HoldInLobby);

    // Count calls to prove that locked and malformed attempts skip verification.
    #[derive(Default)]
    struct Verifier(Cell<usize>);

    impl ConferencePinVerifier for Verifier {
        fn verify_constant_time(&self, room: RoomId, candidate: &[u8; 12]) -> bool {
            self.0.set(self.0.get() + 1);
            let key = [0x5a; 32];
            let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
            mac.update(b"setjoin/meet/dial-in/v1\0");
            mac.update(&ROOM.to_be_bytes());
            mac.update(b"012340\0\0\0\0\0\0");
            let tag = mac.finalize().into_bytes().into();
            HmacPinVerifier {
                key: &key,
                tag: &tag,
            }
            .verify_constant_time(room, candidate)
        }
    }

    fn policy() -> DialInPolicy<'static, Verifier> {
        DialInPolicy::new(
            ROOM,
            HOST,
            &["+1", "+44"],
            &["+1900", "+44"],
            Verifier::default(),
        )
        .unwrap()
    }

    fn pending() -> Attempt<'static> {
        Attempt {
            caller: Caller::Pstn(NUMBER),
            pin: "012340",
            approved_by: None,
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
                lobby: Lobby::Pending,
                recording_active: false,
            },
        }
    }

    fn approved() -> Attempt<'static> {
        let mut attempt = pending();
        attempt.approved_by = Some(HOST);
        attempt.grant.lobby = Lobby::Admitted {
            room: ROOM,
            identity: GUEST,
            first_mint_secs: 100,
        };
        attempt
    }

    fn locked<T>(retry_after_secs: u64) -> Result<T, Denial> {
        Err(Denial::Locked { retry_after_secs })
    }

    #[test]
    fn canonical_numbers_only_on_both_transports() {
        for n in ["+1234567", NUMBER, "+123456789012345"] {
            assert_eq!(normalize_e164(n), Ok(n));
        }
        let mut rtc = RtcSessionPolicy::default();
        let mut p = policy();
        for n in [
            "",
            "+",
            "+123456",
            "+1234567890123456",
            "+01234567",
            "12025550123",
            "0012025550123",
            "++1234567",
            "+1 2025550123",
            "+1202-5550123",
            "+１2025550123",
            "+12025550123\n",
            "+12025550123\0",
            "+12025550123;ext=9",
            "+12025550123#",
            "sip:+12025550123@example.org",
            "%2B12025550123",
            "+1202\u{202e}5550123",
        ] {
            for caller in [Caller::Pstn(n), Caller::SipUser(n)] {
                let attempt = Attempt {
                    caller,
                    ..approved()
                };
                assert_eq!(p.admit(&mut rtc, attempt, 100), Err(Denial::InvalidNumber));
            }
        }
        assert_eq!(p.verifier.0.get(), 0);
    }

    #[test]
    fn invalid_policy_never_drops_a_rule_or_defaults_open() {
        let oversized = ["+1"; MAX_PREFIXES + 1];
        for (room, host, allow, block) in [
            (0, HOST, &["+1"][..], &[][..]),
            (ROOM, 0, &["+1"], &[]),
            (ROOM, HOST, &[], &[]),
            (ROOM, HOST, &["+1", "+0"], &[]),
            (ROOM, HOST, &["+1234"], &[]),
            (ROOM, HOST, &["44"], &[]),
            (ROOM, HOST, &["+1"], &["+1900", ""]),
            (ROOM, HOST, &["+1"], &["+"]),
            (ROOM, HOST, &["+1"], &["+1*"]),
            (ROOM, HOST, &["+1"], &["+1234567890123456"]),
            (ROOM, HOST, &oversized, &[]),
            (ROOM, HOST, &["+1"], &oversized),
        ] {
            assert!(matches!(
                DialInPolicy::new(room, host, allow, block, Verifier::default()),
                Err(Denial::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn block_overrides_allow_and_unlisted_countries_are_denied_before_pin() {
        let mut rtc = RtcSessionPolicy::default();
        let mut p = policy();
        for n in ["+19005550123", "+442079460000", "+49301234567"] {
            for caller in [Caller::Pstn(n), Caller::SipUser(n)] {
                let attempt = Attempt {
                    caller,
                    ..approved()
                };
                assert_eq!(p.admit(&mut rtc, attempt, 100), Err(Denial::PrefixDenied));
            }
        }
        assert_eq!(p.verifier.0.get(), 0);
        assert_eq!(p.admit(&mut rtc, pending(), 100), HOLD);
    }

    #[test]
    fn tag_binds_room_and_all_digits_including_zeroes() {
        let v = Verifier::default();
        let padded = b"012340\0\0\0\0\0\0";
        assert!(v.verify_constant_time(ROOM, padded));
        assert!(!v.verify_constant_time(ROOM + 1, padded));
        for other in [
            b"112340\0\0\0\0\0\0",
            b"012341\0\0\0\0\0\0",
            b"0123400\0\0\0\0\0",
        ] {
            assert!(!v.verify_constant_time(ROOM, other));
        }
    }

    #[test]
    fn malformed_pins_consume_attempts_without_reaching_verifier() {
        let mut rtc = RtcSessionPolicy::default();
        for pin in [
            "",
            "12345",
            "012340#",
            "012340\n",
            "０12340",
            "1234567890123",
        ] {
            let mut p = policy();
            for result in [Err(Denial::InvalidPin), Err(Denial::InvalidPin), locked(30)] {
                assert_eq!(
                    p.admit(&mut rtc, Attempt { pin, ..approved() }, 100),
                    result
                );
            }
            assert_eq!(p.verifier.0.get(), 0);
        }
    }

    #[test]
    fn lock_follows_number_across_trunks_and_requests_then_resets_on_success() {
        let mut rtc = RtcSessionPolicy::default();
        let mut p = policy();
        let wrong = || Attempt {
            pin: "012341",
            ..approved()
        };
        assert_eq!(p.admit(&mut rtc, wrong(), 100), Err(Denial::InvalidPin));
        assert_eq!(p.admit(&mut rtc, wrong(), 101), Err(Denial::InvalidPin));
        assert_eq!(p.admit(&mut rtc, wrong(), 102), locked(30));
        let mut retry = pending();
        retry.caller = Caller::SipUser(NUMBER);
        retry.grant.identity = Identity::Guest(22);
        assert_eq!(p.admit(&mut rtc, retry, 131), locked(1));
        assert_eq!(p.admit(&mut rtc, approved(), 130), Err(Denial::InvalidTime));
        assert_eq!(p.verifier.0.get(), 3);
        let other = Attempt {
            caller: Caller::Pstn("+12025550124"),
            ..pending()
        };
        assert_eq!(p.admit(&mut rtc, other, 131), HOLD);
        assert_eq!(p.admit(&mut rtc, wrong(), 132), locked(60));
        assert_eq!(p.admit(&mut rtc, pending(), 192), HOLD);
        assert_eq!(p.admit(&mut rtc, wrong(), 192), Err(Denial::InvalidPin));
    }

    #[test]
    fn backoff_caps_expires_and_cannot_wrap_open() {
        let mut p = policy();
        let mut now = 100;
        for delay in [0, 0, 30, 60, 120, 240, 480, 900, 900] {
            let result = p.check_pin(NUMBER, "", now);
            if delay == 0 {
                assert_eq!(result, Err(Denial::InvalidPin));
            } else {
                assert_eq!(result, locked(delay));
            }
            now += delay;
        }
        assert_eq!(
            p.check_pin(NUMBER, "", now + FAILURE_TTL_SECS),
            Err(Denial::InvalidPin)
        );
        for _ in 0..2 {
            assert_eq!(
                p.check_pin(NUMBER, "", u64::MAX - 1),
                Err(Denial::InvalidPin)
            );
        }
        assert_eq!(p.check_pin(NUMBER, "", u64::MAX - 1), locked(30));
        assert_eq!(p.check_pin(NUMBER, "012340", u64::MAX), locked(29));
        assert_eq!(p.check_pin(NUMBER, "012340", 0), Err(Denial::InvalidTime));
    }

    #[test]
    fn rotating_numbers_hits_conference_limit_without_cross_room_lockout() {
        let mut p = policy();
        let mut rtc = RtcSessionPolicy::default();
        for i in 0..12 {
            let number = format!("+120255501{i:02}");
            let attempt = Attempt {
                caller: Caller::SipUser(&number),
                pin: "123456",
                ..pending()
            };
            let expected = if i == 11 {
                locked(30)
            } else {
                Err(Denial::InvalidPin)
            };
            assert_eq!(p.admit(&mut rtc, attempt, 100), expected);
        }
        assert_eq!(p.admit(&mut rtc, approved(), 101), locked(29));
        assert_eq!(p.verifier.0.get(), 12);
        let mut other =
            DialInPolicy::new(ROOM + 1, HOST, &["+1"], &[], Verifier::default()).unwrap();
        let mut attempt = pending();
        attempt.grant.room = ROOM + 1;
        // The other room has no lock and the original room's PIN cannot open it.
        assert_eq!(other.admit(&mut rtc, attempt, 101), Err(Denial::InvalidPin));
        assert_eq!(other.verifier.0.get(), 1);
        assert!(matches!(
            p.admit(&mut rtc, approved(), 130),
            Ok(Decision::Admitted(_))
        ));
    }

    #[test]
    fn full_history_fails_closed_until_expiry() {
        let mut p = policy();
        let mut rtc = RtcSessionPolicy::default();
        for i in 0..MAX_CALLERS {
            // Interleaved successes clear the room counter but must leave
            // every unrelated failed attempt in the bounded caller history.
            assert_eq!(p.admit(&mut rtc, pending(), 100), HOLD);
            let number = format!("+1202556{i:04}");
            let miss = Attempt {
                caller: Caller::Pstn(&number),
                pin: "",
                ..pending()
            };
            assert_eq!(p.admit(&mut rtc, miss, 100), Err(Denial::InvalidPin));
        }
        assert_eq!(p.admit(&mut rtc, pending(), 101), Err(Denial::Capacity));
        assert_eq!(p.callers.len(), MAX_CALLERS);
        assert_eq!(p.admit(&mut rtc, pending(), 100 + FAILURE_TTL_SECS), HOLD);
        assert!(p.callers.is_empty());
    }

    #[test]
    fn only_current_host_approval_for_this_guest_can_release_the_hold() {
        let mut rtc = RtcSessionPolicy::default();
        let mut p = policy();
        for lobby in [Lobby::Pending, Lobby::Direct] {
            let mut a = pending();
            a.grant.lobby = lobby;
            assert_eq!(p.admit(&mut rtc, a, 100), HOLD);
        }
        assert_eq!(rtc.recording(ROOM), None);
        for actor in [None, Some(HOST + 1)] {
            let a = Attempt {
                approved_by: actor,
                ..approved()
            };
            assert_eq!(p.admit(&mut rtc, a, 100), Err(Denial::Forbidden));
        }
        for lobby in [Lobby::Denied, Lobby::Expired, Lobby::Pending, Lobby::Direct] {
            let mut a = approved();
            a.grant.lobby = lobby;
            assert_eq!(p.admit(&mut rtc, a, 100), Err(Denial::Forbidden));
        }
        for (room, identity, first_mint_secs) in [
            (ROOM + 1, GUEST, 100),
            (ROOM, Identity::Guest(22), 100),
            (ROOM, GUEST, 101),
        ] {
            let mut a = approved();
            a.grant.lobby = Lobby::Admitted {
                room,
                identity,
                first_mint_secs,
            };
            assert_eq!(
                p.admit(&mut rtc, a, 100),
                Err(Denial::Rtc(Refusal::LobbyClosed))
            );
        }
        assert_eq!(
            p.admit(&mut rtc, approved(), 1000),
            Err(Denial::Rtc(Refusal::LobbyClosed))
        );
    }

    #[test]
    fn approval_never_upgrades_guest_privileges_or_overrides_revocation() {
        let mut rtc = RtcSessionPolicy::default();
        let mut p = policy();
        let g = approved().grant;
        for grant in [
            Admission {
                role: Role::Host,
                ..g
            },
            Admission {
                identity: Identity::User(HOST),
                ..g
            },
            Admission {
                room: ROOM + 1,
                ..g
            },
            Admission {
                granted: false,
                ..g
            },
            Admission {
                guest_access: false,
                ..g
            },
            Admission {
                guest_allowed: false,
                ..g
            },
            Admission { locked: true, ..g },
            Admission { banned: true, ..g },
            Admission { ended: true, ..g },
        ] {
            assert_eq!(
                p.admit(
                    &mut rtc,
                    Attempt {
                        grant,
                        ..approved()
                    },
                    100
                ),
                Err(Denial::Forbidden)
            );
        }
        rtc.revoke_global(GUEST).unwrap();
        assert_eq!(
            p.admit(&mut rtc, approved(), 100),
            Err(Denial::Rtc(Refusal::Revoked))
        );
    }

    fn join(rtc: &mut RtcSessionPolicy, id: i64, role: Role) -> Session {
        let grant = Admission {
            identity: Identity::User(id),
            role,
            lobby: Lobby::Direct,
            ..pending().grant
        };
        let session = rtc.admit(grant, 100).unwrap();
        rtc.activate(session).unwrap();
        session
    }

    #[test]
    fn no_dial_in_during_capture_and_no_recording_with_dial_in_seat() {
        let mut p = policy();
        let mut rtc = RtcSessionPolicy::default();
        let host = join(&mut rtc, HOST, Role::Host);
        let peer = join(&mut rtc, 8, Role::Member);
        let blocked = Err(Denial::Rtc(Refusal::RecordingInProgress));
        let mut active = approved();
        active.grant.recording_active = true;
        assert_eq!(p.admit(&mut rtc, active, 100), blocked);
        let round = rtc.request_recording(host).unwrap();
        assert_eq!(p.admit(&mut rtc, approved(), 100), blocked);
        for session in [host, peer] {
            rtc.consent(session, round, Consent::Granted).unwrap();
        }
        let access = RecordingAccess {
            room: ROOM,
            live_parent: true,
            recording_enabled: true,
            drive_enabled: true,
            egress_ready: true,
        };
        rtc.start_recording(host, round, access).unwrap();
        assert_eq!(p.admit(&mut rtc, approved(), 100), blocked);
        rtc.stop_recording(host, round).unwrap();
        assert_eq!(p.admit(&mut rtc, approved(), 100), blocked);
        rtc.confirm_stopped(ROOM, round).unwrap();
        let a = Attempt {
            caller: Caller::SipUser(NUMBER),
            ..approved()
        };
        let Decision::Admitted(guest) = p.admit(&mut rtc, a, 100).unwrap() else {
            panic!("expected guest seat");
        };
        assert_eq!(rtc.request_recording(host), Err(Refusal::Denied));
        rtc.activate(guest).unwrap();
        assert_eq!(rtc.request_recording(host), Err(Refusal::Denied));
        rtc.leave(guest).unwrap();
        assert!(rtc.request_recording(host).is_ok());
    }
}
