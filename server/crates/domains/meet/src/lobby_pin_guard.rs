//! Serialize PIN checks, rotation and meeting end through one guard per lobby.
//! Use committed scope, monotonic server time and a verified peer stable across
//! reconnects. A match permits only the current knock, never admission or media.
//! Route all workers to the same guard. On state loss keep the lobby closed
//! until authority reissues the PIN and outstanding lockouts have expired.
//!
//! Only the server issues PINs. A length or complexity test on a caller-chosen
//! string cannot establish entropy. Deliver the issued value privately once.
#![forbid(unsafe_code)]

pub use crate::lobby_guest_policy::Identity;
pub use crate::lobby_rate_guard::Scope;
use hmac::{Hmac, Mac};
use sha2::{digest::CtOutput, Sha256};
use std::fmt;
use std::time::{Duration, Instant};

pub const PIN_DIGITS: usize = 10;
pub const PEER_LIMIT: usize = 3;
pub const MEETING_LIMIT: usize = 12;
/// Rolling failure window and lock duration from the triggering failure.
pub const WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Closed,
    InvalidTime,
    Unavailable,
    InvalidPin,
    Locked,
}

pub struct IssuedPin(String);

impl IssuedPin {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for IssuedPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedPin([redacted])")
    }
}

struct Failure {
    peer: Identity,
    at: Instant,
    locks_peer: bool,
    locks_meeting: bool,
}

pub struct LobbyPinGuard {
    scope: Scope,
    mac: Hmac<Sha256>,
    tag: Option<[u8; 32]>,
    last_time: Option<Instant>,
    failures: Vec<Failure>,
}

impl fmt::Debug for LobbyPinGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LobbyPinGuard").finish_non_exhaustive()
    }
}

fn pin_mac(mac: &Hmac<Sha256>, pin: &str) -> Hmac<Sha256> {
    let mut mac = mac.clone();
    mac.update(pin.as_bytes());
    mac
}

// Exclude low diversity, repeating halves and consecutive runs (including wrap).
fn strong_pin(pin: &str) -> bool {
    pin.len() == PIN_DIGITS
        && pin.bytes().all(|b| b.is_ascii_digit())
        && (b'0'..=b'9').filter(|d| pin.as_bytes().contains(d)).count() >= 5
        && !pin
            .bytes()
            .take(PIN_DIGITS / 2)
            .eq(pin.bytes().skip(PIN_DIGITS / 2))
        && pin
            .bytes()
            .zip(pin.bytes().skip(1))
            .any(|(a, b)| !matches!(a.abs_diff(b), 1 | 9))
}

// Bytes below 250 give each digit exactly 25 preimages. More than 2^32
// ten-digit strings survive the exclusions. Bound retries even on bad RNG.
fn issue(
    mac: &Hmac<Sha256>,
    previous: Option<&[u8; 32]>,
    mut fill: impl FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<(IssuedPin, [u8; 32]), Denial> {
    let mut pin = String::new();
    pin.try_reserve_exact(PIN_DIGITS)
        .map_err(|_| Denial::Unavailable)?;
    for _ in 0..8 {
        let mut bytes = [0u8; 16];
        fill(&mut bytes).map_err(|_| Denial::Unavailable)?;
        pin.clear();
        for byte in bytes.into_iter().filter(|b| *b < 250).take(PIN_DIGITS) {
            let digit = b'0'.checked_add(byte % 10).ok_or(Denial::Unavailable)?;
            pin.push(char::from(digit));
        }
        if strong_pin(&pin) {
            let candidate = pin_mac(mac, &pin);
            if previous.is_some_and(|old| candidate.clone().verify_slice(old).is_ok()) {
                continue;
            }
            return Ok((IssuedPin(pin), candidate.finalize().into_bytes().into()));
        }
    }
    Err(Denial::Unavailable)
}

impl LobbyPinGuard {
    /// Supply a dedicated, random server HMAC key. Keep only the scoped
    /// verifier in the guard, never a copy of the printable PIN.
    pub fn new(scope: Scope, key: &[u8; 32]) -> Result<(Self, IssuedPin), Denial> {
        if CtOutput::<Sha256>::new((*key).into()) == CtOutput::new([0; 32].into()) {
            return Err(Denial::Unavailable);
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Denial::Unavailable)?;
        mac.update(b"setjoin/meet/lobby-pin/v1\0");
        mac.update(&scope.tenant.get().to_be_bytes());
        mac.update(&scope.meeting.get().to_be_bytes());
        let (pin, tag) = issue(&mac, None, getrandom::getrandom)?;
        let mut failures = Vec::new();
        failures
            .try_reserve_exact(MEETING_LIMIT)
            .map_err(|_| Denial::Unavailable)?;
        Ok((
            Self {
                scope,
                mac,
                tag: Some(tag),
                last_time: None,
                failures,
            },
            pin,
        ))
    }

    fn check_scope(&self, scope: Scope) -> Result<(), Denial> {
        if scope != self.scope {
            return Err(Denial::Forbidden);
        }
        if self.tag.is_none() {
            return Err(Denial::Closed);
        }
        Ok(())
    }

    /// Count malformed input just like a mismatch. Neither a successful
    /// check nor a blocked retry changes the rolling failure budgets.
    pub fn verify(
        &mut self,
        scope: Scope,
        peer: Identity,
        candidate: &str,
        now: Instant,
    ) -> Result<(), Denial> {
        self.check_scope(scope)?;
        if self.last_time.is_some_and(|last| now < last) {
            return Err(Denial::InvalidTime);
        }
        self.last_time = Some(now);
        self.failures
            .retain(|f| now.saturating_duration_since(f.at) < WINDOW);
        if self.failures.len() >= MEETING_LIMIT
            || self
                .failures
                .iter()
                .any(|f| f.locks_meeting || (f.locks_peer && f.peer == peer))
        {
            return Err(Denial::Locked);
        }

        let tag = self.tag.as_ref().ok_or(Denial::Closed)?;
        if candidate.len() == PIN_DIGITS && candidate.bytes().all(|b| b.is_ascii_digit()) {
            let mac = pin_mac(&self.mac, candidate);
            if mac.verify_slice(tag).is_ok() {
                return Ok(());
            }
        }

        // Keep the lock on the triggering entry so expiry of earlier misses
        // cannot shorten it. A meeting lock blocks all further insertions.
        let peer_failures = self.failures.iter().filter(|f| f.peer == peer).count();
        let locks_peer = peer_failures >= PEER_LIMIT - 1;
        let locks_meeting = self.failures.len() >= MEETING_LIMIT - 1;
        self.failures.push(Failure {
            peer,
            at: now,
            locks_peer,
            locks_meeting,
        });
        Err(if locks_peer || locks_meeting {
            Denial::Locked
        } else {
            Denial::InvalidPin
        })
    }

    /// Apply an authorized rotation synchronously, preserving both lockouts.
    /// Retire the old verifier even if replacement issuance fails.
    pub fn rotate_pin(&mut self, scope: Scope) -> Result<IssuedPin, Denial> {
        self.rotate_with(scope, getrandom::getrandom)
    }

    fn rotate_with(
        &mut self,
        scope: Scope,
        fill: impl FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<IssuedPin, Denial> {
        self.check_scope(scope)?;
        let previous = self.tag.take().ok_or(Denial::Closed)?;
        let (pin, tag) = issue(&self.mac, Some(&previous), fill)?;
        self.tag = Some(tag);
        Ok(pin)
    }

    /// A committed end is terminal, even if the clock has regressed.
    pub fn end_meeting(&mut self, scope: Scope) -> Result<(), Denial> {
        self.check_scope(scope)?;
        self.tag = None;
        self.failures.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, MeetingId, ReferenceId};

    fn scope(tenant: i64, meeting: i64) -> Scope {
        Scope {
            tenant: ReferenceId::new(tenant).unwrap(),
            meeting: MeetingId::new(meeting).unwrap(),
        }
    }

    fn guest(id: i64) -> Identity {
        Identity::Anonymous(ReferenceId::new(id).unwrap())
    }

    fn guard(room: Scope) -> Result<(LobbyPinGuard, IssuedPin), Denial> {
        LobbyPinGuard::new(room, &[0x42; 32])
    }

    #[test]
    fn issuance_is_bounded_and_rejects_weak_patterns() -> Result<(), Denial> {
        let room = scope(1, 1);
        assert!(matches!(
            LobbyPinGuard::new(room, &[0; 32]),
            Err(Denial::Unavailable)
        ));
        for weak in [
            "",
            "082563917",
            "08256391754",
            "1111111111",
            "1234123412",
            "1234512345",
            "4567890123",
            "2109876543",
            "082563917\n",
            "08256391é",
        ] {
            assert!(!strong_pin(weak));
        }
        let (guard, _) = guard(room)?;
        let mut draws = 0;
        let (pin, tag) = issue(&guard.mac, None, |bytes| {
            draws += 1;
            match draws {
                1 => bytes.fill(250),
                2 => bytes.fill(0),
                _ => {
                    for (slot, digit) in bytes.iter_mut().zip([0, 8, 2, 5, 6, 3, 9, 1, 7, 4]) {
                        *slot = digit;
                    }
                }
            }
            Ok(())
        })?;
        assert_eq!(draws, 3);
        assert!(pin.expose() == "0825639174");
        assert!(pin_mac(&guard.mac, pin.expose()).verify_slice(&tag).is_ok());
        Ok(())
    }

    #[test]
    fn every_tag_byte_matters_and_tags_are_scoped() -> Result<(), Denial> {
        let room = scope(1, 1);
        let (mut guard, pin) = guard(room)?;
        let tag = guard.tag.ok_or(Denial::Closed)?;
        let mut now = Instant::now();
        guard.verify(room, guest(1), pin.expose(), now)?;
        for index in 0..tag.len() {
            let mut changed = tag;
            changed[index] ^= 1;
            guard.tag = Some(changed);
            assert_eq!(
                guard.verify(room, guest(1), pin.expose(), now),
                Err(Denial::InvalidPin)
            );
            now += WINDOW;
        }
        guard.tag = Some(tag);
        guard.verify(room, guest(1), pin.expose(), now)?;
        for other in [scope(1, 2), scope(2, 1)] {
            let (mut other_guard, _) = self::guard(other)?;
            other_guard.tag = Some(tag);
            assert_eq!(
                other_guard.verify(other, guest(1), pin.expose(), now),
                Err(Denial::InvalidPin)
            );
        }
        Ok(())
    }

    #[test]
    fn malformed_and_oversized_attempts_consume_the_same_budget() -> Result<(), Denial> {
        let room = scope(1, 1);
        let (mut guard, pin) = guard(room)?;
        let now = Instant::now();
        let oversized = "0".repeat(65_536);
        for (id, bad) in [
            "",
            "123456789",
            "12345678901",
            "123456789\0",
            "123456789\n",
            "1234567\u{202e}",
            "1234567\u{2028}",
            "1234567\u{2029}",
            "1234567９",
            &oversized,
        ]
        .into_iter()
        .enumerate()
        {
            let peer = guest(i64::try_from(id + 1).unwrap());
            assert_eq!(guard.verify(room, peer, bad, now), Err(Denial::InvalidPin));
        }
        assert_eq!(guard.failures.len(), 10);
        guard.verify(room, guest(1), pin.expose(), now)?;
        assert_eq!(guard.failures.len(), 10);
        Ok(())
    }

    #[test]
    fn peer_lock_starts_at_threshold_and_retries_do_not_refresh_it() -> Result<(), Denial> {
        let room = scope(1, 1);
        let (mut guard, pin) = guard(room)?;
        let start = Instant::now();
        let peer = guest(1);
        for _ in 0..2 {
            assert_eq!(
                guard.verify(room, peer, "0000000000", start),
                Err(Denial::InvalidPin)
            );
        }
        let trigger = start + Duration::from_secs(59);
        assert_eq!(guard.verify(room, peer, "", trigger), Err(Denial::Locked));
        let retry = start + WINDOW;
        assert_eq!(
            guard.verify(room, peer, pin.expose(), retry),
            Err(Denial::Locked)
        );
        guard.verify(
            room,
            Identity::User(ActorId::new(1).unwrap()),
            pin.expose(),
            retry,
        )?;
        assert_eq!(guard.failures.len(), 1);
        assert_eq!(
            guard.verify(room, peer, pin.expose(), trigger),
            Err(Denial::InvalidTime)
        );
        guard.verify(room, peer, pin.expose(), trigger + WINDOW)?;
        assert!(guard.failures.is_empty());
        Ok(())
    }

    #[test]
    fn rotating_peers_cannot_reset_or_evict_the_meeting_lock() -> Result<(), Denial> {
        let room = scope(1, 1);
        let (mut guard, pin) = guard(room)?;
        let start = Instant::now();
        for id in 1..12 {
            assert_eq!(
                guard.verify(room, guest(id), "", start),
                Err(Denial::InvalidPin)
            );
            guard.verify(room, guest(id), pin.expose(), start)?;
        }
        let trigger = start + Duration::from_secs(1);
        assert_eq!(
            guard.verify(room, guest(12), "", trigger),
            Err(Denial::Locked)
        );
        let next = guard.rotate_pin(room)?;
        for id in 13..100 {
            assert_eq!(
                guard.verify(room, guest(id), next.expose(), trigger),
                Err(Denial::Locked)
            );
        }
        assert_eq!(guard.failures.len(), MEETING_LIMIT);
        assert_eq!(
            guard.verify(room, guest(1), next.expose(), start + WINDOW),
            Err(Denial::Locked)
        );
        guard.verify(room, guest(1), next.expose(), trigger + WINDOW)
    }

    #[test]
    fn wrong_scope_cannot_probe_rotate_close_or_advance_time() -> Result<(), Denial> {
        let room = scope(1, 1);
        let (mut guard, pin) = guard(room)?;
        let now = Instant::now();
        for other in [scope(1, 2), scope(2, 1)] {
            assert_eq!(
                guard.verify(other, guest(1), pin.expose(), now + WINDOW),
                Err(Denial::Forbidden)
            );
            assert!(matches!(guard.rotate_pin(other), Err(Denial::Forbidden)));
            assert_eq!(guard.end_meeting(other), Err(Denial::Forbidden));
        }
        guard.verify(room, guest(1), pin.expose(), now)
    }

    #[test]
    fn rotation_retires_the_old_pin_and_end_is_terminal() -> Result<(), Denial> {
        let room = scope(1, 1);
        let (mut guard, old) = guard(room)?;
        let now = Instant::now();
        guard.verify(room, guest(1), old.expose(), now)?;
        let new = guard.rotate_pin(room)?;
        assert_eq!(
            guard.verify(room, guest(1), old.expose(), now),
            Err(Denial::InvalidPin)
        );
        guard.verify(room, guest(1), new.expose(), now)?;
        guard.end_meeting(room)?;
        assert!(guard.failures.is_empty());
        assert_eq!(
            guard.verify(room, guest(1), new.expose(), now),
            Err(Denial::Closed)
        );
        assert!(matches!(guard.rotate_pin(room), Err(Denial::Closed)));
        assert_eq!(guard.end_meeting(scope(1, 2)), Err(Denial::Forbidden));
        Ok(())
    }

    #[test]
    fn rng_error_revokes_the_previous_pin_immediately() -> Result<(), Denial> {
        let room = scope(1, 1);
        let (mut guard, old) = guard(room)?;
        let result = guard.rotate_with(room, |_| Err(getrandom::Error::UNSUPPORTED));
        assert!(matches!(result, Err(Denial::Unavailable)));
        assert_eq!(
            guard.verify(room, guest(1), old.expose(), Instant::now()),
            Err(Denial::Closed)
        );
        Ok(())
    }

    #[test]
    fn repeated_pin_on_rotation_fails_closed_after_bounded_retries() -> Result<(), Denial> {
        let room = scope(1, 1);
        let (mut guard, old) = guard(room)?;
        let mut draws = 0;
        let result = guard.rotate_with(room, |bytes| {
            draws += 1;
            for (slot, digit) in bytes.iter_mut().zip(old.expose().bytes()) {
                *slot = digit - b'0';
            }
            Ok(())
        });
        assert!(matches!(result, Err(Denial::Unavailable)));
        assert_eq!(draws, 8);
        assert_eq!(
            guard.verify(room, guest(1), old.expose(), Instant::now()),
            Err(Denial::Closed)
        );
        Ok(())
    }

    #[test]
    fn debug_and_errors_do_not_disclose_material() -> Result<(), Denial> {
        let room = scope(1, 1);
        let (mut guard, pin) = guard(room)?;
        let error = guard
            .verify(room, guest(1), "0000000000", Instant::now())
            .unwrap_err();
        assert_eq!(format!("{guard:?}"), "LobbyPinGuard { .. }");
        assert_eq!(format!("{pin:?}"), "IssuedPin([redacted])");
        assert_eq!(format!("{error:?}"), "InvalidPin");
        Ok(())
    }
}
