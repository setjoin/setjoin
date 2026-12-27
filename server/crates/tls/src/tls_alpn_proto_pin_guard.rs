//! Mandatory RFC 7301 admission for one trusted listener generation.
//! Resolve the binding and role independently of SNI. Serialize observations
//! and checks with dispatch, including on resumption. On state loss or a
//! configuration change, retire the generation. Never retry in plaintext.
//!
//! The TLS stack owns framing and authentication. Check the complete decoded
//! offer and the authenticated result of the same handshake before application
//! I/O. A bad handshake refuses only that connection.

#![forbid(unsafe_code)]

pub use crate::alpn_protocol_allow_guard::ListenerRole;
use crate::alpn_protocol_allow_guard::{Error as AlpnError, Requirement};
use std::fmt;

/// HTTPS has two distinct identifiers. No supported listener accepts more.
pub const MAX_OFFERED_PROTOCOLS: usize = 2;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    listener_id: u64,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, listener_id: u64, generation: Generation) -> Result<Self, Error> {
        if tenant_id <= 0 || listener_id == 0 || generation == Generation(0) {
            return Err(Error::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            listener_id,
            generation,
        })
    }
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Disabled,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive count in 1..=MAX_OFFERED_PROTOCOLS. Never truncate the offer.
    pub max_offered_protocols: usize,
}

pub enum Handshake<'a> {
    Plaintext,
    Tls {
        /// None means the extension was absent.
        offered: Option<&'a [&'a [u8]]>,
        /// The completed connection's alpn_protocol().
        negotiated: Option<&'a [u8]>,
    },
}

/// Internal diagnostics only. Send a uniform refusal to the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    BindingMismatch,
    Disabled,
    Revoked,
    InvalidClock,
    InvalidPolicy,
    Capacity,
    Downgraded,
    Offer(AlpnError),
}

pub struct Guard {
    binding: Binding,
    role: ListenerRole,
    allowlist: Vec<&'static [u8]>,
    terminal: Option<Error>,
    last_now: i64,
}

impl fmt::Debug for Guard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Guard([redacted])")
    }
}

impl Guard {
    /// Pin a nonempty, ordered subset of the role's server protocols. Configure
    /// just h2 for strict HTTP/2. Only the canonical server bytes are retained.
    pub fn new(binding: Binding, role: ListenerRole, configured: &[&[u8]]) -> Result<Self, Error> {
        let protocols = role.protocols();
        if configured.is_empty() || configured.len() > protocols.len() {
            return Err(Error::InvalidPolicy);
        }
        let mut allowlist = Vec::new();
        allowlist
            .try_reserve(configured.len())
            .map_err(|_| Error::Capacity)?;
        // Consuming matches rejects repeats and inversions. Exact equality
        // with a canonical ID also excludes oversized and invisible bytes.
        let mut remaining = protocols.iter().copied();
        for &name in configured {
            let canonical = remaining
                .find(|&protocol| protocol == name)
                .ok_or(Error::InvalidPolicy)?;
            allowlist.push(canonical);
        }
        Ok(Self {
            binding,
            role,
            allowlist,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record trusted listener evidence even without policy or time. Success
    /// here does not authorize a connection. The first terminal reason sticks.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Disabled => Error::Disabled,
            State::Revoked => Error::Revoked,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use nondecreasing local seconds. Only successful admission advances time.
    pub fn check(
        &mut self,
        binding: Binding,
        state: State,
        policy: Policy,
        handshake: Handshake<'_>,
        now: i64,
    ) -> Result<(), Error> {
        self.observe(binding, state)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidClock);
        }
        if !(1..=MAX_OFFERED_PROTOCOLS).contains(&policy.max_offered_protocols) {
            return Err(Error::InvalidPolicy);
        }
        let Handshake::Tls {
            offered: Some(offered),
            negotiated,
        } = handshake
        else {
            return Err(Error::Downgraded);
        };
        if offered.len() > policy.max_offered_protocols {
            return Err(Error::Offer(AlpnError::TooManyProtocols));
        }

        // The role validates every ID (1..=255 visible ASCII bytes), rejects
        // duplicates and chooses in server order. A narrower listener must
        // also reject disallowed alternatives after an otherwise valid match.
        let selection = self
            .role
            .select(Requirement::Required, Some(offered.iter().copied()))
            .map_err(Error::Offer)?;
        if !offered.iter().all(|id| self.allowlist.contains(id)) {
            return Err(Error::Offer(AlpnError::ProtocolRejected));
        }
        selection
            .check_negotiated(negotiated)
            .map_err(|_| Error::Downgraded)?;
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ListenerRole::{Https, Imap, Smtp};
    use State::{Active, Disabled, Revoked};

    const H2: &[u8] = b"h2";
    const HTTP1: &[u8] = b"http/1.1";
    const IMAP: &[u8] = b"imap";
    const SMTP: &[u8] = b"smtp";
    const POLICY: Policy = Policy {
        max_offered_protocols: MAX_OFFERED_PROTOCOLS,
    };

    fn binding() -> Binding {
        Binding::new(7, 42, Generation(3)).unwrap()
    }

    fn strict() -> Guard {
        Guard::new(binding(), Https, &[H2]).unwrap()
    }

    fn tls<'a>(offered: &'a [&'a [u8]], negotiated: &'a [u8]) -> Handshake<'a> {
        Handshake::Tls {
            offered: Some(offered),
            negotiated: Some(negotiated),
        }
    }

    #[test]
    fn binding_and_diagnostics_are_private() {
        for (tenant, listener, generation) in [(0, 42, 3), (-1, 42, 3), (7, 0, 3), (7, 42, 0)] {
            assert_eq!(
                Binding::new(tenant, listener, Generation(generation)),
                Err(Error::InvalidBinding)
            );
        }
        let mut guard = strict();
        let private = b"private.example.test";
        let error = guard
            .check(binding(), Active, POLICY, tls(&[H2, private], private), 0)
            .unwrap_err();
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        assert_eq!(format!("{guard:?}"), "Guard([redacted])");
        assert_eq!(format!("{error:?}"), "Offer(ProtocolRejected)");
    }

    #[test]
    fn only_canonical_nonempty_ordered_subsets_can_be_pinned() {
        for list in [
            &[][..],
            &[H2, H2],
            &[HTTP1, H2],
            &[H2, IMAP],
            &[H2, HTTP1, SMTP],
            &[b"H2"],
            &[b"h2c"],
        ] {
            assert_eq!(
                Guard::new(binding(), Https, list).unwrap_err(),
                Error::InvalidPolicy
            );
        }
        for (role, id) in [(Https, H2), (Https, HTTP1), (Imap, IMAP), (Smtp, SMTP)] {
            for other in [Https, Imap, Smtp] {
                assert_eq!(Guard::new(binding(), other, &[id]).is_ok(), role == other);
            }
        }
    }

    #[test]
    fn strict_listeners_refuse_plaintext_absence_and_mixed_offers() {
        for (role, id) in [(Https, H2), (Imap, IMAP), (Smtp, SMTP)] {
            let mut guard = Guard::new(binding(), role, &[id]).unwrap();
            for handshake in [
                Handshake::Plaintext,
                Handshake::Tls {
                    offered: None,
                    negotiated: Some(id),
                },
                Handshake::Tls {
                    offered: Some(&[id]),
                    negotiated: None,
                },
                tls(&[], id),
            ] {
                assert!(guard
                    .check(binding(), Active, POLICY, handshake, 10)
                    .is_err());
            }
            for other in [H2, HTTP1, IMAP, SMTP, b"imap4", b"H2", b"h2c"] {
                if other == id {
                    continue;
                }
                for handshake in [
                    tls(&[other], other),
                    tls(&[id], other),
                    tls(&[other], id),
                    tls(&[id, other], id),
                    tls(&[other, id], id),
                ] {
                    assert!(guard
                        .check(binding(), Active, POLICY, handshake, 10)
                        .is_err());
                }
            }
            // A hostile peer cannot retire the listener or move its clock.
            assert_eq!(
                guard.check(binding(), Active, POLICY, tls(&[id], id), 0),
                Ok(())
            );
        }
    }

    #[test]
    fn server_preference_and_actual_selection_must_agree() {
        let mut guard = Guard::new(binding(), Https, &[H2, HTTP1]).unwrap();
        for offer in [[HTTP1, H2], [H2, HTTP1]] {
            assert_eq!(
                guard.check(binding(), Active, POLICY, tls(&offer, H2), 1),
                Ok(())
            );
            assert_eq!(
                guard.check(binding(), Active, POLICY, tls(&offer, HTTP1), 1),
                Err(Error::Downgraded)
            );
        }
        assert_eq!(
            guard.check(binding(), Active, POLICY, tls(&[HTTP1], H2), 1),
            Err(Error::Downgraded)
        );
        assert_eq!(
            guard.check(binding(), Active, POLICY, tls(&[HTTP1], HTTP1), 1),
            Ok(())
        );
    }

    #[test]
    fn count_is_inclusive_and_never_truncates_or_deduplicates() {
        let mut guard = Guard::new(binding(), Https, &[H2, HTTP1]).unwrap();
        let one = Policy {
            max_offered_protocols: 1,
        };
        assert_eq!(
            guard.check(binding(), Active, one, tls(&[H2], H2), 0),
            Ok(())
        );
        for (policy, ids) in [(one, &[H2, HTTP1][..]), (POLICY, &[H2, HTTP1, H2][..])] {
            assert_eq!(
                guard.check(binding(), Active, policy, tls(ids, H2), 0),
                Err(Error::Offer(AlpnError::TooManyProtocols))
            );
        }
        for id in [H2, HTTP1] {
            assert_eq!(
                guard.check(binding(), Active, POLICY, tls(&[id, id], id), 0),
                Err(Error::Offer(AlpnError::DuplicateProtocol))
            );
        }
        for (role, id) in [(Imap, IMAP), (Smtp, SMTP)] {
            let mut guard = Guard::new(binding(), role, &[id]).unwrap();
            assert!(guard
                .check(binding(), Active, POLICY, tls(&[id, id], id), 0)
                .is_err());
        }
    }

    #[test]
    fn malformed_ids_fail_in_config_offer_tail_and_result() {
        let mut guard = strict();
        let mut reject = |bad: &[u8]| {
            assert_eq!(
                Guard::new(binding(), Https, &[H2, bad]).unwrap_err(),
                Error::InvalidPolicy
            );
            assert_eq!(
                guard.check(binding(), Active, POLICY, tls(&[H2, bad], H2), 0),
                Err(Error::Offer(AlpnError::InvalidToken))
            );
            assert_eq!(
                guard.check(binding(), Active, POLICY, tls(&[H2], bad), 0),
                Err(Error::Downgraded)
            );
        };
        reject(b"");
        reject(&[b'x'; 256]);
        for byte in 0..=u8::MAX {
            if !byte.is_ascii_graphic() {
                reject(&[b'h', byte, b'2']);
            }
        }
        for ch in [
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            reject(format!("h{ch}2").as_bytes());
        }
        // Valid RFC length, still outside the listener allowlist.
        assert_eq!(
            guard.check(binding(), Active, POLICY, tls(&[H2, &[b'x'; 255]], H2), 0),
            Err(Error::Offer(AlpnError::ProtocolRejected))
        );
    }

    #[test]
    fn foreign_evidence_cannot_read_or_write_a_latch() {
        for other in [
            Binding::new(8, 42, Generation(3)).unwrap(),
            Binding::new(7, 43, Generation(3)).unwrap(),
            Binding::new(7, 42, Generation(4)).unwrap(),
        ] {
            let mut guard = strict();
            assert_eq!(guard.observe(other, Revoked), Err(Error::BindingMismatch));
            assert_eq!(
                guard.check(other, Disabled, POLICY, Handshake::Plaintext, -1),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                guard.check(binding(), Active, POLICY, tls(&[H2], H2), 0),
                Ok(())
            );
            assert_eq!(guard.observe(binding(), Disabled), Err(Error::Disabled));
            assert_eq!(guard.observe(other, Active), Err(Error::BindingMismatch));
            assert_eq!(
                guard.check(other, Active, POLICY, tls(&[H2], H2), 0),
                Err(Error::BindingMismatch)
            );
        }
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_and_handshake() {
        let invalid = Policy {
            max_offered_protocols: 0,
        };
        for (state, reason) in [(Disabled, Error::Disabled), (Revoked, Error::Revoked)] {
            let mut guard = strict();
            assert_eq!(guard.observe(binding(), state), Err(reason));
            assert_eq!(
                guard.check(binding(), Active, POLICY, tls(&[H2], H2), 0),
                Err(reason)
            );
            for now in [-1, 0, i64::MAX] {
                let mut guard = strict();
                assert_eq!(
                    guard.check(binding(), state, invalid, Handshake::Plaintext, now),
                    Err(reason)
                );
                for later in [Active, Disabled, Revoked] {
                    assert_eq!(guard.observe(binding(), later), Err(reason));
                }
                assert_eq!(
                    guard.check(binding(), Active, invalid, Handshake::Plaintext, -1),
                    Err(reason)
                );
                assert_eq!(
                    guard.check(binding(), Active, POLICY, tls(&[H2], H2), 1),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn invalid_policy_and_clock_cannot_move_time() {
        let mut guard = strict();
        let mut check = |max_offered_protocols, now| {
            guard.check(
                binding(),
                Active,
                Policy {
                    max_offered_protocols,
                },
                tls(&[H2], H2),
                now,
            )
        };
        assert_eq!(check(1, 0), Ok(()));
        assert_eq!(check(1, 5), Ok(()));
        for limit in [0, MAX_OFFERED_PROTOCOLS + 1, usize::MAX] {
            assert_eq!(check(limit, i64::MAX - 1), Err(Error::InvalidPolicy));
        }
        for now in [i64::MIN, -1, 4, i64::MAX] {
            assert_eq!(check(1, now), Err(Error::InvalidClock));
        }
        assert_eq!(check(1, 5), Ok(()));
    }
}
