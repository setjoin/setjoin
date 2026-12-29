//! Opt-in RFC 7301 admission for one logical connection. Keep the same guard
//! across retries, reconnects and resumptions. Resolve the tenant and local
//! connection handle independently of the peer. Close on error or state loss.
//!
//! The TLS stack checks framing. Supply the entire decoded ClientHello offer
//! and the authenticated result of that attempt before admitting application
//! I/O. Report fatal alerts even when no clock or policy is available.
#![forbid(unsafe_code)]

pub use crate::client_reneg_block_guard::{Binding, Generation};
use std::collections::HashMap;

/// Local bound on the number of names in either list.
pub const MAX_PROTOCOLS: usize = 256;
/// TLS Extension.extension_data includes the two-byte ProtocolNameList length.
pub const MAX_WIRE_BYTES: usize = u16::MAX as usize;
const LIST_PREFIX: usize = 2;

#[derive(Clone, Copy)]
pub enum Requirement<'a> {
    /// Only an absent extension can use the listener's legacy protocol.
    Optional,
    Mandatory,
    /// Require this exact allowlisted protocol, regardless of offer order.
    Exact(&'a [u8]),
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub requirement: Requirement<'a>,
    /// Inclusive limit on the complete ALPN extension data in a ClientHello.
    pub max_wire_bytes: usize,
}

#[derive(Clone, Copy)]
pub enum State<'a> {
    /// Check the original offer before permitting another attempt.
    Retry,
    /// The completed handshake's alpn_protocol() result.
    Negotiated(Option<&'a [u8]>),
    NoApplicationProtocol,
    Downgraded,
    Aborted,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// No application I/O.
    Retry,
    Negotiated,
    WithoutAlpn,
}

/// Internal reasons only. Never echo peer bytes or connection metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BindingMismatch,
    InvalidClock,
    InvalidPolicy,
    Capacity,
    Downgraded,
    Aborted,
}

pub struct Guard<'a> {
    binding: Binding,
    preference: HashMap<&'a [u8], usize>,
    min_wire_bytes: usize,
    // Some(None) pins the legacy protocol selected without ALPN.
    pinned: Option<Option<&'a [u8]>>,
    terminal: Option<Error>,
    last_now: i64,
}

// Setjoin restricts opaque protocol IDs to visible ASCII. Count the length
// octet of every name, including the last one, before looking up its bytes.
fn extend_list(bytes: usize, token: &[u8], limit: usize) -> Option<usize> {
    if !(1..=u8::MAX as usize).contains(&token.len()) || !token.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    bytes
        .checked_add(1)?
        .checked_add(token.len())
        .filter(|&n| n <= limit)
}

impl<'a> Guard<'a> {
    /// Use a validated local binding and a trusted listener allowlist in
    /// server preference order, e.g. ListenerRole::protocols().
    pub fn new(binding: Binding, allowlist: &[&'a [u8]]) -> Result<Self, Error> {
        if !(1..=MAX_PROTOCOLS).contains(&allowlist.len()) {
            return Err(Error::InvalidPolicy);
        }
        let mut preference = HashMap::new();
        preference
            .try_reserve(allowlist.len())
            .map_err(|_| Error::Capacity)?;
        let mut bytes = LIST_PREFIX;
        let mut shortest = usize::MAX;
        for (rank, &token) in allowlist.iter().enumerate() {
            bytes = extend_list(bytes, token, MAX_WIRE_BYTES).ok_or(Error::InvalidPolicy)?;
            shortest = shortest.min(token.len());
            if preference.insert(token, rank).is_some() {
                return Err(Error::InvalidPolicy);
            }
        }
        let min_wire_bytes = shortest
            .checked_add(LIST_PREFIX + 1)
            .ok_or(Error::InvalidPolicy)?;
        Ok(Self {
            binding,
            preference,
            min_wire_bytes,
            pinned: None,
            terminal: None,
            last_now: 0,
        })
    }

    /// The first terminal reason persists. A successful observation alone
    /// never permits a retry or application I/O.
    pub fn observe(&mut self, binding: Binding, state: State<'_>) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::NoApplicationProtocol | State::Aborted => Error::Aborted,
            State::Downgraded => Error::Downgraded,
            State::Negotiated(actual) if self.pinned.is_some_and(|pin| actual != pin) => {
                Error::Downgraded
            }
            State::Retry | State::Negotiated(_) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply nondecreasing local seconds. A retry pins the prospective
    /// selection just like a completed handshake. A weaker policy on a later
    /// attempt cannot clear that pin. Only a successful check advances time.
    pub fn check(
        &mut self,
        binding: Binding,
        state: State<'_>,
        policy: Policy<'_>,
        offered: Option<&[&[u8]]>,
        now: i64,
    ) -> Result<Decision, Error> {
        self.observe(binding, state)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidClock);
        }
        if !(self.min_wire_bytes..=MAX_WIRE_BYTES).contains(&policy.max_wire_bytes)
            || self
                .pinned
                .flatten()
                .is_some_and(|pin| extend_list(LIST_PREFIX, pin, policy.max_wire_bytes).is_none())
        {
            return Err(Error::InvalidPolicy);
        }
        if let Requirement::Exact(required) = policy.requirement {
            if extend_list(LIST_PREFIX, required, policy.max_wire_bytes).is_none()
                || !self.preference.contains_key(required)
            {
                return Err(Error::InvalidPolicy);
            }
        }

        let selected = self
            .select(policy, offered)
            .inspect_err(|&reason| self.terminal = Some(reason))?;
        let decision = match state {
            State::Retry => Decision::Retry,
            State::Negotiated(actual) if actual != selected => {
                self.terminal = Some(Error::Downgraded);
                return Err(Error::Downgraded);
            }
            State::Negotiated(Some(_)) => Decision::Negotiated,
            State::Negotiated(None) => Decision::WithoutAlpn,
            State::Downgraded => return Err(Error::Downgraded),
            State::NoApplicationProtocol | State::Aborted => return Err(Error::Aborted),
        };
        self.pinned = Some(selected);
        self.last_now = now;
        Ok(decision)
    }

    fn select(
        &self,
        policy: Policy<'_>,
        offered: Option<&[&[u8]]>,
    ) -> Result<Option<&'a [u8]>, Error> {
        let Some(tokens) = offered else {
            return if self.pinned.flatten().is_none()
                && matches!(policy.requirement, Requirement::Optional)
            {
                Ok(None)
            } else {
                Err(Error::Downgraded)
            };
        };
        if !(1..=self.preference.len()).contains(&tokens.len()) {
            return Err(Error::Aborted);
        }
        let mut seen = [false; MAX_PROTOCOLS];
        let mut bytes = LIST_PREFIX;
        let mut best = MAX_PROTOCOLS;
        let mut selected = None;
        for &token in tokens {
            bytes = extend_list(bytes, token, policy.max_wire_bytes).ok_or(Error::Aborted)?;
            let (&protocol, &rank) = self.preference.get_key_value(token).ok_or(Error::Aborted)?;
            let present = seen.get_mut(rank).ok_or(Error::Aborted)?;
            if *present {
                return Err(Error::Aborted);
            }
            *present = true;
            if matches!(policy.requirement, Requirement::Exact(required) if required != protocol) {
                continue;
            }
            if rank < best {
                best = rank;
                selected = Some(protocol);
            }
        }
        // ClientHello.extensions must also fit the two-byte type and two-byte length.
        if bytes > MAX_WIRE_BYTES - 4 {
            return Err(Error::Aborted);
        }
        if selected.is_none() || self.pinned.is_some_and(|pin| selected != pin) {
            return Err(Error::Downgraded);
        }
        Ok(selected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alpn_protocol_allow_guard::ListenerRole;

    const H2: &[u8] = b"h2";
    const HTTP1: &[u8] = b"http/1.1";
    const BOTH: Option<&[&[u8]]> = Some(&[HTTP1, H2]);
    const REQUIRED: Policy<'static> = Policy {
        requirement: Requirement::Mandatory,
        max_wire_bytes: MAX_WIRE_BYTES,
    };
    const OPTIONAL: Policy<'static> = Policy {
        requirement: Requirement::Optional,
        ..REQUIRED
    };
    const INVALID: Policy<'static> = Policy {
        max_wire_bytes: 0,
        ..REQUIRED
    };
    const GOOD: State<'static> = State::Negotiated(Some(H2));

    fn binding() -> Binding {
        Binding::new(7, 42, Generation(3)).unwrap()
    }

    fn https() -> Guard<'static> {
        Guard::new(binding(), ListenerRole::Https.protocols()).unwrap()
    }

    #[test]
    fn binding_is_validated_and_redacted() {
        for (tenant, conn, generation) in [(0, 42, 3), (-1, 42, 3), (7, 0, 3), (7, 42, 0)] {
            assert!(Binding::new(tenant, conn, Generation(generation)).is_err());
        }
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        let error = https()
            .check(
                binding(),
                GOOD,
                REQUIRED,
                Some(&[H2, b"private.example.test"]),
                0,
            )
            .unwrap_err();
        assert_eq!(format!("{error:?}"), "Aborted");
    }

    #[test]
    fn other_bindings_cannot_read_or_write_terminal_state() {
        for other in [
            Binding::new(8, 42, Generation(3)).unwrap(),
            Binding::new(7, 43, Generation(3)).unwrap(),
            Binding::new(7, 42, Generation(4)).unwrap(),
        ] {
            let mut g = https();
            assert_eq!(
                g.observe(other, State::Aborted),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.check(other, State::Downgraded, INVALID, None, -1),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.check(other, GOOD, REQUIRED, BOTH, 10),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.check(binding(), GOOD, REQUIRED, BOTH, 0),
                Ok(Decision::Negotiated)
            );
            assert_eq!(g.observe(binding(), State::Aborted), Err(Error::Aborted));
            assert_eq!(g.observe(other, GOOD), Err(Error::BindingMismatch));
            assert_eq!(
                g.check(other, GOOD, INVALID, None, -1),
                Err(Error::BindingMismatch)
            );
            assert_eq!(g.observe(binding(), GOOD), Err(Error::Aborted));
        }
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_and_offer() {
        for (state, reason) in [
            (State::Aborted, Error::Aborted),
            (State::NoApplicationProtocol, Error::Aborted),
            (State::Downgraded, Error::Downgraded),
        ] {
            let mut g = https();
            assert_eq!(g.observe(binding(), state), Err(reason));
            assert_eq!(g.check(binding(), GOOD, REQUIRED, BOTH, 0), Err(reason));
            for (policy, now) in [
                (INVALID, -1),
                (INVALID, 0),
                (REQUIRED, i64::MAX),
                (OPTIONAL, 0),
            ] {
                let mut g = https();
                assert_eq!(g.check(binding(), state, policy, None, now), Err(reason));
                assert_eq!(g.observe(binding(), State::Downgraded), Err(reason));
                assert_eq!(g.observe(binding(), State::Aborted), Err(reason));
                assert_eq!(g.check(binding(), GOOD, INVALID, None, -1), Err(reason));
                assert_eq!(
                    g.check(binding(), State::Negotiated(None), OPTIONAL, None, 1),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn invalid_policy_and_clock_leave_time_and_selection_unchanged() {
        let mut g = https();
        let http1 = State::Negotiated(Some(HTTP1));
        let offer = Some([HTTP1].as_slice());
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.check(binding(), http1, REQUIRED, offer, now),
                Err(Error::InvalidClock)
            );
        }
        for policy in [
            INVALID,
            Policy {
                max_wire_bytes: 4,
                ..REQUIRED
            },
            Policy {
                max_wire_bytes: MAX_WIRE_BYTES + 1,
                ..REQUIRED
            },
            Policy {
                max_wire_bytes: usize::MAX,
                ..REQUIRED
            },
            Policy {
                requirement: Requirement::Exact(b""),
                ..REQUIRED
            },
            Policy {
                requirement: Requirement::Exact(b"H2"),
                ..REQUIRED
            },
            Policy {
                requirement: Requirement::Exact(HTTP1),
                max_wire_bytes: 5,
            },
        ] {
            assert_eq!(
                g.check(binding(), http1, policy, offer, i64::MAX - 1),
                Err(Error::InvalidPolicy)
            );
        }
        assert_eq!(
            g.check(binding(), GOOD, REQUIRED, BOTH, 5),
            Ok(Decision::Negotiated)
        );
        assert_eq!(
            g.check(binding(), GOOD, REQUIRED, BOTH, 4),
            Err(Error::InvalidClock)
        );
        assert_eq!(
            g.check(binding(), GOOD, INVALID, BOTH, 100),
            Err(Error::InvalidPolicy)
        );
        assert_eq!(
            g.check(binding(), GOOD, REQUIRED, BOTH, i64::MAX),
            Err(Error::InvalidClock)
        );
        assert_eq!(
            g.check(binding(), GOOD, REQUIRED, BOTH, 5),
            Ok(Decision::Negotiated)
        );
    }

    #[test]
    fn missing_extension_is_distinct_from_an_empty_or_failed_negotiation() {
        let missing = State::Negotiated(None);
        assert_eq!(
            https().check(binding(), missing, OPTIONAL, None, 0),
            Ok(Decision::WithoutAlpn)
        );
        assert_eq!(
            https().check(binding(), missing, OPTIONAL, Some(&[]), 0),
            Err(Error::Aborted)
        );
        assert_eq!(
            https().check(binding(), GOOD, OPTIONAL, None, 0),
            Err(Error::Downgraded)
        );
        assert_eq!(
            https().check(binding(), missing, OPTIONAL, BOTH, 0),
            Err(Error::Downgraded)
        );
        let mut g = https();
        assert_eq!(
            g.check(binding(), missing, REQUIRED, None, 0),
            Err(Error::Downgraded)
        );
        assert_eq!(
            g.check(binding(), missing, OPTIONAL, None, 1),
            Err(Error::Downgraded)
        );
    }

    #[test]
    fn optional_absence_pins_the_legacy_protocol_across_attempts() {
        let missing = State::Negotiated(None);
        for (first, decision) in [
            (State::Retry, Decision::Retry),
            (missing, Decision::WithoutAlpn),
        ] {
            for later in [State::Retry, GOOD] {
                let mut g = https();
                assert_eq!(g.check(binding(), first, OPTIONAL, None, 0), Ok(decision));
                assert_eq!(
                    g.check(binding(), later, OPTIONAL, BOTH, 1),
                    Err(Error::Downgraded)
                );
                assert_eq!(g.observe(binding(), missing), Err(Error::Downgraded));
            }
        }
        let mut g = https();
        assert_eq!(
            g.check(binding(), State::Retry, OPTIONAL, None, 0),
            Ok(Decision::Retry)
        );
        assert_eq!(
            g.check(binding(), missing, OPTIONAL, None, 1),
            Ok(Decision::WithoutAlpn)
        );
        assert_eq!(g.observe(binding(), GOOD), Err(Error::Downgraded));
    }

    #[test]
    fn exact_requirements_survive_retry_and_reconnection() {
        for (required, other) in [(H2, HTTP1), (b"imap", b"smtp"), (b"smtp", b"imap")] {
            let policy = Policy {
                requirement: Requirement::Exact(required),
                ..REQUIRED
            };
            let actual = State::Negotiated(Some(required));
            let fallback = State::Negotiated(Some(other));
            let allowlist = [other, required];
            let guard = || Guard::new(binding(), &allowlist).unwrap();
            assert_eq!(
                guard().check(binding(), fallback, policy, Some(&[other]), 0),
                Err(Error::Downgraded)
            );
            for first in [State::Retry, actual] {
                for later in [State::Retry, fallback, State::Negotiated(None)] {
                    let mut g = guard();
                    let decision = if matches!(first, State::Retry) {
                        Decision::Retry
                    } else {
                        Decision::Negotiated
                    };
                    assert_eq!(
                        g.check(binding(), first, policy, Some(&allowlist), 1),
                        Ok(decision)
                    );
                    assert_eq!(
                        g.check(binding(), later, OPTIONAL, Some(&[other]), 2),
                        Err(Error::Downgraded)
                    );
                    assert_eq!(
                        g.check(binding(), actual, policy, Some(&allowlist), 3),
                        Err(Error::Downgraded)
                    );
                }
            }
        }
    }

    #[test]
    fn server_preference_is_pinned_even_with_optional_alpn() {
        let mut g = https();
        assert_eq!(
            g.check(binding(), State::Retry, OPTIONAL, BOTH, 0),
            Ok(Decision::Retry)
        );
        assert_eq!(
            g.check(binding(), GOOD, OPTIONAL, Some(&[H2]), 1),
            Ok(Decision::Negotiated)
        );
        assert_eq!(
            g.check(binding(), GOOD, OPTIONAL, BOTH, 2),
            Ok(Decision::Negotiated)
        );
        assert_eq!(
            g.check(binding(), State::Negotiated(None), INVALID, None, -1),
            Err(Error::Downgraded)
        );
        assert_eq!(g.observe(binding(), GOOD), Err(Error::Downgraded));
        for mismatch in [HTTP1, b"H2", b"", &[b'x'; 256]] {
            assert_eq!(
                https().check(
                    binding(),
                    State::Negotiated(Some(mismatch)),
                    REQUIRED,
                    BOTH,
                    0
                ),
                Err(Error::Downgraded)
            );
        }
        assert_eq!(
            https().check(binding(), GOOD, REQUIRED, Some(&[HTTP1]), 0),
            Err(Error::Downgraded)
        );
    }

    #[test]
    fn validate_every_token_in_both_lists() {
        assert!(matches!(
            Guard::new(binding(), &[]),
            Err(Error::InvalidPolicy)
        ));
        assert!(matches!(
            Guard::new(binding(), &[H2; MAX_PROTOCOLS + 1]),
            Err(Error::InvalidPolicy)
        ));
        let reject = |bad: &[u8]| {
            let list = [H2, bad];
            assert!(matches!(
                Guard::new(binding(), &list),
                Err(Error::InvalidPolicy)
            ));
            let mut g = https();
            assert_eq!(
                g.check(binding(), GOOD, OPTIONAL, Some(&list), 0),
                Err(Error::Aborted)
            );
            assert_eq!(g.observe(binding(), GOOD), Err(Error::Aborted));
        };
        reject(H2);
        reject(b"");
        reject(&[b'a'; 256]);
        for byte in 0..=u8::MAX {
            if !byte.is_ascii_graphic() {
                reject(&[b'h', byte]);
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
        for unknown in [b"h2c".as_slice(), b"H2", b"smtp", b"http/1"] {
            assert_eq!(
                https().check(binding(), GOOD, REQUIRED, Some(&[H2, unknown]), 0),
                Err(Error::Aborted)
            );
        }
    }

    #[test]
    fn wire_limit_counts_both_prefixes_and_every_name() {
        let exact = Policy {
            max_wire_bytes: 14,
            ..REQUIRED
        };
        assert_eq!(
            https().check(binding(), GOOD, exact, BOTH, 0),
            Ok(Decision::Negotiated)
        );
        let short = Policy {
            max_wire_bytes: 13,
            ..REQUIRED
        };
        assert_eq!(
            https().check(binding(), GOOD, short, BOTH, 0),
            Err(Error::Aborted)
        );
        let name = [b'a'; 255];
        let names = [name.as_slice()];
        let mut g = Guard::new(binding(), &names).unwrap();
        let policy = Policy {
            max_wire_bytes: 258,
            ..REQUIRED
        };
        assert_eq!(
            g.check(
                binding(),
                State::Negotiated(Some(&name)),
                policy,
                Some(&names),
                0
            ),
            Ok(Decision::Negotiated)
        );
    }

    #[test]
    fn client_hello_extensions_include_the_alpn_header() {
        // 4 + 2 + 255 * (1 + 255) + (1 + 248) = 65535.
        for (len, expected) in [(248, Ok(Decision::Retry)), (249, Err(Error::Aborted))] {
            let mut names: Vec<_> = (0..255).map(|n| format!("{n:0255}")).collect();
            names.push("x".repeat(len));
            let list: Vec<_> = names.iter().map(String::as_bytes).collect();
            let mut g = Guard::new(binding(), &list).unwrap();
            assert_eq!(
                g.check(binding(), State::Retry, REQUIRED, Some(&list), 0),
                expected
            );
        }
    }

    #[test]
    fn extension_data_must_fit_the_tls_length_field() {
        // 2 + 255 * (1 + 255) + (1 + 252) = 65535.
        let mut names: Vec<_> = (0..255).map(|n| format!("{n:0255}")).collect();
        names.push("x".repeat(252));
        {
            let list: Vec<_> = names.iter().map(String::as_bytes).collect();
            let mut g = Guard::new(binding(), &list).unwrap();
            assert_eq!(
                g.check(binding(), State::Retry, REQUIRED, Some(&list[..255]), 0),
                Ok(Decision::Retry)
            );
            assert_eq!(
                g.check(binding(), State::Retry, REQUIRED, Some(&list), 0),
                Err(Error::Aborted)
            );
        }
        names.last_mut().unwrap().push('x');
        let list: Vec<_> = names.iter().map(String::as_bytes).collect();
        assert!(matches!(
            Guard::new(binding(), &list),
            Err(Error::InvalidPolicy)
        ));
    }
}
