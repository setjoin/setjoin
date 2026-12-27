//! Opt-in admission for one logical connection generation. Keep the guard
//! across retries and resumptions. Close on error or loss of the guard.
//! This does not change the listener's provider or enable additional suites.
//!
//! The transport verifies framing, supported versions, the transcript and
//! ticket binding. Supply its selection and the complete ClientHello suite
//! list before sending a retry or releasing application data. Resolve the
//! tenant and opaque connection handle locally. No peer metadata is needed.
//! This strict profile rejects even unselected legacy suites, GREASE and
//! signaling values. It pins the exact suite instead of ranking algorithms.
#![forbid(unsafe_code)]

pub use crate::client_reneg_block_guard::{Binding, Generation, TLS12, TLS13};

/// At most one occurrence of each permitted IANA code point.
pub const MAX_OFFERED_SUITES: usize = 9;

#[derive(Clone, Copy)]
pub struct Policy {
    pub minimum_version: u16,
    /// Inclusive, in 1..=MAX_OFFERED_SUITES.
    pub max_offered_suites: usize,
}

#[derive(Clone, Copy)]
pub struct Handshake {
    /// Negotiated version, never the record or legacy_version field.
    pub version: u16,
    pub suite: u16,
    /// Require transport evidence even for a TLS 1.3 PSK handshake.
    /// The TLS 1.3 suite alone says nothing about key exchange.
    pub fresh_ephemeral_exchange: bool,
}

#[derive(Clone, Copy)]
pub enum State {
    /// TLS 1.3 HelloRetryRequest commits to this suite.
    Retry {
        suite: u16,
    },
    Negotiated(Handshake),
    Resumed(Handshake),
    /// Report this even if the same handshake also aborted.
    Downgraded,
    Aborted,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Permits only the HelloRetryRequest.
    Retry,
    Negotiated,
    Resumed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BindingMismatch,
    InvalidClock,
    InvalidPolicy,
    Capacity,
    Downgraded,
    Aborted,
}

// TLS 1.2 ECDHE_ECDSA and ECDHE_RSA with AES-GCM or ChaCha20-Poly1305.
// No wildcard cipher families, static RSA, CBC, signaling or unknown values.
fn suite_version(suite: u16) -> Option<u16> {
    match suite {
        0x1301..=0x1303 => Some(TLS13),
        0xc02b | 0xc02c | 0xc02f | 0xc030 | 0xcca8 | 0xcca9 => Some(TLS12),
        _ => None,
    }
}

pub struct Guard {
    binding: Binding,
    // The disjoint allowlists make the suite an exact version pin too.
    pinned: Option<u16>,
    established: bool,
    retry_offer: Option<Vec<u16>>,
    terminal: Option<Error>,
    last_now: i64,
}

impl Guard {
    /// Binding::new rejects nonpositive tenants, zero handles and Generation(0).
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            pinned: None,
            established: false,
            retry_offer: None,
            terminal: None,
            last_now: 0,
        }
    }

    /// Report terminal evidence even without a policy, offer or usable clock.
    /// A downgrade takes precedence over an abort in either delivery order.
    /// Observation alone never authorizes a retry or application I/O.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        let (version, suite) = match (self.terminal, state) {
            (_, State::Downgraded) => return Err(self.stop(Error::Downgraded)),
            (Some(reason), _) => return Err(reason),
            (None, State::Aborted) => return Err(self.stop(Error::Aborted)),
            (None, State::Retry { suite }) => (TLS13, suite),
            (None, State::Negotiated(h) | State::Resumed(h)) => {
                // TLS 1.2 abbreviated handshakes cannot supply a new key share.
                if !h.fresh_ephemeral_exchange
                    || (matches!(state, State::Resumed(_)) && h.version != TLS13)
                {
                    return Err(self.stop(Error::Downgraded));
                }
                (h.version, h.suite)
            }
        };
        if suite_version(suite) != Some(version) || self.pinned.is_some_and(|pin| pin != suite) {
            return Err(self.stop(Error::Downgraded));
        }
        Ok(())
    }

    /// Use nondecreasing local seconds. A mixed offer must negotiate TLS 1.3.
    /// A resumed handshake needs a prior completed handshake on this guard.
    pub fn check(
        &mut self,
        binding: Binding,
        state: State,
        policy: Policy,
        offered: &[u16],
        now: i64,
    ) -> Result<Decision, Error> {
        self.observe(binding, state)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidClock);
        }
        if !matches!(policy.minimum_version, TLS12 | TLS13)
            || !(1..=MAX_OFFERED_SUITES).contains(&policy.max_offered_suites)
        {
            return Err(Error::InvalidPolicy);
        }
        let (suite, decision) = match state {
            State::Retry { suite } => (suite, Decision::Retry),
            State::Negotiated(h) => (h.suite, Decision::Negotiated),
            State::Resumed(h) => (h.suite, Decision::Resumed),
            State::Downgraded => return Err(Error::Downgraded),
            State::Aborted => return Err(Error::Aborted),
        };
        if !(1..=policy.max_offered_suites).contains(&offered.len()) {
            return Err(self.stop(Error::Aborted));
        }
        // RFC 8446 section 4.1.4 preserves the entire ordered list across HRR.
        if self
            .retry_offer
            .as_deref()
            .is_some_and(|old| old != offered)
            || !offered.contains(&suite)
        {
            return Err(self.stop(Error::Downgraded));
        }
        let mut require_tls13 = policy.minimum_version == TLS13;
        for (index, &id) in offered.iter().enumerate() {
            match suite_version(id) {
                Some(TLS13) => require_tls13 = true,
                Some(TLS12) => {}
                _ => return Err(self.stop(Error::Aborted)),
            }
            if offered.iter().take(index).any(|&prior| prior == id) {
                return Err(self.stop(Error::Aborted));
            }
        }
        if require_tls13 && suite_version(suite) != Some(TLS13) {
            return Err(self.stop(Error::Downgraded));
        }
        match decision {
            Decision::Retry => {
                if self.retry_offer.is_some() {
                    return Err(self.stop(Error::Aborted));
                }
                let mut original = Vec::new();
                original
                    .try_reserve(offered.len())
                    .map_err(|_| self.stop(Error::Capacity))?;
                original.extend_from_slice(offered);
                self.retry_offer = Some(original);
            }
            Decision::Resumed if !self.established => return Err(self.stop(Error::Aborted)),
            Decision::Negotiated | Decision::Resumed => {
                self.retry_offer = None;
                self.established = true;
            }
        }
        self.pinned = Some(suite);
        self.last_now = now;
        Ok(decision)
    }

    fn stop(&mut self, reason: Error) -> Error {
        self.terminal = Some(reason);
        reason
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        minimum_version: TLS12,
        max_offered_suites: MAX_OFFERED_SUITES,
    };
    const INVALID: Policy = Policy {
        max_offered_suites: 0,
        ..POLICY
    };
    const ALL: &[u16] = &[
        0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0x1301, 0x1302, 0x1303,
    ];
    const AES: Handshake = Handshake {
        version: TLS13,
        suite: 0x1302,
        fresh_ephemeral_exchange: true,
    };
    const GOOD: State = State::Negotiated(AES);
    const RETRY: State = State::Retry { suite: AES.suite };
    const RESUME: State = State::Resumed(AES);

    fn binding() -> Binding {
        Binding::new(7, 42, Generation(3)).unwrap()
    }

    fn guard() -> Guard {
        Guard::new(binding())
    }

    #[test]
    fn only_valid_redacted_bindings_can_access_terminal_state() {
        for (tenant, conn, generation) in [(0, 42, 3), (-1, 42, 3), (7, 0, 3), (7, 42, 0)] {
            assert!(Binding::new(tenant, conn, Generation(generation)).is_err());
        }
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        for other in [
            Binding::new(8, 42, Generation(3)).unwrap(),
            Binding::new(7, 43, Generation(3)).unwrap(),
            Binding::new(7, 42, Generation(4)).unwrap(),
        ] {
            let mut g = guard();
            assert_eq!(
                g.observe(other, State::Downgraded),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.check(other, State::Aborted, INVALID, &[], -1),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.check(binding(), GOOD, POLICY, ALL, 0),
                Ok(Decision::Negotiated)
            );
            assert_eq!(g.observe(binding(), State::Aborted), Err(Error::Aborted));
            assert_eq!(
                g.check(other, State::Downgraded, POLICY, ALL, 1),
                Err(Error::BindingMismatch)
            );
            assert_eq!(g.observe(binding(), GOOD), Err(Error::Aborted));
        }
    }

    #[test]
    fn exhaustive_iana_selection_and_offer_membership() {
        for suite in 0..=u16::MAX {
            for version in [TLS12, TLS13] {
                let expected = match version {
                    TLS12 => matches!(suite, 0xc02b | 0xc02c | 0xc02f | 0xc030 | 0xcca8 | 0xcca9),
                    _ => matches!(suite, 0x1301..=0x1303),
                };
                let state = State::Negotiated(Handshake {
                    version,
                    suite,
                    ..AES
                });
                let result = guard().check(binding(), state, POLICY, &[suite], 0);
                assert_eq!(result.is_ok(), expected, "{version:#06x} {suite:#06x}");
            }
            // Reject banned suites even after a valid selection in the offer.
            let result = guard().check(binding(), GOOD, POLICY, &[AES.suite, suite], 0);
            assert_eq!(result.is_ok(), ALL.contains(&suite) && suite != AES.suite);
            if !matches!(suite, TLS12 | TLS13) {
                let state = State::Negotiated(Handshake {
                    version: suite,
                    ..AES
                });
                assert_eq!(guard().observe(binding(), state), Err(Error::Downgraded));
            }
        }
    }

    #[test]
    fn require_fresh_key_exchange_and_an_established_resumption_pin() {
        let psk_only = Handshake {
            fresh_ephemeral_exchange: false,
            ..AES
        };
        let tls12 = Handshake {
            version: TLS12,
            suite: 0xc02f,
            ..AES
        };
        for state in [
            State::Negotiated(psk_only),
            State::Resumed(psk_only),
            State::Resumed(tls12),
            State::Retry { suite: tls12.suite },
        ] {
            let mut g = guard();
            assert_eq!(
                g.check(binding(), state, INVALID, &[], -1),
                Err(Error::Downgraded)
            );
            assert_eq!(g.observe(binding(), GOOD), Err(Error::Downgraded));
        }
        let mut g = guard();
        assert_eq!(
            g.check(binding(), RESUME, POLICY, ALL, 0),
            Err(Error::Aborted)
        );
        let mut g = guard();
        assert_eq!(
            g.check(binding(), RETRY, POLICY, ALL, 0),
            Ok(Decision::Retry)
        );
        assert_eq!(
            g.check(binding(), RESUME, POLICY, ALL, 1),
            Err(Error::Aborted)
        );
    }

    #[test]
    fn resumption_can_retry_with_the_original_suite_and_a_fresh_key_share() {
        let mut g = guard();
        assert_eq!(
            g.check(binding(), GOOD, POLICY, ALL, 0),
            Ok(Decision::Negotiated)
        );
        let offer = &[0x1303, AES.suite];
        assert_eq!(
            g.check(binding(), RETRY, POLICY, offer, 1),
            Ok(Decision::Retry)
        );
        assert_eq!(
            g.check(binding(), RESUME, POLICY, offer, 2),
            Ok(Decision::Resumed)
        );
        let changed = State::Resumed(Handshake {
            suite: 0x1303,
            ..AES
        });
        assert_eq!(g.observe(binding(), changed), Err(Error::Downgraded));
        assert_eq!(
            g.check(binding(), RESUME, POLICY, offer, 3),
            Err(Error::Downgraded)
        );
    }

    #[test]
    fn terminal_signals_precede_time_policy_and_offer_in_either_order() {
        for now in [-1, 0, i64::MAX] {
            let mut g = guard();
            assert_eq!(
                g.check(binding(), State::Aborted, INVALID, &[], now),
                Err(Error::Aborted)
            );
            assert_eq!(
                g.check(binding(), GOOD, INVALID, &[], now),
                Err(Error::Aborted)
            );
            for mut guard in [g, guard()] {
                assert_eq!(
                    guard.check(binding(), State::Downgraded, INVALID, &[], now),
                    Err(Error::Downgraded)
                );
                assert_eq!(
                    guard.observe(binding(), State::Aborted),
                    Err(Error::Downgraded)
                );
                assert_eq!(
                    guard.check(binding(), GOOD, POLICY, ALL, 1),
                    Err(Error::Downgraded)
                );
            }
        }
    }

    #[test]
    fn clock_and_policy_failures_do_not_create_or_move_the_pin_or_advance_time() {
        let mut g = guard();
        let other = State::Retry { suite: 0x1301 };
        for policy in [
            INVALID,
            Policy {
                max_offered_suites: MAX_OFFERED_SUITES + 1,
                ..POLICY
            },
            Policy {
                max_offered_suites: usize::MAX,
                ..POLICY
            },
            Policy {
                minimum_version: 0x0302,
                ..POLICY
            },
            Policy {
                minimum_version: 0x0305,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.check(binding(), other, policy, ALL, i64::MAX - 1),
                Err(Error::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.check(binding(), other, POLICY, ALL, now),
                Err(Error::InvalidClock)
            );
        }
        assert_eq!(
            g.check(binding(), RETRY, POLICY, ALL, 5),
            Ok(Decision::Retry)
        );
        assert_eq!(
            g.check(binding(), GOOD, INVALID, ALL, 99),
            Err(Error::InvalidPolicy)
        );
        for now in [4, i64::MAX] {
            assert_eq!(
                g.check(binding(), GOOD, POLICY, ALL, now),
                Err(Error::InvalidClock)
            );
        }
        assert_eq!(
            g.check(binding(), GOOD, POLICY, ALL, 5),
            Ok(Decision::Negotiated)
        );
        assert_eq!(
            g.check(binding(), RESUME, POLICY, &[AES.suite], 6),
            Ok(Decision::Resumed)
        );
    }

    #[test]
    fn check_the_complete_offer_and_enforce_both_version_floors() {
        let one = Policy {
            max_offered_suites: 1,
            ..POLICY
        };
        assert_eq!(
            guard().check(binding(), GOOD, one, &[AES.suite], 0),
            Ok(Decision::Negotiated)
        );
        for (policy, offer) in [
            (POLICY, &[][..]),
            (POLICY, &[AES.suite; MAX_OFFERED_SUITES + 1]),
            (POLICY, &[AES.suite, 0x1301, 0x1301]),
            (one, &[AES.suite, 0x1301]),
        ] {
            let mut g = guard();
            assert_eq!(
                g.check(binding(), GOOD, policy, offer, 0),
                Err(Error::Aborted)
            );
            assert_eq!(g.observe(binding(), GOOD), Err(Error::Aborted));
        }
        assert_eq!(
            guard().check(binding(), GOOD, POLICY, &[0x1301], 0),
            Err(Error::Downgraded)
        );
        let tls12 = State::Negotiated(Handshake {
            version: TLS12,
            suite: 0xc02f,
            ..AES
        });
        let strict = Policy {
            minimum_version: TLS13,
            ..POLICY
        };
        for (policy, offer) in [(strict, &[0xc02f][..]), (POLICY, ALL)] {
            assert_eq!(
                guard().check(binding(), tls12, policy, offer, 0),
                Err(Error::Downgraded)
            );
        }
    }

    #[test]
    fn retry_commits_the_ordered_offer_and_cannot_repeat() {
        let offer = &[AES.suite, 0x1301];
        for changed in [&[AES.suite][..], &[0x1301, AES.suite], ALL] {
            let mut g = guard();
            assert_eq!(
                g.check(binding(), RETRY, POLICY, offer, 0),
                Ok(Decision::Retry)
            );
            assert_eq!(
                g.check(binding(), GOOD, POLICY, changed, 1),
                Err(Error::Downgraded)
            );
            assert_eq!(g.observe(binding(), GOOD), Err(Error::Downgraded));
        }
        let mut g = guard();
        assert_eq!(
            g.check(binding(), RETRY, POLICY, ALL, 0),
            Ok(Decision::Retry)
        );
        assert_eq!(
            g.check(binding(), RETRY, POLICY, ALL, 1),
            Err(Error::Aborted)
        );
    }

    #[test]
    fn version_and_suite_changes_latch_even_if_the_live_policy_is_weaker_or_invalid() {
        let strict = Policy {
            minimum_version: TLS13,
            ..POLICY
        };
        let other = Handshake {
            suite: 0x1301,
            ..AES
        };
        for initial in [RETRY, GOOD] {
            for change in [
                State::Retry { suite: other.suite },
                State::Negotiated(other),
                State::Resumed(other),
                State::Negotiated(Handshake {
                    version: TLS12,
                    suite: 0xc030,
                    ..AES
                }),
            ] {
                for (policy, now) in [(INVALID, -1), (POLICY, 2)] {
                    let mut g = guard();
                    let _ = g.check(binding(), initial, strict, ALL, 1).unwrap();
                    assert_eq!(
                        g.check(binding(), change, policy, ALL, now),
                        Err(Error::Downgraded)
                    );
                    assert_eq!(
                        g.check(binding(), GOOD, POLICY, ALL, 3),
                        Err(Error::Downgraded)
                    );
                }
            }
        }
    }
}
