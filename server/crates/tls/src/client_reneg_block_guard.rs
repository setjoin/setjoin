//! Opt-in listener guard. Serialize trusted TLS events through one guard per
//! connection generation, including resumed connections. Check before sending
//! a retry, acting on a peer KeyUpdate or admitting application I/O. Abort on
//! any error. The transport owns message validation and downgrade detection.
//!
//! Use local connection handles and independently resolved tenant IDs. No
//! peer names, addresses, certificates or TLS session identifiers are needed.
#![forbid(unsafe_code)]

use std::{collections::VecDeque, fmt};

pub const TLS12: u16 = 0x0303;
pub const TLS13: u16 = 0x0304;
/// Local resource ceilings, independent of the RFC limit of one retry.
pub const MAX_KEY_UPDATES: usize = 64;
pub const MAX_WINDOW_SECS: i64 = 3600;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    BindingMismatch,
    InvalidPolicy,
    InvalidClock,
    Terminated,
    Downgrade,
    VersionRejected,
    ClientRenegotiation,
    LegacyRenegotiation,
    RetryLimit,
    UnexpectedMessage,
    KeyUpdateLimit,
    Unavailable,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    conn_id: u64,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, conn_id: u64, generation: Generation) -> Result<Self, Error> {
        if tenant_id <= 0 || conn_id == 0 || generation == Generation(0) {
            return Err(Error::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            conn_id,
            generation,
        })
    }
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

/// Fixed for the life of the connection so a policy change cannot reset
/// the window, reinterpret old timestamps or lower the negotiated floor.
#[derive(Clone, Copy)]
pub struct Policy {
    pub minimum_version: u16,
    pub max_key_updates: usize,
    pub window_secs: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// TLS 1.3 only. The retry commits the handshake to TLS 1.3.
    HelloRetryRequest,
    /// Final negotiated IANA version, never the record or legacy_version field.
    HandshakeComplete(u16),
    /// Count both values of KeyUpdate.request_update (RFC 8446 section 4.6.3).
    KeyUpdate,
    /// Refuse even with verified RFC 5746 renegotiation_info.
    ClientRenegotiation,
    /// Missing or invalid RFC 5746 binding, regardless of initiator.
    LegacyRenegotiation,
    /// Independent downgrade evidence from the TLS stack.
    Downgrade,
    Terminated,
}

#[derive(Clone, Copy)]
enum Phase {
    Initial,
    Retried,
    Tls12,
    Tls13,
}

pub struct Guard {
    binding: Binding,
    policy: Policy,
    phase: Phase,
    terminal: Option<Error>,
    last_now: i64,
    update_expiries: VecDeque<i64>,
}

impl Guard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Error> {
        if !matches!(policy.minimum_version, TLS12 | TLS13)
            || !(1..=MAX_KEY_UPDATES).contains(&policy.max_key_updates)
            || !(1..=MAX_WINDOW_SECS).contains(&policy.window_secs)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            binding,
            policy,
            phase: Phase::Initial,
            terminal: None,
            last_now: 0,
            update_expiries: VecDeque::new(),
        })
    }

    /// Supply nondecreasing seconds from one local clock. Matching terminal
    /// evidence takes precedence even if the clock is unusable.
    pub fn check(&mut self, binding: Binding, event: Event, now: i64) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let next = match self.transition(event) {
            Ok(phase) => phase,
            Err(reason) => return self.stop(reason),
        };
        if now < 0 || now < self.last_now {
            return Err(Error::InvalidClock);
        }
        let expiry = now
            .checked_add(self.policy.window_secs)
            .ok_or(Error::InvalidClock)?;
        if event == Event::KeyUpdate {
            self.record_update(now, expiry)?;
        }
        self.phase = next;
        self.last_now = now;
        Ok(())
    }

    // Every protocol violation is terminal. A second completion can never
    // restart the handshake, replenish the retry budget or clear the window.
    fn transition(&self, event: Event) -> Result<Phase, Error> {
        use Event::*;
        use Phase::*;
        match event {
            Terminated => Err(Error::Terminated),
            Downgrade => Err(Error::Downgrade),
            ClientRenegotiation => Err(Error::ClientRenegotiation),
            LegacyRenegotiation => Err(Error::LegacyRenegotiation),
            HelloRetryRequest => match self.phase {
                Initial => Ok(Retried),
                Retried => Err(Error::RetryLimit),
                Tls12 | Tls13 => Err(Error::UnexpectedMessage),
            },
            HandshakeComplete(TLS12) => match self.phase {
                Initial if self.policy.minimum_version == TLS12 => Ok(Tls12),
                Tls12 => Err(Error::ClientRenegotiation),
                Initial | Retried | Tls13 => Err(Error::Downgrade),
            },
            HandshakeComplete(TLS13) => match self.phase {
                Initial | Retried => Ok(Tls13),
                Tls12 | Tls13 => Err(Error::UnexpectedMessage),
            },
            HandshakeComplete(_) => Err(Error::VersionRejected),
            KeyUpdate => match self.phase {
                Tls13 => Ok(Tls13),
                Initial | Retried | Tls12 => Err(Error::UnexpectedMessage),
            },
        }
    }

    fn record_update(&mut self, now: i64, expiry: i64) -> Result<(), Error> {
        // Keep exactly the messages in (now - window, now], including ties.
        while self.update_expiries.front().is_some_and(|&end| end <= now) {
            self.update_expiries.pop_front();
        }
        if self.update_expiries.len() >= self.policy.max_key_updates {
            return self.stop(Error::KeyUpdateLimit);
        }
        if self.update_expiries.try_reserve(1).is_err() {
            return self.stop(Error::Unavailable);
        }
        self.update_expiries.push_back(expiry);
        Ok(())
    }

    fn stop(&mut self, reason: Error) -> Result<(), Error> {
        Err(*self.terminal.get_or_insert(reason))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Event::*;

    const POLICY: Policy = Policy {
        minimum_version: TLS12,
        max_key_updates: 2,
        window_secs: 10,
    };

    fn binding() -> Binding {
        Binding::new(7, 42, Generation(3)).unwrap()
    }

    fn guard() -> Guard {
        Guard::new(binding(), POLICY).unwrap()
    }

    #[test]
    fn invalid_handles_and_zero_generation_are_refused_and_handles_are_redacted() {
        for (tenant, conn, generation) in [(0, 42, 3), (-1, 42, 3), (7, 0, 3), (7, 42, 0)] {
            assert_eq!(
                Binding::new(tenant, conn, Generation(generation)),
                Err(Error::InvalidBinding)
            );
        }
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        assert_eq!(format!("{:?}", Error::BindingMismatch), "BindingMismatch");
    }

    #[test]
    fn binding_precedes_both_reading_and_setting_the_latch() {
        for other in [
            Binding::new(8, 42, Generation(3)).unwrap(),
            Binding::new(7, 43, Generation(3)).unwrap(),
            Binding::new(7, 42, Generation(4)).unwrap(),
        ] {
            let mut g = guard();
            assert_eq!(g.check(other, Downgrade, -1), Err(Error::BindingMismatch));
            assert_eq!(
                g.check(other, HelloRetryRequest, 90),
                Err(Error::BindingMismatch)
            );
            assert_eq!(g.check(binding(), HelloRetryRequest, 0), Ok(()));
            assert_eq!(g.check(binding(), Terminated, 1), Err(Error::Terminated));
            assert_eq!(g.check(other, KeyUpdate, -1), Err(Error::BindingMismatch));
            assert_eq!(g.check(binding(), Downgrade, 2), Err(Error::Terminated));
        }
    }

    #[test]
    fn first_terminal_evidence_wins_even_with_unusable_clocks() {
        for (event, reason) in [
            (Terminated, Error::Terminated),
            (Downgrade, Error::Downgrade),
            (ClientRenegotiation, Error::ClientRenegotiation),
            (LegacyRenegotiation, Error::LegacyRenegotiation),
        ] {
            for now in [-1, 9, 10, i64::MAX] {
                let mut g = guard();
                assert_eq!(g.check(binding(), HandshakeComplete(TLS12), 10), Ok(()));
                assert_eq!(g.check(binding(), event, now), Err(reason));
                assert_eq!(g.check(binding(), KeyUpdate, -1), Err(reason));
                assert_eq!(g.check(binding(), Terminated, 11), Err(reason));
                assert_eq!(
                    g.check(binding(), HandshakeComplete(TLS13), 12),
                    Err(reason)
                );
            }
            let mut early = guard();
            assert_eq!(early.check(binding(), event, -1), Err(reason));
            assert_eq!(early.check(binding(), HelloRetryRequest, 0), Err(reason));
        }
    }

    #[test]
    fn allowlist_is_exact_for_both_floor_and_handshake() {
        for version in 0..=u16::MAX {
            let policy = Policy {
                minimum_version: version,
                ..POLICY
            };
            if matches!(version, TLS12 | TLS13) {
                let mut g = Guard::new(binding(), policy).unwrap();
                assert_eq!(g.check(binding(), HandshakeComplete(version), 0), Ok(()));
            } else {
                assert_eq!(
                    Guard::new(binding(), policy).err(),
                    Some(Error::InvalidPolicy)
                );
                let mut g = guard();
                assert_eq!(
                    g.check(binding(), HandshakeComplete(version), 0),
                    Err(Error::VersionRejected)
                );
                assert_eq!(
                    g.check(binding(), HandshakeComplete(TLS13), 1),
                    Err(Error::VersionRejected)
                );
            }
        }
    }

    #[test]
    fn tls13_floor_retry_and_completed_handshake_all_prevent_fallback() {
        let mut strict = Guard::new(
            binding(),
            Policy {
                minimum_version: TLS13,
                ..POLICY
            },
        )
        .unwrap();
        let mut retry = guard();
        let mut established = guard();
        assert_eq!(retry.check(binding(), HelloRetryRequest, 0), Ok(()));
        assert_eq!(
            established.check(binding(), HandshakeComplete(TLS13), 0),
            Ok(())
        );
        for g in [&mut strict, &mut retry, &mut established] {
            assert_eq!(
                g.check(binding(), HandshakeComplete(TLS12), -1),
                Err(Error::Downgrade)
            );
            assert_eq!(
                g.check(binding(), HandshakeComplete(TLS13), 1),
                Err(Error::Downgrade)
            );
        }
    }

    #[test]
    fn only_one_retry_before_completion_even_across_windows() {
        let mut g = guard();
        assert_eq!(g.check(binding(), HelloRetryRequest, 0), Ok(()));
        assert_eq!(g.check(binding(), HandshakeComplete(TLS13), 1), Ok(()));
        assert_eq!(g.check(binding(), KeyUpdate, 1), Ok(()));
        assert_eq!(
            g.check(binding(), HelloRetryRequest, 2),
            Err(Error::UnexpectedMessage)
        );
        for now in [-1, 0, 100] {
            let mut g = guard();
            assert_eq!(g.check(binding(), HelloRetryRequest, 0), Ok(()));
            assert_eq!(
                g.check(binding(), HelloRetryRequest, now),
                Err(Error::RetryLimit)
            );
            assert_eq!(
                g.check(binding(), HandshakeComplete(TLS13), 101),
                Err(Error::RetryLimit)
            );
        }
    }

    #[test]
    fn key_updates_require_completed_tls13_and_completion_cannot_restart() {
        for first in [
            None,
            Some(HelloRetryRequest),
            Some(HandshakeComplete(TLS12)),
        ] {
            let mut g = guard();
            if let Some(event) = first {
                assert_eq!(g.check(binding(), event, 0), Ok(()));
            }
            assert_eq!(
                g.check(binding(), KeyUpdate, 0),
                Err(Error::UnexpectedMessage)
            );
            assert_eq!(
                g.check(binding(), HandshakeComplete(TLS13), 0),
                Err(Error::UnexpectedMessage)
            );
        }
        for (version, reason) in [
            (TLS12, Error::ClientRenegotiation),
            (TLS13, Error::UnexpectedMessage),
        ] {
            let mut g = guard();
            let done = HandshakeComplete(version);
            assert_eq!(g.check(binding(), done, 0), Ok(()));
            assert_eq!(g.check(binding(), done, 1), Err(reason));
            assert_eq!(g.check(binding(), KeyUpdate, 2), Err(reason));
        }
    }

    #[test]
    fn policy_limits_are_inclusive_and_never_clamped() {
        for max_key_updates in [0, MAX_KEY_UPDATES + 1, usize::MAX] {
            let policy = Policy {
                max_key_updates,
                ..POLICY
            };
            assert_eq!(
                Guard::new(binding(), policy).err(),
                Some(Error::InvalidPolicy)
            );
        }
        for window_secs in [-1, 0, MAX_WINDOW_SECS + 1, i64::MAX] {
            let policy = Policy {
                window_secs,
                ..POLICY
            };
            assert_eq!(
                Guard::new(binding(), policy).err(),
                Some(Error::InvalidPolicy)
            );
        }
        for (max_key_updates, window_secs) in [(1, 1), (MAX_KEY_UPDATES, MAX_WINDOW_SECS)] {
            let policy = Policy {
                max_key_updates,
                window_secs,
                ..POLICY
            };
            let mut g = Guard::new(binding(), policy).unwrap();
            assert_eq!(g.check(binding(), HandshakeComplete(TLS13), 0), Ok(()));
            for _ in 0..max_key_updates {
                assert_eq!(g.check(binding(), KeyUpdate, 0), Ok(()));
            }
            assert_eq!(g.check(binding(), KeyUpdate, 0), Err(Error::KeyUpdateLimit));
        }
    }

    #[test]
    fn sliding_window_expires_only_due_entries_and_excess_is_terminal() {
        let mut g = guard();
        assert_eq!(g.check(binding(), HandshakeComplete(TLS13), 0), Ok(()));
        for now in [0, 9, 10, 19, 20] {
            assert_eq!(g.check(binding(), KeyUpdate, now), Ok(()));
        }
        // 19 and 20 still count, despite straddling a fixed window boundary.
        for now in [20, 100, -1] {
            assert_eq!(
                g.check(binding(), KeyUpdate, now),
                Err(Error::KeyUpdateLimit)
            );
        }
    }

    #[test]
    fn bad_clocks_cannot_advance_phase_evict_history_or_poison_time() {
        let mut g = guard();
        assert_eq!(
            g.check(binding(), HelloRetryRequest, -1),
            Err(Error::InvalidClock)
        );
        assert_eq!(
            g.check(binding(), HandshakeComplete(TLS13), i64::MAX),
            Err(Error::InvalidClock)
        );
        assert_eq!(g.check(binding(), HandshakeComplete(TLS13), 0), Ok(()));
        assert_eq!(g.check(binding(), KeyUpdate, 5), Ok(()));
        for now in [i64::MIN, -1, 4, i64::MAX] {
            assert_eq!(g.check(binding(), KeyUpdate, now), Err(Error::InvalidClock));
        }
        assert_eq!(g.check(binding(), KeyUpdate, 5), Ok(()));
        assert_eq!(g.check(binding(), KeyUpdate, 5), Err(Error::KeyUpdateLimit));

        let mut near_end = guard();
        let last = i64::MAX - POLICY.window_secs;
        assert_eq!(
            near_end.check(binding(), HandshakeComplete(TLS13), last),
            Ok(())
        );
        assert_eq!(near_end.check(binding(), KeyUpdate, last), Ok(()));
    }
}
