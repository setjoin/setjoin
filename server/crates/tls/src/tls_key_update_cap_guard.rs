//! Opt-in admission for inbound TLS 1.3 KeyUpdate (RFC 8446 section 4.6.3).
//! Serialize authenticated messages in wire order through one guard per local
//! connection generation, including resumed connections. Bind the tenant from
//! trusted server context. Never rebuild the guard on a live connection.
//!
//! The transport validates framing and record protection. Check before changing
//! keys or scheduling a response. On failure abort the connection and report
//! the abort even if the clock or policy is unavailable. No key material,
//! session identifiers or peer addresses are required.
#![forbid(unsafe_code)]

pub use crate::client_reneg_block_guard::{
    Binding, Generation, MAX_KEY_UPDATES, MAX_WINDOW_SECS, TLS13,
};
use std::collections::VecDeque;

/// Local reflection limit, independent of elapsed time and the rate ceiling.
pub const MAX_CONSECUTIVE_REQUESTS: usize = 4;

/// Supply the current trusted limits on each call. All three bounds are
/// positive and inclusive. Changes apply to the existing connection history.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_key_updates: usize,
    pub window_secs: i64,
    pub max_consecutive_requests: usize,
}

/// Authoritative transport evidence. Use the negotiated version after
/// verifying peer Finished, never the record layer's legacy version.
#[derive(Clone, Copy)]
pub enum State {
    BeforeFinished,
    Established(u16),
    Aborted,
    Downgraded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BindingMismatch,
    Aborted,
    Downgraded,
    /// The peer sent KeyUpdate before Finished. Send unexpected_message.
    UnexpectedMessage,
    /// The request_update octet was neither 0 nor 1. Send illegal_parameter.
    InvalidRequestUpdate,
    InvalidPolicy,
    InvalidClock,
    KeyUpdateLimit,
    ConsecutiveRequestLimit,
    EpochOverflow,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    None,
    /// Send update_not_requested before the next application data record.
    /// Multiple pending requests can share one such response.
    UpdateNotRequested,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub struct Admission {
    /// Next inbound application traffic epoch. The handshake establishes zero.
    pub read_epoch: u64,
    pub reply: Reply,
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Error>,
    last_now: i64,
    updates: VecDeque<i64>,
    consecutive: usize,
    read_epoch: u64,
}

impl Guard {
    /// [`Binding::new`] rejects nonpositive tenants, zero connection handles
    /// and Generation(0) before any guard state can be created.
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            terminal: None,
            last_now: 0,
            updates: VecDeque::new(),
            consecutive: 0,
            read_epoch: 0,
        }
    }

    /// Record terminal evidence independently of any message. Success only
    /// means the connection has no terminal denial.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        match state {
            State::Aborted => Err(self.stop(Error::Aborted)),
            State::BeforeFinished | State::Established(TLS13) => Ok(()),
            State::Downgraded | State::Established(_) => Err(self.stop(Error::Downgraded)),
        }
    }

    /// Count both legal request_update octets in (now - window_secs, now].
    /// Supply nondecreasing local seconds. Only an admitted inbound
    /// update_not_requested breaks a run of requests.
    pub fn authorize(
        &mut self,
        binding: Binding,
        state: State,
        policy: Policy,
        request_update: u8,
        now: i64,
    ) -> Result<Admission, Error> {
        self.observe(binding, state)?;
        if !(1..=MAX_KEY_UPDATES).contains(&policy.max_key_updates)
            || !(1..=MAX_WINDOW_SECS).contains(&policy.window_secs)
            || !(1..=MAX_CONSECUTIVE_REQUESTS).contains(&policy.max_consecutive_requests)
        {
            return Err(Error::InvalidPolicy);
        }
        if now < 0 || now < self.last_now || now.checked_add(policy.window_secs).is_none() {
            return Err(Error::InvalidClock);
        }
        if matches!(state, State::BeforeFinished) {
            return Err(self.stop(Error::UnexpectedMessage));
        }
        let cutoff = now
            .checked_sub(policy.window_secs)
            .ok_or(Error::InvalidClock)?;
        let (consecutive, reply) = match request_update {
            0 => (0, Reply::None),
            1 => {
                let count = self
                    .consecutive
                    .checked_add(1)
                    .filter(|&n| n <= policy.max_consecutive_requests)
                    .ok_or_else(|| self.stop(Error::ConsecutiveRequestLimit))?;
                (count, Reply::UpdateNotRequested)
            }
            _ => return Err(self.stop(Error::InvalidRequestUpdate)),
        };
        let read_epoch = self
            .read_epoch
            .checked_add(1)
            .ok_or_else(|| self.stop(Error::EpochOverflow))?;
        // Ordered timestamps let us check just the oldest of the last N.
        if let Some(index) = self.updates.len().checked_sub(policy.max_key_updates) {
            let oldest = self.updates.get(index).ok_or(Error::Unavailable)?;
            if *oldest > cutoff {
                return Err(self.stop(Error::KeyUpdateLimit));
            }
        }

        // Retain the most recent hard maximum even under a shorter live
        // window. No valid policy can need an older sample to detect excess.
        if self.updates.len() == MAX_KEY_UPDATES {
            self.updates.pop_front();
        } else if self.updates.try_reserve(1).is_err() {
            return Err(self.stop(Error::Unavailable));
        }
        self.updates.push_back(now);
        self.last_now = now;
        self.consecutive = consecutive;
        self.read_epoch = read_epoch;
        Ok(Admission { read_epoch, reply })
    }

    fn stop(&mut self, reason: Error) -> Error {
        *self.terminal.get_or_insert(reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE: State = State::Established(TLS13);
    const POLICY: Policy = Policy {
        max_key_updates: 3,
        window_secs: 10,
        max_consecutive_requests: 2,
    };
    const INVALID: Policy = Policy {
        window_secs: 0,
        ..POLICY
    };

    fn binding() -> Binding {
        Binding::new(7, 42, Generation(3)).unwrap()
    }

    fn accept(g: &mut Guard, request: u8, now: i64, epoch: u64, reply: Reply) {
        assert_eq!(
            g.authorize(binding(), LIVE, POLICY, request, now),
            Ok(Admission {
                read_epoch: epoch,
                reply
            })
        );
    }

    #[test]
    fn binding_is_validated_and_redacted() {
        for (tenant, conn, generation) in [(0, 42, 3), (-1, 42, 3), (7, 0, 3), (7, 42, 0)] {
            assert!(Binding::new(tenant, conn, Generation(generation)).is_err());
        }
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        assert_eq!(format!("{:?}", Error::BindingMismatch), "BindingMismatch");
    }

    #[test]
    fn wrong_binding_cannot_set_or_read_a_latch_or_charge_an_update() {
        for other in [
            Binding::new(8, 42, Generation(3)).unwrap(),
            Binding::new(7, 43, Generation(3)).unwrap(),
            Binding::new(7, 42, Generation(4)).unwrap(),
        ] {
            let mut g = Guard::new(binding());
            assert_eq!(
                g.observe(other, State::Aborted),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.authorize(other, State::Downgraded, INVALID, 1, -1),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.authorize(other, LIVE, POLICY, 1, 50),
                Err(Error::BindingMismatch)
            );
            accept(&mut g, 0, 0, 1, Reply::None);
            assert_eq!(g.observe(binding(), State::Aborted), Err(Error::Aborted));
            assert_eq!(g.observe(other, LIVE), Err(Error::BindingMismatch));
            assert_eq!(
                g.authorize(other, LIVE, POLICY, 0, 1),
                Err(Error::BindingMismatch)
            );
            assert_eq!(g.observe(binding(), LIVE), Err(Error::Aborted));
        }
    }

    #[test]
    fn first_terminal_evidence_wins_with_or_without_a_message() {
        for (state, reason) in [
            (State::Aborted, Error::Aborted),
            (State::Downgraded, Error::Downgraded),
            (State::Established(0x0303), Error::Downgraded),
        ] {
            let mut direct = Guard::new(binding());
            assert_eq!(direct.observe(binding(), state), Err(reason));
            assert_eq!(direct.authorize(binding(), LIVE, POLICY, 0, 0), Err(reason));
            for (policy, now) in [(POLICY, -1), (POLICY, 4), (INVALID, 5), (INVALID, i64::MAX)] {
                let mut g = Guard::new(binding());
                accept(&mut g, 1, 5, 1, Reply::UpdateNotRequested);
                assert_eq!(g.authorize(binding(), state, policy, 255, now), Err(reason));
                assert_eq!(g.observe(binding(), State::Aborted), Err(reason));
                assert_eq!(g.observe(binding(), State::Downgraded), Err(reason));
                assert_eq!(
                    g.authorize(binding(), State::BeforeFinished, INVALID, 0, -1),
                    Err(reason)
                );
                assert_eq!(g.authorize(binding(), LIVE, POLICY, 0, 6), Err(reason));
                assert_eq!((g.last_now, g.read_epoch, g.consecutive), (5, 1, 1));
            }
        }
    }

    #[test]
    fn requires_peer_finished_and_exact_tls13() {
        let mut g = Guard::new(binding());
        assert_eq!(g.observe(binding(), State::BeforeFinished), Ok(()));
        assert_eq!(
            g.authorize(binding(), State::BeforeFinished, POLICY, 0, 0),
            Err(Error::UnexpectedMessage)
        );
        assert_eq!(
            g.authorize(binding(), LIVE, POLICY, 0, 1),
            Err(Error::UnexpectedMessage)
        );
        for version in 0..=u16::MAX {
            if version != TLS13 {
                let mut g = Guard::new(binding());
                assert_eq!(
                    g.authorize(binding(), State::Established(version), POLICY, 0, 0),
                    Err(Error::Downgraded)
                );
            }
        }
    }

    #[test]
    fn invalid_request_octets_never_advance_or_trigger_a_reply() {
        for octet in 2..=u8::MAX {
            let mut g = Guard::new(binding());
            assert_eq!(
                g.authorize(binding(), LIVE, POLICY, octet, 1),
                Err(Error::InvalidRequestUpdate)
            );
            assert_eq!(g.observe(binding(), LIVE), Err(Error::InvalidRequestUpdate));
            assert_eq!((g.read_epoch, g.last_now), (0, 0));
        }
    }

    #[test]
    fn both_octets_count_in_the_sliding_window_including_ties() {
        let mut g = Guard::new(binding());
        accept(&mut g, 1, 0, 1, Reply::UpdateNotRequested);
        accept(&mut g, 0, 9, 2, Reply::None);
        accept(&mut g, 1, 9, 3, Reply::UpdateNotRequested);
        accept(&mut g, 1, 10, 4, Reply::UpdateNotRequested);
        for now in [18, 100] {
            assert_eq!(
                g.authorize(binding(), LIVE, POLICY, 0, now),
                Err(Error::KeyUpdateLimit)
            );
        }
        assert_eq!((g.read_epoch, g.consecutive, g.last_now), (4, 2, 10));
    }

    #[test]
    fn only_an_inbound_non_request_resets_the_streak() {
        let mut g = Guard::new(binding());
        accept(&mut g, 1, 0, 1, Reply::UpdateNotRequested);
        accept(&mut g, 1, 0, 2, Reply::UpdateNotRequested);
        accept(&mut g, 0, 0, 3, Reply::None);
        accept(&mut g, 1, 10, 4, Reply::UpdateNotRequested);
        accept(&mut g, 1, 20, 5, Reply::UpdateNotRequested);
        assert_eq!(
            g.authorize(binding(), LIVE, POLICY, 1, 30),
            Err(Error::ConsecutiveRequestLimit)
        );
        assert_eq!(
            g.authorize(binding(), LIVE, POLICY, 0, 31),
            Err(Error::ConsecutiveRequestLimit)
        );
        assert_eq!((g.read_epoch, g.consecutive, g.last_now), (5, 2, 20));
    }

    #[test]
    fn invalid_policy_cannot_poison_clock_or_reset_history() {
        let mut g = Guard::new(binding());
        accept(&mut g, 1, 2, 1, Reply::UpdateNotRequested);
        let mut reject = |policy| {
            assert_eq!(
                g.authorize(binding(), LIVE, policy, 0, 500),
                Err(Error::InvalidPolicy)
            );
        };
        for max_key_updates in [0, MAX_KEY_UPDATES + 1, usize::MAX] {
            reject(Policy {
                max_key_updates,
                ..POLICY
            });
        }
        for max_consecutive_requests in [0, MAX_CONSECUTIVE_REQUESTS + 1, usize::MAX] {
            reject(Policy {
                max_consecutive_requests,
                ..POLICY
            });
        }
        for window_secs in [i64::MIN, -1, 0, MAX_WINDOW_SECS + 1, i64::MAX] {
            reject(Policy {
                window_secs,
                ..POLICY
            });
        }
        assert_eq!((g.last_now, g.consecutive, g.updates.len()), (2, 1, 1));
        accept(&mut g, 1, 2, 2, Reply::UpdateNotRequested);
    }

    #[test]
    fn policy_changes_preserve_bounded_history_and_inclusive_limits() {
        let mut g = Guard::new(binding());
        let small = Policy {
            max_key_updates: 1,
            window_secs: 1,
            max_consecutive_requests: 1,
        };
        let large = Policy {
            max_key_updates: MAX_KEY_UPDATES,
            window_secs: MAX_WINDOW_SECS,
            max_consecutive_requests: MAX_CONSECUTIVE_REQUESTS,
        };
        for now in 0..100 {
            assert!(g.authorize(binding(), LIVE, small, 0, now).is_ok());
        }
        assert_eq!(g.updates.len(), MAX_KEY_UPDATES);
        assert_eq!(
            g.authorize(binding(), LIVE, large, 0, 100),
            Err(Error::KeyUpdateLimit)
        );

        let mut g = Guard::new(binding());
        for i in 0..MAX_KEY_UPDATES {
            let request = u8::from(i < MAX_CONSECUTIVE_REQUESTS);
            assert!(g.authorize(binding(), LIVE, large, request, 0).is_ok());
        }
        assert_eq!(
            g.authorize(binding(), LIVE, large, 0, 0),
            Err(Error::KeyUpdateLimit)
        );
    }

    #[test]
    fn clock_regression_and_expiry_overflow_leave_all_counters_intact() {
        let mut g = Guard::new(binding());
        accept(&mut g, 1, 5, 1, Reply::UpdateNotRequested);
        let last = i64::MAX - POLICY.window_secs;
        for now in [i64::MIN, -1, 4, last + 1, i64::MAX] {
            assert_eq!(
                g.authorize(binding(), LIVE, POLICY, 0, now),
                Err(Error::InvalidClock)
            );
        }
        assert_eq!((g.last_now, g.consecutive, g.updates.len()), (5, 1, 1));
        accept(&mut g, 1, 5, 2, Reply::UpdateNotRequested);
        accept(&mut g, 0, last, 3, Reply::None);
    }

    #[test]
    fn epoch_never_wraps_even_when_the_window_expires() {
        let mut g = Guard::new(binding());
        g.read_epoch = u64::MAX - 1;
        accept(&mut g, 1, 0, u64::MAX, Reply::UpdateNotRequested);
        assert_eq!(
            g.authorize(binding(), LIVE, POLICY, 0, 10),
            Err(Error::EpochOverflow)
        );
        assert_eq!((g.read_epoch, g.last_now, g.consecutive), (u64::MAX, 0, 1));
        assert_eq!(
            g.authorize(binding(), LIVE, INVALID, 1, -1),
            Err(Error::EpochOverflow)
        );
    }
}
