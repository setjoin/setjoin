//! Opt-in TLS 1.3 KeyUpdate admission (RFC 8446 section 4.6.3).
//! Serialize both directions through one guard per trusted local connection
//! generation. The transport authenticates and frames each message, supplies
//! the negotiated version and reports close_notify in either direction.
//! Check before applying an inbound update or committing an outbound one.
//! Abort on refusal or failed transmission. Never reset a live guard.
#![forbid(unsafe_code)]

pub use crate::tls_key_update_cap_guard::{
    Binding, Generation, Reply, MAX_KEY_UPDATES, MAX_WINDOW_SECS, TLS13,
};
use std::collections::VecDeque;

/// Local resource ceiling, independent of TLS record limits.
pub const MAX_SESSION_UPDATES: usize = 65_536;

/// Positive, inclusive limits from the current trusted policy. Both
/// directions share each budget, including responses to peer requests.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_key_updates: usize,
    pub window_secs: i64,
    pub max_session_updates: usize,
}

#[derive(Clone, Copy)]
pub enum State {
    BeforeFinished,
    /// Handshake complete, with the negotiated IANA protocol version.
    Established(u16),
    CloseNotify,
    Aborted,
    Downgraded,
    Tls12Renegotiation,
}

/// The transport supplies the direction and the raw request_update octet.
#[derive(Clone, Copy)]
pub enum KeyUpdate {
    Inbound(u8),
    Outbound(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BindingMismatch,
    Aborted,
    Downgraded,
    Closed,
    UnexpectedMessage,
    InvalidRequestUpdate,
    InvalidReply,
    InvalidPolicy,
    InvalidClock,
    KeyUpdateLimit,
    SessionLimit,
    Unavailable,
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Error>,
    last_now: i64,
    updates: VecDeque<i64>,
    session_updates: usize,
    pending: Reply,
}

impl Guard {
    /// Use a local handle and tenant from trusted context. [`Binding::new`]
    /// rejects nonpositive tenants, zero handles and Generation(0).
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            terminal: None,
            last_now: 0,
            updates: VecDeque::new(),
            session_updates: 0,
            pending: Reply::None,
        }
    }

    /// Report terminal evidence even without a message, policy or clock.
    /// Success here alone does not authorize a KeyUpdate.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        match state {
            State::BeforeFinished | State::Established(TLS13) => Ok(()),
            State::CloseNotify => Err(self.stop(Error::Closed)),
            State::Aborted => Err(self.stop(Error::Aborted)),
            State::Downgraded | State::Tls12Renegotiation | State::Established(_) => {
                Err(self.stop(Error::Downgraded))
            }
        }
    }

    /// Supply nondecreasing local seconds. Returns the response still owed
    /// before sending application data. Several requests can share one reply.
    pub fn authorize(
        &mut self,
        binding: Binding,
        state: State,
        policy: Policy,
        update: KeyUpdate,
        now: i64,
    ) -> Result<Reply, Error> {
        self.observe(binding, state)?;
        if !(1..=MAX_KEY_UPDATES).contains(&policy.max_key_updates)
            || !(1..=MAX_WINDOW_SECS).contains(&policy.window_secs)
            || !(1..=MAX_SESSION_UPDATES).contains(&policy.max_session_updates)
        {
            return Err(Error::InvalidPolicy);
        }
        if now < 0 || now < self.last_now || now.checked_add(policy.window_secs).is_none() {
            return Err(Error::InvalidClock);
        }
        if matches!(state, State::BeforeFinished) {
            return Err(self.stop(Error::UnexpectedMessage));
        }
        let pending = match update {
            KeyUpdate::Inbound(1) => Reply::UpdateNotRequested,
            KeyUpdate::Inbound(0) => self.pending,
            KeyUpdate::Outbound(0) => Reply::None,
            KeyUpdate::Outbound(1) if self.pending == Reply::None => Reply::None,
            KeyUpdate::Outbound(1) => return Err(self.stop(Error::InvalidReply)),
            _ => return Err(self.stop(Error::InvalidRequestUpdate)),
        };
        let total = self
            .session_updates
            .checked_add(1)
            .filter(|&n| n <= policy.max_session_updates)
            .ok_or_else(|| self.stop(Error::SessionLimit))?;
        self.record_update(policy, now)?;
        self.last_now = now;
        self.session_updates = total;
        self.pending = pending;
        Ok(pending)
    }

    fn record_update(&mut self, policy: Policy, now: i64) -> Result<(), Error> {
        let cutoff = now
            .checked_sub(policy.window_secs)
            .ok_or(Error::InvalidClock)?;
        let expired = now
            .checked_sub(MAX_WINDOW_SECS)
            .ok_or(Error::InvalidClock)?;
        // Ordered timestamps make the Nth latest sufficient to test whether
        // N messages are already in (cutoff, now], even after a policy change.
        if let Some(index) = self.updates.len().checked_sub(policy.max_key_updates) {
            if *self.updates.get(index).ok_or(Error::Unavailable)? > cutoff {
                return Err(self.stop(Error::KeyUpdateLimit));
            }
        }

        // Keep history across shorter live windows until no valid policy
        // could count it. Only the latest MAX_KEY_UPDATES can ever matter.
        while self.updates.front().is_some_and(|&t| t <= expired) {
            self.updates.pop_front();
        }
        if self.updates.len() == MAX_KEY_UPDATES {
            self.updates.pop_front();
        } else if self.updates.try_reserve(1).is_err() {
            return Err(self.stop(Error::Unavailable));
        }
        self.updates.push_back(now);
        Ok(())
    }

    fn stop(&mut self, reason: Error) -> Error {
        *self.terminal.get_or_insert(reason)
    }
}

#[cfg(test)]
mod tests {
    use super::KeyUpdate::{Inbound, Outbound};
    use super::*;

    const LIVE: State = State::Established(TLS13);
    const POLICY: Policy = Policy {
        max_key_updates: 3,
        window_secs: 10,
        max_session_updates: 8,
    };
    const INVALID: Policy = Policy {
        window_secs: 0,
        ..POLICY
    };

    fn binding() -> Binding {
        Binding::new(7, 42, Generation(3)).unwrap()
    }

    #[test]
    fn only_valid_redacted_handles_can_be_bound() {
        for (tenant, conn, generation) in [(0, 42, 3), (-1, 42, 3), (7, 0, 3), (7, 42, 0)] {
            assert!(Binding::new(tenant, conn, Generation(generation)).is_err());
        }
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        assert_eq!(format!("{:?}", Error::BindingMismatch), "BindingMismatch");
    }

    #[test]
    fn foreign_evidence_cannot_charge_read_or_set_a_latch() {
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
                g.authorize(other, LIVE, POLICY, Inbound(1), 5),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.authorize(binding(), LIVE, POLICY, Outbound(1), 0),
                Ok(Reply::None)
            );
            assert_eq!(g.session_updates, 1);
            assert_eq!(g.observe(binding(), State::CloseNotify), Err(Error::Closed));
            assert_eq!(g.observe(other, LIVE), Err(Error::BindingMismatch));
            assert_eq!(
                g.authorize(other, State::Downgraded, INVALID, Inbound(2), -1),
                Err(Error::BindingMismatch)
            );
            assert_eq!(g.observe(binding(), LIVE), Err(Error::Closed));
        }
    }

    #[test]
    fn terminal_evidence_survives_missing_or_invalid_inputs_and_stale_live_state() {
        for (state, reason) in [
            (State::Aborted, Error::Aborted),
            (State::CloseNotify, Error::Closed),
            (State::Downgraded, Error::Downgraded),
            (State::Tls12Renegotiation, Error::Downgraded),
            (State::Established(0x0303), Error::Downgraded),
            (State::Established(0x0305), Error::Downgraded),
        ] {
            let mut direct = Guard::new(binding());
            assert_eq!(direct.observe(binding(), state), Err(reason));
            assert_eq!(
                direct.authorize(binding(), LIVE, POLICY, Outbound(0), 0),
                Err(reason)
            );
            for (policy, now) in [(INVALID, 10), (POLICY, -1), (POLICY, 4), (POLICY, i64::MAX)] {
                let mut g = Guard::new(binding());
                assert_eq!(
                    g.authorize(binding(), LIVE, POLICY, Inbound(0), 5),
                    Ok(Reply::None)
                );
                assert_eq!(
                    g.authorize(binding(), state, policy, Inbound(255), now),
                    Err(reason)
                );
                assert_eq!(g.observe(binding(), State::Aborted), Err(reason));
                assert_eq!(
                    g.authorize(binding(), State::BeforeFinished, INVALID, Outbound(1), -1),
                    Err(reason)
                );
                assert_eq!(
                    g.authorize(binding(), LIVE, POLICY, Inbound(1), 6),
                    Err(reason)
                );
                assert_eq!((g.last_now, g.session_updates), (5, 1));
            }
        }
    }

    #[test]
    fn early_and_malformed_messages_fail_permanently_in_both_directions() {
        for message in [Inbound, Outbound] {
            let mut early = Guard::new(binding());
            assert_eq!(early.observe(binding(), State::BeforeFinished), Ok(()));
            assert_eq!(
                early.authorize(binding(), State::BeforeFinished, POLICY, message(0), 0),
                Err(Error::UnexpectedMessage)
            );
            assert_eq!(
                early.observe(binding(), LIVE),
                Err(Error::UnexpectedMessage)
            );
            for byte in 2..=u8::MAX {
                let mut g = Guard::new(binding());
                assert_eq!(
                    g.authorize(binding(), LIVE, POLICY, message(byte), 5),
                    Err(Error::InvalidRequestUpdate)
                );
                assert_eq!(g.observe(binding(), LIVE), Err(Error::InvalidRequestUpdate));
                assert_eq!(
                    (g.last_now, g.session_updates, g.pending),
                    (0, 0, Reply::None)
                );
            }
        }
    }

    #[test]
    fn crossed_and_coalesced_requests_need_one_non_request_reply() {
        let mut g = Guard::new(binding());
        for (now, message, owed) in [
            (0, Outbound(1), Reply::None),
            (1, Inbound(1), Reply::UpdateNotRequested),
            (2, Inbound(0), Reply::UpdateNotRequested),
            (10, Inbound(1), Reply::UpdateNotRequested),
            (11, Outbound(0), Reply::None),
            (12, Outbound(1), Reply::None),
        ] {
            assert_eq!(g.authorize(binding(), LIVE, POLICY, message, now), Ok(owed));
        }
        assert_eq!(g.session_updates, 6);
    }

    #[test]
    fn a_response_cannot_request_another_update_even_after_window_expiry() {
        let mut g = Guard::new(binding());
        assert_eq!(
            g.authorize(binding(), LIVE, POLICY, Inbound(1), 0),
            Ok(Reply::UpdateNotRequested)
        );
        assert_eq!(
            g.authorize(binding(), LIVE, POLICY, Outbound(1), 10),
            Err(Error::InvalidReply)
        );
        assert_eq!(g.observe(binding(), LIVE), Err(Error::InvalidReply));
        assert_eq!((g.last_now, g.session_updates), (0, 1));
    }

    #[test]
    fn tied_timestamps_share_a_sliding_budget_across_directions() {
        let mut g = Guard::new(binding());
        for (now, message) in [
            (0, Inbound(0)),
            (9, Inbound(1)),
            (9, Outbound(0)),
            (10, Outbound(1)),
        ] {
            assert!(g.authorize(binding(), LIVE, POLICY, message, now).is_ok());
        }
        for now in [18, 100] {
            assert_eq!(
                g.authorize(binding(), LIVE, POLICY, Inbound(0), now),
                Err(Error::KeyUpdateLimit)
            );
        }
        assert_eq!((g.last_now, g.session_updates), (10, 4));
    }

    #[test]
    fn expired_history_is_reclaimed_without_replenishing_the_session_budget() {
        let mut g = Guard::new(binding());
        let policy = Policy {
            max_session_updates: 3,
            ..POLICY
        };
        for now in [0, 1, MAX_WINDOW_SECS + 1] {
            assert_eq!(
                g.authorize(binding(), LIVE, policy, Inbound(0), now),
                Ok(Reply::None)
            );
        }
        assert_eq!(g.updates.len(), 1);
        assert_eq!(
            g.authorize(binding(), LIVE, policy, Outbound(0), 2 * MAX_WINDOW_SECS),
            Err(Error::SessionLimit)
        );
        assert_eq!(
            g.authorize(binding(), LIVE, POLICY, Inbound(1), 3 * MAX_WINDOW_SECS),
            Err(Error::SessionLimit)
        );
        assert_eq!(g.session_updates, 3);
    }

    #[test]
    fn live_policy_changes_preserve_bounded_history() {
        let mut g = Guard::new(binding());
        let short = Policy {
            max_key_updates: 1,
            window_secs: 1,
            max_session_updates: MAX_SESSION_UPDATES,
        };
        let long = Policy {
            max_key_updates: MAX_KEY_UPDATES,
            window_secs: MAX_WINDOW_SECS,
            ..short
        };
        for now in 0..100 {
            assert_eq!(
                g.authorize(binding(), LIVE, short, Inbound(0), now),
                Ok(Reply::None)
            );
        }
        assert_eq!(g.updates.len(), MAX_KEY_UPDATES);
        assert_eq!(
            g.authorize(binding(), LIVE, long, Inbound(0), 100),
            Err(Error::KeyUpdateLimit)
        );
    }

    #[test]
    fn invalid_limits_and_clocks_cannot_poison_time_history_or_reply_state() {
        let mut g = Guard::new(binding());
        assert_eq!(
            g.authorize(binding(), LIVE, POLICY, Inbound(1), 5),
            Ok(Reply::UpdateNotRequested)
        );
        let mut reject = |policy| {
            assert_eq!(
                g.authorize(binding(), LIVE, policy, Outbound(0), 500),
                Err(Error::InvalidPolicy)
            );
        };
        for max_key_updates in [0, MAX_KEY_UPDATES + 1, usize::MAX] {
            reject(Policy {
                max_key_updates,
                ..POLICY
            });
        }
        for max_session_updates in [0, MAX_SESSION_UPDATES + 1, usize::MAX] {
            reject(Policy {
                max_session_updates,
                ..POLICY
            });
        }
        for window_secs in [i64::MIN, -1, 0, MAX_WINDOW_SECS + 1, i64::MAX] {
            reject(Policy {
                window_secs,
                ..POLICY
            });
        }
        let last = i64::MAX - POLICY.window_secs;
        for now in [i64::MIN, -1, 4, last + 1, i64::MAX] {
            assert_eq!(
                g.authorize(binding(), LIVE, POLICY, Outbound(0), now),
                Err(Error::InvalidClock)
            );
        }
        assert_eq!(
            (g.last_now, g.session_updates, g.pending),
            (5, 1, Reply::UpdateNotRequested)
        );
        assert_eq!(g.updates, [5]);
        assert_eq!(
            g.authorize(binding(), LIVE, POLICY, Outbound(0), 5),
            Ok(Reply::None)
        );
        assert_eq!(
            g.authorize(binding(), LIVE, POLICY, Inbound(0), last),
            Ok(Reply::None)
        );
    }
}
