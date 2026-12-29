//! Serialize one guard per tenant across connections. Supply fresh, committed
//! evidence on admission and again before delivery. Feed access changes to
//! `refresh` and cancel denied polls. The caller owns folder authorization,
//! provisioning, wipe delivery and replay of terminal states after restart.
//! Use a single nondecreasing server clock in seconds, sampled under the guard.
#![forbid(unsafe_code)]

use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_sync::{RemoteWipe, MAX_HEARTBEAT_SECONDS, MIN_HEARTBEAT_SECONDS};
use std::sync::atomic::{AtomicU64, Ordering};

// Match the handler's limit before folder deduplication.
const MAX_PING_FOLDERS: usize = 100;
const MAX_BINDINGS: usize = 4096;
const RAPID_SECONDS: i64 = 10;
const MAX_BACKOFF_SECONDS: i64 = 900;
const RESET_SECONDS: i64 = 60;

// Delayed callbacks can outlive a guard replacement for the same binding.
static NEXT_POLL_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub min_heartbeat_seconds: u32,
    pub max_heartbeat_seconds: u32,
    pub max_folders: usize,
    pub max_bindings: usize,
}

/// Resolve independently of the target. Missing or stale evidence is None.
#[derive(Clone, Copy)]
pub struct Device {
    pub binding: Binding,
    pub state: Option<State>,
    pub remote_wipe: RemoteWipe,
}

/// Resolve omitted fields from the authorized subscription first.
#[derive(Clone, Copy)]
pub struct Ping {
    pub heartbeat_seconds: u32,
    /// Count all entries before deduplication.
    pub folder_count: usize,
}

/// Keep this handle with the server-side wait that received it.
#[derive(Clone, Copy)]
#[must_use]
pub struct Poll {
    binding: Binding,
    id: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum End {
    /// Server observed a real change or the heartbeat elapsed.
    Response,
    Disconnected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    InvalidClock,
    InvalidHeartbeat { suggested_seconds: u32 },
    EmptySubscription,
    TooManyFolders { max_folders: usize },
    Backoff { retry_after_seconds: i64 },
    AlreadyPolling,
    StalePoll,
    Capacity,
}

#[derive(Clone, Copy)]
enum Phase {
    Polling {
        id: u64,
        started: i64,
        deadline: i64,
        previous_delay: i64,
    },
    Cooling {
        retry_at: i64,
        delay: i64,
    },
    Closed(Denial),
}

impl Phase {
    fn expired(self, now: i64) -> bool {
        match self {
            Self::Polling { deadline, .. } => now >= deadline,
            Self::Cooling { retry_at, .. } => now
                .checked_sub(retry_at)
                .is_some_and(|idle| idle >= RESET_SECONDS),
            Self::Closed(_) => false,
        }
    }
}

pub struct Guard {
    policy: Policy,
    entries: Vec<(Binding, Phase)>,
    last_seen: i64,
    sealed: bool,
}

impl Guard {
    /// Install immutable limits once. No request can expand the table or
    /// relax the wire bounds.
    pub fn new(policy: Policy) -> Result<Self, Denial> {
        if policy.tenant_id <= 0
            || policy.min_heartbeat_seconds < MIN_HEARTBEAT_SECONDS
            || policy.max_heartbeat_seconds > MAX_HEARTBEAT_SECONDS
            || policy.min_heartbeat_seconds > policy.max_heartbeat_seconds
            || !(1..=MAX_PING_FOLDERS).contains(&policy.max_folders)
            || !(1..=MAX_BINDINGS).contains(&policy.max_bindings)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(policy.max_bindings)
            .map_err(|_| Denial::Capacity)?;
        Ok(Self {
            policy,
            entries,
            last_seen: 0,
            sealed: false,
        })
    }

    fn record(&mut self, target: Binding, phase: Phase) -> Result<(), Denial> {
        if let Some((_, current)) = self.entries.iter_mut().find(|(b, _)| *b == target) {
            *current = phase;
            return Ok(());
        }
        if self.entries.len() >= self.policy.max_bindings {
            self.entries.retain(|(_, p)| !p.expired(self.last_seen));
        }
        if self.entries.len() >= self.policy.max_bindings {
            return Err(Denial::Capacity);
        }
        self.entries.push((target, phase));
        Ok(())
    }

    /// Apply a notification without opening a wait or lifting a cooldown.
    pub fn refresh(&mut self, target: Binding, device: Device, now: i64) -> Result<(), Denial> {
        self.check(target, device, now).map(|_| ())
    }

    fn check(
        &mut self,
        target: Binding,
        device: Device,
        now: i64,
    ) -> Result<Option<Phase>, Denial> {
        if target.tenant_id != self.policy.tenant_id || target != device.binding {
            return Err(Denial::BindingMismatch);
        }
        let valid_time =
            now >= self.last_seen && now.checked_add(i64::from(MAX_HEARTBEAT_SECONDS)).is_some();
        if valid_time {
            self.last_seen = now;
        }
        let current = self.entries.iter().find(|(b, _)| *b == target).map(|e| e.1);
        let wipe = device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            );
        if wipe || device.state == Some(State::Revoked) {
            let reason = if wipe || matches!(current, Some(Phase::Closed(Denial::WipeFenced))) {
                Denial::WipeFenced
            } else {
                Denial::Revoked
            };
            // Never admit a missed terminal binding from stale evidence
            // when space later becomes available. Rebuild from durable
            // records before accepting new bindings after this overflow.
            if self.record(target, Phase::Closed(reason)).is_err() {
                self.sealed = true;
            }
            return Err(reason);
        }
        if let Some(Phase::Closed(reason)) = current {
            return Err(reason);
        }
        if device.state != Some(State::Allowed) && matches!(current, Some(Phase::Polling { .. })) {
            self.entries.retain(|(b, _)| *b != target);
        }
        if !valid_time {
            return Err(Denial::InvalidClock);
        }
        if device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        if self.sealed && current.is_none() {
            return Err(Denial::Capacity);
        }
        Ok(current)
    }

    /// Only success opens a wait. Report the nearest permitted heartbeat
    /// (Ping status 5) or folder ceiling (status 6), never a partial watch.
    pub fn admit(
        &mut self,
        target: Binding,
        device: Device,
        ping: Ping,
        now: i64,
    ) -> Result<Poll, Denial> {
        let previous_delay = match self.check(target, device, now)? {
            Some(phase) if phase.expired(now) => 0,
            Some(Phase::Polling { .. }) => return Err(Denial::AlreadyPolling),
            Some(Phase::Cooling { retry_at, delay }) => {
                if now < retry_at {
                    return Err(Denial::Backoff {
                        retry_after_seconds: retry_at
                            .checked_sub(now)
                            .ok_or(Denial::InvalidClock)?,
                    });
                }
                delay
            }
            Some(Phase::Closed(reason)) => return Err(reason),
            None => 0,
        };
        if ping.folder_count == 0 {
            return Err(Denial::EmptySubscription);
        }
        if ping.folder_count > self.policy.max_folders {
            return Err(Denial::TooManyFolders {
                max_folders: self.policy.max_folders,
            });
        }
        let suggested_seconds = ping.heartbeat_seconds.clamp(
            self.policy.min_heartbeat_seconds,
            self.policy.max_heartbeat_seconds,
        );
        if suggested_seconds != ping.heartbeat_seconds {
            return Err(Denial::InvalidHeartbeat { suggested_seconds });
        }
        let deadline = now
            .checked_add(i64::from(ping.heartbeat_seconds))
            .ok_or(Denial::InvalidClock)?;
        let id = NEXT_POLL_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Denial::Capacity)?;
        self.record(
            target,
            Phase::Polling {
                id,
                started: now,
                deadline,
                previous_delay,
            },
        )?;
        Ok(Poll {
            binding: target,
            id,
        })
    }

    /// A rapid transport loss doubles the wait from one second up to fifteen
    /// minutes. Early retries cannot extend it. A response, ten seconds of
    /// stable connection or a minute idle after cooldown resets the penalty.
    pub fn finish(&mut self, poll: Poll, device: Device, end: End, now: i64) -> Result<(), Denial> {
        let Some(Phase::Polling {
            id,
            started,
            previous_delay,
            ..
        }) = self.check(poll.binding, device, now)?
        else {
            return Err(Denial::StalePoll);
        };
        if id != poll.id {
            return Err(Denial::StalePoll);
        }
        let elapsed = now.checked_sub(started).ok_or(Denial::InvalidClock)?;
        if end == End::Response || elapsed >= RAPID_SECONDS {
            self.entries.retain(|(b, _)| *b != poll.binding);
            return Ok(());
        }
        let delay = previous_delay
            .checked_mul(2)
            .ok_or(Denial::InvalidClock)?
            .clamp(1, MAX_BACKOFF_SECONDS);
        let retry_at = now.checked_add(delay).ok_or(Denial::InvalidClock)?;
        self.record(poll.binding, Phase::Cooling { retry_at, delay })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        min_heartbeat_seconds: 120,
        max_heartbeat_seconds: 600,
        max_folders: 8,
        max_bindings: 2,
    };
    const PING: Ping = Ping {
        heartbeat_seconds: 120,
        folder_count: 8,
    };

    fn device(tenant_id: i64, owner: i64, id: i64, generation: u64) -> Device {
        Device {
            binding: Binding {
                tenant_id,
                enrollment: Enrollment::new(ActorId::new(owner).unwrap(), id, generation).unwrap(),
            },
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn fixture() -> (Guard, Device) {
        (Guard::new(POLICY).unwrap(), device(1, 7, 42, 1))
    }

    fn start(guard: &mut Guard, d: Device, now: i64) -> Result<Poll, Denial> {
        guard.admit(d.binding, d, PING, now)
    }

    fn drop_early(guard: &mut Guard, d: Device, now: i64) {
        let poll = start(guard, d, now).unwrap();
        guard.finish(poll, d, End::Disconnected, now).unwrap();
    }

    fn backoff(seconds: i64) -> Option<Denial> {
        Some(Denial::Backoff {
            retry_after_seconds: seconds,
        })
    }

    #[test]
    fn policy_cannot_expand_wire_bounds_or_disable_caps() {
        for policy in [
            Policy {
                tenant_id: 0,
                ..POLICY
            },
            Policy {
                min_heartbeat_seconds: MIN_HEARTBEAT_SECONDS - 1,
                ..POLICY
            },
            Policy {
                max_heartbeat_seconds: MAX_HEARTBEAT_SECONDS + 1,
                ..POLICY
            },
            Policy {
                max_heartbeat_seconds: 119,
                ..POLICY
            },
            Policy {
                max_folders: 0,
                ..POLICY
            },
            Policy {
                max_folders: 101,
                ..POLICY
            },
            Policy {
                max_bindings: 0,
                ..POLICY
            },
            Policy {
                max_bindings: usize::MAX,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(policy), Err(Denial::InvalidPolicy)));
        }
    }

    #[test]
    fn suggests_nearest_heartbeat_and_never_truncates_subscriptions() {
        let (mut guard, d) = fixture();
        for (heartbeat_seconds, suggested_seconds) in
            [(0, 120), (119, 120), (601, 600), (u32::MAX, 600)]
        {
            let ping = Ping {
                heartbeat_seconds,
                ..PING
            };
            assert_eq!(
                guard.admit(d.binding, d, ping, 0).err(),
                Some(Denial::InvalidHeartbeat { suggested_seconds })
            );
        }
        for folder_count in [0, 9, usize::MAX] {
            let ping = Ping {
                folder_count,
                ..PING
            };
            let reason = if folder_count == 0 {
                Denial::EmptySubscription
            } else {
                Denial::TooManyFolders { max_folders: 8 }
            };
            assert_eq!(guard.admit(d.binding, d, ping, 0).err(), Some(reason));
        }
        assert!(guard.entries.is_empty());
        for (heartbeat_seconds, folder_count) in [(120, 8), (600, 1)] {
            let ping = Ping {
                heartbeat_seconds,
                folder_count,
            };
            let poll = guard.admit(d.binding, d, ping, 0).unwrap();
            guard.finish(poll, d, End::Response, 0).unwrap();
        }
    }

    #[test]
    fn binding_checked_before_disclosure_clock_and_wipe_updates() {
        let (mut guard, d) = fixture();
        let poll = start(&mut guard, d, 0).unwrap();
        for mut other in [
            device(2, 7, 42, 1),
            device(1, 8, 42, 1),
            device(1, 7, 43, 1),
            device(1, 7, 42, 2),
        ] {
            other.remote_wipe = RemoteWipe::Pending;
            assert_eq!(
                guard.admit(d.binding, other, PING, 99).err(),
                Some(Denial::BindingMismatch)
            );
            assert_eq!(
                guard.finish(poll, other, End::Response, 99),
                Err(Denial::BindingMismatch)
            );
        }
        assert_eq!(
            start(&mut guard, device(2, 7, 42, 1), 99).err(),
            Some(Denial::BindingMismatch)
        );
        guard.finish(poll, d, End::Response, 0).unwrap();
    }

    #[test]
    fn temporary_denials_cancel_delivery_but_do_not_restore_old_handles() {
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            let (mut guard, d) = fixture();
            let poll = start(&mut guard, d, 0).unwrap();
            let denied = Device { state, ..d };
            assert_eq!(
                guard.finish(poll, denied, End::Response, 1),
                Err(Denial::DeviceNotAllowed)
            );
            assert_eq!(
                start(&mut guard, denied, 1).err(),
                Some(Denial::DeviceNotAllowed)
            );
            assert_eq!(
                guard.finish(poll, d, End::Response, 2),
                Err(Denial::StalePoll)
            );
            assert!(start(&mut guard, d, 2).is_ok());
        }
    }

    #[test]
    fn clock_rollback_cannot_preserve_a_poll_across_access_loss() {
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            let (mut guard, d) = fixture();
            let poll = start(&mut guard, d, 10).unwrap();
            let peer = device(1, 7, 43, 1);
            drop_early(&mut guard, peer, 10);
            assert_eq!(
                guard.refresh(d.binding, Device { state, ..d }, 9),
                Err(Denial::InvalidClock)
            );
            assert_eq!(
                guard.finish(poll, d, End::Response, 10),
                Err(Denial::StalePoll)
            );
            assert_eq!(start(&mut guard, peer, 10).err(), backoff(1));
            assert!(start(&mut guard, d, 10).is_ok());
        }
    }

    #[test]
    fn wipe_outranks_backoff_bad_clock_revocation_and_stale_evidence() {
        for (state, remote_wipe) in [
            (Some(State::WipeRequested(None)), RemoteWipe::None),
            (
                Some(State::WipeRequested(Some(WipeLevel::Device))),
                RemoteWipe::None,
            ),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                RemoteWipe::None,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                RemoteWipe::None,
            ),
            (None, RemoteWipe::Pending),
            (Some(State::Allowed), RemoteWipe::Acked),
            (Some(State::Revoked), RemoteWipe::Wiped),
        ] {
            let (mut guard, d) = fixture();
            drop_early(&mut guard, d, 10);
            let wiped = Device {
                state,
                remote_wipe,
                ..d
            };
            assert_eq!(start(&mut guard, wiped, 9).err(), Some(Denial::WipeFenced));
            let revoked = Device {
                state: Some(State::Revoked),
                ..d
            };
            assert_eq!(
                start(&mut guard, revoked, 12).err(),
                Some(Denial::WipeFenced)
            );
            assert_eq!(start(&mut guard, d, 1000).err(), Some(Denial::WipeFenced));
        }
    }

    #[test]
    fn revocation_stops_outstanding_poll_and_only_wipe_can_supersede_it() {
        let (mut guard, d) = fixture();
        let poll = start(&mut guard, d, 10).unwrap();
        let revoked = Device {
            state: Some(State::Revoked),
            ..d
        };
        assert_eq!(guard.refresh(d.binding, revoked, -1), Err(Denial::Revoked));
        assert_eq!(
            guard.finish(poll, d, End::Response, 11),
            Err(Denial::Revoked)
        );
        let wiped = Device {
            remote_wipe: RemoteWipe::Pending,
            ..d
        };
        assert_eq!(start(&mut guard, wiped, 12).err(), Some(Denial::WipeFenced));
        assert!(start(&mut guard, device(1, 7, 42, 2), 12).is_ok());
    }

    #[test]
    fn disconnect_storm_doubles_to_cap_without_sliding_or_cross_device_penalty() {
        let (mut guard, d) = fixture();
        let other = device(1, 7, 43, 1);
        let mut now = 0;
        for seconds in [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 900, 900] {
            drop_early(&mut guard, d, now);
            assert_eq!(start(&mut guard, d, now).err(), backoff(seconds));
            let poll = start(&mut guard, other, now).unwrap();
            guard.finish(poll, other, End::Response, now).unwrap();
            now += seconds;
            assert_eq!(start(&mut guard, d, now - 1).err(), backoff(1));
        }
        drop_early(&mut guard, d, now + 60);
        assert_eq!(start(&mut guard, d, now + 60).err(), backoff(1));
    }

    #[test]
    fn legitimate_early_response_and_stable_disconnect_reset_the_streak() {
        for (end, elapsed) in [(End::Response, 0), (End::Disconnected, 10)] {
            let (mut guard, d) = fixture();
            let poll = start(&mut guard, d, 0).unwrap();
            guard.finish(poll, d, End::Disconnected, 9).unwrap();
            assert_eq!(start(&mut guard, d, 9).err(), backoff(1));
            let next = start(&mut guard, d, 10).unwrap();
            guard.finish(next, d, end, 10 + elapsed).unwrap();
            drop_early(&mut guard, d, 10 + elapsed);
            assert_eq!(start(&mut guard, d, 10 + elapsed).err(), backoff(1));
        }
    }

    #[test]
    fn stale_disconnect_cannot_charge_or_clear_a_new_poll() {
        let (mut guard, d) = fixture();
        let first = start(&mut guard, d, 0).unwrap();
        assert_eq!(
            start(&mut guard, d, 119).err(),
            Some(Denial::AlreadyPolling)
        );
        let second = start(&mut guard, d, 120).unwrap();
        assert_eq!(
            guard.finish(first, d, End::Disconnected, 120),
            Err(Denial::StalePoll)
        );
        guard.finish(second, d, End::Disconnected, 120).unwrap();
        assert_eq!(
            guard.finish(second, d, End::Response, 120),
            Err(Denial::StalePoll)
        );
        assert_eq!(start(&mut guard, d, 120).err(), backoff(1));
    }

    #[test]
    fn delayed_callback_cannot_finish_a_replacement_guards_poll() {
        let (mut original, d) = fixture();
        let old = start(&mut original, d, 10).unwrap();
        let (mut replacement, _) = fixture();
        let new = start(&mut replacement, d, 10).unwrap();
        assert_eq!(
            replacement.finish(old, d, End::Disconnected, 11),
            Err(Denial::StalePoll)
        );
        replacement.finish(new, d, End::Response, 11).unwrap();
    }

    #[test]
    fn regression_or_overflow_cannot_clear_pending_or_backoff_state() {
        let (mut guard, d) = fixture();
        assert_eq!(start(&mut guard, d, -1).err(), Some(Denial::InvalidClock));
        let poll = start(&mut guard, d, 10).unwrap();
        for now in [9, i64::MAX] {
            assert_eq!(
                guard.finish(poll, d, End::Response, now),
                Err(Denial::InvalidClock)
            );
        }
        guard.finish(poll, d, End::Disconnected, 11).unwrap();
        for now in [10, i64::MAX] {
            assert_eq!(start(&mut guard, d, now).err(), Some(Denial::InvalidClock));
        }
        assert_eq!(start(&mut guard, d, 11).err(), backoff(1));
        drop_early(&mut guard, d, 12);
        assert_eq!(start(&mut guard, d, 13).err(), backoff(1));
        assert_eq!(start(&mut guard, d, 12).err(), Some(Denial::InvalidClock));
    }

    #[test]
    fn capacity_reclaims_only_expired_entries_and_keeps_wipes() {
        let (mut guard, d) = fixture();
        let wiped = Device {
            remote_wipe: RemoteWipe::Pending,
            ..d
        };
        let a = device(1, 7, 43, 1);
        let b = device(1, 7, 44, 1);
        assert_eq!(start(&mut guard, wiped, 0).err(), Some(Denial::WipeFenced));
        drop_early(&mut guard, a, 0);
        for now in [0, 60] {
            assert_eq!(start(&mut guard, b, now).err(), Some(Denial::Capacity));
        }
        assert!(start(&mut guard, b, 61).is_ok());
        assert_eq!(start(&mut guard, a, 180).err(), Some(Denial::Capacity));
        assert!(start(&mut guard, a, 181).is_ok());
        assert_eq!(start(&mut guard, d, 181).err(), Some(Denial::WipeFenced));
        assert_eq!(guard.entries.len(), POLICY.max_bindings);
    }

    #[test]
    fn unrecordable_wipe_fails_closed_even_when_space_returns() {
        let (mut guard, d) = fixture();
        let other = device(1, 7, 43, 1);
        let poll = start(&mut guard, other, 0).unwrap();
        let revoked = Device {
            state: Some(State::Revoked),
            ..d
        };
        assert_eq!(start(&mut guard, revoked, 0).err(), Some(Denial::Revoked));
        let new = device(1, 7, 44, 1);
        let wiped = Device {
            remote_wipe: RemoteWipe::Pending,
            ..new
        };
        assert_eq!(start(&mut guard, wiped, 0).err(), Some(Denial::WipeFenced));
        guard.finish(poll, other, End::Response, 1).unwrap();
        assert_eq!(start(&mut guard, new, 1).err(), Some(Denial::Capacity));
        assert_eq!(start(&mut guard, d, 1).err(), Some(Denial::Revoked));
    }
}
