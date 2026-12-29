//! Serialize one guard per tenant across connections. Sample nondecreasing
//! server seconds and supply fresh, independently resolved device evidence.
//! The caller owns provisioning, folder authorization, disconnect backoff
//! and cancelling waits on access changes. Replay committed terminal states
//! before serving traffic after restart or guard replacement. Terminal stops
//! cancel waits and latch even on clock faults. Rebuild after fence overflow.
#![forbid(unsafe_code)]

pub use crate::eas_ping_backoff_guard::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_sync::{RemoteWipe, MAX_HEARTBEAT_SECONDS, MIN_HEARTBEAT_SECONDS};
use std::sync::atomic::{AtomicU64, Ordering};

// Match the Ping handler's raw list bound and FolderHierarchy's ID bound.
const MAX_FOLDERS: usize = 100;
const MAX_ID_BYTES: usize = 256;
const MAX_ACTIVE: usize = 4096;
const MAX_FENCES: usize = 4096;

// A callback can outlive the guard that issued its handle.
static NEXT_POLL_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub min_heartbeat_seconds: u32,
    pub max_heartbeat_seconds: u32,
    pub max_folders: usize,
    pub max_active_per_device: usize,
    pub max_active_per_tenant: usize,
}

/// Resolve omitted fields from the authorized subscription first. Supply
/// every entry before deduplication, including repeated folder IDs.
#[derive(Clone, Copy)]
pub struct Ping<'a> {
    pub heartbeat_seconds: u32,
    pub folder_ids: &'a [&'a str],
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
    InvalidFolder,
    DeviceLimit,
    TenantLimit,
    Capacity,
    StalePoll,
}

/// Keep this opaque handle with the server-side wait.
#[derive(Clone, Copy)]
#[must_use]
pub struct Poll {
    binding: Binding,
    id: u64,
    deadline: i64,
}

impl Poll {
    pub fn deadline(self) -> i64 {
        self.deadline
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    BeforeDeadline,
    HeartbeatElapsed,
}

pub struct Guard {
    policy: Policy,
    active: Vec<Poll>,
    fences: Vec<(Binding, Denial)>,
    sealed: bool,
    last_seen: i64,
}

impl Guard {
    pub fn new(policy: Policy) -> Result<Self, Denial> {
        if policy.tenant_id <= 0
            || policy.min_heartbeat_seconds < MIN_HEARTBEAT_SECONDS
            || policy.max_heartbeat_seconds > MAX_HEARTBEAT_SECONDS
            || policy.min_heartbeat_seconds > policy.max_heartbeat_seconds
            || !(1..=MAX_FOLDERS).contains(&policy.max_folders)
            || !(1..=MAX_ACTIVE).contains(&policy.max_active_per_tenant)
            || !(1..=policy.max_active_per_tenant).contains(&policy.max_active_per_device)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            policy,
            active: Vec::new(),
            fences: Vec::new(),
            sealed: false,
            last_seen: 0,
        })
    }

    /// Process a committed access change without opening a poll.
    pub fn refresh(&mut self, target: Binding, device: Device, now: i64) -> Result<(), Denial> {
        self.check(target, device, now)?;
        self.last_seen = now;
        Ok(())
    }

    fn check(&mut self, target: Binding, device: Device, now: i64) -> Result<(), Denial> {
        if target.tenant_id != self.policy.tenant_id || device.binding != target {
            return Err(Denial::BindingMismatch);
        }
        let terminal = if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            ) {
            Some(Denial::WipeFenced)
        } else if device.state == Some(State::Revoked) {
            Some(Denial::Revoked)
        } else {
            None
        };
        // A live stop takes precedence even when the clock is unusable.
        let valid_time = now >= 0 && now >= self.last_seen;
        if terminal.is_some() {
            if valid_time {
                self.last_seen = now;
            }
            self.active.retain(|p| p.binding != target);
        }
        if let Some((_, reason)) = self.fences.iter_mut().find(|(b, _)| *b == target) {
            if terminal == Some(Denial::WipeFenced) {
                *reason = Denial::WipeFenced;
            }
            return Err(*reason);
        }
        if let Some(reason) = terminal {
            if self.fences.len() >= MAX_FENCES || self.fences.try_reserve(1).is_err() {
                // A forgotten fence could allow stale evidence to reopen a
                // poll. Refuse delivery and admission until rebuilt.
                self.sealed = true;
            } else {
                self.fences.push((target, reason));
            }
            return Err(reason);
        }
        if self.sealed {
            return Err(Denial::Capacity);
        }
        if device.state != Some(State::Allowed) {
            self.active.retain(|p| p.binding != target);
        }
        if !valid_time {
            return Err(Denial::InvalidClock);
        }
        if device.state != Some(State::Allowed) {
            self.last_seen = now;
            return Err(Denial::DeviceNotAllowed);
        }
        Ok(())
    }

    /// Only success reserves a wait. Status 5 and 6 hints describe a retry,
    /// never an adjusted interval or a truncated subscription.
    pub fn admit(
        &mut self,
        target: Binding,
        device: Device,
        ping: Ping<'_>,
        now: i64,
    ) -> Result<Poll, Denial> {
        self.check(target, device, now)?;
        self.policy.validate(ping)?;
        let deadline = now
            .checked_add(i64::from(ping.heartbeat_seconds))
            .ok_or(Denial::InvalidClock)?;

        self.last_seen = now;
        self.active.retain(|p| p.deadline > now);
        // Count the canonical device across enrollment replacements. Only
        // the exact owner and generation can finish a particular wait.
        let for_device = self
            .active
            .iter()
            .filter(|p| p.binding.enrollment.device_id() == target.enrollment.device_id())
            .count();
        if for_device >= self.policy.max_active_per_device {
            return Err(Denial::DeviceLimit);
        }
        if self.active.len() >= self.policy.max_active_per_tenant {
            return Err(Denial::TenantLimit);
        }
        self.active.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let id = NEXT_POLL_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Denial::Capacity)?;
        let poll = Poll {
            binding: target,
            id,
            deadline,
        };
        self.active.push(poll);
        Ok(poll)
    }

    /// Release once on response or disconnect. Recheck access before delivery.
    /// At the deadline only a timeout is valid. Another admission may already
    /// have reclaimed the expired wait, in which case discard the callback.
    pub fn finish(&mut self, poll: Poll, device: Device, now: i64) -> Result<Completion, Denial> {
        self.check(poll.binding, device, now)?;
        let Some(index) = self.active.iter().position(|p| p.id == poll.id) else {
            return Err(Denial::StalePoll);
        };
        self.last_seen = now;
        let finished = self.active.swap_remove(index);
        if now >= finished.deadline {
            Ok(Completion::HeartbeatElapsed)
        } else {
            Ok(Completion::BeforeDeadline)
        }
    }
}

impl Policy {
    fn validate(self, ping: Ping<'_>) -> Result<(), Denial> {
        if ping.heartbeat_seconds < self.min_heartbeat_seconds {
            return Err(Denial::InvalidHeartbeat {
                suggested_seconds: self.min_heartbeat_seconds,
            });
        }
        if ping.heartbeat_seconds > self.max_heartbeat_seconds {
            return Err(Denial::InvalidHeartbeat {
                suggested_seconds: self.max_heartbeat_seconds,
            });
        }
        if ping.folder_ids.is_empty() {
            return Err(Denial::EmptySubscription);
        }
        if ping.folder_ids.len() > self.max_folders {
            return Err(Denial::TooManyFolders {
                max_folders: self.max_folders,
            });
        }
        for id in ping.folder_ids {
            if id.len() > MAX_ID_BYTES
                || *id == "0"
                || id.is_empty()
                || id.trim() != *id
                || id.chars().any(forbidden)
            {
                return Err(Denial::InvalidFolder);
            }
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{3164}' | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        )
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
        max_folders: 2,
        max_active_per_device: 2,
        max_active_per_tenant: 3,
    };
    const PING: Ping<'_> = Ping {
        heartbeat_seconds: 120,
        folder_ids: &["inbox", "sent"],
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

    #[test]
    fn policy_cannot_disable_caps_or_expand_wire_window() {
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
                max_active_per_device: 0,
                ..POLICY
            },
            Policy {
                max_active_per_device: 4,
                ..POLICY
            },
            Policy {
                max_active_per_tenant: 0,
                ..POLICY
            },
            Policy {
                max_active_per_tenant: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(Guard::new(policy).err(), Some(Denial::InvalidPolicy));
        }
    }

    #[test]
    fn rejects_instead_of_adjusting_and_admits_both_endpoints() {
        let (mut guard, d) = fixture();
        for (heartbeat_seconds, suggested_seconds) in
            [(0, 120), (119, 120), (601, 600), (u32::MAX, 600)]
        {
            let ping = Ping {
                heartbeat_seconds,
                ..PING
            };
            for now in [0, i64::MAX] {
                assert_eq!(
                    guard.admit(d.binding, d, ping, now).err(),
                    Some(Denial::InvalidHeartbeat { suggested_seconds })
                );
            }
        }
        assert!(guard.active.is_empty());
        for heartbeat_seconds in [120, 600] {
            let ping = Ping {
                heartbeat_seconds,
                ..PING
            };
            let poll = guard.admit(d.binding, d, ping, 10).unwrap();
            assert_eq!(poll.deadline(), 10 + i64::from(heartbeat_seconds));
        }
    }

    #[test]
    fn counts_raw_entries_and_checks_every_id_before_reserving() {
        let (mut guard, d) = fixture();
        let mut attempt = |folder_ids: &[&str]| {
            guard
                .admit(d.binding, d, Ping { folder_ids, ..PING }, 0)
                .err()
        };
        assert_eq!(attempt(&[]), Some(Denial::EmptySubscription));
        assert_eq!(
            attempt(&["x", "x", "x"]),
            Some(Denial::TooManyFolders { max_folders: 2 })
        );
        for bad in [
            "",
            " ",
            "0",
            " 0 ",
            " inbox ",
            "inbox ",
            " inbox",
            &"x".repeat(257),
        ] {
            assert_eq!(attempt(&["sent", bad]), Some(Denial::InvalidFolder));
        }
        for c in [
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let bad = format!("private{c}id");
            assert_eq!(attempt(&["sent", &bad]), Some(Denial::InvalidFolder));
        }
        let id = "é".repeat(128);
        assert_eq!(attempt(&[&id, &id]), None);
        assert_eq!(guard.active.len(), 1);
    }

    #[test]
    fn foreign_evidence_cannot_disclose_fence_cancel_or_advance_time() {
        let (mut guard, d) = fixture();
        let poll = start(&mut guard, d, 1).unwrap();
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
            assert_eq!(guard.finish(poll, other, 99), Err(Denial::BindingMismatch));
        }
        assert_eq!(
            start(&mut guard, device(2, 7, 42, 1), 99).err(),
            Some(Denial::BindingMismatch)
        );
        assert_eq!(guard.finish(poll, d, 1), Ok(Completion::BeforeDeadline));
        assert!(guard.fences.is_empty());
    }

    #[test]
    fn concurrent_limits_expiry_and_release_are_independent() {
        let (mut guard, a) = fixture();
        let b = device(1, 8, 43, 1);
        let first = start(&mut guard, a, 0).unwrap();
        let second = start(&mut guard, a, 1).unwrap();
        assert_eq!(start(&mut guard, a, 1).err(), Some(Denial::DeviceLimit));
        assert_eq!(
            start(&mut guard, device(1, 7, 42, 2), 1).err(),
            Some(Denial::DeviceLimit)
        );
        let third = start(&mut guard, b, 1).unwrap();
        assert_eq!(start(&mut guard, b, 119).err(), Some(Denial::TenantLimit));
        let mut isolated = Guard::new(Policy {
            tenant_id: 2,
            ..POLICY
        })
        .unwrap();
        assert!(start(&mut isolated, device(2, 7, 42, 1), 0).is_ok());
        let replacement = start(&mut guard, a, 120).unwrap();
        assert_eq!(guard.finish(first, a, 120), Err(Denial::StalePoll));
        assert_eq!(start(&mut guard, a, 120).err(), Some(Denial::DeviceLimit));
        assert_eq!(guard.finish(second, a, 120), Ok(Completion::BeforeDeadline));
        assert_eq!(guard.finish(second, a, 120), Err(Denial::StalePoll));
        assert_eq!(
            guard.finish(third, b, 121),
            Ok(Completion::HeartbeatElapsed)
        );
        assert_eq!(
            guard.finish(replacement, a, 240),
            Ok(Completion::HeartbeatElapsed)
        );
        assert!(guard.active.is_empty());
    }

    #[test]
    fn delayed_callback_cannot_release_a_new_guards_poll() {
        let (mut original, d) = fixture();
        let old = start(&mut original, d, 0).unwrap();
        let (mut replacement, _) = fixture();
        let current = start(&mut replacement, d, 0).unwrap();
        assert_eq!(replacement.finish(old, d, 1), Err(Denial::StalePoll));
        assert_eq!(
            replacement.finish(current, d, 1),
            Ok(Completion::BeforeDeadline)
        );
    }

    #[test]
    fn invalid_clocks_cannot_probe_or_mutate_waits() {
        let (mut guard, d) = fixture();
        assert_eq!(start(&mut guard, d, -1).err(), Some(Denial::InvalidClock));
        let poll = start(&mut guard, d, 10).unwrap();
        for now in [-1, 9, i64::MAX - 119] {
            assert_eq!(start(&mut guard, d, now).err(), Some(Denial::InvalidClock));
        }
        assert_eq!(guard.finish(poll, d, 9), Err(Denial::InvalidClock));
        assert_eq!(guard.finish(poll, d, 10), Ok(Completion::BeforeDeadline));
        let last = start(&mut guard, d, i64::MAX - 120).unwrap();
        assert_eq!(last.deadline(), i64::MAX);

        for now in [-1, 9, i64::MAX - 119] {
            let (mut guard, d) = fixture();
            let poll = start(&mut guard, d, 10).unwrap();
            let wiped = Device {
                remote_wipe: RemoteWipe::Pending,
                ..d
            };
            assert_eq!(
                start(&mut guard, wiped, now).err(),
                Some(Denial::WipeFenced)
            );
            assert!(guard.active.is_empty());
            assert_eq!(guard.last_seen, now.max(10));
            assert_eq!(guard.finish(poll, d, -1), Err(Denial::WipeFenced));
            for retry in [now, 10, i64::MAX] {
                assert_eq!(start(&mut guard, d, retry).err(), Some(Denial::WipeFenced));
            }
        }
    }

    #[test]
    fn temporary_stops_cancel_all_waits_without_restoring_old_handles() {
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            let (mut guard, d) = fixture();
            let a = start(&mut guard, d, 0).unwrap();
            let b = start(&mut guard, d, 0).unwrap();
            let denied = Device { state, ..d };
            assert_eq!(guard.finish(a, denied, 1), Err(Denial::DeviceNotAllowed));
            assert_eq!(
                start(&mut guard, denied, 1).err(),
                Some(Denial::DeviceNotAllowed)
            );
            assert_eq!(guard.finish(b, d, 1), Err(Denial::StalePoll));
            assert!(start(&mut guard, d, 1).is_ok());
        }
    }

    #[test]
    fn clock_rollback_cancels_only_the_denied_enrollments_waits() {
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            let (mut guard, d) = fixture();
            let peer = device(1, 7, 43, 1);
            let poll = start(&mut guard, d, 10).unwrap();
            let other = start(&mut guard, peer, 10).unwrap();
            assert_eq!(
                guard.refresh(d.binding, Device { state, ..d }, 9),
                Err(Denial::InvalidClock)
            );
            assert_eq!(guard.finish(poll, d, 10), Err(Denial::StalePoll));
            assert_eq!(
                guard.finish(other, peer, 10),
                Ok(Completion::BeforeDeadline)
            );
            assert!(start(&mut guard, d, 10).is_ok());
        }
    }

    #[test]
    fn wipe_preempts_malformed_ping_full_device_and_revocation() {
        for (state, remote_wipe) in [
            (Some(State::WipeRequested(None)), RemoteWipe::None),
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
            let first = start(&mut guard, d, 0).unwrap();
            let second = start(&mut guard, d, 0).unwrap();
            let wiped = Device {
                state,
                remote_wipe,
                ..d
            };
            let bad = Ping {
                heartbeat_seconds: 0,
                folder_ids: &[],
            };
            assert_eq!(
                guard.admit(d.binding, wiped, bad, 1).err(),
                Some(Denial::WipeFenced)
            );
            assert!(guard.active.is_empty());
            let revoked = Device {
                state: Some(State::Revoked),
                ..d
            };
            assert_eq!(guard.finish(first, revoked, 1), Err(Denial::WipeFenced));
            assert_eq!(guard.finish(second, d, 1), Err(Denial::WipeFenced));
            assert_eq!(start(&mut guard, d, 1000).err(), Some(Denial::WipeFenced));
        }
    }

    #[test]
    fn wipe_at_delivery_cancels_only_the_bound_enrollments_waits() {
        let (mut guard, d) = fixture();
        let other = device(1, 8, 43, 1);
        let a = start(&mut guard, d, 0).unwrap();
        let b = start(&mut guard, d, 0).unwrap();
        let independent = start(&mut guard, other, 1).unwrap();
        let wiped = Device {
            remote_wipe: RemoteWipe::Pending,
            ..d
        };
        assert_eq!(guard.finish(a, wiped, 120), Err(Denial::WipeFenced));
        assert_eq!(guard.finish(b, d, 120), Err(Denial::WipeFenced));
        assert_eq!(guard.active.len(), 1);
        assert_eq!(
            guard.finish(independent, other, 120),
            Ok(Completion::BeforeDeadline)
        );
    }

    #[test]
    fn revoke_is_sticky_per_generation_and_can_escalate_to_wipe() {
        let (mut guard, d) = fixture();
        let poll = start(&mut guard, d, 0).unwrap();
        let revoked = Device {
            state: Some(State::Revoked),
            ..d
        };
        assert_eq!(guard.refresh(d.binding, revoked, 1), Err(Denial::Revoked));
        assert_eq!(guard.finish(poll, d, 1), Err(Denial::Revoked));
        assert_eq!(start(&mut guard, d, 1).err(), Some(Denial::Revoked));
        let wiped = Device {
            remote_wipe: RemoteWipe::Pending,
            ..d
        };
        assert_eq!(start(&mut guard, wiped, -1).err(), Some(Denial::WipeFenced));
        assert_eq!(start(&mut guard, d, 1).err(), Some(Denial::WipeFenced));
        assert!(start(&mut guard, device(1, 7, 42, 2), 1).is_ok());
    }

    #[test]
    fn exhausted_fences_never_reopen_dropped_terminal_bindings() {
        let (mut guard, d) = fixture();
        let other = device(1, 7, 43, 1);
        let allowed = device(1, 7, 44, 1);
        let poll = start(&mut guard, allowed, 0).unwrap();
        for generation in 1..=u64::try_from(MAX_FENCES).unwrap() {
            let entry = device(1, 7, 43, generation);
            guard.fences.push((entry.binding, Denial::Revoked));
        }
        let wiped = Device {
            remote_wipe: RemoteWipe::Pending,
            ..d
        };
        assert_eq!(guard.refresh(d.binding, wiped, 0), Err(Denial::WipeFenced));
        assert_eq!(start(&mut guard, d, 1).err(), Some(Denial::Capacity));
        assert_eq!(
            guard.refresh(allowed.binding, allowed, 1),
            Err(Denial::Capacity)
        );
        assert_eq!(guard.finish(poll, allowed, 1), Err(Denial::Capacity));
        assert_eq!(start(&mut guard, other, 1).err(), Some(Denial::Revoked));
    }
}
