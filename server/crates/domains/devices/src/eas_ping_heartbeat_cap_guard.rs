//! Serialize one guard per tenant across connections. Sample nondecreasing
//! server Unix seconds under the lock. Resolve the partnership, principals,
//! device and effective policy independently of the request. The caller owns
//! provisioning, folder authorization and cancellation of denied waits.
//! Replay committed terminal events before serving traffic after a restart
//! or replacing a guard that ran out of fence storage.
#![forbid(unsafe_code)]

pub use crate::eas_ping_heartbeat_guard::{Completion, Device, Ping};
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_sync::{RemoteWipe, MAX_HEARTBEAT_SECONDS, MIN_HEARTBEAT_SECONDS};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

// Match the handler's raw list bound and the folder hierarchy's ID bound.
const MAX_RAW_FOLDERS: usize = 100;
const MAX_ID_BYTES: usize = 256;
const MAX_ACTIVE: usize = 4096;
const MAX_FENCES: usize = 4096;

// A delayed callback may outlive the tenant guard that issued it.
static NEXT_POLL_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub min_heartbeat_seconds: u32,
    pub max_heartbeat_seconds: u32,
    pub max_folders: usize,
    pub max_active_per_device: usize,
    pub max_active_per_user: usize,
    pub max_active_per_tenant: usize,
}

/// Stored partnership for the requested mailbox.
#[derive(Clone, Copy)]
pub struct Target {
    pub binding: Binding,
    pub mailbox_id: MailboxId,
}

/// Fresh server evidence for one check. Only sealed principals establish
/// the tenant, actor, mailbox and authorization generation.
pub struct Access {
    domain_id: Option<i64>,
    actor: ActorId,
    mailbox_id: MailboxId,
    generation: Generation,
    direct: bool,
    device: Device,
}

impl Access {
    pub fn for_user(user: &UserPrincipal, mailbox: &MailboxPrincipal, device: Device) -> Self {
        Self {
            domain_id: user.domain_id(),
            actor: user.user(),
            mailbox_id: mailbox.mailbox(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner()
                && mailbox.actor() == user.user()
                && mailbox.generation() == user.generation(),
            device,
        }
    }

    fn require_direct_user(&self, tenant_id: i64, target: Target) -> Result<(), Denial> {
        if !self.direct
            || self.generation == Generation(0)
            || self.domain_id != Some(tenant_id)
            || target.binding.tenant_id != tenant_id
            || self.actor != target.binding.enrollment.owner
            || self.mailbox_id != target.mailbox_id
            || self.device.binding != target.binding
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Quarantined,
    Revoked,
    DeviceNotAllowed,
    InvalidClock,
    InvalidPolicy,
    InvalidHeartbeat { suggested_seconds: u32 },
    EmptySubscription,
    InvalidFolder,
    TooManyFolders { max_folders: usize },
    DeviceLimit,
    UserLimit,
    TenantLimit,
    Capacity,
    StalePoll,
}

/// Server-side handle. Keep it with its wait until response or disconnect.
#[derive(Clone, Copy)]
#[must_use]
pub struct Poll {
    target: Target,
    generation: Generation,
    id: u64,
    deadline: i64,
}

impl Poll {
    pub fn deadline(self) -> i64 {
        self.deadline
    }
}

pub struct Guard {
    tenant_id: i64,
    active: Vec<Poll>,
    fences: Vec<(Binding, Denial)>,
    sealed: bool,
    last_seen: i64,
}

impl Guard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            active: Vec::new(),
            fences: Vec::new(),
            sealed: false,
            last_seen: 0,
        })
    }

    // A terminal event closes the entire enrollment, across mailboxes and
    // user sessions. Preserve the first reason even on subsequent events.
    fn check_fence(&mut self, target: Target, access: &Access) -> Result<(), Denial> {
        access.require_direct_user(self.tenant_id, target)?;
        let binding = target.binding;
        if let Some((_, reason)) = self.fences.iter().find(|(b, _)| *b == binding) {
            return Err(*reason);
        }
        let device = access.device;
        if device.state != Some(State::Allowed) || device.remote_wipe != RemoteWipe::None {
            self.active.retain(|p| p.target.binding != binding);
        }
        let reason = match device.state {
            _ if device.remote_wipe != RemoteWipe::None => Denial::WipeFenced,
            Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_)) => {
                Denial::WipeFenced
            }
            Some(State::Quarantined) => Denial::Quarantined,
            Some(State::Revoked) => Denial::Revoked,
            _ if self.sealed => return Err(Denial::Capacity),
            Some(State::Allowed | State::Blocked) | None => return Ok(()),
        };
        if self.fences.len() >= MAX_FENCES || self.fences.try_reserve(1).is_err() {
            // Never reopen an unrecorded terminal binding on stale evidence.
            self.sealed = true;
            self.active.clear();
        } else {
            self.fences.push((binding, reason));
        }
        Err(reason)
    }

    fn check_live(&mut self, device: Device, now: i64) -> Result<(), Denial> {
        // Keep the shared clock usable for the longest legal next wait.
        if now < 0
            || now < self.last_seen
            || now.checked_add(i64::from(MAX_HEARTBEAT_SECONDS)).is_none()
        {
            return Err(Denial::InvalidClock);
        }
        if device.state != Some(State::Allowed) {
            self.last_seen = now;
            return Err(Denial::DeviceNotAllowed);
        }
        Ok(())
    }

    /// Feed access changes even when the device has no outstanding wait.
    pub fn refresh(&mut self, target: Target, access: Access, now: i64) -> Result<(), Denial> {
        self.check_fence(target, &access)?;
        self.check_live(access.device, now)?;
        self.last_seen = now;
        Ok(())
    }

    /// Supply every authorized folder ID, including duplicates. Only the
    /// unique watches count against policy. No folder data survives this call.
    pub fn admit(
        &mut self,
        target: Target,
        access: Access,
        policy: Policy,
        ping: Ping<'_>,
        now: i64,
    ) -> Result<Poll, Denial> {
        self.check_fence(target, &access)?;
        if policy.tenant_id != self.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        self.check_live(access.device, now)?;
        policy.validate(ping)?;
        let deadline = now
            .checked_add(i64::from(ping.heartbeat_seconds))
            .ok_or(Denial::InvalidClock)?;

        self.last_seen = now;
        self.active.retain(|p| p.deadline > now);
        // Reenrollment and switching mailboxes cannot buy additional slots.
        let enrollment = target.binding.enrollment;
        let active = self.active.iter().map(|p| p.target.binding.enrollment);
        if active
            .clone()
            .filter(|e| e.device_id() == enrollment.device_id())
            .count()
            >= policy.max_active_per_device
        {
            return Err(Denial::DeviceLimit);
        }
        if active.filter(|e| e.owner == enrollment.owner).count() >= policy.max_active_per_user {
            return Err(Denial::UserLimit);
        }
        if self.active.len() >= policy.max_active_per_tenant {
            return Err(Denial::TenantLimit);
        }
        self.active.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let id = NEXT_POLL_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Denial::Capacity)?;
        let poll = Poll {
            target,
            generation: access.generation,
            id,
            deadline,
        };
        self.active.push(poll);
        Ok(poll)
    }

    /// Recheck access before delivery. A reclaimed or already released
    /// handle cannot complete another wait, even for the same mailbox.
    pub fn finish(&mut self, poll: Poll, access: Access, now: i64) -> Result<Completion, Denial> {
        self.check_fence(poll.target, &access)?;
        if access.generation != poll.generation {
            return Err(Denial::BindingMismatch);
        }
        self.check_live(access.device, now)?;
        let index = self
            .active
            .iter()
            .position(|p| p.id == poll.id)
            .ok_or(Denial::StalePoll)?;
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
        if self.min_heartbeat_seconds < MIN_HEARTBEAT_SECONDS
            || self.max_heartbeat_seconds > MAX_HEARTBEAT_SECONDS
            || self.min_heartbeat_seconds > self.max_heartbeat_seconds
            || !(1..=MAX_RAW_FOLDERS).contains(&self.max_folders)
            || !(1..=MAX_ACTIVE).contains(&self.max_active_per_tenant)
            || !(1..=self.max_active_per_tenant).contains(&self.max_active_per_user)
            || !(1..=self.max_active_per_user).contains(&self.max_active_per_device)
        {
            return Err(Denial::InvalidPolicy);
        }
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
        if ping.folder_ids.len() > MAX_RAW_FOLDERS {
            return Err(Denial::TooManyFolders {
                max_folders: MAX_RAW_FOLDERS,
            });
        }
        let mut unique = HashSet::new();
        unique
            .try_reserve(ping.folder_ids.len())
            .map_err(|_| Denial::Capacity)?;
        for &id in ping.folder_ids {
            if id.is_empty()
                || id.len() > MAX_ID_BYTES
                || id == "0"
                || id.trim() != id
                || id.chars().any(forbidden)
            {
                return Err(Denial::InvalidFolder);
            }
            unique.insert(id);
            if unique.len() > self.max_folders {
                return Err(Denial::TooManyFolders {
                    max_folders: self.max_folders,
                });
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
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{fffe}' | '\u{ffff}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};

    const POLICY: Policy = Policy {
        tenant_id: 1,
        min_heartbeat_seconds: 120,
        max_heartbeat_seconds: 600,
        max_folders: 2,
        max_active_per_device: 1,
        max_active_per_user: 2,
        max_active_per_tenant: 3,
    };
    const PING: Ping<'_> = Ping {
        heartbeat_seconds: 120,
        folder_ids: &["A", "B", "A"],
    };

    fn target(owner: i64, device: i64) -> Target {
        Target {
            binding: Binding {
                tenant_id: 1,
                enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, 1).unwrap(),
            },
            mailbox_id: MailboxId::new(11).unwrap(),
        }
    }

    fn access(t: Target) -> Access {
        Access {
            domain_id: Some(t.binding.tenant_id),
            actor: t.binding.enrollment.owner,
            mailbox_id: t.mailbox_id,
            generation: Generation(7),
            direct: true,
            device: Device {
                binding: t.binding,
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
        }
    }

    fn start(g: &mut Guard, t: Target, now: i64) -> Result<Poll, Denial> {
        g.admit(t, access(t), POLICY, PING, now)
    }

    #[test]
    fn only_direct_owner_and_exact_live_binding_can_touch_waits_or_fences() {
        assert_eq!(Guard::new(0).err(), Some(Denial::BindingMismatch));
        let mut g = Guard::new(1).unwrap();
        let t = target(2, 3);
        let poll = start(&mut g, t, 0).unwrap();
        let mut foreign = t;
        foreign.binding.tenant_id = 2;
        let mut replacement = t;
        replacement.binding.enrollment = Enrollment::new(access(t).actor, 3, 2).unwrap();
        for mut bad in [
            Access {
                direct: false,
                ..access(t)
            },
            Access {
                generation: Generation(0),
                ..access(t)
            },
            Access {
                domain_id: None,
                ..access(t)
            },
            Access {
                domain_id: Some(2),
                ..access(t)
            },
            Access {
                actor: ActorId::new(4).unwrap(),
                ..access(t)
            },
            Access {
                mailbox_id: MailboxId::new(12).unwrap(),
                ..access(t)
            },
            Access {
                device: access(foreign).device,
                ..access(t)
            },
            Access {
                device: access(target(4, 3)).device,
                ..access(t)
            },
            Access {
                device: access(target(2, 4)).device,
                ..access(t)
            },
            access(replacement),
        ] {
            bad.device.remote_wipe = RemoteWipe::Wiped;
            assert_eq!(
                g.admit(t, bad, POLICY, PING, -1).err(),
                Some(Denial::BindingMismatch)
            );
        }
        assert_eq!(
            start(&mut g, foreign, 1).err(),
            Some(Denial::BindingMismatch)
        );
        let wrong = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            g.admit(t, access(t), wrong, PING, 1).err(),
            Some(Denial::BindingMismatch)
        );
        let renewed = Access {
            generation: Generation(8),
            ..access(t)
        };
        assert_eq!(g.finish(poll, renewed, 1), Err(Denial::BindingMismatch));
        assert_eq!(g.finish(poll, access(t), 0), Ok(Completion::BeforeDeadline));
        assert!(g.fences.is_empty());
    }

    #[test]
    fn invalid_policy_never_clamps_or_reserves() {
        let mut g = Guard::new(1).unwrap();
        let t = target(2, 3);
        for policy in [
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
                max_folders: MAX_RAW_FOLDERS + 1,
                ..POLICY
            },
            Policy {
                max_active_per_device: 0,
                ..POLICY
            },
            Policy {
                max_active_per_device: 3,
                ..POLICY
            },
            Policy {
                max_active_per_user: 0,
                ..POLICY
            },
            Policy {
                max_active_per_user: 4,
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
            assert_eq!(
                g.admit(t, access(t), policy, PING, 10).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        assert!(g.active.is_empty());
        assert_eq!(g.last_seen, 0);
    }

    #[test]
    fn heartbeat_bounds_are_inclusive_and_hints_are_denials() {
        let mut g = Guard::new(1).unwrap();
        let t = target(2, 3);
        for (heartbeat_seconds, suggested_seconds) in
            [(0, 120), (119, 120), (601, 600), (u32::MAX, 600)]
        {
            let ping = Ping {
                heartbeat_seconds,
                ..PING
            };
            assert_eq!(
                g.admit(t, access(t), POLICY, ping, 1).err(),
                Some(Denial::InvalidHeartbeat { suggested_seconds })
            );
        }
        for heartbeat_seconds in [120, 600] {
            let ping = Ping {
                heartbeat_seconds,
                ..PING
            };
            let poll = g.admit(t, access(t), POLICY, ping, 0).unwrap();
            assert_eq!(poll.deadline(), i64::from(heartbeat_seconds));
            assert_eq!(g.finish(poll, access(t), 0), Ok(Completion::BeforeDeadline));
        }
    }

    #[test]
    fn raw_work_is_bounded_but_policy_counts_exact_unique_watches() {
        let check = |folder_ids: &[&str]| POLICY.validate(Ping { folder_ids, ..PING });
        assert_eq!(check(&[]), Err(Denial::EmptySubscription));
        assert_eq!(check(&["A"; MAX_RAW_FOLDERS]), Ok(()));
        assert_eq!(
            check(&["A"; MAX_RAW_FOLDERS + 1]),
            Err(Denial::TooManyFolders {
                max_folders: MAX_RAW_FOLDERS
            })
        );
        assert_eq!(check(&["A", "B", "A", "B"]), Ok(()));
        assert_eq!(
            check(&["A", "B", "A", "a"]),
            Err(Denial::TooManyFolders { max_folders: 2 })
        );
        assert_eq!(check(&[&"é".repeat(128)]), Ok(()));
        for bad in ["", "0", " A", "A ", &"a".repeat(257)] {
            assert_eq!(check(&["A", "A", bad]), Err(Denial::InvalidFolder));
        }
        for c in [
            '\t',
            '\n',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let bad = format!("private{c}folder");
            let error = check(&["A", &bad]).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidFolder");
        }
    }

    #[test]
    fn device_user_and_tenant_slots_expire_or_release_once() {
        let mut g = Guard::new(1).unwrap();
        let a = target(2, 3);
        let b = target(2, 4);
        let c = target(5, 6);
        let first = start(&mut g, a, 0).unwrap();
        let mut other = a;
        other.mailbox_id = MailboxId::new(12).unwrap();
        other.binding.enrollment = Enrollment::new(access(a).actor, 3, 2).unwrap();
        assert_eq!(start(&mut g, other, 1).err(), Some(Denial::DeviceLimit));
        let second = start(&mut g, b, 1).unwrap();
        assert_eq!(
            start(&mut g, target(2, 7), 1).err(),
            Some(Denial::UserLimit)
        );
        let third = start(&mut g, c, 1).unwrap();
        assert_eq!(
            start(&mut g, target(8, 9), 119).err(),
            Some(Denial::TenantLimit)
        );
        let replacement = start(&mut g, a, 120).unwrap();
        assert_eq!(g.finish(first, access(a), 120), Err(Denial::StalePoll));
        assert_eq!(
            g.finish(second, access(b), 120),
            Ok(Completion::BeforeDeadline)
        );
        assert_eq!(g.finish(second, access(b), 120), Err(Denial::StalePoll));
        assert_eq!(
            g.finish(third, access(c), 121),
            Ok(Completion::HeartbeatElapsed)
        );
        assert_eq!(
            g.finish(replacement, access(a), 240),
            Ok(Completion::HeartbeatElapsed)
        );
        assert!(g.active.is_empty());
    }

    #[test]
    fn stale_callbacks_and_clock_faults_cannot_evict_a_live_wait() {
        let t = target(2, 3);
        let old = start(&mut Guard::new(1).unwrap(), t, 0).unwrap();
        let mut g = Guard::new(1).unwrap();
        let poll = start(&mut g, t, 10).unwrap();
        assert_eq!(g.finish(old, access(t), 11), Err(Denial::StalePoll));
        for now in [-1, 9, i64::MAX - 119, i64::MAX] {
            assert_eq!(start(&mut g, t, now).err(), Some(Denial::InvalidClock));
            assert_eq!(g.finish(poll, access(t), now), Err(Denial::InvalidClock));
            assert_eq!(g.refresh(t, access(t), now), Err(Denial::InvalidClock));
        }
        assert_eq!(
            g.finish(poll, access(t), 10),
            Ok(Completion::BeforeDeadline)
        );
    }

    #[test]
    fn every_terminal_signal_latches_before_time_policy_and_request_checks() {
        use Denial::{Quarantined, Revoked, WipeFenced};
        let t = target(2, 3);
        let other = target(2, 4);
        let bad_policy = Policy {
            max_folders: 0,
            ..POLICY
        };
        let bad_ping = Ping {
            heartbeat_seconds: 0,
            folder_ids: &[],
        };
        for (state, remote_wipe, reason) in [
            (Some(State::Quarantined), RemoteWipe::None, Quarantined),
            (Some(State::Revoked), RemoteWipe::None, Revoked),
            (
                Some(State::WipeRequested(None)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (None, RemoteWipe::Pending, WipeFenced),
            (Some(State::Allowed), RemoteWipe::Acked, WipeFenced),
            (Some(State::Blocked), RemoteWipe::Wiped, WipeFenced),
        ] {
            for now in [-1, 0, 1, i64::MAX] {
                let mut g = Guard::new(1).unwrap();
                let poll = start(&mut g, t, 1).unwrap();
                let independent = start(&mut g, other, 1).unwrap();
                let mut stopped = access(t);
                stopped.device.state = state;
                stopped.device.remote_wipe = remote_wipe;
                assert_eq!(
                    g.admit(t, stopped, bad_policy, bad_ping, now).err(),
                    Some(reason)
                );
                assert_eq!(g.active.len(), 1);
                assert_eq!(g.finish(poll, access(t), -1), Err(reason));
                for later in [
                    None,
                    Some(State::Blocked),
                    Some(State::Allowed),
                    Some(State::Revoked),
                ] {
                    let mut retry = access(t);
                    retry.device.state = later;
                    assert_eq!(g.refresh(t, retry, -1), Err(reason));
                }
                assert_eq!(start(&mut g, t, 1).err(), Some(reason));
                assert_eq!(
                    g.finish(independent, access(other), 1),
                    Ok(Completion::BeforeDeadline)
                );
            }
        }
    }

    #[test]
    fn terminal_delivery_cancels_all_mailboxes_for_only_that_enrollment() {
        let mut g = Guard::new(1).unwrap();
        let t = target(2, 3);
        let second = Target {
            mailbox_id: MailboxId::new(12).unwrap(),
            ..t
        };
        let policy = Policy {
            max_active_per_device: 2,
            ..POLICY
        };
        let a = g.admit(t, access(t), policy, PING, 0).unwrap();
        let b = g.admit(second, access(second), policy, PING, 0).unwrap();
        assert_eq!(g.finish(a, access(second), 1), Err(Denial::BindingMismatch));
        let mut stop = access(t);
        stop.device.state = Some(State::Quarantined);
        assert_eq!(g.finish(a, stop, i64::MAX), Err(Denial::Quarantined));
        assert!(g.active.is_empty());
        assert_eq!(g.finish(b, access(second), 1), Err(Denial::Quarantined));
        let mut replacement = t;
        replacement.binding.enrollment = Enrollment::new(access(t).actor, 3, 2).unwrap();
        assert!(start(&mut g, replacement, 1).is_ok());
    }

    #[test]
    fn temporary_blocks_cancel_but_cannot_restore_old_handles() {
        let t = target(2, 3);
        let mut g = Guard::new(1).unwrap();
        for state in [None, Some(State::Blocked)] {
            let poll = start(&mut g, t, 0).unwrap();
            let mut denied = access(t);
            denied.device.state = state;
            assert_eq!(g.refresh(t, denied, 0), Err(Denial::DeviceNotAllowed));
            assert_eq!(g.finish(poll, access(t), 0), Err(Denial::StalePoll));
        }
    }

    #[test]
    fn stale_callback_cannot_hide_access_loss_from_a_current_wait() {
        let t = target(2, 3);
        let peer = target(2, 4);
        for state in [None, Some(State::Blocked)] {
            let mut g = Guard::new(1).unwrap();
            let old = Access {
                generation: Generation(6),
                ..access(t)
            };
            let stale = g.admit(t, old, POLICY, PING, 0).unwrap();
            let current = start(&mut g, t, stale.deadline()).unwrap();
            let other = start(&mut g, peer, stale.deadline()).unwrap();
            let mut denied = access(t);
            denied.device.state = state;
            assert_eq!(g.finish(stale, denied, 121), Err(Denial::BindingMismatch));
            assert_eq!(g.finish(current, access(t), 122), Err(Denial::StalePoll));
            assert_eq!(
                g.finish(other, access(peer), 122),
                Ok(Completion::BeforeDeadline)
            );
            assert!(start(&mut g, t, 122).is_ok());
        }
    }

    #[test]
    fn mismatched_policy_cannot_preserve_a_blocked_wait() {
        let mut g = Guard::new(1).unwrap();
        let t = target(2, 3);
        let poll = start(&mut g, t, 0).unwrap();
        let mut denied = access(t);
        denied.device.state = Some(State::Blocked);
        let foreign = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            g.admit(t, denied, foreign, PING, 1).err(),
            Some(Denial::BindingMismatch)
        );
        assert_eq!(g.finish(poll, access(t), 2), Err(Denial::StalePoll));
    }

    #[test]
    fn clock_rollback_cancels_only_the_denied_enrollments_waits() {
        for state in [None, Some(State::Blocked)] {
            let mut g = Guard::new(1).unwrap();
            let t = target(2, 3);
            let peer = target(2, 4);
            let poll = start(&mut g, t, 10).unwrap();
            let other = start(&mut g, peer, 10).unwrap();
            let mut denied = access(t);
            denied.device.state = state;
            assert_eq!(g.refresh(t, denied, 9), Err(Denial::InvalidClock));
            assert_eq!(g.finish(poll, access(t), 10), Err(Denial::StalePoll));
            assert_eq!(
                g.finish(other, access(peer), 10),
                Ok(Completion::BeforeDeadline)
            );
            assert!(start(&mut g, t, 10).is_ok());
        }
    }

    #[test]
    fn fence_exhaustion_seals_the_tenant_without_evicting_previous_stops() {
        let mut g = Guard::new(1).unwrap();
        let t = target(2, 3);
        let poll = start(&mut g, t, 1).unwrap();
        for i in 0..MAX_FENCES {
            let other = target(2, 4 + i64::try_from(i).unwrap());
            g.fences.push((other.binding, Denial::Revoked));
        }
        let mut stop = access(t);
        stop.device.remote_wipe = RemoteWipe::Pending;
        assert_eq!(g.refresh(t, stop, -1), Err(Denial::WipeFenced));
        assert_eq!(start(&mut g, t, 1).err(), Some(Denial::Capacity));
        assert_eq!(g.finish(poll, access(t), 1), Err(Denial::Capacity));
        assert_eq!(start(&mut g, target(2, 4), -1).err(), Some(Denial::Revoked));
        assert_eq!(g.fences.len(), MAX_FENCES);
    }
}
