//! Stage B Direct Push waits for one verified mailbox owner. Serialize access independently
//! of the partnership lock. The host supplies committed authority and authorized folder watches.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::{Duration, Instant};
use tokio::sync::watch;

// Match http-wire::eas_sync and the Ping adapter without depending on the HTTP layer.
pub const MIN_HEARTBEAT_SECONDS: u32 = 60;
pub const MAX_HEARTBEAT_SECONDS: u32 = 3540;
pub const MAX_FOLDERS: usize = 100;
const MAX_ID_BYTES: usize = 256;
const MAX_DEVICES: usize = 4096;

/// Resolve from live authority independently of the subscription and request.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Access {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub mailbox_id: i64,
    pub auth_generation: Option<u64>,
}

impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Access([redacted])")
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub access: Access,
    pub device_id: i64,
    pub enrollment_generation: u64,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

/// One independently authorized folder in the raw Ping list, including duplicates.
#[derive(Clone, Copy)]
pub struct Subscription<'a> {
    pub binding: Binding,
    pub folder_id: &'a str,
}

impl fmt::Debug for Subscription<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Subscription([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Unauthorized,
    InvalidHeartbeat { retry_seconds: u32 },
    EmptySubscription,
    TooManyFolders,
    InvalidFolder,
    AlreadyWaiting,
    Capacity,
    StaleWaiter,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    BeforeDeadline,
    HeartbeatElapsed,
}

/// Keep this handle until the final authorization check. Dropping all receivers abandons a wait.
#[must_use]
pub struct Waiter {
    binding: Binding,
    folders: Vec<String>,
    deadline: Instant,
    revoked: watch::Receiver<bool>,
}

impl fmt::Debug for Waiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Waiter([redacted])")
    }
}

impl Waiter {
    pub fn folders(&self) -> &[String] {
        &self.folders
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Pass to the Ping adapter. Channel closure always denies, including on guard drop.
    pub fn revocation(&self) -> watch::Receiver<bool> {
        self.revoked.clone()
    }
}

struct Active {
    deadline: Instant,
    // Sole sender. Dropping it wakes the adapter without waiting for a watch borrow to end.
    revoke: watch::Sender<bool>,
}

// Enrollment revocation survives owner reauthorization and ends only on reenrollment.
struct Device {
    generation: u64,
    revoked: bool,
    active: Option<Active>,
}

pub struct Guard {
    access: Access,
    revoked: bool,
    devices: HashMap<i64, Device>,
}

impl Guard {
    pub fn new(access: Access) -> Result<Self, Denial> {
        if access.tenant_id <= 0
            || access.owner_id <= 0
            || access.mailbox_id <= 0
            || !matches!(access.auth_generation, Some(1..))
        {
            return Err(Denial::Unauthorized);
        }
        Ok(Self {
            access,
            revoked: false,
            devices: HashMap::new(),
        })
    }

    fn evict_waiters(&mut self) {
        for device in self.devices.values_mut() {
            device.active = None;
        }
    }

    fn check_scope(&mut self, live: Access) -> Result<(), Denial> {
        if live.tenant_id != self.access.tenant_id
            || live.owner_id != self.access.owner_id
            || live.mailbox_id != self.access.mailbox_id
        {
            return Err(Denial::Unauthorized);
        }
        if !matches!(live.auth_generation, Some(1..)) {
            // The scope still matches for recording a committed device revocation.
            self.revoked = true;
            self.evict_waiters();
        }
        Ok(())
    }

    /// Revoke the current or a newer generation. Missing authority fails closed.
    pub fn revoke(&mut self, access: Access) -> Result<(), Denial> {
        self.check_scope(access)?;
        if access.auth_generation < self.access.auth_generation {
            return Err(Denial::Unauthorized);
        }
        self.access = access;
        self.revoked = true;
        self.evict_waiters();
        Ok(())
    }

    /// Apply a committed authority change even if no request is running. Missing generation
    /// closes the current generation. Only a strictly newer positive generation can reopen it.
    pub fn refresh(&mut self, live: Access) -> Result<(), Denial> {
        self.check_scope(live)?;
        if live.auth_generation > self.access.auth_generation {
            self.evict_waiters();
            self.access = live;
            self.revoked = false;
        }
        if self.revoked || live != self.access {
            return Err(Denial::Unauthorized);
        }
        Ok(())
    }

    fn check_binding(&mut self, live: Binding, committed: bool) -> Result<(), Denial> {
        if live.device_id <= 0 || live.enrollment_generation == 0 {
            return Err(Denial::Unauthorized);
        }
        // A committed revocation or reenrollment can arrive after owner renewal.
        // Check its scope without reopening or rolling back owner authority.
        if committed && live.access.auth_generation <= self.access.auth_generation {
            self.check_scope(live.access)?;
        } else {
            self.refresh(live.access)?;
        }
        if let Some(device) = self.devices.get_mut(&live.device_id) {
            if live.enrollment_generation < device.generation {
                return Err(Denial::Unauthorized);
            }
            if live.enrollment_generation > device.generation {
                device.active = None;
                device.generation = live.enrollment_generation;
                device.revoked = false;
            }
            if device.revoked && !committed {
                return Err(Denial::Unauthorized);
            }
        }
        Ok(())
    }

    fn device_slot(&mut self, live: Binding) -> Result<&mut Device, Denial> {
        if self.devices.len() >= MAX_DEVICES && !self.devices.contains_key(&live.device_id) {
            return Err(Denial::Capacity);
        }
        Ok(self.devices.entry(live.device_id).or_insert(Device {
            generation: live.enrollment_generation,
            revoked: false,
            active: None,
        }))
    }

    /// Record a committed enrollment change or device revocation, even between waits.
    /// Repeated events cannot reset a revoked enrollment.
    pub fn refresh_binding(&mut self, live: Binding, revoked: bool) -> Result<(), Denial> {
        let has_generation = matches!(live.access.auth_generation, Some(1..));
        self.check_binding(live, revoked || has_generation)?;
        let current_owner = !self.revoked && live.access == self.access;
        let device = self.device_slot(live)?;
        if revoked {
            device.revoked = true;
            device.active = None;
            if !has_generation {
                return Err(Denial::Unauthorized);
            }
        } else if !current_owner || device.revoked {
            return Err(Denial::Unauthorized);
        }
        Ok(())
    }

    /// Supply fresh partnership evidence, the raw subscriptions and the server's monotonic time.
    /// A concurrent retry never acquires another wait or extends the original deadline.
    pub fn admit(
        &mut self,
        live: Binding,
        heartbeat_seconds: u32,
        subscriptions: &[Subscription<'_>],
        now: Instant,
    ) -> Result<Waiter, Denial> {
        self.check_binding(live, false)?;
        let folders = authorized_folders(live, subscriptions)?;
        let retry_seconds = heartbeat_seconds.clamp(MIN_HEARTBEAT_SECONDS, MAX_HEARTBEAT_SECONDS);
        if retry_seconds != heartbeat_seconds {
            return Err(Denial::InvalidHeartbeat { retry_seconds });
        }
        let deadline = now
            .checked_add(Duration::from_secs(u64::from(heartbeat_seconds)))
            .ok_or(Denial::Capacity)?;
        let device = self.device_slot(live)?;
        if device
            .active
            .as_ref()
            .is_some_and(|wait| wait.deadline > now && !wait.revoke.is_closed())
        {
            return Err(Denial::AlreadyWaiting);
        }
        let (revoke, revoked) = watch::channel(false);
        device.active = Some(Active { deadline, revoke });
        Ok(Waiter {
            binding: live,
            folders,
            deadline,
            revoked,
        })
    }

    /// Check fresh authority immediately before delivery. Discard the response on any denial.
    /// Channel identity protects a replacement even if all binding fields are identical.
    pub fn finish(
        &mut self,
        waiter: &Waiter,
        live: Binding,
        now: Instant,
    ) -> Result<Completion, Denial> {
        self.check_binding(live, false)?;
        if waiter.binding != live {
            return Err(Denial::Unauthorized);
        }
        let device = self
            .devices
            .get_mut(&live.device_id)
            .ok_or(Denial::StaleWaiter)?;
        let wait = device.active.as_ref().ok_or(Denial::StaleWaiter)?;
        if !wait.revoke.subscribe().same_channel(&waiter.revoked) {
            return Err(Denial::StaleWaiter);
        }
        device.active = None;
        if now >= waiter.deadline {
            Ok(Completion::HeartbeatElapsed)
        } else {
            Ok(Completion::BeforeDeadline)
        }
    }
}

fn authorized_folders(
    live: Binding,
    subscriptions: &[Subscription<'_>],
) -> Result<Vec<String>, Denial> {
    if subscriptions.is_empty() {
        return Err(Denial::EmptySubscription);
    }
    if subscriptions.len() > MAX_FOLDERS {
        return Err(Denial::TooManyFolders);
    }
    let mut seen = HashSet::new();
    let mut folders = Vec::new();
    for subscription in subscriptions {
        // Even a duplicate must carry its own matching authorization.
        if subscription.binding != live {
            return Err(Denial::Unauthorized);
        }
        let id = subscription.folder_id;
        if id.is_empty()
            || id.len() > MAX_ID_BYTES
            || id == "0"
            || id.contains(|c: char| c.is_control() || c.is_whitespace())
        {
            return Err(Denial::InvalidFolder);
        }
        if seen.insert(id) {
            folders.push(id.to_owned());
        }
    }
    Ok(folders)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: Access = Access {
        tenant_id: 101,
        owner_id: 202,
        mailbox_id: 303,
        auth_generation: Some(404),
    };
    const LIVE: Binding = Binding {
        access: OWNER,
        device_id: 505,
        enrollment_generation: 606,
    };
    const OTHER: Binding = Binding {
        device_id: 707,
        ..LIVE
    };

    fn folder(binding: Binding, folder_id: &str) -> Subscription<'_> {
        Subscription { binding, folder_id }
    }

    fn start(guard: &mut Guard, live: Binding, now: Instant) -> Result<Waiter, Denial> {
        guard.admit(live, 60, &[folder(live, "inbox")], now)
    }

    #[test]
    fn rejects_invalid_ids_and_absent_or_zero_generations() -> Result<(), Denial> {
        let mut guard = Guard::new(OWNER)?;
        let now = Instant::now();
        for id in [i64::MIN, -1, 0] {
            for access in [
                Access {
                    tenant_id: id,
                    ..OWNER
                },
                Access {
                    owner_id: id,
                    ..OWNER
                },
                Access {
                    mailbox_id: id,
                    ..OWNER
                },
            ] {
                assert_eq!(Guard::new(access).err(), Some(Denial::Unauthorized));
            }
            let invalid = Binding {
                device_id: id,
                ..LIVE
            };
            assert_eq!(
                start(&mut guard, invalid, now).err(),
                Some(Denial::Unauthorized)
            );
        }
        let invalid = Binding {
            enrollment_generation: 0,
            ..LIVE
        };
        assert_eq!(
            start(&mut guard, invalid, now).err(),
            Some(Denial::Unauthorized)
        );
        for auth_generation in [None, Some(0)] {
            let access = Access {
                auth_generation,
                ..OWNER
            };
            assert_eq!(Guard::new(access).err(), Some(Denial::Unauthorized));
            let invalid = Binding { access, ..LIVE };
            assert_eq!(
                start(&mut guard, invalid, now).err(),
                Some(Denial::Unauthorized)
            );
        }
        assert!(guard.devices.is_empty());
        Ok(())
    }

    #[test]
    fn malformed_bindings_cannot_change_owner_authority_or_evict_siblings() -> Result<(), Denial> {
        let now = Instant::now();
        let access = Access {
            auth_generation: Some(405),
            ..OWNER
        };
        for invalid in [
            Binding {
                access,
                device_id: 0,
                ..LIVE
            },
            Binding {
                access,
                enrollment_generation: 0,
                ..LIVE
            },
        ] {
            let mut guard = Guard::new(OWNER)?;
            let sibling = start(&mut guard, OTHER, now)?;
            assert_eq!(
                start(&mut guard, invalid, now).err(),
                Some(Denial::Unauthorized)
            );
            assert_eq!(guard.access, OWNER);
            assert!(sibling.revocation().has_changed().is_ok());
            assert_eq!(
                guard.finish(&sibling, OTHER, now),
                Ok(Completion::BeforeDeadline)
            );

            guard.revoke(OWNER)?;
            assert_eq!(
                guard.refresh_binding(invalid, false),
                Err(Denial::Unauthorized)
            );
            assert_eq!(guard.access, OWNER);
            assert!(guard.revoked);
        }
        Ok(())
    }

    #[test]
    fn heartbeat_suggests_nearest_bound_without_registering() -> Result<(), Denial> {
        let now = Instant::now();
        let mut guard = Guard::new(OWNER)?;
        let folders = [folder(LIVE, "inbox")];
        for (seconds, retry_seconds) in [(0, 60), (59, 60), (3541, 3540), (u32::MAX, 3540)] {
            assert_eq!(
                guard.admit(LIVE, seconds, &folders, now).err(),
                Some(Denial::InvalidHeartbeat { retry_seconds })
            );
        }
        assert!(guard.devices.is_empty());
        for seconds in [60, 900, 3540] {
            let wait = guard.admit(LIVE, seconds, &folders, now)?;
            assert_eq!(
                wait.deadline(),
                now + Duration::from_secs(u64::from(seconds))
            );
            assert_eq!(
                guard.finish(&wait, LIVE, wait.deadline()),
                Ok(Completion::HeartbeatElapsed)
            );
        }
        Ok(())
    }

    #[test]
    fn bounds_raw_entries_before_exact_ordered_deduplication() -> Result<(), Denial> {
        let now = Instant::now();
        let mut guard = Guard::new(OWNER)?;
        let mut entries = [folder(LIVE, "sent"); 101];
        assert_eq!(
            guard.admit(LIVE, 60, &[], now).err(),
            Some(Denial::EmptySubscription)
        );
        assert_eq!(
            guard.admit(LIVE, 60, &entries, now).err(),
            Some(Denial::TooManyFolders)
        );
        entries[1] = folder(LIVE, "inbox");
        entries[99] = folder(LIVE, "Sent");
        let wait = guard.admit(LIVE, 60, &entries[..100], now)?;
        assert_eq!(wait.folders(), ["sent", "inbox", "Sent"]);
        Ok(())
    }

    #[test]
    fn invalid_folder_never_installs_a_partial_watch() -> Result<(), Denial> {
        let now = Instant::now();
        let mut guard = Guard::new(OWNER)?;
        let limit = "é".repeat(128);
        let long = format!("{limit}x");
        for id in ["", "0", "a b", "a\0", "\t", "a\u{2003}", &long] {
            let folders = [folder(LIVE, "inbox"), folder(LIVE, id)];
            assert_eq!(
                guard.admit(LIVE, 60, &folders, now).err(),
                Some(Denial::InvalidFolder)
            );
        }
        assert!(guard.devices.is_empty());
        let wait = guard.admit(LIVE, 60, &[folder(LIVE, &limit)], now)?;
        assert_eq!(wait.folders(), [limit]);
        Ok(())
    }

    #[test]
    fn duplicate_cannot_hide_a_foreign_or_stale_subscription() -> Result<(), Denial> {
        let mut guard = Guard::new(OWNER)?;
        for wrong in [
            Access {
                tenant_id: 1,
                ..OWNER
            },
            Access {
                owner_id: 1,
                ..OWNER
            },
            Access {
                mailbox_id: 1,
                ..OWNER
            },
            Access {
                auth_generation: None,
                ..OWNER
            },
            Access {
                auth_generation: Some(0),
                ..OWNER
            },
            Access {
                auth_generation: Some(403),
                ..OWNER
            },
            Access {
                auth_generation: Some(405),
                ..OWNER
            },
        ]
        .map(|access| Binding { access, ..LIVE })
        .into_iter()
        .chain([
            OTHER,
            Binding {
                enrollment_generation: 605,
                ..LIVE
            },
            Binding {
                enrollment_generation: 0,
                ..LIVE
            },
        ]) {
            let folders = [folder(LIVE, "inbox"), folder(wrong, "inbox")];
            assert_eq!(
                guard.admit(LIVE, 60, &folders, Instant::now()).err(),
                Some(Denial::Unauthorized)
            );
        }
        assert!(guard.devices.is_empty());
        let _wait = start(&mut guard, LIVE, Instant::now())?;
        Ok(())
    }

    #[test]
    fn retries_cannot_extend_waits_or_finish_replacements() -> Result<(), Denial> {
        let now = Instant::now();
        let mut guard = Guard::new(OWNER)?;
        let first = start(&mut guard, LIVE, now)?;
        let before = first.deadline() - Duration::from_secs(1);
        assert_eq!(
            guard
                .admit(LIVE, 3540, &[folder(LIVE, "inbox")], before)
                .err(),
            Some(Denial::AlreadyWaiting)
        );
        assert!(first.revocation().has_changed().is_ok());
        let next = start(&mut guard, LIVE, first.deadline())?;
        assert!(first.revocation().has_changed().is_err());
        assert_eq!(
            guard.finish(&first, LIVE, first.deadline()),
            Err(Denial::StaleWaiter)
        );
        assert_eq!(
            guard.finish(&next, LIVE, first.deadline()),
            Ok(Completion::BeforeDeadline)
        );
        assert_eq!(
            guard.finish(&next, LIVE, first.deadline()),
            Err(Denial::StaleWaiter)
        );
        Ok(())
    }

    #[test]
    fn disconnected_and_replaced_guards_cannot_complete_each_others_waits() -> Result<(), Denial> {
        let now = Instant::now();
        let mut guard = Guard::new(OWNER)?;
        drop(start(&mut guard, LIVE, now)?);
        let original = start(&mut guard, LIVE, now)?;
        drop(guard);
        assert!(original.revocation().has_changed().is_err());
        let mut replacement = Guard::new(OWNER)?;
        let current = start(&mut replacement, LIVE, now)?;
        assert_eq!(
            replacement.finish(&original, LIVE, now),
            Err(Denial::StaleWaiter)
        );
        assert_eq!(
            replacement.finish(&current, OTHER, now),
            Err(Denial::Unauthorized)
        );
        assert_eq!(
            replacement.finish(&current, LIVE, now),
            Ok(Completion::BeforeDeadline)
        );
        Ok(())
    }

    #[test]
    fn foreign_evidence_cannot_subscribe_revoke_or_deliver() -> Result<(), Denial> {
        let now = Instant::now();
        let mut guard = Guard::new(OWNER)?;
        let wait = start(&mut guard, LIVE, now)?;
        for access in [
            Access {
                tenant_id: 1,
                ..OWNER
            },
            Access {
                owner_id: 1,
                ..OWNER
            },
            Access {
                mailbox_id: 1,
                ..OWNER
            },
        ] {
            let foreign = Binding { access, ..LIVE };
            assert_eq!(
                start(&mut guard, foreign, now).err(),
                Some(Denial::Unauthorized)
            );
            assert_eq!(
                guard.refresh_binding(foreign, true),
                Err(Denial::Unauthorized)
            );
            assert_eq!(guard.revoke(access), Err(Denial::Unauthorized));
            assert_eq!(guard.finish(&wait, foreign, now), Err(Denial::Unauthorized));
        }
        assert!(wait.revocation().has_changed().is_ok());
        assert_eq!(
            guard.finish(&wait, LIVE, now),
            Ok(Completion::BeforeDeadline)
        );
        Ok(())
    }

    #[test]
    fn revocation_closes_all_receivers_before_return_and_cannot_be_reset() -> Result<(), Denial> {
        let now = Instant::now();
        let mut guard = Guard::new(OWNER)?;
        let first = start(&mut guard, LIVE, now)?;
        let second = start(&mut guard, OTHER, now)?;
        let receiver = first.revocation();
        let borrowed = receiver.borrow();
        assert!(!*borrowed);
        guard.revoke(OWNER)?;
        assert!(receiver.has_changed().is_err());
        assert!(second.revocation().has_changed().is_err());
        drop(borrowed);
        guard.revoke(OWNER)?;
        assert_eq!(guard.refresh(OWNER), Err(Denial::Unauthorized));
        assert_eq!(
            guard.finish(&first, LIVE, first.deadline()),
            Err(Denial::Unauthorized)
        );
        assert_eq!(
            start(&mut guard, OTHER, now).err(),
            Some(Denial::Unauthorized)
        );
        Ok(())
    }

    #[test]
    fn newer_revocation_closes_all_waits_and_blocks_delayed_authority() -> Result<(), Denial> {
        let now = Instant::now();
        let mut guard = Guard::new(OWNER)?;
        let first = start(&mut guard, LIVE, now)?;
        let sibling = start(&mut guard, OTHER, now)?;
        let revoked = Access {
            auth_generation: Some(405),
            ..OWNER
        };
        guard.revoke(revoked)?;
        assert!(first.revocation().has_changed().is_err());
        assert!(sibling.revocation().has_changed().is_err());

        for access in [OWNER, revoked] {
            assert_eq!(guard.refresh(access), Err(Denial::Unauthorized));
            let live = Binding { access, ..LIVE };
            assert_eq!(
                start(&mut guard, live, now).err(),
                Some(Denial::Unauthorized)
            );
        }
        let renewed = Access {
            auth_generation: Some(406),
            ..OWNER
        };
        guard.refresh(renewed)?;
        let live = Binding {
            access: renewed,
            ..LIVE
        };
        let wait = start(&mut guard, live, now)?;
        assert_eq!(guard.revoke(revoked), Err(Denial::Unauthorized));
        assert_eq!(
            guard.finish(&wait, live, now),
            Ok(Completion::BeforeDeadline)
        );
        Ok(())
    }

    #[test]
    fn missing_revocation_generation_only_closes_the_matching_scope() -> Result<(), Denial> {
        for auth_generation in [None, Some(0)] {
            let mut guard = Guard::new(OWNER)?;
            let wait = start(&mut guard, LIVE, Instant::now())?;
            let missing = Access {
                auth_generation,
                ..OWNER
            };
            let foreign = Access {
                tenant_id: 1,
                ..missing
            };
            assert_eq!(guard.revoke(foreign), Err(Denial::Unauthorized));
            assert!(wait.revocation().has_changed().is_ok());
            assert_eq!(guard.revoke(missing), Err(Denial::Unauthorized));
            assert!(wait.revocation().has_changed().is_err());
            assert_eq!(guard.refresh(OWNER), Err(Denial::Unauthorized));
        }
        Ok(())
    }

    #[test]
    fn missing_authority_at_delivery_evicts_sibling_waits_too() -> Result<(), Denial> {
        for auth_generation in [None, Some(0)] {
            let now = Instant::now();
            let mut guard = Guard::new(OWNER)?;
            let first = start(&mut guard, LIVE, now)?;
            let second = start(&mut guard, OTHER, now)?;
            let missing = Binding {
                access: Access {
                    auth_generation,
                    ..OWNER
                },
                ..LIVE
            };
            assert_eq!(
                guard.finish(&first, missing, now),
                Err(Denial::Unauthorized)
            );
            assert!(first.revocation().has_changed().is_err());
            assert!(second.revocation().has_changed().is_err());
            assert_eq!(guard.refresh(OWNER), Err(Denial::Unauthorized));
        }
        Ok(())
    }

    #[test]
    fn generation_change_closes_all_waits_and_rejects_delayed_events() -> Result<(), Denial> {
        let now = Instant::now();
        let mut guard = Guard::new(OWNER)?;
        let old = start(&mut guard, LIVE, now)?;
        let sibling = start(&mut guard, OTHER, now)?;
        let access = Access {
            auth_generation: Some(u64::MAX),
            ..OWNER
        };
        guard.refresh(access)?;
        assert!(old.revocation().has_changed().is_err());
        assert!(sibling.revocation().has_changed().is_err());
        let live = Binding { access, ..LIVE };
        let new = start(&mut guard, live, now)?;
        assert_eq!(guard.refresh(OWNER), Err(Denial::Unauthorized));
        assert_eq!(guard.revoke(OWNER), Err(Denial::Unauthorized));
        assert_eq!(guard.finish(&old, LIVE, now), Err(Denial::Unauthorized));
        assert_eq!(guard.finish(&old, live, now), Err(Denial::Unauthorized));
        assert_eq!(
            guard.finish(&new, live, now),
            Ok(Completion::BeforeDeadline)
        );
        Ok(())
    }

    #[test]
    fn device_revocation_and_reenrollment_are_scoped_and_monotonic() -> Result<(), Denial> {
        let now = Instant::now();
        let mut guard = Guard::new(OWNER)?;
        let old = start(&mut guard, LIVE, now)?;
        let sibling = start(&mut guard, OTHER, now)?;
        guard.refresh_binding(LIVE, false)?;
        assert!(old.revocation().has_changed().is_ok());
        guard.refresh_binding(LIVE, true)?;
        assert!(old.revocation().has_changed().is_err());
        assert_eq!(
            guard.refresh_binding(LIVE, false),
            Err(Denial::Unauthorized)
        );
        assert_eq!(
            start(&mut guard, LIVE, now).err(),
            Some(Denial::Unauthorized)
        );
        let live = Binding {
            enrollment_generation: 607,
            ..LIVE
        };
        let new = start(&mut guard, live, now)?;
        assert_eq!(guard.refresh_binding(LIVE, true), Err(Denial::Unauthorized));
        assert!(new.revocation().has_changed().is_ok());
        let next = Binding {
            enrollment_generation: 608,
            ..LIVE
        };
        guard.refresh_binding(next, false)?;
        assert!(new.revocation().has_changed().is_err());
        assert_eq!(
            start(&mut guard, live, now).err(),
            Some(Denial::Unauthorized)
        );
        assert!(sibling.revocation().has_changed().is_ok());
        assert_eq!(
            guard.finish(&sibling, OTHER, now),
            Ok(Completion::BeforeDeadline)
        );
        Ok(())
    }

    #[test]
    fn device_revocation_during_owner_revocation_survives_renewal() -> Result<(), Denial> {
        let mut guard = Guard::new(OWNER)?;
        let now = Instant::now();
        let wait = start(&mut guard, LIVE, now)?;
        guard.revoke(OWNER)?;
        assert!(wait.revocation().has_changed().is_err());
        guard.refresh_binding(LIVE, true)?;
        guard.refresh_binding(LIVE, true)?;
        assert_eq!(guard.refresh(OWNER), Err(Denial::Unauthorized));
        assert_eq!(
            start(&mut guard, OTHER, now).err(),
            Some(Denial::Unauthorized)
        );

        let access = Access {
            auth_generation: Some(405),
            ..OWNER
        };
        guard.refresh(access)?;
        let revoked = Binding { access, ..LIVE };
        assert_eq!(
            start(&mut guard, revoked, now).err(),
            Some(Denial::Unauthorized)
        );
        let sibling = start(&mut guard, Binding { access, ..OTHER }, now)?;
        let renewed = Binding {
            enrollment_generation: 607,
            ..revoked
        };
        let _wait = start(&mut guard, renewed, now)?;
        assert!(sibling.revocation().has_changed().is_ok());
        Ok(())
    }

    #[test]
    fn device_revocation_with_missing_authority_survives_owner_renewal() -> Result<(), Denial> {
        let now = Instant::now();
        for auth_generation in [None, Some(0)] {
            let mut guard = Guard::new(OWNER)?;
            let sibling = start(&mut guard, OTHER, now)?;
            let mut missing = LIVE;
            missing.access.auth_generation = auth_generation;
            let mut foreign = missing;
            foreign.access.tenant_id = 1;
            assert_eq!(
                guard.refresh_binding(foreign, true),
                Err(Denial::Unauthorized)
            );
            assert!(sibling.revocation().has_changed().is_ok());
            let wait = start(&mut guard, LIVE, now)?;
            assert_eq!(
                guard.refresh_binding(missing, true),
                Err(Denial::Unauthorized)
            );
            assert!(wait.revocation().has_changed().is_err());
            assert!(sibling.revocation().has_changed().is_err());
            assert_eq!(guard.refresh(OWNER), Err(Denial::Unauthorized));

            let access = Access {
                auth_generation: Some(405),
                ..OWNER
            };
            guard.refresh(access)?;
            let revoked = Binding { access, ..LIVE };
            assert_eq!(
                start(&mut guard, revoked, now).err(),
                Some(Denial::Unauthorized)
            );
            let _sibling = start(&mut guard, Binding { access, ..OTHER }, now)?;
            let renewed = Binding {
                enrollment_generation: 607,
                ..revoked
            };
            let _wait = start(&mut guard, renewed, now)?;
        }
        Ok(())
    }

    #[test]
    fn delayed_reenrollment_closes_only_the_old_device_wait() -> Result<(), Denial> {
        let mut guard = Guard::new(OWNER)?;
        let now = Instant::now();
        let access = Access {
            auth_generation: Some(405),
            ..OWNER
        };
        guard.refresh(access)?;
        let current = Binding { access, ..LIVE };
        let wait = start(&mut guard, current, now)?;
        let sibling = start(&mut guard, Binding { access, ..OTHER }, now)?;
        let delayed = Binding {
            enrollment_generation: 607,
            ..LIVE
        };
        let mut foreign = delayed;
        foreign.access.mailbox_id += 1;
        assert_eq!(
            guard.refresh_binding(foreign, false),
            Err(Denial::Unauthorized)
        );
        assert!(wait.revocation().has_changed().is_ok());
        assert_eq!(
            guard.refresh_binding(delayed, false),
            Err(Denial::Unauthorized)
        );
        assert!(wait.revocation().has_changed().is_err());
        assert_eq!(guard.finish(&wait, current, now), Err(Denial::Unauthorized));
        assert_eq!(
            start(&mut guard, current, now).err(),
            Some(Denial::Unauthorized)
        );
        let _replacement = start(&mut guard, Binding { access, ..delayed }, now)?;
        assert!(sibling.revocation().has_changed().is_ok());
        Ok(())
    }

    #[test]
    fn delayed_device_revocation_survives_owner_renewal_until_reenrollment() -> Result<(), Denial> {
        let mut guard = Guard::new(OWNER)?;
        let now = Instant::now();
        guard.refresh_binding(LIVE, false)?;
        let access = Access {
            auth_generation: Some(405),
            ..OWNER
        };
        guard.refresh(access)?;
        let current = Binding { access, ..LIVE };
        let wait = start(&mut guard, current, now)?;
        let sibling = start(&mut guard, Binding { access, ..OTHER }, now)?;

        guard.refresh_binding(LIVE, true)?;
        assert!(wait.revocation().has_changed().is_err());
        assert_eq!(
            start(&mut guard, current, now).err(),
            Some(Denial::Unauthorized)
        );
        let renewed = Binding {
            enrollment_generation: 607,
            ..current
        };
        let replacement = start(&mut guard, renewed, now)?;
        assert_eq!(guard.refresh_binding(LIVE, true), Err(Denial::Unauthorized));
        assert!(sibling.revocation().has_changed().is_ok());
        assert_eq!(
            guard.finish(&replacement, renewed, now),
            Ok(Completion::BeforeDeadline)
        );
        Ok(())
    }

    #[test]
    fn owner_renewal_does_not_restore_a_revoked_device() -> Result<(), Denial> {
        let now = Instant::now();
        let mut guard = Guard::new(OWNER)?;
        guard.refresh_binding(LIVE, true)?;
        guard.revoke(OWNER)?;
        let access = Access {
            auth_generation: Some(405),
            ..OWNER
        };
        guard.refresh(access)?;
        let revoked = Binding { access, ..LIVE };
        assert_eq!(
            start(&mut guard, revoked, now).err(),
            Some(Denial::Unauthorized)
        );
        let allowed = Binding { access, ..OTHER };
        let wait = start(&mut guard, allowed, now)?;
        assert_eq!(
            guard.finish(&wait, allowed, wait.deadline() + Duration::from_secs(1)),
            Ok(Completion::HeartbeatElapsed)
        );
        Ok(())
    }

    #[test]
    fn capacity_never_discards_a_device_revocation() -> Result<(), Denial> {
        let mut guard = Guard::new(OWNER)?;
        for device_id in 1..=MAX_DEVICES as i64 {
            guard.refresh_binding(Binding { device_id, ..LIVE }, true)?;
        }
        let overflow = Binding {
            device_id: i64::MAX,
            ..LIVE
        };
        let now = Instant::now();
        assert_eq!(
            start(&mut guard, overflow, now).err(),
            Some(Denial::Capacity)
        );
        assert_eq!(
            start(&mut guard, LIVE, now).err(),
            Some(Denial::Unauthorized)
        );
        Ok(())
    }

    #[test]
    fn debug_omits_scope_generations_and_folder_ids() -> Result<(), Denial> {
        let mut guard = Guard::new(OWNER)?;
        let sub = folder(LIVE, "inbox");
        let wait = guard.admit(LIVE, 60, &[sub], Instant::now())?;
        assert_eq!(
            format!("{OWNER:?} {LIVE:?} {sub:?} {wait:?}"),
            "Access([redacted]) Binding([redacted]) Subscription([redacted]) Waiter([redacted])"
        );
        Ok(())
    }
}
