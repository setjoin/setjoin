//! Process-local RFC 2177 watcher slots. Share one guard across listeners.
//! Register once per authenticated session and share that handle across its
//! connections. Only a fresh authentication may obtain another session ID.
//!
//! Acquire before subscribing, arm the absolute transport deadline, recheck
//! each push against fresh authority and release on DONE or disconnect.
//! The host serializes output with revocation and closes stale transports.
//! Use milliseconds from one monotonic origin, including for periodic sweeps.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::evaluate;
use crate::connection_budget::MAX_CONNECTIONS;
pub use crate::idle_session_cap_guard::MAX_DWELL_MS;
pub use crate::notify_event_guard::{Acl, Folder};
use crate::shared_namespace::Permission;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_watchers: usize,
    pub max_per_tenant: usize,
    pub max_per_user: usize,
    pub max_per_session: usize,
    pub dwell_ms: i64,
}

/// Opaque, never reused, including across guard instances.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SessionId(u64);

/// Exact selected folder, including tenant, recipient, mailbox and tag.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub folder: Folder,
    pub session_id: SessionId,
    pub generation: u64,
}

/// Independent host evidence for the requested binding. Supply no ACL for
/// missing or ambiguous grants. Revocation remains authoritative even then.
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub session_revoked: bool,
    pub eligible: bool,
    pub acl: Option<Acl<'a>>,
}

impl Snapshot<'_> {
    fn readable(&self) -> bool {
        let Some(acl) = &self.acl else {
            return false;
        };
        if !self.eligible || acl.folder != self.binding.folder {
            return false;
        }
        let rights = evaluate(acl.grant, acl.negative_rights);
        rights.allows(Permission::Lookup) && rights.allows(Permission::Read)
    }
}

/// No identifiers, grants, occupancy or client text in denials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    AccessDenied,
    SessionRevoked,
    InvalidTime,
    ClockRegressed,
    Overflow,
    Unavailable,
    SessionLimit,
    UserLimit,
    TenantLimit,
    GlobalLimit,
    DwellExpired,
    Closed,
}

struct Watcher {
    binding: Binding,
    deadline_ms: i64,
}

#[derive(Default)]
struct State {
    watchers: HashMap<u64, Watcher>,
    last_id: u64,
    now_ms: i64,
}

impl State {
    // Derive every count from the same bounded set. No separate user or
    // tenant buckets survive release, and expired peers never consume slots.
    fn reserve_slot(&mut self, binding: Binding, policy: Policy, now_ms: i64) -> Result<(), Error> {
        let mut global = 0_usize;
        let mut tenant = 0_usize;
        let mut user = 0_usize;
        let mut session = 0_usize;
        for peer in self.watchers.values().filter(|w| now_ms < w.deadline_ms) {
            global = global.checked_add(1).ok_or(Error::Overflow)?;
            if peer.binding.folder.tenant_id != binding.folder.tenant_id {
                continue;
            }
            tenant = tenant.checked_add(1).ok_or(Error::Overflow)?;
            if peer.binding.folder.key.user_id != binding.folder.key.user_id {
                continue;
            }
            user = user.checked_add(1).ok_or(Error::Overflow)?;
            if peer.binding.session_id == binding.session_id {
                session = session.checked_add(1).ok_or(Error::Overflow)?;
            }
        }
        if session >= policy.max_per_session {
            return Err(Error::SessionLimit);
        }
        if user >= policy.max_per_user {
            return Err(Error::UserLimit);
        }
        if tenant >= policy.max_per_tenant {
            return Err(Error::TenantLimit);
        }
        if global >= policy.max_watchers {
            return Err(Error::GlobalLimit);
        }
        // Reserve before changing any records. Removing a hash table entry
        // does not guarantee an insertion slot for a different key.
        self.watchers
            .try_reserve(1)
            .map_err(|_| Error::Unavailable)?;
        if global < self.watchers.len() {
            self.sweep(now_ms);
        }
        Ok(())
    }

    fn sweep(&mut self, now_ms: i64) {
        self.watchers.retain(|_, w| now_ms < w.deadline_ms);
        self.now_ms = now_ms;
    }
}

#[derive(Clone)]
pub struct IdleWatcherCapGuard {
    policy: Policy,
    state: Arc<Mutex<State>>,
}

impl IdleWatcherCapGuard {
    pub fn new(policy: Policy) -> Result<Self, Error> {
        // A saturated tenant must leave capacity for another tenant.
        if !(1..=MAX_CONNECTIONS).contains(&policy.max_watchers)
            || !(1..policy.max_watchers).contains(&policy.max_per_tenant)
            || !(1..=policy.max_per_tenant).contains(&policy.max_per_user)
            || !(1..=policy.max_per_user).contains(&policy.max_per_session)
            || !(1..=MAX_DWELL_MS).contains(&policy.dwell_ms)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            policy,
            state: Arc::default(),
        })
    }

    /// Use verified principal data only. Registration retains no table entry.
    pub fn register(
        &self,
        tenant_id: i64,
        user_id: i64,
        generation: u64,
    ) -> Result<Session, Error> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        if tenant_id <= 0 || user_id <= 0 || generation == 0 {
            return Err(Error::AccessDenied);
        }
        let id = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Overflow)?;
        Ok(Session {
            guard: self.clone(),
            tenant_id,
            user_id,
            generation,
            id: SessionId(id),
            revoked: AtomicBool::new(false),
        })
    }

    fn at(&self, now_ms: i64) -> Result<MutexGuard<'_, State>, Error> {
        let state = self.state.lock().map_err(|_| Error::Unavailable)?;
        if now_ms < state.now_ms {
            return Err(Error::ClockRegressed);
        }
        Ok(state)
    }

    // A poisoned guard stays closed. Cleanup must still be able to run.
    fn cleanup(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn evict_expired(&self, now_ms: i64) -> Result<(), Error> {
        validate_time(now_ms)?;
        self.at(now_ms)?.sweep(now_ms);
        Ok(())
    }
}

fn validate_time(now_ms: i64) -> Result<(), Error> {
    if now_ms < 0 {
        return Err(Error::InvalidTime);
    }
    Ok(())
}

/// The latch lives with the session, independent of the watcher table. A
/// released or evicted watch can never erase it or revive the session ID.
pub struct Session {
    guard: IdleWatcherCapGuard,
    tenant_id: i64,
    user_id: i64,
    generation: u64,
    id: SessionId,
    revoked: AtomicBool,
}

impl Session {
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Registry callback, including between watches. No clock or ACL required.
    pub fn revoke(&self) {
        // Serialize the transition with the final live check and insertion.
        let mut state = self.guard.cleanup();
        self.revoked.store(true, Ordering::Release);
        state
            .watchers
            .retain(|_, w| w.binding.session_id != self.id);
    }

    fn ensure_live(&self) -> Result<(), Error> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(Error::SessionRevoked);
        }
        Ok(())
    }

    fn verify_binding(&self, binding: Binding, snapshot: &Snapshot<'_>) -> Result<(), Error> {
        self.ensure_live()?;
        let folder = binding.folder;
        if binding != snapshot.binding
            || binding.session_id != self.id
            || binding.generation != self.generation
            || folder.tenant_id != self.tenant_id
            || folder.key.user_id != self.user_id
            || folder.key.mailbox_id <= 0
            || folder.key.tag_id <= 0
        {
            return Err(Error::AccessDenied);
        }
        if snapshot.session_revoked {
            self.revoke();
            return Err(Error::SessionRevoked);
        }
        Ok(())
    }

    /// Charge all levels atomically across mailboxes and tags.
    pub fn acquire(
        &self,
        binding: Binding,
        snapshot: Snapshot<'_>,
        now_ms: i64,
    ) -> Result<Lease<'_>, Error> {
        self.verify_binding(binding, &snapshot)?;
        validate_time(now_ms)?;
        let policy = self.guard.policy;
        let deadline_ms = now_ms.checked_add(policy.dwell_ms).ok_or(Error::Overflow)?;
        if !snapshot.readable() {
            return Err(Error::AccessDenied);
        }
        let mut state = self.guard.at(now_ms)?;
        self.ensure_live()?;
        let id = state.last_id.checked_add(1).ok_or(Error::Overflow)?;
        state.reserve_slot(binding, policy, now_ms)?;
        state.watchers.insert(
            id,
            Watcher {
                binding,
                deadline_ms,
            },
        );
        state.last_id = id;
        state.now_ms = now_ms;
        Ok(Lease {
            session: self,
            id,
            binding,
            deadline_ms,
        })
    }
}

/// A unique command ID protects replacement watchers from late cleanup.
#[must_use = "keep the watcher lease until IDLE ends"]
pub struct Lease<'a> {
    session: &'a Session,
    id: u64,
    binding: Binding,
    deadline_ms: i64,
}

impl Lease<'_> {
    /// Exclusive deadline. Pushes never renew the watcher.
    pub fn deadline_ms(&self) -> i64 {
        self.deadline_ms
    }

    pub fn check_push(&self, snapshot: Snapshot<'_>, now_ms: i64) -> Result<(), Error> {
        self.session.verify_binding(self.binding, &snapshot)?;
        validate_time(now_ms)?;
        if !snapshot.readable() {
            self.remove();
            return Err(Error::AccessDenied);
        }
        let mut state = self.session.guard.at(now_ms)?;
        self.session.ensure_live()?;
        let watcher = state.watchers.get(&self.id).ok_or(Error::Closed)?;
        if watcher.binding != self.binding {
            return Err(Error::Closed);
        }
        if now_ms >= watcher.deadline_ms {
            state.watchers.remove(&self.id);
            state.now_ms = now_ms;
            return Err(Error::DwellExpired);
        }
        state.now_ms = now_ms;
        Ok(())
    }

    fn remove(&self) {
        self.session.guard.cleanup().watchers.remove(&self.id);
    }

    pub fn release(self) {
        drop(self);
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.remove();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{idle_notify::FolderKey, shared_namespace::Grant};
    use std::sync::Barrier;

    const POLICY: Policy = Policy {
        max_watchers: 5,
        max_per_tenant: 4,
        max_per_user: 3,
        max_per_session: 2,
        dwell_ms: MAX_DWELL_MS,
    };

    fn target(session: &Session, mailbox_id: i64) -> Binding {
        Binding {
            session_id: session.id(),
            generation: session.generation,
            folder: Folder {
                tenant_id: session.tenant_id,
                key: FolderKey {
                    user_id: session.user_id,
                    mailbox_id,
                    tag_id: 7,
                },
            },
        }
    }

    fn acl(binding: Binding) -> Acl<'static> {
        Acl {
            folder: binding.folder,
            grant: Grant::Active(&[Permission::Lookup, Permission::Read]),
            negative_rights: "",
        }
    }

    fn current(binding: Binding) -> Snapshot<'static> {
        Snapshot {
            binding,
            session_revoked: false,
            eligible: true,
            acl: Some(acl(binding)),
        }
    }

    fn revoked(binding: Binding) -> Snapshot<'static> {
        Snapshot {
            binding,
            session_revoked: true,
            eligible: false,
            acl: None,
        }
    }

    fn start(session: &Session, mailbox: i64, now: i64) -> Result<Lease<'_>, Error> {
        let binding = target(session, mailbox);
        session.acquire(binding, current(binding), now)
    }

    #[test]
    fn rejects_invalid_policies_without_clamping() {
        assert_eq!(MAX_DWELL_MS, 1_740_000);
        for policy in [
            Policy {
                max_watchers: 0,
                ..POLICY
            },
            Policy {
                max_watchers: MAX_CONNECTIONS + 1,
                ..POLICY
            },
            Policy {
                max_per_tenant: 0,
                ..POLICY
            },
            Policy {
                max_per_tenant: POLICY.max_watchers,
                ..POLICY
            },
            Policy {
                max_per_user: 0,
                ..POLICY
            },
            Policy {
                max_per_user: 5,
                ..POLICY
            },
            Policy {
                max_per_session: 0,
                ..POLICY
            },
            Policy {
                max_per_session: 4,
                ..POLICY
            },
            Policy {
                dwell_ms: -1,
                ..POLICY
            },
            Policy {
                dwell_ms: 0,
                ..POLICY
            },
            Policy {
                dwell_ms: MAX_DWELL_MS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                IdleWatcherCapGuard::new(policy),
                Err(Error::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn limits_span_mailboxes_and_release_together() -> Result<(), Error> {
        let guard = IdleWatcherCapGuard::new(POLICY)?;
        let a = guard.register(1, 1, 1)?;
        let b = guard.clone().register(1, 1, 2)?;
        let c = guard.register(1, 2, 1)?;
        let d = guard.register(2, 1, 1)?;
        let first = start(&a, 1, 0)?;
        let second = start(&a, 2, 0)?;
        assert_eq!(start(&a, 3, 0).err(), Some(Error::SessionLimit));
        let third = start(&b, 1, 0)?;
        assert_eq!(start(&b, 2, 0).err(), Some(Error::UserLimit));
        let fourth = start(&c, 1, 0)?;
        assert_eq!(start(&c, 2, 0).err(), Some(Error::TenantLimit));
        let fifth = start(&d, 1, 0)?;
        assert_eq!(start(&d, 2, 0).err(), Some(Error::GlobalLimit));
        first.release();
        let replacement = start(&a, 3, 0)?;
        drop(second);
        let other = start(&d, 2, 0)?;
        drop((third, fourth, fifth, replacement, other));
        assert!(guard.at(0)?.watchers.is_empty());
        Ok(())
    }

    #[test]
    fn concurrent_admission_cannot_spend_the_last_slot_twice() -> Result<(), Error> {
        let guard = IdleWatcherCapGuard::new(Policy {
            max_per_session: 1,
            ..POLICY
        })?;
        let session = guard.register(1, 2, 3)?;
        let barrier = Barrier::new(2);
        let attempt = || {
            barrier.wait();
            start(&session, 1, 0)
        };
        std::thread::scope(|threads| {
            let peer = threads.spawn(attempt);
            let local = attempt();
            assert!(matches!(
                (local, peer.join()),
                (Ok(_), Ok(Err(Error::SessionLimit))) | (Err(Error::SessionLimit), Ok(Ok(_)))
            ));
        });
        assert!(guard.at(0)?.watchers.is_empty());
        Ok(())
    }

    #[test]
    fn invalid_or_foreign_evidence_cannot_latch_or_probe_capacity() -> Result<(), Error> {
        let guard = IdleWatcherCapGuard::new(Policy {
            max_per_session: 1,
            ..POLICY
        })?;
        for (tenant, user, generation) in [(0, 1, 1), (1, -1, 1), (1, 1, 0)] {
            assert_eq!(
                guard.register(tenant, user, generation).err(),
                Some(Error::AccessDenied)
            );
        }
        let session = guard.register(1, 2, 3)?;
        let other = guard.register(1, 2, 3)?;
        let b = target(&session, 4);
        let live = start(&session, 4, 10)?;
        let mut tenant = b;
        tenant.folder.tenant_id = 2;
        let mut user = b;
        user.folder.key.user_id = 3;
        let mut tag = b;
        tag.folder.key.tag_id = 0;
        for bad in [
            tenant,
            user,
            tag,
            target(&session, 0),
            target(&other, 4),
            Binding { generation: 4, ..b },
        ] {
            assert_eq!(
                session.acquire(bad, revoked(bad), 10).err(),
                Some(Error::AccessDenied)
            );
            assert_eq!(live.check_push(revoked(bad), 10), Err(Error::AccessDenied));
        }
        let foreign = target(&session, 5);
        assert_eq!(
            session.acquire(b, revoked(foreign), 10).err(),
            Some(Error::AccessDenied)
        );
        assert_eq!(
            live.check_push(revoked(foreign), 10),
            Err(Error::AccessDenied)
        );
        for denied in [
            Snapshot {
                eligible: false,
                ..current(b)
            },
            Snapshot {
                acl: None,
                ..current(b)
            },
            Snapshot {
                acl: Some(acl(foreign)),
                ..current(b)
            },
            Snapshot {
                acl: Some(Acl {
                    grant: Grant::Revoked,
                    ..acl(b)
                }),
                ..current(b)
            },
        ] {
            assert_eq!(
                session.acquire(b, denied, 10).err(),
                Some(Error::AccessDenied)
            );
        }
        for negative_rights in ["-r", "-l", "-?", "-\u{115f}", "-\u{fe00}", "-rrrrrrrrrrrr"] {
            let denied = Snapshot {
                acl: Some(Acl {
                    negative_rights,
                    ..acl(b)
                }),
                ..current(b)
            };
            assert_eq!(
                session.acquire(b, denied, 10).err(),
                Some(Error::AccessDenied)
            );
        }
        live.check_push(current(b), 10)
    }

    #[test]
    fn revocation_wins_over_time_eligibility_acl_and_capacity() -> Result<(), Error> {
        let guard = IdleWatcherCapGuard::new(POLICY)?;
        let survivor = guard.register(1, 2, 3)?;
        let peer = start(&survivor, 4, 10)?;
        for now in [-1, 9, i64::MAX] {
            let session = guard.register(1, 2, 3)?;
            let first = start(&session, 4, 10)?;
            let second = start(&session, 5, 10)?;
            let b = target(&session, 4);
            assert_eq!(
                session.acquire(b, revoked(b), now).err(),
                Some(Error::SessionRevoked)
            );
            assert_eq!(guard.at(10)?.watchers.len(), 1);
            assert_eq!(
                second.check_push(current(target(&session, 5)), -1),
                Err(Error::SessionRevoked)
            );
            drop((first, second));
            let denied = Snapshot {
                eligible: false,
                ..current(b)
            };
            assert_eq!(
                session.acquire(b, denied, -1).err(),
                Some(Error::SessionRevoked)
            );
            assert_eq!(
                start(&session, 6, i64::MAX).err(),
                Some(Error::SessionRevoked)
            );
            assert_eq!(start(&session, 4, 10).err(), Some(Error::SessionRevoked));
        }
        peer.check_push(current(target(&survivor, 4)), 10)
    }

    #[test]
    fn revocation_before_first_admission_survives_sweeps_and_reauthentication() -> Result<(), Error>
    {
        let guard = IdleWatcherCapGuard::new(POLICY)?;
        let session = guard.register(1, 2, 3)?;
        let b = target(&session, 4);
        assert_eq!(
            session.acquire(b, revoked(b), -1).err(),
            Some(Error::SessionRevoked)
        );
        guard.evict_expired(MAX_DWELL_MS)?;
        let fresh = guard.register(1, 2, 3)?;
        let live = start(&fresh, 4, MAX_DWELL_MS)?;
        assert_eq!(
            start(&session, 4, MAX_DWELL_MS).err(),
            Some(Error::SessionRevoked)
        );
        assert_eq!(
            fresh.acquire(b, current(b), MAX_DWELL_MS).err(),
            Some(Error::AccessDenied)
        );
        live.check_push(current(target(&fresh, 4)), MAX_DWELL_MS)
    }

    #[test]
    fn even_an_evicted_lease_observes_terminal_evidence() -> Result<(), Error> {
        let guard = IdleWatcherCapGuard::new(POLICY)?;
        let session = guard.register(1, 2, 3)?;
        let old = start(&session, 4, 0)?;
        guard.evict_expired(MAX_DWELL_MS)?;
        let next = start(&session, 5, MAX_DWELL_MS)?;
        assert_eq!(
            old.check_push(revoked(target(&session, 4)), -1),
            Err(Error::SessionRevoked)
        );
        assert_eq!(
            next.check_push(current(target(&session, 5)), MAX_DWELL_MS),
            Err(Error::SessionRevoked)
        );
        assert!(guard.at(MAX_DWELL_MS)?.watchers.is_empty());
        let unused = guard.register(1, 2, 3)?;
        unused.revoke();
        unused.revoke();
        assert_eq!(start(&unused, 4, -1).err(), Some(Error::SessionRevoked));
        Ok(())
    }

    #[test]
    fn expiry_is_absolute_and_late_drop_cannot_remove_replacement() -> Result<(), Error> {
        let guard = IdleWatcherCapGuard::new(Policy {
            max_per_session: 1,
            dwell_ms: 5,
            ..POLICY
        })?;
        let session = guard.register(1, 2, 3)?;
        let b = target(&session, 4);
        let old = start(&session, 4, 10)?;
        assert_eq!(old.deadline_ms(), 15);
        old.check_push(current(b), 14)?;
        guard.evict_expired(14)?;
        assert_eq!(start(&session, 4, 14).err(), Some(Error::SessionLimit));
        let next = start(&session, 4, 15)?;
        assert_eq!(old.check_push(current(b), 15), Err(Error::Closed));
        old.release();
        next.check_push(current(b), 19)?;
        assert_eq!(next.check_push(current(b), 20), Err(Error::DwellExpired));
        let last = start(&session, 4, 20)?;
        guard.evict_expired(25)?;
        assert_eq!(last.check_push(current(b), 25), Err(Error::Closed));
        assert!(guard.at(25)?.watchers.is_empty());
        Ok(())
    }

    #[test]
    fn clock_and_overflow_errors_preserve_state_and_acl_loss_closes_only_one_lease(
    ) -> Result<(), Error> {
        let guard = IdleWatcherCapGuard::new(POLICY)?;
        let session = guard.register(1, 2, 3)?;
        let b = target(&session, 4);
        let live = start(&session, 4, 10)?;
        assert_eq!(start(&session, 4, -1).err(), Some(Error::InvalidTime));
        assert_eq!(start(&session, 4, i64::MAX).err(), Some(Error::Overflow));
        assert_eq!(guard.evict_expired(-1), Err(Error::InvalidTime));
        assert_eq!(guard.evict_expired(9), Err(Error::ClockRegressed));
        assert_eq!(live.check_push(current(b), 9), Err(Error::ClockRegressed));
        let denied = || Snapshot {
            acl: None,
            ..current(b)
        };
        assert_eq!(live.check_push(denied(), -1), Err(Error::InvalidTime));
        live.check_push(current(b), 10)?;
        assert_eq!(live.check_push(denied(), 10), Err(Error::AccessDenied));
        let next = start(&session, 4, 10)?;
        assert_eq!(live.check_push(current(b), 10), Err(Error::Closed));
        guard.at(10)?.last_id = u64::MAX;
        assert_eq!(
            start(&session, 4, MAX_DWELL_MS + 10).err(),
            Some(Error::Overflow)
        );
        next.check_push(current(b), 10)
    }
}
