//! Process-local RFC 2177 command leases. Share one guard across listeners.
//! Acquire before subscribing or sending the continuation. Use milliseconds
//! from one monotonic origin and arm absolute socket timers for both phases.
//! The client sends DONE. Only a new admission can renew IDLE.
//!
//! The host serializes fresh authorization, revocation and output, cancels
//! affected transports on revocation or timeout, and drops the lease on
//! disconnect. No guard lock spans I/O.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::evaluate;
use crate::connection_budget::MAX_CONNECTIONS;
pub use crate::notify_event_guard::{Acl, Folder};
use crate::shared_namespace::Permission;
use std::{
    collections::{hash_map::Entry, HashMap},
    sync::{Arc, Mutex, MutexGuard},
};

pub const MAX_DWELL_MS: i64 = 29 * 60 * 1000;
/// Leave the tagged completion within the listener's 30-minute read limit.
pub const MAX_DONE_TIMEOUT_MS: i64 = 60 * 1000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_sessions: usize,
    pub max_per_tenant: usize,
    pub max_per_user: usize,
    pub dwell_ms: i64,
    pub done_timeout_ms: i64,
}

/// From the authenticated principal and selection, never client arguments.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub user_id: i64,
    pub selected: Option<Folder>,
}

/// Current host decision. Deny on missing, ambiguous or ineligible authority.
/// Only an eligible authenticated connection may supply either allow case.
pub enum Access<'a> {
    Denied,
    Unselected,
    Selected(Acl<'a>),
}

impl Scope {
    fn valid(self) -> bool {
        self.tenant_id > 0
            && self.user_id > 0
            && self.selected.is_none_or(|folder| {
                folder.tenant_id == self.tenant_id
                    && folder.key.user_id == self.user_id
                    && folder.key.mailbox_id > 0
                    && folder.key.tag_id > 0
            })
    }

    fn allows(self, access: Access<'_>) -> bool {
        match (self.selected, access) {
            (None, Access::Unselected) => true,
            (Some(folder), Access::Selected(acl)) if acl.folder == folder => {
                let rights = evaluate(acl.grant, acl.negative_rights);
                rights.allows(Permission::Lookup) && rights.allows(Permission::Read)
            }
            _ => false,
        }
    }
}

/// No principal, folder, counters or client text in denials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    AccessDenied,
    InvalidTime,
    ClockRegressed,
    Overflow,
    Unavailable,
    UserLimit,
    TenantLimit,
    SessionLimit,
    Closed,
    InvalidPhase,
    DwellExpired,
    DoneTimeout,
}

#[derive(Clone, Copy)]
enum Phase {
    Idling,
    AwaitingAck,
}

struct Session {
    scope: Scope,
    phase: Phase,
    deadline_ms: i64,
}

#[derive(Default)]
struct State {
    sessions: HashMap<u64, Session>,
    last_id: u64,
    now_ms: i64,
}

fn validate_time(now_ms: i64) -> Result<(), Error> {
    if now_ms < 0 {
        return Err(Error::InvalidTime);
    }
    Ok(())
}

#[derive(Clone)]
pub struct IdleSessionCapGuard {
    policy: Policy,
    state: Arc<Mutex<State>>,
}

impl IdleSessionCapGuard {
    pub fn new(policy: Policy) -> Result<Self, Error> {
        // Even a saturated tenant must leave space for another tenant.
        if !(1..=MAX_CONNECTIONS).contains(&policy.max_sessions)
            || !(1..policy.max_sessions).contains(&policy.max_per_tenant)
            || !(1..=policy.max_per_tenant).contains(&policy.max_per_user)
            || !(1..=MAX_DWELL_MS).contains(&policy.dwell_ms)
            || !(1..=MAX_DONE_TIMEOUT_MS).contains(&policy.done_timeout_ms)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            policy,
            state: Arc::new(Mutex::new(State::default())),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, Error> {
        self.state.lock().map_err(|_| Error::Unavailable)
    }

    fn at(&self, now_ms: i64) -> Result<MutexGuard<'_, State>, Error> {
        let state = self.lock()?;
        if now_ms < state.now_ms {
            return Err(Error::ClockRegressed);
        }
        Ok(state)
    }

    /// Count both phases against both caps, across all folders. A silent
    /// expired peer cannot prevent admission even before a scheduled sweep.
    pub fn acquire(&self, scope: Scope, access: Access<'_>, now_ms: i64) -> Result<Lease, Error> {
        validate_time(now_ms)?;
        let deadline_ms = now_ms
            .checked_add(self.policy.dwell_ms)
            .ok_or(Error::Overflow)?;
        if !scope.valid() || !scope.allows(access) {
            return Err(Error::AccessDenied);
        }
        let mut state = self.at(now_ms)?;
        let id = state.last_id.checked_add(1).ok_or(Error::Overflow)?;
        let mut live = 0_usize;
        let mut tenant = 0_usize;
        let mut user = 0_usize;
        for peer in state.sessions.values().filter(|s| now_ms < s.deadline_ms) {
            live = live.checked_add(1).ok_or(Error::Overflow)?;
            if peer.scope.tenant_id == scope.tenant_id {
                tenant = tenant.checked_add(1).ok_or(Error::Overflow)?;
                if peer.scope.user_id == scope.user_id {
                    user = user.checked_add(1).ok_or(Error::Overflow)?;
                }
            }
        }
        if user >= self.policy.max_per_user {
            return Err(Error::UserLimit);
        }
        if tenant >= self.policy.max_per_tenant {
            return Err(Error::TenantLimit);
        }
        if live >= self.policy.max_sessions {
            return Err(Error::SessionLimit);
        }
        state
            .sessions
            .try_reserve(1)
            .map_err(|_| Error::Unavailable)?;
        if live < state.sessions.len() {
            state.sessions.retain(|_, s| now_ms < s.deadline_ms);
        }
        state.sessions.insert(
            id,
            Session {
                scope,
                phase: Phase::Idling,
                deadline_ms,
            },
        );
        state.last_id = id;
        state.now_ms = now_ms;
        Ok(Lease {
            guard: self.clone(),
            id,
            scope,
            dwell_deadline_ms: deadline_ms,
        })
    }

    /// Immediately invalidate every selected tag for this recipient and
    /// mailbox, including pending completions. Independent of clock health.
    pub fn revoke_mailbox(
        &self,
        tenant_id: i64,
        user_id: i64,
        mailbox_id: i64,
    ) -> Result<(), Error> {
        if tenant_id <= 0 || user_id <= 0 || mailbox_id <= 0 {
            return Err(Error::AccessDenied);
        }
        self.lock()?.sessions.retain(|_, s| {
            s.scope.tenant_id != tenant_id
                || s.scope.user_id != user_id
                || s.scope
                    .selected
                    .is_none_or(|f| f.key.mailbox_id != mailbox_id)
        });
        Ok(())
    }

    pub fn evict_expired(&self, now_ms: i64) -> Result<(), Error> {
        validate_time(now_ms)?;
        let mut state = self.at(now_ms)?;
        state.sessions.retain(|_, s| now_ms < s.deadline_ms);
        state.now_ms = now_ms;
        Ok(())
    }
}

/// One non-cloneable command, bound to the issuing guard and a never-reused ID.
#[must_use = "keep the lease through the tagged DONE completion"]
pub struct Lease {
    guard: IdleSessionCapGuard,
    id: u64,
    scope: Scope,
    dwell_deadline_ms: i64,
}

enum Action {
    Push,
    Done(i64),
    Acknowledge,
}

impl Lease {
    pub fn dwell_deadline_ms(&self) -> i64 {
        self.dwell_deadline_ms
    }

    /// Check before each push, including queued work. Never extends IDLE.
    pub fn check_push(&self, acl: Option<Acl<'_>>, now_ms: i64) -> Result<(), Error> {
        let access = acl.map_or(Access::Denied, Access::Selected);
        self.apply(access, now_ms, Action::Push)
    }

    /// On receipt of DONE, stop pushes and return the exclusive deadline for
    /// flushing the tagged response. Repeated DONE cannot restart the timer.
    pub fn done(&self, access: Access<'_>, now_ms: i64) -> Result<i64, Error> {
        validate_time(now_ms)?;
        let deadline = now_ms
            .checked_add(self.guard.policy.done_timeout_ms)
            .ok_or(Error::Overflow)?;
        self.apply(access, now_ms, Action::Done(deadline))?;
        Ok(deadline)
    }

    /// Release both slots after the tagged completion has been flushed.
    pub fn acknowledge(&self, access: Access<'_>, now_ms: i64) -> Result<(), Error> {
        self.apply(access, now_ms, Action::Acknowledge)
    }

    fn apply(&self, access: Access<'_>, now_ms: i64, action: Action) -> Result<(), Error> {
        validate_time(now_ms)?;
        if !self.scope.allows(access) {
            self.remove();
            return Err(Error::AccessDenied);
        }
        let mut state = self.guard.at(now_ms)?;
        let Entry::Occupied(mut entry) = state.sessions.entry(self.id) else {
            return Err(Error::Closed);
        };
        if now_ms >= entry.get().deadline_ms {
            let expired = entry.remove();
            state.now_ms = now_ms;
            return Err(match expired.phase {
                Phase::Idling => Error::DwellExpired,
                Phase::AwaitingAck => Error::DoneTimeout,
            });
        }
        match (entry.get().phase, action) {
            (Phase::Idling, Action::Push) => {}
            (Phase::Idling, Action::Done(deadline)) => {
                let session = entry.get_mut();
                session.phase = Phase::AwaitingAck;
                session.deadline_ms = deadline;
            }
            (Phase::AwaitingAck, Action::Acknowledge) => {
                entry.remove();
            }
            _ => return Err(Error::InvalidPhase),
        }
        state.now_ms = now_ms;
        Ok(())
    }

    fn remove(&self) {
        // Cleanup alone may remove records through a poisoned lock.
        // Leave it poisoned so all subsequent admissions fail closed.
        let mut state = self
            .guard
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.sessions.remove(&self.id);
    }

    /// Cancel without waiting for the clock or the peer.
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.remove();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_notify::FolderKey;
    use crate::shared_namespace::Grant;
    use std::sync::Barrier;

    const POLICY: Policy = Policy {
        max_sessions: 3,
        max_per_tenant: 2,
        max_per_user: 1,
        dwell_ms: MAX_DWELL_MS,
        done_timeout_ms: 1000,
    };

    fn folder(tenant_id: i64, user_id: i64, mailbox_id: i64, tag_id: i64) -> Folder {
        Folder {
            tenant_id,
            key: FolderKey {
                user_id,
                mailbox_id,
                tag_id,
            },
        }
    }

    fn scope(f: Folder) -> Scope {
        Scope {
            tenant_id: f.tenant_id,
            user_id: f.key.user_id,
            selected: Some(f),
        }
    }

    fn acl(folder: Folder) -> Acl<'static> {
        Acl {
            folder,
            grant: Grant::Active(&[Permission::Lookup, Permission::Read]),
            negative_rights: "",
        }
    }

    fn allowed(folder: Folder) -> Access<'static> {
        Access::Selected(acl(folder))
    }

    fn start(guard: &IdleSessionCapGuard, f: Folder, now: i64) -> Result<Lease, Error> {
        guard.acquire(scope(f), allowed(f), now)
    }

    #[test]
    fn rejects_unbounded_policies_and_tenant_monopolies() {
        for policy in [
            Policy {
                max_sessions: 0,
                ..POLICY
            },
            Policy {
                max_sessions: MAX_CONNECTIONS + 1,
                ..POLICY
            },
            Policy {
                max_per_tenant: 0,
                ..POLICY
            },
            Policy {
                max_per_tenant: POLICY.max_sessions,
                ..POLICY
            },
            Policy {
                max_per_user: 0,
                ..POLICY
            },
            Policy {
                max_per_user: 3,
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
            Policy {
                done_timeout_ms: -1,
                ..POLICY
            },
            Policy {
                done_timeout_ms: 0,
                ..POLICY
            },
            Policy {
                done_timeout_ms: MAX_DONE_TIMEOUT_MS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                IdleSessionCapGuard::new(policy),
                Err(Error::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn charges_across_folders_and_releases_on_drop_or_cancel() -> Result<(), Error> {
        let guard = IdleSessionCapGuard::new(POLICY)?;
        let a = start(&guard, folder(1, 1, 1, 1), 0)?;
        let b = start(&guard, folder(1, 2, 1, 1), 0)?;
        assert_eq!(
            start(&guard, folder(1, 1, 2, 2), 0).err(),
            Some(Error::UserLimit)
        );
        let third = folder(1, 3, 1, 1);
        assert_eq!(start(&guard, third, 0).err(), Some(Error::TenantLimit));
        let other = start(&guard, folder(2, 1, 1, 1), 0)?;
        assert_eq!(
            start(&guard, folder(3, 1, 1, 1), 0).err(),
            Some(Error::SessionLimit)
        );
        assert_eq!(guard.lock()?.last_id, 3);
        drop(a);
        let c = start(&guard, third, 0)?;
        b.release();
        c.release();
        other.release();
        assert!(guard.lock()?.sessions.is_empty());
        Ok(())
    }

    #[test]
    fn simultaneous_admissions_share_one_user_slot() -> Result<(), Error> {
        let guard = IdleSessionCapGuard::new(POLICY)?;
        let barrier = Barrier::new(2);
        let attempt = || {
            barrier.wait();
            start(&guard, folder(1, 1, 1, 1), 0)
        };
        std::thread::scope(|threads| {
            let peer = threads.spawn(attempt);
            let local = attempt();
            let remote = peer.join().unwrap();
            assert!(matches!(
                (local, remote),
                (Ok(_), Err(Error::UserLimit)) | (Err(Error::UserLimit), Ok(_))
            ));
        });
        assert!(guard.lock()?.sessions.is_empty());
        Ok(())
    }

    #[test]
    fn negative_time_and_overflow_never_change_leases_or_clock() -> Result<(), Error> {
        let guard = IdleSessionCapGuard::new(POLICY)?;
        let f = folder(1, 1, 1, 1);
        let lease = start(&guard, f, 10)?;
        assert_eq!(start(&guard, f, -1).err(), Some(Error::InvalidTime));
        assert_eq!(start(&guard, f, i64::MAX).err(), Some(Error::Overflow));
        assert_eq!(guard.evict_expired(-1), Err(Error::InvalidTime));
        assert_eq!(lease.check_push(None, -1), Err(Error::InvalidTime));
        assert_eq!(lease.done(Access::Denied, -1), Err(Error::InvalidTime));
        assert_eq!(lease.done(Access::Denied, i64::MAX), Err(Error::Overflow));
        assert_eq!(lease.done(allowed(f), 9), Err(Error::ClockRegressed));
        lease.done(allowed(f), 10)?;
        assert_eq!(
            lease.acknowledge(Access::Denied, -1),
            Err(Error::InvalidTime)
        );
        lease.acknowledge(allowed(f), 10)?;
        guard.lock()?.last_id = u64::MAX;
        assert_eq!(start(&guard, f, 20).err(), Some(Error::Overflow));
        assert_eq!(guard.lock()?.now_ms, 10);
        assert!(guard.lock()?.sessions.is_empty());
        Ok(())
    }

    #[test]
    fn pushes_never_extend_dwell_and_renewal_needs_a_new_lease() -> Result<(), Error> {
        let guard = IdleSessionCapGuard::new(POLICY)?;
        let f = folder(1, 1, 1, 1);
        let lease = start(&guard, f, 10)?;
        let end = 10 + 1_740_000;
        assert_eq!(lease.dwell_deadline_ms(), end);
        lease.check_push(Some(acl(f)), end - 1)?;
        assert_eq!(lease.done(allowed(f), end), Err(Error::DwellExpired));
        let next = start(&guard, f, end)?;
        drop(lease);
        next.check_push(Some(acl(f)), end)?;
        assert_eq!(
            next.check_push(Some(acl(f)), end + MAX_DWELL_MS),
            Err(Error::DwellExpired)
        );
        Ok(())
    }

    #[test]
    fn done_stops_pushes_and_holds_capacity_until_ack() -> Result<(), Error> {
        let guard = IdleSessionCapGuard::new(POLICY)?;
        let f = folder(1, 1, 1, 1);
        let lease = start(&guard, f, 0)?;
        assert_eq!(lease.acknowledge(allowed(f), 0), Err(Error::InvalidPhase));
        assert_eq!(lease.done(allowed(f), 1)?, 1001);
        assert_eq!(lease.check_push(Some(acl(f)), 2), Err(Error::InvalidPhase));
        assert_eq!(lease.done(allowed(f), 3), Err(Error::InvalidPhase));
        assert_eq!(start(&guard, f, 4).err(), Some(Error::UserLimit));
        lease.acknowledge(allowed(f), 1000)?;
        let next = start(&guard, f, 1000)?;
        assert_eq!(lease.acknowledge(allowed(f), 1000), Err(Error::Closed));
        next.done(allowed(f), 1000)?;
        assert_eq!(next.done(allowed(f), 1999), Err(Error::InvalidPhase));
        assert_eq!(next.acknowledge(allowed(f), 2000), Err(Error::DoneTimeout));
        assert!(guard.lock()?.sessions.is_empty());
        Ok(())
    }

    #[test]
    fn silent_peers_in_either_phase_are_reclaimed() -> Result<(), Error> {
        let guard = IdleSessionCapGuard::new(POLICY)?;
        let f = folder(1, 1, 1, 1);
        let stale = start(&guard, f, 0)?;
        let next = start(&guard, f, MAX_DWELL_MS)?;
        assert_eq!(stale.done(allowed(f), MAX_DWELL_MS), Err(Error::Closed));
        drop(stale);
        let deadline = next.done(allowed(f), MAX_DWELL_MS)?;
        guard.evict_expired(deadline - 1)?;
        assert_eq!(guard.lock()?.sessions.len(), 1);
        guard.evict_expired(deadline)?;
        assert_eq!(next.acknowledge(allowed(f), deadline), Err(Error::Closed));
        assert!(guard.lock()?.sessions.is_empty());
        Ok(())
    }

    #[test]
    fn unselected_idle_is_charged_but_never_allows_pushes() -> Result<(), Error> {
        let guard = IdleSessionCapGuard::new(POLICY)?;
        let f = folder(1, 1, 1, 1);
        let unselected = Scope {
            selected: None,
            ..scope(f)
        };
        let lease = guard.acquire(unselected, Access::Unselected, 0)?;
        assert_eq!(start(&guard, f, 0).err(), Some(Error::UserLimit));
        lease.done(Access::Unselected, 0)?;
        lease.acknowledge(Access::Unselected, 0)?;
        let next = guard.acquire(unselected, Access::Unselected, 0)?;
        assert_eq!(next.check_push(Some(acl(f)), 0), Err(Error::AccessDenied));
        assert_eq!(next.done(Access::Unselected, 0), Err(Error::Closed));
        Ok(())
    }

    #[test]
    fn invalid_scope_and_missing_rights_hide_capacity() -> Result<(), Error> {
        let guard = IdleSessionCapGuard::new(POLICY)?;
        let f = folder(1, 1, 1, 1);
        let lease = start(&guard, f, 0)?;
        for invalid in [
            folder(0, 1, 1, 1),
            folder(1, -1, 1, 1),
            folder(1, 1, 0, 1),
            folder(1, 1, 1, 0),
        ] {
            assert_eq!(start(&guard, invalid, 0).err(), Some(Error::AccessDenied));
        }
        for invalid in [
            Scope {
                tenant_id: 2,
                ..scope(f)
            },
            Scope {
                user_id: 2,
                ..scope(f)
            },
        ] {
            assert_eq!(
                guard.acquire(invalid, allowed(f), 0).err(),
                Some(Error::AccessDenied)
            );
        }
        for access in [
            Access::Denied,
            Access::Unselected,
            allowed(folder(2, 1, 1, 1)),
            allowed(folder(1, 2, 1, 1)),
            allowed(folder(1, 1, 2, 1)),
            allowed(folder(1, 1, 1, 2)),
            Access::Selected(Acl {
                grant: Grant::Revoked,
                ..acl(f)
            }),
            Access::Selected(Acl {
                negative_rights: "-l",
                ..acl(f)
            }),
            Access::Selected(Acl {
                negative_rights: "-r",
                ..acl(f)
            }),
        ] {
            assert_eq!(
                guard.acquire(scope(f), access, 0).err(),
                Some(Error::AccessDenied)
            );
        }
        lease.check_push(Some(acl(f)), 0)
    }

    #[test]
    fn fresh_acl_loss_is_terminal_even_if_grant_returns() -> Result<(), Error> {
        let guard = IdleSessionCapGuard::new(POLICY)?;
        let f = folder(1, 1, 1, 1);
        let lease = start(&guard, f, 0)?;
        let revoked = Acl {
            negative_rights: "-r",
            ..acl(f)
        };
        assert_eq!(lease.check_push(Some(revoked), 0), Err(Error::AccessDenied));
        let replacement = start(&guard, f, 0)?;
        assert_eq!(lease.check_push(Some(acl(f)), 0), Err(Error::Closed));
        replacement.done(allowed(f), 0)?;
        assert_eq!(
            replacement.acknowledge(Access::Denied, 1),
            Err(Error::AccessDenied)
        );
        assert_eq!(replacement.acknowledge(allowed(f), 1), Err(Error::Closed));
        Ok(())
    }

    #[test]
    fn mailbox_revocation_is_immediate_and_recipient_scoped() -> Result<(), Error> {
        let guard = IdleSessionCapGuard::new(Policy {
            max_sessions: 5,
            max_per_tenant: 4,
            max_per_user: 3,
            ..POLICY
        })?;
        let f = folder(1, 1, 1, 1);
        let second = folder(1, 1, 1, 2);
        let active = start(&guard, f, 0)?;
        let pending = start(&guard, second, 0)?;
        pending.done(allowed(second), 0)?;
        let survivors = [folder(2, 1, 1, 1), folder(1, 2, 1, 1), folder(1, 1, 2, 1)];
        let leases = survivors.map(|s| start(&guard, s, 0));
        guard.revoke_mailbox(1, 1, 1)?;
        guard.revoke_mailbox(1, 1, 1)?;
        assert_eq!(guard.lock()?.sessions.len(), 3);
        assert_eq!(active.check_push(Some(acl(f)), 0), Err(Error::Closed));
        assert_eq!(pending.acknowledge(allowed(second), 0), Err(Error::Closed));
        for (lease, survivor) in leases.into_iter().zip(survivors) {
            lease?.check_push(Some(acl(survivor)), 0)?;
        }
        Ok(())
    }
}
