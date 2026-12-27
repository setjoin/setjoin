//! Process-local quota admission for administrative mailbox writes. Share one
//! guard per binding. Seed it from committed storage and serialize actor
//! or generation changes with outstanding writes. The reducer still owns the
//! durable quota check across bindings and processes. Restore terminal evidence
//! before serving a binding after restart.
//!
//! Use fresh sealed principals and server snapshots at reserve and commit.
//! A reservation is a single-use charge for an exact number of bytes. Dropping
//! it cancels the charge. No mailbox names, addresses or receipt table are kept.
#![forbid(unsafe_code)]

pub use crate::recoverable_items::QuotaStatus;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard};

/// Storage represents quota and usage as signed PostgreSQL bigint values.
pub const MAX_QUOTA_BYTES: u64 = i64::MAX as u64;
const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub soft_warn: u64,
    pub hard_limit: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    /// Active actor and mailbox with confirmed write reach for this binding.
    Active,
    Quarantined,
    Revoked,
    Unavailable,
}

/// Forward known fences even on partial reads. None never establishes clearance.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: State,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub policy: Option<Policy>,
}

/// Internal reasons only. Return a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InvalidSize,
    Overflow,
    HardLimit,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant {
            return Err(Denial::Forbidden);
        }
        if self.soft_warn == 0
            || self.soft_warn > self.hard_limit
            || self.hard_limit > MAX_QUOTA_BYTES
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn status(self, bytes: u64) -> Result<QuotaStatus, Denial> {
        if bytes > self.hard_limit {
            Err(Denial::HardLimit)
        } else if bytes == self.hard_limit {
            Ok(QuotaStatus::QuotaReached)
        } else if bytes >= self.soft_warn {
            Ok(QuotaStatus::Warning)
        } else {
            Ok(QuotaStatus::BelowWarning)
        }
    }
}

struct Access<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    sod: Option<&'a BTreeSet<String>>,
}

impl<'a> Access<'a> {
    fn new(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
        }
    }

    fn require_direct_user(
        &self,
        binding: Binding,
        permitted: impl FnOnce(&str, bool) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        // Mailbox writes use users.create, exclusively system in PERM_CLASSES.
        let [permission] = crate::USERS_CREATE;
        let expected = "system";
        if self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.sod.is_none()
            || self
                .sod
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || !permitted(permission, self.roles > 1 || self.admin_scope.is_none())
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, binding: Binding) -> Result<(), Denial> {
    Access::new(user, admin).require_direct_user(binding, |permission, global| {
        admin.require_permission(permission).is_ok() && (!global || admin.global_any(&[permission]))
    })
}

struct Ledger {
    used: u64,
    reserved: u64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl Ledger {
    fn projected(&self, extra: u64) -> Result<u64, Denial> {
        self.used
            .checked_add(self.reserved)
            .and_then(|n| n.checked_add(extra))
            .ok_or(Denial::Overflow)
    }
}

pub struct MailboxQuotaWarnGuard {
    binding: Binding,
    ledger: Mutex<Ledger>,
}

impl MailboxQuotaWarnGuard {
    pub fn new(binding: Binding, used_bytes: u64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if used_bytes > MAX_QUOTA_BYTES {
            return Err(Denial::InvalidSize);
        }
        Ok(Self {
            binding,
            ledger: Mutex::new(Ledger {
                used: used_bytes,
                reserved: 0,
                last_now: 0,
                terminal: None,
            }),
        })
    }

    /// Record matching terminal evidence without a principal, policy or clock.
    /// A stronger protection can supersede a prior revocation, never vice versa.
    pub fn observe(&self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        let mut ledger = self.ledger.lock().map_err(|_| Denial::Unavailable)?;
        ledger.terminal = match ledger.terminal {
            Some(Denial::LegalHold) => Some(Denial::LegalHold),
            _ if live.legal_hold == Some(true) => Some(Denial::LegalHold),
            Some(Denial::Immutable) => Some(Denial::Immutable),
            _ if live.immutable == Some(true) => Some(Denial::Immutable),
            _ if live.state == State::Revoked => Some(Denial::Revoked),
            previous => previous,
        };
        ledger.terminal.map_or(Ok(()), Err)
    }

    fn checked(
        &self,
        live: &Snapshot,
        now: i64,
    ) -> Result<(MutexGuard<'_, Ledger>, Policy), Denial> {
        self.observe(live)?;
        if !(0..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.state != State::Active
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding.tenant_id)?;

        // Recheck under the accounting lock in case another thread observed
        // a fence or advanced the clock while we validated the snapshot.
        let ledger = self.ledger.lock().map_err(|_| Denial::Unavailable)?;
        if let Some(reason) = ledger.terminal {
            return Err(reason);
        }
        if now < ledger.last_now {
            return Err(Denial::InvalidTime);
        }
        Ok((ledger, policy))
    }

    /// Reserve positive growth against committed bytes and every pending write.
    pub fn reserve(
        &self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        bytes: u64,
        now: i64,
    ) -> Result<Reservation<'_>, Denial> {
        self.reserve_with(live, bytes, now, |binding| authorize(user, admin, binding))
    }

    fn reserve_with(
        &self,
        live: &Snapshot,
        bytes: u64,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Reservation<'_>, Denial> {
        let (mut ledger, policy) = self.checked(live, now)?;
        if bytes == 0 {
            return Err(Denial::InvalidSize);
        }
        let total = ledger.projected(bytes)?;
        authorize(self.binding)?;
        let projected = policy.status(total)?;
        ledger.reserved = ledger.reserved.checked_add(bytes).ok_or(Denial::Overflow)?;
        ledger.last_now = now;
        Ok(Reservation {
            guard: self,
            bytes,
            projected,
        })
    }
}

#[must_use = "dropping a reservation releases its pending bytes"]
pub struct Reservation<'a> {
    guard: &'a MailboxQuotaWarnGuard,
    bytes: u64,
    projected: QuotaStatus,
}

impl Reservation<'_> {
    /// Includes other pending writes. Use only the commit result for alerts.
    pub fn projected(&self) -> QuotaStatus {
        self.projected
    }

    /// Consume exactly this reservation. A refusal releases only its pending
    /// bytes. Recheck the entire outstanding balance against a lowered limit.
    pub fn commit(
        self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        now: i64,
    ) -> Result<QuotaStatus, Denial> {
        self.commit_with(live, now, |binding| authorize(user, admin, binding))
    }

    fn commit_with(
        mut self,
        live: &Snapshot,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<QuotaStatus, Denial> {
        let (mut ledger, policy) = self.guard.checked(live, now)?;
        let total = ledger.projected(0)?;
        let used = ledger
            .used
            .checked_add(self.bytes)
            .ok_or(Denial::Overflow)?;
        let remaining = ledger
            .reserved
            .checked_sub(self.bytes)
            .ok_or(Denial::Overflow)?;
        authorize(self.guard.binding)?;
        policy.status(total)?;
        let status = policy.status(used)?;
        ledger.reserved = remaining;
        ledger.used = used;
        ledger.last_now = now;
        self.bytes = 0;
        Ok(status)
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        // A poisoned guard already refuses all further admissions.
        let Ok(mut ledger) = self.guard.ledger.lock() else {
            return;
        };
        if let Some(remaining) = ledger.reserved.checked_sub(self.bytes) {
            ledger.reserved = remaining;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::QuotaStatus::*;
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(11).unwrap(),
            actor_id: ActorId::new(13).unwrap(),
            generation: Generation(17),
        }
    }

    fn limits(soft_warn: u64, hard_limit: u64) -> Policy {
        Policy {
            tenant_id: 7,
            soft_warn,
            hard_limit,
        }
    }

    fn active() -> Snapshot {
        Snapshot {
            binding: binding(),
            state: State::Active,
            legal_hold: Some(false),
            immutable: Some(false),
            policy: Some(limits(8, 10)),
        }
    }

    fn allow(_: Binding) -> Result<(), Denial> {
        Ok(())
    }

    #[test]
    fn warning_and_full_status_follow_committed_usage() -> Result<(), Denial> {
        let guard = MailboxQuotaWarnGuard::new(binding(), 6)?;
        let live = active();
        let a = guard.reserve_with(&live, 1, 0, allow)?;
        let b = guard.reserve_with(&live, 1, 1, allow)?;
        let c = guard.reserve_with(&live, 2, 2, allow)?;
        assert_eq!(a.projected(), BelowWarning);
        assert_eq!(b.projected(), Warning);
        assert_eq!(c.projected(), QuotaReached);
        assert_eq!(
            guard.reserve_with(&live, 1, 99, allow).err(),
            Some(HardLimit)
        );
        assert_eq!(b.commit_with(&live, 2, allow), Ok(BelowWarning));
        assert_eq!(a.commit_with(&live, 3, allow), Ok(Warning));
        assert_eq!(
            guard.reserve_with(&live, 1, 2, |_| unreachable!()).err(),
            Some(InvalidTime)
        );
        assert_eq!(c.commit_with(&live, 3, allow), Ok(QuotaReached));
        assert_eq!(
            guard.reserve_with(&live, 1, 4, allow).err(),
            Some(HardLimit)
        );
        Ok(())
    }

    #[test]
    fn equal_limits_and_bigint_boundary_are_inclusive() -> Result<(), Denial> {
        let guard = MailboxQuotaWarnGuard::new(binding(), 1)?;
        let live = Snapshot {
            policy: Some(limits(MAX_QUOTA_BYTES, MAX_QUOTA_BYTES)),
            ..active()
        };
        assert_eq!(
            guard.reserve_with(&live, 0, 8, allow).err(),
            Some(InvalidSize)
        );
        assert_eq!(
            guard
                .reserve_with(&live, u64::MAX, 8, |_| unreachable!())
                .err(),
            Some(Overflow)
        );
        assert_eq!(
            guard.reserve_with(&live, MAX_QUOTA_BYTES, 8, allow).err(),
            Some(HardLimit)
        );
        let charge = guard.reserve_with(&live, MAX_QUOTA_BYTES - 1, 0, allow)?;
        assert_eq!(charge.commit_with(&live, 0, allow), Ok(QuotaReached));
        assert_eq!(
            MailboxQuotaWarnGuard::new(binding(), MAX_QUOTA_BYTES + 1).err(),
            Some(InvalidSize)
        );
        Ok(())
    }

    #[test]
    fn invalid_policy_never_advances_the_clock_or_charges_bytes() -> Result<(), Denial> {
        let guard = MailboxQuotaWarnGuard::new(binding(), 0)?;
        let live = active();
        for policy in [
            None,
            Some(limits(0, 0)),
            Some(limits(0, 1)),
            Some(limits(2, 1)),
            Some(limits(1, MAX_QUOTA_BYTES + 1)),
            Some(limits(u64::MAX, u64::MAX)),
        ] {
            let invalid = Snapshot { policy, ..live };
            assert_eq!(
                guard.reserve_with(&invalid, 1, 100, allow).err(),
                Some(InvalidPolicy)
            );
            let pending = guard.reserve_with(&live, 10, 5, allow)?;
            assert_eq!(
                pending.commit_with(&invalid, 100, allow),
                Err(InvalidPolicy)
            );
        }
        for bad in [-1, 4, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                guard.reserve_with(&live, 1, bad, allow).err(),
                Some(InvalidTime)
            );
            let pending = guard.reserve_with(&live, 10, 5, allow)?;
            assert_eq!(pending.commit_with(&live, bad, allow), Err(InvalidTime));
        }
        let charge = guard.reserve_with(&live, 10, 5, allow)?;
        assert_eq!(charge.commit_with(&live, 5, allow), Ok(QuotaReached));
        Ok(())
    }

    #[test]
    fn failed_commit_and_cancellation_release_only_their_own_bytes() -> Result<(), Denial> {
        let guard = MailboxQuotaWarnGuard::new(binding(), 1)?;
        let live = active();
        let tighter = Snapshot {
            policy: Some(limits(5, 9)),
            ..live
        };
        let a = guard.reserve_with(&live, 4, 1, allow)?;
        let b = guard.reserve_with(&live, 5, 1, allow)?;
        assert_eq!(b.commit_with(&tighter, 99, allow), Err(HardLimit));
        let c = guard.reserve_with(&live, 5, 2, allow)?;
        assert_eq!(c.commit_with(&live, 99, |_| Err(Forbidden)), Err(Forbidden));
        assert_eq!(
            guard.reserve_with(&live, 6, 2, allow).err(),
            Some(HardLimit)
        );
        drop(guard.reserve_with(&live, 5, 2, allow)?);
        assert_eq!(a.commit_with(&tighter, 2, allow), Ok(Warning));
        let d = guard.reserve_with(&live, 5, 2, allow)?;
        assert_eq!(d.commit_with(&live, 2, allow), Ok(QuotaReached));
        Ok(())
    }

    #[test]
    fn concurrent_reservations_cannot_both_spend_the_last_bytes() -> Result<(), Denial> {
        let guard = MailboxQuotaWarnGuard::new(binding(), 4)?;
        let live = active();
        let gate = Barrier::new(2);
        let attempt = || {
            let pending = guard.reserve_with(&live, 6, 1, allow);
            gate.wait();
            pending?.commit_with(&live, 2, allow)
        };
        let outcomes = thread::scope(|scope| {
            let first = scope.spawn(attempt);
            let second = attempt();
            [first.join().unwrap(), second]
        });
        assert!(outcomes.contains(&Ok(QuotaReached)));
        assert!(outcomes.contains(&Err(HardLimit)));
        assert_eq!(
            guard.reserve_with(&live, 1, 2, allow).err(),
            Some(HardLimit)
        );
        Ok(())
    }

    #[test]
    fn matching_fences_preempt_permission_clock_and_policy_failures() -> Result<(), Denial> {
        for (held, immutable, reason) in [
            (true, true, LegalHold),
            (true, false, LegalHold),
            (false, true, Immutable),
            (false, false, Revoked),
        ] {
            let evidence = Snapshot {
                state: State::Revoked,
                legal_hold: Some(held),
                immutable: Some(immutable),
                policy: None,
                ..active()
            };
            let guard = MailboxQuotaWarnGuard::new(binding(), 0)?;
            let pending = guard.reserve_with(&active(), 1, 0, allow)?;
            assert_eq!(
                pending.commit_with(&evidence, -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&active()), Err(reason));
            let unavailable = Snapshot {
                state: State::Unavailable,
                ..active()
            };
            assert_eq!(
                guard.reserve_with(&unavailable, 1, i64::MAX, allow).err(),
                Some(reason)
            );

            let guard = MailboxQuotaWarnGuard::new(binding(), 0)?;
            assert_eq!(
                guard
                    .reserve_with(&evidence, 0, -1, |_| unreachable!())
                    .err(),
                Some(reason)
            );
            assert_eq!(
                guard.reserve_with(&active(), 1, 0, allow).err(),
                Some(reason)
            );
        }
        Ok(())
    }

    #[test]
    fn binding_precedes_new_and_existing_fences() -> Result<(), Denial> {
        let guard = MailboxQuotaWarnGuard::new(binding(), 0)?;
        let zero = Binding {
            generation: Generation(0),
            ..binding()
        };
        let no_tenant = Binding {
            tenant_id: 0,
            ..binding()
        };
        for invalid in [zero, no_tenant] {
            assert_eq!(
                MailboxQuotaWarnGuard::new(invalid, 0).err(),
                Some(Forbidden)
            );
        }
        let foreign = [
            zero,
            no_tenant,
            Binding {
                tenant_id: 9,
                ..binding()
            },
            Binding {
                mailbox_id: MailboxId::new(10).unwrap(),
                ..binding()
            },
            Binding {
                actor_id: ActorId::new(11).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(18),
                ..binding()
            },
        ];
        let held = Snapshot {
            legal_hold: Some(true),
            ..active()
        };
        for binding in foreign {
            assert_eq!(guard.observe(&Snapshot { binding, ..held }), Err(Forbidden));
            let pending = guard.reserve_with(&active(), 10, 0, allow)?;
            assert_eq!(
                pending.commit_with(&Snapshot { binding, ..held }, -1, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        let pending = guard.reserve_with(&active(), 1, 0, allow)?;
        assert_eq!(
            guard.observe(&Snapshot {
                state: State::Revoked,
                ..active()
            }),
            Err(Revoked)
        );
        assert_eq!(
            guard.observe(&Snapshot {
                immutable: Some(true),
                ..active()
            }),
            Err(Immutable)
        );
        assert_eq!(guard.observe(&held), Err(LegalHold));
        for binding in foreign {
            assert_eq!(
                guard.observe(&Snapshot {
                    binding,
                    ..active()
                }),
                Err(Forbidden)
            );
        }
        assert_eq!(pending.commit_with(&active(), 1, allow), Err(LegalHold));
        Ok(())
    }

    #[test]
    fn partial_reads_and_quarantine_deny_only_the_current_attempt() -> Result<(), Denial> {
        let guard = MailboxQuotaWarnGuard::new(binding(), 0)?;
        for live in [
            Snapshot {
                state: State::Quarantined,
                ..active()
            },
            Snapshot {
                state: State::Unavailable,
                ..active()
            },
            Snapshot {
                legal_hold: None,
                ..active()
            },
            Snapshot {
                immutable: None,
                ..active()
            },
        ] {
            assert_eq!(
                guard.reserve_with(&live, 1, 30, allow).err(),
                Some(Unavailable)
            );
        }
        let foreign = Snapshot {
            policy: Some(Policy {
                tenant_id: 9,
                ..limits(1, 2)
            }),
            ..active()
        };
        assert_eq!(
            guard.reserve_with(&foreign, 1, 30, allow).err(),
            Some(Forbidden)
        );
        let charge = guard.reserve_with(&active(), 1, 0, allow)?;
        assert_eq!(charge.commit_with(&active(), 0, allow), Ok(BelowWarning));
        Ok(())
    }

    #[test]
    fn only_the_bound_direct_system_admin_with_exact_reach_is_eligible() {
        let b = binding();
        let system = BTreeSet::from(["system".to_owned()]);
        let valid = Access {
            user: (b.actor_id, b.generation),
            domain: Some(b.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin: (b.actor_id, b.generation),
            admin_scope: Some(b.tenant_id),
            unconfined: true,
            roles: 1,
            sod: Some(&system),
        };
        let other = ActorId::new(9).unwrap();
        let wrong = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["system".to_owned(), "audit".to_owned()]);
        for denied in [
            Access {
                domain: None,
                ..valid
            },
            Access {
                domain: Some(8),
                ..valid
            },
            Access {
                guest: true,
                ..valid
            },
            Access {
                impersonated: true,
                ..valid
            },
            Access {
                agent: true,
                ..valid
            },
            Access {
                user: (other, b.generation),
                admin: (other, b.generation),
                ..valid
            },
            Access {
                user: (b.actor_id, Generation(0)),
                ..valid
            },
            Access {
                admin: (other, b.generation),
                ..valid
            },
            Access {
                admin: (b.actor_id, Generation(1)),
                ..valid
            },
            Access {
                admin_scope: Some(9),
                ..valid
            },
            Access {
                unconfined: false,
                ..valid
            },
            Access { roles: 0, ..valid },
            Access { sod: None, ..valid },
            Access {
                sod: Some(&wrong),
                ..valid
            },
            Access {
                sod: Some(&mixed),
                ..valid
            },
        ] {
            assert_eq!(
                denied.require_direct_user(b, |_, _| unreachable!()),
                Err(Forbidden)
            );
        }
        for permission in ["users.impersonate", "users.create.extra", "users"] {
            assert_eq!(
                valid.require_direct_user(b, |p, _| p == permission),
                Err(Forbidden)
            );
        }
        let scoped = |p: &str, global: bool| p == "users.create" && !global;
        assert_eq!(valid.require_direct_user(b, scoped), Ok(()));
        for restricted in [
            Access { roles: 2, ..valid },
            Access {
                admin_scope: None,
                ..valid
            },
        ] {
            assert_eq!(restricted.require_direct_user(b, scoped), Err(Forbidden));
            assert_eq!(
                restricted.require_direct_user(b, |p, global| p == "users.create" && global),
                Ok(())
            );
        }
    }
}
