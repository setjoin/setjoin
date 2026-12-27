//! In-memory Preservation Lock preflight for one tenant. Load the complete
//! committed inventory once and serialize changes against it. Never substitute
//! an empty inventory on failure. The writer must recheck grants and policy
//! under lock and persist the lock, duration and audit atomically.
//!
//! A policy ID binds a fixed coverage set for its lifetime. Item expiry,
//! disposition approval and administrator changes cannot lift a policy lock.
#![forbid(unsafe_code)]

use crate::hold_scope_resolver::expiry_after_days;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap};

const WRITE: [&str; 2] = ["compliance.write", "security.write"];
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_POLICIES_PER_TENANT: usize = 4096;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Key {
    pub tenant_id: i64,
    pub policy_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub enabled: bool,
    pub locked: bool,
    pub retention_days: i64,
}

impl Policy {
    fn validate(self, at: i64) -> Result<(), Error> {
        if self.locked && !self.enabled {
            return Err(Error::InvalidPolicy);
        }
        // Check the complete UTC horizon even for disabled schedules.
        expiry_after_days(at, self.retention_days).map_err(|_| Error::InvalidPolicy)?;
        Ok(())
    }

    fn check_lock(self, change: Change) -> Result<(), Error> {
        if !self.locked {
            return Ok(());
        }
        let Change::Update(next) = change else {
            return Err(Error::PreservationLock);
        };
        // A later clock can make a shorter duration look like a later deadline.
        if !next.locked || !next.enabled || next.retention_days <= self.retention_days {
            return Err(Error::PreservationLock);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct StoredPolicy {
    pub key: Key,
    pub policy: Policy,
    pub updated_at_unix_seconds: i64,
}

#[derive(Clone, Copy)]
pub enum Change {
    Create(Policy),
    Update(Policy),
    Delete,
}

impl Change {
    fn validate(self, now: i64) -> Result<(), Error> {
        if !(0..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Error::InvalidTime);
        }
        match self {
            Self::Create(policy) | Self::Update(policy) => policy.validate(now),
            Self::Delete => Ok(()),
        }
    }
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditDescriptor {
    Created,
    Updated,
    Locked,
    Extended,
    Deleted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    DuplicatePolicy,
    MissingPolicy,
    PreservationLock,
    PolicyLimit,
    AllocationFailed,
}

struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonated: bool,
    agent: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Writer<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Error> {
        if tenant <= 0
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
        has_write: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Error> {
        self.require_direct_user(tenant)?;
        // An unrelated unconfined role cannot broaden an OU-only write.
        let require_global = self.admin_scope.is_none() || self.roles > 1;
        if self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self
                .enforced_classes
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
            || (require_global && !global_any(&WRITE))
            || !has_write(&WRITE)
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}

fn require_writer(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Error> {
    let writer = Writer {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        guest: user.is_guest(),
        impersonated: user.impersonator().is_some(),
        agent: user.agent_grant_id().is_some(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
    };
    writer.authorize(
        tenant,
        |keys| admin.global_any(keys),
        |keys| admin.require_any_permission(keys).is_ok(),
    )
}

/// One bounded map per tenant. No eviction, expiry or replacement on create.
pub struct Guard {
    tenant_id: i64,
    policies: HashMap<i64, StoredPolicy>,
}

impl Guard {
    /// Use verified rows, including disabled policies and all historical locks.
    /// Existing locks are loaded independently of the current clock.
    pub fn from_inventory(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        tenant_id: i64,
        inventory: &[StoredPolicy],
    ) -> Result<Self, Error> {
        require_writer(user, admin, tenant_id)?;
        Self::load(tenant_id, inventory)
    }

    fn load(tenant_id: i64, inventory: &[StoredPolicy]) -> Result<Self, Error> {
        if inventory.len() > MAX_POLICIES_PER_TENANT {
            return Err(Error::PolicyLimit);
        }
        let mut guard = Self {
            tenant_id,
            policies: HashMap::new(),
        };
        guard
            .policies
            .try_reserve(inventory.len())
            .map_err(|_| Error::AllocationFailed)?;
        for &row in inventory {
            guard.check_key(row.key)?;
            row.policy.validate(row.updated_at_unix_seconds)?;
            let std::collections::hash_map::Entry::Vacant(slot) =
                guard.policies.entry(row.key.policy_id)
            else {
                return Err(Error::DuplicatePolicy);
            };
            slot.insert(row);
        }
        Ok(guard)
    }

    fn check_key(&self, key: Key) -> Result<(), Error> {
        if key.tenant_id != self.tenant_id || key.policy_id <= 0 {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    /// Use fresh principals from the same request and trusted UTC seconds.
    /// Failed proposals leave both the floor and last accepted time intact.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        key: Key,
        change: Change,
        now_unix_seconds: i64,
    ) -> Result<AuditDescriptor, Error> {
        require_writer(user, admin, self.tenant_id)?;
        self.transition(key, change, now_unix_seconds)
    }

    fn transition(&mut self, key: Key, change: Change, now: i64) -> Result<AuditDescriptor, Error> {
        self.check_key(key)?;
        // Precheck all arithmetic before touching the map. Only the matching
        // lock takes precedence over a malformed proposal or clock.
        let validation = change.validate(now);
        let current = self.policies.get_mut(&key.policy_id);
        if let Some(row) = current.as_deref() {
            row.policy.check_lock(change)?;
        }
        validation?;

        let Some(row) = current else {
            let Change::Create(policy) = change else {
                return Err(Error::MissingPolicy);
            };
            if self.policies.len() >= MAX_POLICIES_PER_TENANT {
                return Err(Error::PolicyLimit);
            }
            self.policies
                .try_reserve(1)
                .map_err(|_| Error::AllocationFailed)?;
            self.policies.insert(
                key.policy_id,
                StoredPolicy {
                    key,
                    policy,
                    updated_at_unix_seconds: now,
                },
            );
            return Ok(if policy.locked {
                AuditDescriptor::Locked
            } else {
                AuditDescriptor::Created
            });
        };

        if now < row.updated_at_unix_seconds {
            return Err(Error::InvalidTime);
        }
        match change {
            Change::Update(policy) => {
                let audit = if row.policy.locked {
                    row.policy.retention_days = policy.retention_days;
                    AuditDescriptor::Extended
                } else {
                    if policy.locked && policy.retention_days < row.policy.retention_days {
                        return Err(Error::PreservationLock);
                    }
                    row.policy = policy;
                    if policy.locked {
                        AuditDescriptor::Locked
                    } else {
                        AuditDescriptor::Updated
                    }
                };
                row.updated_at_unix_seconds = now;
                Ok(audit)
            }
            Change::Delete => {
                self.policies.remove(&key.policy_id);
                Ok(AuditDescriptor::Deleted)
            }
            Change::Create(_) => Err(Error::DuplicatePolicy),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AuditDescriptor::*;
    use super::Change::*;
    use super::*;

    const KEY: Key = Key {
        tenant_id: 7,
        policy_id: 11,
    };
    const OPEN: Policy = Policy {
        enabled: true,
        locked: false,
        retention_days: 30,
    };
    const LOCK: Policy = Policy {
        locked: true,
        ..OPEN
    };
    const ROW: StoredPolicy = StoredPolicy {
        key: KEY,
        policy: LOCK,
        updated_at_unix_seconds: 10,
    };

    fn extend(days: i64) -> Change {
        Update(Policy {
            retention_days: days,
            ..LOCK
        })
    }

    #[test]
    fn lock_is_irreversible_even_after_the_retention_window() -> Result<(), Error> {
        let mut guard = Guard::load(7, &[])?;
        assert_eq!(guard.transition(KEY, Create(OPEN), 0), Ok(Created));
        assert_eq!(
            guard.transition(KEY, extend(29), 1),
            Err(Error::PreservationLock)
        );
        assert_eq!(guard.transition(KEY, Update(LOCK), 1), Ok(Locked));
        assert_eq!(guard.transition(KEY, extend(60), 2), Ok(Extended));

        for now in [-1, 0, 2, 90 * 86_400, i64::MAX] {
            for change in [
                Delete,
                Create(OPEN),
                Create(LOCK),
                Update(OPEN),
                Update(Policy {
                    retention_days: 70,
                    ..OPEN
                }),
                Update(Policy {
                    enabled: false,
                    ..OPEN
                }),
                extend(59),
                extend(60),
            ] {
                assert_eq!(
                    guard.transition(KEY, change, now),
                    Err(Error::PreservationLock)
                );
            }
        }
        assert_eq!(
            guard.transition(KEY, extend(61), 1),
            Err(Error::InvalidTime)
        );
        assert_eq!(guard.transition(KEY, extend(61), 2), Ok(Extended));
        assert_eq!(
            guard.transition(KEY, Delete, MAX_UNIX_SECONDS),
            Err(Error::PreservationLock)
        );
        Ok(())
    }

    #[test]
    fn invalid_updates_never_raise_the_floor_or_advance_time() -> Result<(), Error> {
        let mut guard = Guard::load(7, &[ROW])?;
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.transition(KEY, extend(365), now),
                Err(Error::InvalidTime)
            );
        }
        for days in [MAX_UNIX_SECONDS / 86_400 + 1, i64::MAX] {
            assert_eq!(
                guard.transition(KEY, extend(days), 99),
                Err(Error::InvalidPolicy)
            );
        }
        let disabled = Policy {
            enabled: false,
            retention_days: 365,
            ..LOCK
        };
        assert_eq!(
            guard.transition(KEY, Update(disabled), 99),
            Err(Error::PreservationLock)
        );
        let last = MAX_UNIX_SECONDS - 31 * 86_400;
        assert_eq!(
            guard.transition(KEY, extend(31), last + 1),
            Err(Error::InvalidPolicy)
        );
        assert_eq!(
            guard.transition(KEY, extend(30), 10),
            Err(Error::PreservationLock)
        );
        assert_eq!(guard.transition(KEY, extend(31), 10), Ok(Extended));
        assert_eq!(
            guard.transition(KEY, extend(32), last - 86_400),
            Ok(Extended)
        );
        Ok(())
    }

    #[test]
    fn unlocked_lifecycle_and_boundaries_are_tenant_local() -> Result<(), Error> {
        let mut guard = Guard::load(7, &[ROW])?;
        let foreign = Key {
            tenant_id: 8,
            ..KEY
        };
        for key in [
            foreign,
            Key {
                policy_id: 0,
                ..KEY
            },
            Key {
                policy_id: -1,
                ..KEY
            },
        ] {
            assert_eq!(guard.transition(key, Delete, 11), Err(Error::Forbidden));
            assert_eq!(guard.transition(key, extend(90), -1), Err(Error::Forbidden));
        }
        let mut other = Guard::load(8, &[])?;
        for retention_days in [i64::MIN, -1, 0, i64::MAX] {
            let invalid = Policy {
                retention_days,
                ..LOCK
            };
            assert_eq!(
                other.transition(foreign, Create(invalid), 1),
                Err(Error::InvalidPolicy)
            );
        }
        assert_eq!(
            other.transition(foreign, Update(LOCK), 1),
            Err(Error::MissingPolicy)
        );
        assert_eq!(other.transition(foreign, Create(OPEN), 1), Ok(Created));
        assert_eq!(
            other.transition(foreign, Create(LOCK), 1),
            Err(Error::DuplicatePolicy)
        );
        let disabled = Policy {
            enabled: false,
            retention_days: 1,
            ..OPEN
        };
        assert_eq!(other.transition(foreign, Update(disabled), 2), Ok(Updated));
        assert_eq!(
            other.transition(foreign, Delete, 1),
            Err(Error::InvalidTime)
        );
        assert_eq!(other.transition(foreign, Delete, 2), Ok(Deleted));
        assert_eq!(
            other.transition(foreign, Delete, 2),
            Err(Error::MissingPolicy)
        );
        assert_eq!(
            guard.transition(KEY, Delete, 12),
            Err(Error::PreservationLock)
        );
        Ok(())
    }

    #[test]
    fn malformed_inventory_never_yields_a_partial_guard() {
        assert_eq!(Guard::load(8, &[ROW]).err(), Some(Error::Forbidden));
        assert_eq!(
            Guard::load(7, &[ROW, ROW]).err(),
            Some(Error::DuplicatePolicy)
        );
        for row in [
            StoredPolicy {
                updated_at_unix_seconds: -1,
                ..ROW
            },
            StoredPolicy {
                updated_at_unix_seconds: i64::MAX,
                ..ROW
            },
            StoredPolicy {
                policy: Policy {
                    enabled: false,
                    ..LOCK
                },
                ..ROW
            },
            StoredPolicy {
                policy: Policy {
                    retention_days: 0,
                    ..OPEN
                },
                ..ROW
            },
        ] {
            assert_eq!(Guard::load(7, &[row]).err(), Some(Error::InvalidPolicy));
        }
        let excessive = vec![ROW; MAX_POLICIES_PER_TENANT + 1];
        assert_eq!(Guard::load(7, &excessive).err(), Some(Error::PolicyLimit));
    }

    #[test]
    fn capacity_never_evicts_locks_or_prevents_extensions() -> Result<(), Error> {
        let mut guard = Guard::load(7, &[])?;
        for id in 1..=MAX_POLICIES_PER_TENANT {
            let key = Key {
                policy_id: id as i64,
                ..KEY
            };
            assert_eq!(guard.transition(key, Create(LOCK), 0), Ok(Locked));
        }
        let extra = Key {
            policy_id: i64::MAX,
            ..KEY
        };
        assert_eq!(
            guard.transition(extra, Create(OPEN), 0),
            Err(Error::PolicyLimit)
        );
        assert_eq!(
            guard.transition(KEY, Delete, 1),
            Err(Error::PreservationLock)
        );
        assert_eq!(guard.transition(KEY, extend(31), 1), Ok(Extended));
        Ok(())
    }

    fn writer() -> Writer<'static> {
        let identity = (ActorId::new(1).unwrap(), Generation(1));
        Writer {
            user: identity,
            admin: identity,
            guest: false,
            impersonated: false,
            agent: false,
            domain: Some(7),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            enforced_classes: None,
        }
    }

    #[test]
    fn direct_session_and_scope_are_checked_before_grants() {
        let zero = (writer().user.0, Generation(0));
        for invalid in [
            Writer {
                guest: true,
                ..writer()
            },
            Writer {
                impersonated: true,
                ..writer()
            },
            Writer {
                agent: true,
                ..writer()
            },
            Writer {
                user: zero,
                admin: zero,
                ..writer()
            },
            Writer {
                admin: (writer().user.0, Generation(2)),
                ..writer()
            },
            Writer {
                admin: (ActorId::new(2).unwrap(), Generation(1)),
                ..writer()
            },
            Writer {
                domain: None,
                ..writer()
            },
            Writer {
                domain: Some(8),
                admin_scope: None,
                ..writer()
            },
            Writer {
                admin_scope: Some(8),
                roles: 2,
                ..writer()
            },
            Writer {
                roles: 0,
                ..writer()
            },
            Writer {
                unconfined: false,
                ..writer()
            },
        ] {
            let mut checked = false;
            assert_eq!(
                invalid.authorize(
                    7,
                    |_| true,
                    |_| {
                        checked = true;
                        true
                    }
                ),
                Err(Error::Forbidden)
            );
            assert!(!checked);
        }
        for tenant in [-1, 0] {
            let invalid = Writer {
                domain: Some(tenant),
                admin_scope: Some(tenant),
                ..writer()
            };
            assert_eq!(
                invalid.authorize(tenant, |_| true, |_| true),
                Err(Error::Forbidden)
            );
        }
    }

    #[test]
    fn exact_permissions_security_class_and_unrestricted_reach() {
        let security = BTreeSet::from(["security".to_owned()]);
        let scoped = Writer {
            enforced_classes: Some(&security),
            ..writer()
        };
        for key in ["compliance.write", "security.write"] {
            assert_eq!(
                scoped.authorize(7, |_| false, |keys| keys.contains(&key)),
                Ok(())
            );
        }
        for key in [
            "*",
            "compliance.read",
            "security.write.extra",
            "audit.export",
            "Security.write",
        ] {
            assert_eq!(
                scoped.authorize(7, |_| true, |keys| keys.contains(&key)),
                Err(Error::Forbidden)
            );
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["system".to_owned()]),
            BTreeSet::from(["audit".to_owned()]),
            BTreeSet::from(["Security".to_owned()]),
            BTreeSet::from(["security".to_owned(), "audit".to_owned()]),
        ] {
            let invalid = Writer {
                enforced_classes: Some(&classes),
                ..writer()
            };
            assert_eq!(
                invalid.authorize(7, |_| true, |_| true),
                Err(Error::Forbidden)
            );
        }
        for admin in [
            Writer {
                roles: 2,
                ..writer()
            },
            Writer {
                admin_scope: None,
                ..writer()
            },
        ] {
            assert_eq!(
                admin.authorize(7, |keys| keys.contains(&"users.create"), |_| true),
                Err(Error::Forbidden)
            );
            assert_eq!(
                admin.authorize(7, |_| true, |_| false),
                Err(Error::Forbidden)
            );
            assert_eq!(
                admin.authorize(
                    7,
                    |keys| keys == ["compliance.write", "security.write"],
                    |_| true
                ),
                Ok(())
            );
        }
    }
}
