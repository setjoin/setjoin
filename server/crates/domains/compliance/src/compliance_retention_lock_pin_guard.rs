//! Preservation Lock preflight for one fixed policy and coverage set. Retain
//! this guard across denials. Restore the durable policy, clock and fences on
//! rebind. Serialize across actors and recheck under the writer's lock. Commit
//! the next revision, approvals and audit together. Never reuse deleted IDs.
//!
//! Supply independently authenticated votes and fresh server evidence only.
//! This module accepts no policy names, performs no I/O and grants no bypass
//! for administrators, expiry or quorum. Return uniform errors to clients.
#![forbid(unsafe_code)]

use crate::hold_scope_resolver::expiry_after_days;
pub use crate::retention_lock_policy_guard::Policy;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_DAYS: i64 = crate::retention_label_conflict_guard::Limits::MAX.max_days;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_ACTIVE_ROLES: usize = 256;
const WRITE: &str = "compliance.write";
const APPROVE: &str = "audit.export";

// The Security and Audit columns of admin-identity's private PERM_CLASSES.
// Check both against the canonical table in tests, including shared grants.
const PERM_CLASSES: &[(&str, &[&str])] = &[
    ("users.read", &["system", "security", "audit"]),
    ("users.suspend", &["security"]),
    ("users.password_reset", &["security"]),
    ("roles.manage", &["security"]),
    ("security.write", &["security"]),
    ("mail.security", &["security"]),
    ("identity.write", &["security"]),
    ("mam.write", &["security"]),
    (WRITE, &["security"]),
    ("compliance.read", &["security", "audit"]),
    ("scope_sets.manage", &["security"]),
    ("approvals.view", &["security"]),
    ("approvals.manage", &["security"]),
    ("sharing.read", &["security"]),
    ("sharing.manage", &["security"]),
    ("audit.read", &["audit"]),
    (APPROVE, &["audit"]),
    ("mam.read", &["audit"]),
    ("access.policy_read", &["security"]),
    ("access.policy_write", &["security"]),
    ("exchange.assessment.read", &["system", "security", "audit"]),
    ("exchange.assessment.decide", &["security"]),
    ("exchange.assessment.attest", &["audit"]),
    ("exchange.assessment.audit", &["audit"]),
    ("exchange.assessment.publish", &["security"]),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Independent tenant ceiling, inclusive up to the retention label day limit.
#[derive(Clone, Copy)]
pub struct Limits {
    pub tenant_id: i64,
    pub max_days: i64,
}

/// A revision uniquely identifies the complete committed pre-image.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Version {
    pub binding: Binding,
    pub revision: u64,
    pub policy: Policy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

/// None means evidence is incomplete. An external write lock blocks even
/// extensions, independently of the extendable Preservation Lock in Policy.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: State,
    pub policy: Option<Version>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Update(Policy),
    Delete,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Proposal {
    pub current: Version,
    pub change: Change,
}

/// An affirmative vote from this exact authenticated session. Resolve both
/// principals afresh before use, including the independent auditor's session.
pub struct Vote<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub proposal: Proposal,
}

pub struct Quorum<'a> {
    pub writer: Vote<'a>,
    pub auditor: Vote<'a>,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Updated,
    Locked,
    Extended,
    Deleted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Deleted,
    Quarantined,
    IncompleteEvidence,
    InvalidTime,
    InvalidPolicy,
    InvalidChange,
    StaleRevision,
    Forbidden,
    InvalidQuorum,
}

#[derive(Clone, Copy)]
enum Role {
    Writer,
    Auditor,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        role: Role,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let admin_scope = self.admin_scope;
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || admin_scope.is_some_and(|id| id != tenant)
            || !(1..=MAX_ACTIVE_ROLES).contains(&self.roles)
            || !self.unconfined
        {
            return Err(Denial::Forbidden);
        }
        let (permission, expected) = match role {
            Role::Writer if self.user == (binding.actor_id, binding.generation) => {
                (WRITE, "security")
            }
            Role::Auditor if self.user.0 != binding.actor_id && admin_scope.is_none() => {
                (APPROVE, "audit")
            }
            _ => return Err(Denial::Forbidden),
        };
        if self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > PERM_CLASSES.len()
            || !self.permissions.contains(permission)
            || self.permissions.iter().any(|p| {
                !PERM_CLASSES.iter().any(|&(key, classes)| p == key && classes.contains(&expected))
            })
            // An unrelated unrestricted assignment cannot widen an OU-only grant.
            || ((self.roles > 1 || admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Vote<'_> {
    fn verify(&self, role: Role) -> Result<(), Denial> {
        let user = self.user;
        let admin = self.admin;
        Authority {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .require_direct_user(self.proposal.current.binding, role, |keys| {
            admin.global_any(keys)
        })
    }
}

/// Constant space per binding. No shared replay table or expiring lock.
pub struct ComplianceRetentionLockPinGuard {
    held_floor: Version,
    max_days: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

fn valid_policy(policy: Policy, max_days: i64, now: i64) -> bool {
    (!policy.locked || policy.enabled)
        && (1..=max_days).contains(&policy.retention_days)
        && expiry_after_days(now, policy.retention_days).is_ok()
}

impl Change {
    fn plan(self, old: Policy, max_days: i64, now: i64) -> Result<Decision, Denial> {
        let Self::Update(next) = self else {
            return if old.locked {
                Err(Denial::Locked)
            } else {
                Ok(Decision::Deleted)
            };
        };
        // Compare terms, never expiry dates. Moving the clock forward cannot
        // justify shortening the term, including at initial lock placement.
        if next.retention_days < old.retention_days
            || (old.locked
                && (!next.locked || !next.enabled || next.retention_days == old.retention_days))
        {
            return Err(Denial::Locked);
        }
        if !valid_policy(next, max_days, now) {
            return Err(Denial::InvalidChange);
        }
        Ok(match (old.locked, next.locked) {
            (true, _) => Decision::Extended,
            (false, true) => Decision::Locked,
            (false, false) => Decision::Updated,
        })
    }
}

impl ComplianceRetentionLockPinGuard {
    /// Seed from a verified durable version and its last accepted UTC second.
    /// Never substitute an unlocked default when restoration fails.
    pub fn new(
        binding: Binding,
        limits: Limits,
        initial: Version,
        last_now: i64,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.tenant_id != limits.tenant_id
            || binding.policy_id <= 0
            || binding.generation == Generation(0)
            || binding != initial.binding
        {
            return Err(Denial::BindingMismatch);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&last_now) {
            return Err(Denial::InvalidTime);
        }
        if !(1..=MAX_DAYS).contains(&limits.max_days)
            || initial.revision == 0
            || !valid_policy(initial.policy, limits.max_days, last_now)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            held_floor: initial,
            max_days: limits.max_days,
            last_now,
            terminal: None,
        })
    }

    /// Clockless observation of terminal evidence only. Success here does
    /// not authorize a change. Later evidence can only strengthen a fence.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.held_floor.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Both votes must cover the exact pre-image and replacement. A successful
    /// change consumes the revision, including when the clock has not advanced.
    pub fn evaluate(
        &mut self,
        live: Live,
        quorum: Quorum<'_>,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(
            live,
            quorum.writer.proposal,
            quorum.auditor.proposal,
            now,
            || {
                quorum.writer.verify(Role::Writer)?;
                quorum.auditor.verify(Role::Auditor)
            },
        )
    }

    fn check(
        &mut self,
        live: Live,
        proposal: Proposal,
        approval: Proposal,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        // Matching server evidence survives even a misdirected request.
        let observed = self.observe(live);
        if proposal.current.binding != self.held_floor.binding
            || approval.current.binding != self.held_floor.binding
        {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if live.legal_hold.is_none() || live.immutable.is_none() || live.locked.is_none() {
            return Err(Denial::IncompleteEvidence);
        }
        let current = live.policy.ok_or(Denial::InvalidPolicy)?;
        if current.binding != self.held_floor.binding
            || current.revision == 0
            || !valid_policy(current.policy, self.max_days, now)
        {
            return Err(Denial::InvalidPolicy);
        }
        let revision = current
            .revision
            .checked_add(1)
            .ok_or(Denial::InvalidPolicy)?;
        if proposal != approval {
            return Err(Denial::InvalidQuorum);
        }
        // Check the proposed UTC horizon before grant lookups. Defer its
        // outcome until we have pinned the verified committed version.
        let decision = proposal.change.plan(current.policy, self.max_days, now);
        authorize()?;
        let floor = self.held_floor;
        if current.revision < floor.revision
            || (current.revision == floor.revision && current != floor)
        {
            return Err(Denial::StaleRevision);
        }
        let old = current.policy;
        if (floor.policy.locked && !old.locked) || old.retention_days < floor.policy.retention_days
        {
            return Err(Denial::Locked);
        }
        // Preserve a stronger committed version even if the proposal fails.
        // Neither a rejected proposal nor a failed clock can raise this floor.
        self.held_floor = current;
        if current != proposal.current {
            return Err(Denial::StaleRevision);
        }
        let decision = decision?;
        match proposal.change {
            Change::Delete => self.terminal = Some(Denial::Deleted),
            Change::Update(policy) => {
                self.held_floor = Version {
                    policy,
                    revision,
                    ..current
                };
            }
        }
        self.last_now = now;
        Ok(decision)
    }
}

#[cfg(test)]
mod tests {
    use super::Change::{Delete, Update};
    use super::Denial::*;
    use super::*;

    type Guard = ComplianceRetentionLockPinGuard;

    const LIMITS: Limits = Limits {
        tenant_id: 7,
        max_days: 100,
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

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            policy_id: 23,
            actor_id: ActorId::new(11).unwrap(),
            generation: Generation(3),
        }
    }

    fn version(policy: Policy, revision: u64) -> Version {
        Version {
            binding: binding(),
            revision,
            policy,
        }
    }

    fn live(current: Version) -> Live {
        Live {
            binding: binding(),
            policy: Some(current),
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            state: State::Active,
        }
    }

    fn guard(policy: Policy) -> Guard {
        Guard::new(binding(), LIMITS, version(policy, 1), 0).unwrap()
    }

    fn apply(
        g: &mut Guard,
        current: Version,
        change: Change,
        now: i64,
    ) -> Result<Decision, Denial> {
        let vote = Proposal { current, change };
        g.check(live(current), vote, vote, now, || Ok(()))
    }

    fn locked(days: i64) -> Policy {
        Policy {
            retention_days: days,
            ..LOCK
        }
    }

    #[test]
    fn lock_and_extension_consume_exact_revisions_and_never_expire() {
        let mut g = guard(OPEN);
        let open = version(OPEN, 1);
        assert_eq!(apply(&mut g, open, Update(locked(29)), 0), Err(Locked));
        assert_eq!(apply(&mut g, open, Update(LOCK), 0), Ok(Decision::Locked));
        assert_eq!(apply(&mut g, open, Delete, 0), Err(StaleRevision));
        let current = version(LOCK, 2);
        assert_eq!(
            apply(&mut g, current, Update(locked(60)), 0),
            Ok(Decision::Extended)
        );
        assert_eq!(
            apply(&mut g, current, Update(locked(60)), 0),
            Err(StaleRevision)
        );
        let extended = version(locked(60), 3);
        for change in [
            Delete,
            Update(Policy {
                retention_days: 100,
                ..OPEN
            }),
            Update(Policy {
                enabled: false,
                ..locked(100)
            }),
            Update(Policy {
                enabled: false,
                ..OPEN
            }),
            Update(locked(59)),
            Update(locked(60)),
        ] {
            assert_eq!(apply(&mut g, extended, change, 365 * 86_400), Err(Locked));
        }
        for stale in [version(OPEN, 4), version(locked(59), 4)] {
            assert_eq!(apply(&mut g, stale, Update(locked(100)), 1), Err(Locked));
        }
        assert_eq!(
            apply(&mut g, extended, Update(locked(100)), 1),
            Ok(Decision::Extended)
        );
    }

    #[test]
    fn unlocked_disable_and_delete_cannot_reopen_a_deleted_binding() {
        let mut g = guard(OPEN);
        let disabled = Policy {
            enabled: false,
            ..OPEN
        };
        assert_eq!(
            apply(&mut g, version(OPEN, 1), Update(disabled), 1),
            Ok(Decision::Updated)
        );
        assert_eq!(
            apply(&mut g, version(disabled, 2), Delete, 1),
            Ok(Decision::Deleted)
        );
        assert_eq!(
            apply(&mut g, version(OPEN, 3), Update(LOCK), -1),
            Err(Deleted)
        );
        assert_eq!(
            g.observe(Live {
                legal_hold: Some(true),
                ..live(version(OPEN, 3))
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn stronger_committed_lock_survives_rejected_changes() {
        let mut g = guard(OPEN);
        let current = version(locked(40), 2);
        assert_eq!(apply(&mut g, current, Delete, 90), Err(Locked));
        assert_eq!(apply(&mut g, version(OPEN, 3), Delete, 91), Err(Locked));
        let higher = version(locked(50), 3);
        assert_eq!(
            apply(&mut g, higher, Update(locked(101)), 99),
            Err(InvalidChange)
        );
        assert!(g.held_floor == higher);
        assert_eq!(g.last_now, 0);
        assert_eq!(
            apply(&mut g, higher, Update(locked(51)), 1),
            Ok(Decision::Extended)
        );
    }

    #[test]
    fn observe_upgrades_even_with_bad_time_missing_policy_or_denied_access() {
        let mut g = guard(OPEN);
        let v = version(OPEN, 1);
        let vote = Proposal {
            current: v,
            change: Delete,
        };
        let mut evidence = Live {
            state: State::Revoked,
            policy: None,
            ..live(v)
        };
        for reason in [Revoked, Locked, Immutable, LegalHold] {
            match reason {
                Locked => evidence.locked = Some(true),
                Immutable => evidence.immutable = Some(true),
                LegalHold => evidence.legal_hold = Some(true),
                _ => {}
            }
            assert_eq!(
                g.check(evidence, vote, vote, -1, || unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(live(v)), Err(reason));
            assert_eq!(
                g.check(live(v), vote, vote, 0, || Err(Forbidden)),
                Err(reason)
            );
            let transient = Live {
                state: State::Quarantined,
                ..live(v)
            };
            assert_eq!(
                g.check(transient, vote, vote, i64::MAX, || unreachable!()),
                Err(reason)
            );
            assert_eq!(guard(OPEN).observe(evidence), Err(reason));
        }
        assert!(g.held_floor == v);
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn binding_is_checked_before_exposing_or_altering_latches() {
        let b = binding();
        let v = version(OPEN, 1);
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { policy_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                Guard::new(bad, LIMITS, Version { binding: bad, ..v }, 0).err(),
                Some(BindingMismatch)
            );
        }
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding { policy_id: 24, ..b },
            Binding {
                actor_id: ActorId::new(12).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut g = guard(OPEN);
            let other = Version {
                binding: foreign,
                ..v
            };
            assert_eq!(Guard::new(b, LIMITS, other, 0).err(), Some(BindingMismatch));
            let hold = Live {
                binding: foreign,
                legal_hold: Some(true),
                ..live(v)
            };
            assert_eq!(g.observe(hold), Err(BindingMismatch));
            assert_eq!(g.observe(live(v)), Ok(()));
            let vote = Proposal {
                current: v,
                change: Delete,
            };
            let bad = Proposal {
                current: other,
                ..vote
            };
            let revoke = Live {
                state: State::Revoked,
                ..live(v)
            };
            assert_eq!(
                g.check(revoke, bad, vote, -1, || unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.check(live(v), vote, bad, -1, || unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(hold), Err(BindingMismatch));
            assert_eq!(g.observe(live(v)), Err(Revoked));
        }
    }

    #[test]
    fn quarantine_and_incomplete_coverage_are_transient() {
        let mut g = guard(OPEN);
        let evidence = live(version(locked(90), 2));
        let v = version(OPEN, 1);
        let vote = Proposal {
            current: v,
            change: Update(LOCK),
        };
        let paused = Live {
            state: State::Quarantined,
            ..evidence
        };
        assert_eq!(g.check(paused, vote, vote, 10, || Ok(())), Err(Quarantined));
        for bad in [
            Live {
                legal_hold: None,
                ..evidence
            },
            Live {
                immutable: None,
                ..evidence
            },
            Live {
                locked: None,
                ..evidence
            },
        ] {
            assert_eq!(
                g.check(bad, vote, vote, 10, || Ok(())),
                Err(IncompleteEvidence)
            );
        }
        assert_eq!(
            g.check(evidence, vote, vote, 10, || Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(apply(&mut g, v, Update(LOCK), 0), Ok(Decision::Locked));
    }

    #[test]
    fn bad_limits_policies_and_overflow_cannot_poison_floor_or_time() {
        let b = binding();
        let start = version(LOCK, 1);
        for max_days in [0, -1, MAX_DAYS + 1, i64::MAX] {
            assert_eq!(
                Guard::new(b, Limits { max_days, ..LIMITS }, start, 0).err(),
                Some(InvalidPolicy)
            );
        }
        assert_eq!(
            Guard::new(
                b,
                Limits {
                    tenant_id: 8,
                    ..LIMITS
                },
                start,
                0
            )
            .err(),
            Some(BindingMismatch)
        );
        let mut g = Guard::new(b, LIMITS, start, 10).unwrap();
        let stronger = version(locked(80), 2);
        let vote = Proposal {
            current: stronger,
            change: Update(locked(100)),
        };
        for now in [i64::MIN, -1, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check(live(stronger), vote, vote, now, || unreachable!()),
                Err(InvalidTime)
            );
        }
        for invalid in [
            None,
            Some(Version {
                binding: Binding { tenant_id: 8, ..b },
                ..stronger
            }),
            Some(version(locked(80), 0)),
            Some(version(locked(80), u64::MAX)),
            Some(version(
                Policy {
                    enabled: false,
                    ..locked(80)
                },
                2,
            )),
            Some(version(locked(-1), 2)),
            Some(version(locked(0), 2)),
            Some(version(locked(101), 2)),
            Some(version(locked(i64::MAX), 2)),
        ] {
            let bad = Live {
                policy: invalid,
                ..live(stronger)
            };
            assert_eq!(
                g.check(bad, vote, vote, 99, || unreachable!()),
                Err(InvalidPolicy)
            );
        }
        let last = MAX_UNIX_SECONDS - 100 * 86_400;
        assert_eq!(
            apply(&mut g, stronger, vote.change, MAX_UNIX_SECONDS),
            Err(InvalidPolicy)
        );
        assert_eq!(
            apply(&mut g, start, vote.change, last + 1),
            Err(InvalidChange)
        );
        assert_eq!(
            apply(&mut g, start, Update(locked(i64::MAX)), 99),
            Err(InvalidChange)
        );
        assert!(g.held_floor == start);
        assert_eq!(g.last_now, 10);
        assert_eq!(
            apply(&mut g, start, vote.change, last),
            Ok(Decision::Extended)
        );
    }

    #[test]
    fn quorum_covers_revision_preimage_and_every_change_field() {
        let mut g = guard(OPEN);
        let v = version(OPEN, 1);
        let vote = Proposal {
            current: v,
            change: Update(LOCK),
        };
        for different in [
            Proposal {
                current: version(OPEN, 2),
                ..vote
            },
            Proposal {
                current: version(LOCK, 1),
                ..vote
            },
            Proposal {
                change: Delete,
                ..vote
            },
            Proposal {
                change: Update(OPEN),
                ..vote
            },
            Proposal {
                change: Update(locked(31)),
                ..vote
            },
            Proposal {
                change: Update(Policy {
                    enabled: false,
                    ..LOCK
                }),
                ..vote
            },
        ] {
            assert_eq!(
                g.check(live(v), vote, different, 9, || unreachable!()),
                Err(InvalidQuorum)
            );
        }
        let stale = Proposal {
            current: version(OPEN, 2),
            ..vote
        };
        assert_eq!(
            g.check(live(v), stale, stale, 9, || Ok(())),
            Err(StaleRevision)
        );
        assert_eq!(apply(&mut g, v, vote.change, 0), Ok(Decision::Locked));
    }

    fn authority<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        let b = binding();
        let session = (b.actor_id, b.generation);
        Authority {
            user: session,
            admin: session,
            domain: Some(b.tenant_id),
            direct: true,
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn separate_global_auditor_and_direct_bound_writer_are_required() {
        let b = binding();
        let security = BTreeSet::from(["security".into()]);
        let write = BTreeSet::from([WRITE.into()]);
        let writer = || authority(&security, &write);
        let other = (ActorId::new(12).unwrap(), Generation(5));
        let zero = (b.actor_id, Generation(0));
        let stale = (b.actor_id, Generation(4));
        for invalid in [
            Authority {
                direct: false,
                ..writer()
            },
            Authority {
                user: zero,
                admin: zero,
                ..writer()
            },
            Authority {
                user: other,
                admin: other,
                ..writer()
            },
            Authority {
                user: stale,
                admin: stale,
                ..writer()
            },
            Authority {
                admin: stale,
                ..writer()
            },
            Authority {
                domain: None,
                ..writer()
            },
            Authority {
                domain: Some(8),
                admin_scope: None,
                ..writer()
            },
            Authority {
                admin_scope: Some(8),
                ..writer()
            },
            Authority {
                unconfined: false,
                ..writer()
            },
            Authority {
                roles: 0,
                ..writer()
            },
            Authority {
                roles: 257,
                ..writer()
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(b, Role::Writer, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        assert_eq!(
            writer().require_direct_user(b, Role::Writer, |_| false),
            Ok(())
        );
        for restricted in [
            Authority {
                roles: 2,
                ..writer()
            },
            Authority {
                admin_scope: None,
                ..writer()
            },
        ] {
            assert_eq!(
                restricted.require_direct_user(b, Role::Writer, |p| p.contains(&"users.read")),
                Err(Forbidden)
            );
            assert_eq!(
                restricted.require_direct_user(b, Role::Writer, |p| p == [WRITE]),
                Ok(())
            );
        }
        let audit = BTreeSet::from(["audit".into()]);
        let export = BTreeSet::from([APPROVE.into(), "compliance.read".into()]);
        let auditor = || Authority {
            user: other,
            admin: other,
            admin_scope: None,
            ..authority(&audit, &export)
        };
        assert_eq!(
            auditor().require_direct_user(b, Role::Auditor, |p| p == [APPROVE]),
            Ok(())
        );
        let zero = (other.0, Generation(0));
        for invalid in [
            Authority {
                user: stale,
                admin: stale,
                ..auditor()
            },
            Authority {
                user: zero,
                admin: zero,
                ..auditor()
            },
            Authority {
                admin_scope: Some(7),
                ..auditor()
            },
            Authority {
                domain: Some(8),
                ..auditor()
            },
            Authority {
                classes: None,
                ..auditor()
            },
            Authority {
                permissions: &write,
                ..auditor()
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(b, Role::Auditor, |_| true),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn global_grants_cannot_override_a_lock_or_bypass_sod() {
        let security = BTreeSet::from(["security".into()]);
        let grants = BTreeSet::from([WRITE.into(), "users.read".into()]);
        let global = || Authority {
            admin_scope: None,
            ..authority(&security, &grants)
        };
        for classes in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["audit".into()])),
            Some(BTreeSet::from(["security.extra".into()])),
            Some(BTreeSet::from(["security".into(), "system".into()])),
        ] {
            let bad = Authority {
                classes: classes.as_ref(),
                ..global()
            };
            assert_eq!(
                bad.require_direct_user(binding(), Role::Writer, |_| true),
                Err(Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "users.create",
            "compliance.write.extra",
            APPROVE,
            "*",
        ] {
            let mixed = BTreeSet::from([WRITE.into(), extra.into()]);
            let bad = Authority {
                permissions: &mixed,
                ..global()
            };
            assert_eq!(
                bad.require_direct_user(binding(), Role::Writer, |_| true),
                Err(Forbidden)
            );
        }
        let v = version(LOCK, 1);
        let mut g = guard(LOCK);
        for change in [
            Delete,
            Update(OPEN),
            Update(locked(29)),
            Update(Policy {
                enabled: false,
                ..LOCK
            }),
        ] {
            let vote = Proposal { current: v, change };
            assert_eq!(
                g.check(live(v), vote, vote, 0, || {
                    global().require_direct_user(binding(), Role::Writer, |p| p == [WRITE])
                }),
                Err(Locked)
            );
        }
    }

    #[test]
    fn permission_columns_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        for class in ["security", "audit"] {
            let canonical: BTreeSet<_> = table
                .lines()
                .filter_map(|line| line.split_once(", &["))
                .filter(|(_, classes)| classes.split('"').any(|c| c == class))
                .map(|(key, _)| key.split('"').nth(1).unwrap())
                .collect();
            let local: BTreeSet<_> = PERM_CLASSES
                .iter()
                .filter(|(_, classes)| classes.contains(&class))
                .map(|&(key, _)| key)
                .collect();
            assert_eq!(local, canonical);
        }
    }
}
