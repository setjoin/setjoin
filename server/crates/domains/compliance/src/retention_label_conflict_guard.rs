//! Preflight a complete retention label set for one fixed policy container.
//! Resolve legal holds independently of the proposed labels, even on partial
//! reads. A hold vetoes every change. Delete only selects a review schedule.
//!
//! Keep the guard across refusals. Serialize writers across actors, restore
//! durable protection on rebind and recheck the policy, grants and holds under
//! lock before committing the change and audit. Never reset item retention ages.
#![forbid(unsafe_code)]

use crate::hold_scope_resolver::expiry_after_days;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "compliance.write";

// Security column of admin-identity's private roles::PERM_CLASSES. The
// catalog test checks shared reads as well as security-only grants.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Independent tenant ceilings, inclusive. Match the Exchange tag inventory
/// and whole-day AgeLimitForRetention bounds used by the mailbox domain.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_labels_per_container: usize,
    pub max_days: i64,
}

impl Limits {
    pub const MAX: Self = Self {
        max_labels_per_container: 256,
        max_days: 24_855,
    };
}

/// Committed pre-image. Only an unlocked policy may have no retention term.
#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub max_labels_per_container: usize,
    pub retention_days: Option<i64>,
    pub locked: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

/// Server evidence. None means incomplete coverage. The external write lock
/// blocks all changes, independently of an extendable policy preservation lock.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: State,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub enum Action {
    Retain,
    Delete,
}

/// Server-resolved assignment. All terms use the same retention origin.
#[derive(Clone, Copy)]
pub struct Label {
    pub binding: Binding,
    pub label_id: i64,
    pub action: Action,
    pub days: i64,
}

/// Complete replacement for the bound container. Include every applicable
/// assignment, including inherited labels, from a trusted inventory.
#[derive(Clone, Copy)]
pub struct Proposal<'a> {
    pub binding: Binding,
    pub locked: bool,
    pub labels: &'a [Label],
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    RetainLongest { days: i64 },
    DeleteShortest { days: i64 },
}

/// Internal outcomes only. Expose a uniform refusal outside the trusted boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Quarantined,
    IncompleteEvidence,
    Forbidden,
    InvalidTime,
    InvalidPolicy,
    LabelLimit,
    InvalidLabel,
    AllocationFailed,
}

struct Writer<'a> {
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

impl Writer<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "security";
        if !self.direct
            || self.user != (binding.actor_id, binding.generation)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unconfined role cannot widen an OU-only write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[WRITE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct RetentionLabelConflictGuard {
    binding: Binding,
    ceiling: Limits,
    held_floor: Option<i64>,
    last_now: i64,
    terminal: Option<Denial>,
}

impl RetentionLabelConflictGuard {
    pub fn new(binding: Binding, ceiling: Limits) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=Limits::MAX.max_labels_per_container).contains(&ceiling.max_labels_per_container)
            || !(1..=Limits::MAX.max_days).contains(&ceiling.max_days)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling,
            held_floor: None,
            last_now: 0,
            terminal: None,
        })
    }

    /// Record the strongest matching terminal evidence without consulting
    /// principals, time or policy. A later clear snapshot cannot release it.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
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
        Ok(())
    }

    /// Use fresh sealed principals and trusted UTC Unix seconds for each call.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        proposal: Proposal<'_>,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, proposal, now, |binding| {
            Writer {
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
            .require_direct_user(binding, |keys| admin.global_any(keys))
        })
    }

    fn check(
        &mut self,
        live: Live,
        proposal: Proposal<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        // Even a mismatched request must not discard matching server evidence.
        let matches = proposal.binding == self.binding;
        let observed = self.observe(live);
        if !matches {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        authorize(self.binding)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if live.legal_hold.is_none() || live.immutable.is_none() || live.locked.is_none() {
            return Err(Denial::IncompleteEvidence);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding
            || !(1..=self.ceiling.max_labels_per_container)
                .contains(&policy.max_labels_per_container)
            || (policy.locked && policy.retention_days.is_none())
            || policy
                .retention_days
                .is_some_and(|days| !self.valid_days(now, days))
        {
            return Err(Denial::InvalidPolicy);
        }

        let decision = self.resolve(proposal.labels, policy.max_labels_per_container, now);
        // Only the verified pre-image can raise the floor on a failed proposal.
        // Otherwise a malformed label followed by a stale read could undo a lock.
        if policy.locked {
            self.held_floor = self.held_floor.max(policy.retention_days);
        }
        let decision = decision?;
        if self.held_floor.is_some()
            && (!policy.locked || !proposal.locked || policy.retention_days < self.held_floor)
        {
            return Err(Denial::Locked);
        }
        if proposal.locked {
            let Decision::RetainLongest { days } = decision else {
                return Err(Denial::Locked);
            };
            // Lock placement itself must not shorten the current term.
            if policy.retention_days.is_some_and(|current| days < current) {
                return Err(Denial::Locked);
            }
            self.held_floor = Some(days);
        }
        self.last_now = now;
        Ok(decision)
    }

    fn valid_days(&self, now: i64, days: i64) -> bool {
        days <= self.ceiling.max_days && expiry_after_days(now, days).is_ok()
    }

    fn resolve(&self, labels: &[Label], cap: usize, now: i64) -> Result<Decision, Denial> {
        if labels.is_empty() || labels.len() > cap {
            return Err(Denial::LabelLimit);
        }
        let mut longest = None;
        let mut shortest = None;
        for label in labels {
            if label.binding != self.binding
                || label.label_id <= 0
                || !self.valid_days(now, label.days)
            {
                return Err(Denial::InvalidLabel);
            }
            match label.action {
                Action::Retain => longest = longest.max(Some(label.days)),
                Action::Delete => shortest = Some(label.days.min(shortest.unwrap_or(label.days))),
            }
        }
        let mut ids = HashSet::new();
        ids.try_reserve(labels.len())
            .map_err(|_| Denial::AllocationFailed)?;
        if labels.iter().any(|label| !ids.insert(label.label_id)) {
            return Err(Denial::InvalidLabel);
        }
        match (longest, shortest) {
            (Some(days), _) => Ok(Decision::RetainLongest { days }),
            (None, Some(days)) => Ok(Decision::DeleteShortest { days }),
            (None, None) => Err(Denial::InvalidLabel),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Action::*;
    use super::Decision::*;
    use super::Denial::*;
    use super::*;

    const LIMITS: Limits = Limits {
        max_labels_per_container: 5,
        max_days: 100,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            policy_id: 11,
            actor_id: ActorId::new(13).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> RetentionLabelConflictGuard {
        RetentionLabelConflictGuard::new(binding(), LIMITS).unwrap()
    }

    fn policy() -> Policy {
        Policy {
            binding: binding(),
            max_labels_per_container: 4,
            retention_days: None,
            locked: false,
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            state: State::Active,
            policy: Some(policy()),
        }
    }

    fn locked(days: i64) -> Live {
        Live {
            policy: Some(Policy {
                retention_days: Some(days),
                locked: true,
                ..policy()
            }),
            ..live()
        }
    }

    fn label(label_id: i64, action: Action, days: i64) -> Label {
        Label {
            binding: binding(),
            label_id,
            action,
            days,
        }
    }

    fn proposal(labels: &[Label], locked: bool) -> Proposal<'_> {
        Proposal {
            binding: binding(),
            locked,
            labels,
        }
    }

    fn check(
        guard: &mut RetentionLabelConflictGuard,
        live: Live,
        proposal: Proposal<'_>,
        now: i64,
    ) -> Result<Decision, Denial> {
        guard.check(live, proposal, now, |_| Ok(()))
    }

    #[test]
    fn longest_retention_beats_all_deletions_in_any_position() {
        let mut labels = [
            label(1, Delete, 1),
            label(2, Retain, 30),
            label(3, Delete, 100),
            label(4, Retain, 60),
        ];
        for _ in 0..labels.len() {
            assert_eq!(
                check(&mut guard(), live(), proposal(&labels, false), 0),
                Ok(RetainLongest { days: 60 })
            );
            labels.rotate_left(1);
        }
        let deletes = [
            label(1, Delete, 30),
            label(2, Delete, 1),
            label(3, Delete, 90),
        ];
        assert_eq!(
            check(&mut guard(), live(), proposal(&deletes, false), 0),
            Ok(DeleteShortest { days: 1 })
        );
    }

    #[test]
    fn preservation_lock_cannot_be_lost_to_a_stale_read_or_longer_delete() {
        let mut g = guard();
        let terms = [label(1, Retain, 40), label(2, Delete, 1)];
        let keep = proposal(&terms, true);
        let initial = Live {
            policy: Some(Policy {
                retention_days: Some(41),
                ..policy()
            }),
            ..live()
        };
        assert_eq!(check(&mut g, initial, keep, 99), Err(Locked));
        assert_eq!((g.held_floor, g.last_now), (None, 0));
        assert_eq!(
            check(&mut g, live(), keep, 10),
            Ok(RetainLongest { days: 40 })
        );
        assert_eq!(
            check(&mut g, locked(40), keep, 10),
            Ok(RetainLongest { days: 40 })
        );
        let longer = [label(1, Retain, 50)];
        assert_eq!(
            check(&mut g, locked(40), proposal(&longer, true), 11),
            Ok(RetainLongest { days: 50 })
        );
        for snapshot in [live(), locked(40), locked(50)] {
            for change in [
                keep,
                proposal(&longer, false),
                proposal(&[label(1, Delete, 100)], true),
                proposal(&[label(1, Delete, 1)], false),
            ] {
                assert_eq!(check(&mut g, snapshot, change, 99), Err(Locked));
            }
        }
        assert_eq!((g.held_floor, g.last_now), (Some(50), 11));
        // A stronger committed pre-image still binds after a refused change.
        assert_eq!(check(&mut g, locked(60), keep, 12), Err(Locked));
        assert_eq!((g.held_floor, g.last_now), (Some(60), 11));
        assert_eq!(
            check(&mut g, locked(50), proposal(&longer, true), 13),
            Err(Locked)
        );
    }

    #[test]
    fn rejected_labels_cannot_hide_a_committed_lock_or_raise_it() {
        let mut g = guard();
        let invalid = [label(1, Retain, 90), label(1, Delete, 1)];
        assert_eq!(
            check(&mut g, locked(40), proposal(&invalid, true), 99),
            Err(InvalidLabel)
        );
        assert_eq!((g.held_floor, g.last_now), (Some(40), 0));
        let delete = [label(1, Delete, 1)];
        assert_eq!(
            check(&mut g, live(), proposal(&delete, false), 1),
            Err(Locked)
        );
        let extend = [label(1, Retain, 41)];
        assert_eq!(
            check(&mut g, locked(40), proposal(&extend, true), 1),
            Ok(RetainLongest { days: 41 })
        );
    }

    #[test]
    fn terminal_priority_survives_bad_clocks_failed_auth_and_clear_reads() {
        let mut g = guard();
        let mut evidence = Live {
            state: State::Revoked,
            policy: None,
            ..live()
        };
        for reason in [Revoked, Locked, Immutable, LegalHold] {
            match reason {
                Locked => evidence.locked = Some(true),
                Immutable => evidence.immutable = Some(true),
                LegalHold => evidence.legal_hold = Some(true),
                _ => {}
            }
            let change = proposal(&[], false);
            assert_eq!(
                g.check(evidence, change, -1, |_| panic!("unexpected authorization")),
                Err(reason)
            );
            assert_eq!(g.observe(live()), Err(reason));
            let transient = Live {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(check(&mut g, transient, change, i64::MAX), Err(reason));
            assert_eq!(g.check(live(), change, 1, |_| Err(Forbidden)), Err(reason));
            assert_eq!((g.held_floor, g.last_now), (None, 0));
        }
        assert_eq!(guard().observe(evidence), Err(LegalHold));
    }

    #[test]
    fn binding_precedes_latches_and_foreign_evidence_cannot_poison_them() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { policy_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                RetentionLabelConflictGuard::new(invalid, LIMITS).err(),
                Some(BindingMismatch)
            );
        }
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding { policy_id: 12, ..b },
            Binding {
                actor_id: ActorId::new(14).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut g = guard();
            let hold = Live {
                binding: foreign,
                legal_hold: Some(true),
                ..live()
            };
            assert_eq!(g.observe(hold), Err(BindingMismatch));
            assert_eq!(g.observe(live()), Ok(()));
            let stale = Proposal {
                binding: foreign,
                ..proposal(&[], false)
            };
            let revoke = Live {
                state: State::Revoked,
                ..live()
            };
            assert_eq!(check(&mut g, revoke, stale, -1), Err(BindingMismatch));
            assert_eq!(g.observe(hold), Err(BindingMismatch));
            assert_eq!(g.observe(live()), Err(Revoked));
            assert_eq!(check(&mut g, live(), stale, -1), Err(BindingMismatch));
        }
    }

    #[test]
    fn transient_or_incomplete_evidence_never_authorizes_or_latches() {
        let mut g = guard();
        let terms = [label(1, Retain, 30)];
        let change = proposal(&terms, true);
        let quarantine = Live {
            state: State::Quarantined,
            ..locked(80)
        };
        assert_eq!(check(&mut g, quarantine, change, 9), Err(Quarantined));
        for incomplete in [
            Live {
                legal_hold: None,
                ..live()
            },
            Live {
                immutable: None,
                ..live()
            },
            Live {
                locked: None,
                ..live()
            },
        ] {
            assert_eq!(
                check(&mut g, incomplete, change, 9),
                Err(IncompleteEvidence)
            );
        }
        assert_eq!(
            g.check(locked(80), change, 9, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((g.held_floor, g.last_now), (None, 0));
        assert_eq!(
            check(&mut g, live(), change, 0),
            Ok(RetainLongest { days: 30 })
        );
    }

    #[test]
    fn invalid_policy_or_time_never_changes_the_clock_or_floor() {
        let mut g = guard();
        let terms = [label(1, Retain, 30)];
        let change = proposal(&terms, true);
        assert_eq!(
            check(&mut g, live(), change, 10),
            Ok(RetainLongest { days: 30 })
        );
        let higher = Policy {
            locked: true,
            retention_days: Some(80),
            ..policy()
        };
        for invalid in [
            None,
            Some(Policy {
                binding: Binding {
                    tenant_id: 9,
                    ..binding()
                },
                ..higher
            }),
            Some(Policy {
                max_labels_per_container: 0,
                ..higher
            }),
            Some(Policy {
                max_labels_per_container: 6,
                ..higher
            }),
            Some(Policy {
                max_labels_per_container: usize::MAX,
                ..higher
            }),
            Some(Policy {
                retention_days: None,
                ..higher
            }),
            Some(Policy {
                retention_days: Some(0),
                ..higher
            }),
            Some(Policy {
                retention_days: Some(101),
                ..higher
            }),
            Some(Policy {
                retention_days: Some(i64::MAX),
                ..higher
            }),
        ] {
            let bad = Live {
                policy: invalid,
                ..live()
            };
            assert_eq!(check(&mut g, bad, change, 99), Err(InvalidPolicy));
            assert_eq!((g.held_floor, g.last_now), (Some(30), 10));
        }
        for now in [i64::MIN, -1, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(check(&mut g, locked(80), change, now), Err(InvalidTime));
        }
        let last = MAX_UNIX_SECONDS - 30 * 86_400;
        assert_eq!(
            check(&mut g, locked(30), change, last + 1),
            Err(InvalidPolicy)
        );
        assert_eq!((g.held_floor, g.last_now), (Some(30), 10));
        assert_eq!(
            check(&mut g, locked(30), change, last),
            Ok(RetainLongest { days: 30 })
        );
    }

    #[test]
    fn count_and_day_limits_are_inclusive_and_never_clamped() {
        for bad in [
            Limits {
                max_days: 0,
                ..LIMITS
            },
            Limits {
                max_days: Limits::MAX.max_days + 1,
                ..LIMITS
            },
            Limits {
                max_labels_per_container: 0,
                ..LIMITS
            },
            Limits {
                max_labels_per_container: Limits::MAX.max_labels_per_container + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(
                RetentionLabelConflictGuard::new(binding(), bad).err(),
                Some(InvalidPolicy)
            );
        }
        let mut g = guard();
        let over = [label(1, Retain, 10); 5];
        for labels in [[].as_slice(), over.as_slice()] {
            assert_eq!(
                check(&mut g, live(), proposal(labels, false), 1),
                Err(LabelLimit)
            );
        }
        let snapshot = Live {
            policy: Some(Policy {
                max_labels_per_container: LIMITS.max_labels_per_container,
                ..policy()
            }),
            ..live()
        };
        let labels = [
            label(1, Delete, 2),
            label(2, Retain, 100),
            label(3, Retain, 99),
            label(4, Delete, 1),
            label(5, Retain, 100),
        ];
        assert_eq!(
            check(&mut g, snapshot, proposal(&labels, false), 0),
            Ok(RetainLongest { days: 100 })
        );
    }

    #[test]
    fn even_shadowed_labels_must_be_valid_unique_and_in_scope() {
        let mut g = guard();
        for bad in [
            label(0, Delete, 1),
            label(1, Delete, 1),
            label(2, Delete, -1),
            label(2, Delete, 0),
            label(2, Delete, 101),
            label(2, Delete, i64::MAX),
            Label {
                binding: Binding {
                    policy_id: 12,
                    ..binding()
                },
                ..label(2, Delete, 1)
            },
        ] {
            let labels = [label(1, Retain, 99), bad];
            assert_eq!(
                check(&mut g, live(), proposal(&labels, true), 1),
                Err(InvalidLabel)
            );
        }
        assert_eq!((g.held_floor, g.last_now), (None, 0));
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    fn writer<'a>(classes: &'a BTreeSet<String>, permissions: &'a BTreeSet<String>) -> Writer<'a> {
        let b = binding();
        let identity = (b.actor_id, b.generation);
        Writer {
            user: identity,
            admin: identity,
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
    fn only_direct_matching_sessions_and_unconfined_writes_qualify() {
        let classes = BTreeSet::from(["security".into()]);
        let grants = BTreeSet::from([WRITE.into(), "users.read".into()]);
        let valid = || writer(&classes, &grants);
        let b = binding();
        let wrong_actor = (ActorId::new(1).unwrap(), b.generation);
        let stale = (b.actor_id, Generation(4));
        assert_eq!(valid().require_direct_user(b, |_| false), Ok(()));
        for invalid in [
            Writer {
                user: wrong_actor,
                admin: wrong_actor,
                ..valid()
            },
            Writer {
                user: stale,
                admin: stale,
                ..valid()
            },
            Writer {
                admin: wrong_actor,
                ..valid()
            },
            Writer {
                admin: stale,
                ..valid()
            },
            Writer {
                direct: false,
                ..valid()
            },
            Writer {
                domain: None,
                ..valid()
            },
            Writer {
                domain: Some(8),
                admin_scope: None,
                ..valid()
            },
            Writer {
                admin_scope: Some(8),
                roles: 2,
                ..valid()
            },
            Writer {
                roles: 0,
                ..valid()
            },
            Writer {
                unconfined: false,
                ..valid()
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(b, |_| panic!("unexpected grant lookup")),
                Err(Forbidden)
            );
        }
        for restricted in [
            Writer {
                roles: 2,
                ..valid()
            },
            Writer {
                admin_scope: None,
                ..valid()
            },
        ] {
            assert_eq!(
                restricted.require_direct_user(b, |keys| keys.contains(&"users.read")),
                Err(Forbidden)
            );
            assert_eq!(
                restricted.require_direct_user(b, |keys| keys == [WRITE]),
                Ok(())
            );
        }
    }

    #[test]
    fn sod_is_required_and_every_grant_must_match_exactly() {
        let security = BTreeSet::from(["security".into()]);
        let grants = BTreeSet::from([WRITE.into()]);
        for classes in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["security.extra".into()])),
            Some(BTreeSet::from(["security".into(), "audit".into()])),
        ] {
            let w = Writer {
                classes: classes.as_ref(),
                ..writer(&security, &grants)
            };
            assert_eq!(w.require_direct_user(binding(), |_| true), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "users.create",
            "audit.export",
            "compliance.write.extra",
            "*",
        ] {
            let mixed = BTreeSet::from([WRITE.into(), extra.into()]);
            assert_eq!(
                writer(&security, &mixed).require_direct_user(binding(), |_| true),
                Err(Forbidden)
            );
        }
        let read = BTreeSet::from(["compliance.read".into()]);
        assert_eq!(
            writer(&security, &read).require_direct_user(binding(), |_| true),
            Err(Forbidden)
        );
    }
}
