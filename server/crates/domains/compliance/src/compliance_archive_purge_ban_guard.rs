//! One-shot preflight for a server-owned archive snapshot. Automatic purge and
//! expunge are banned. Manual operations require two fresh, independent votes.
//! No message content, credentials, storage access or deletion belongs here.
//!
//! Serialize checks under the archive lock. Keep the guard across denials and
//! restore durable protection and retention history on rebind or restart. The
//! writer must recheck the same snapshot and grants, consume the authorization
//! and commit the audit and deletion together. Never retry an uncertain write.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "compliance.write";
const EXPORT: &str = "audit.export";

// Exact Security and Audit columns of admin-identity's private roles::PERM_CLASSES.
// The catalog parity test includes shared permissions in both columns.
const SECURITY: &[&str] = &[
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
const AUDIT: &[&str] = &[
    "users.read",
    "compliance.read",
    "audit.read",
    EXPORT,
    "mam.read",
    "exchange.assessment.read",
    "exchange.assessment.attest",
    "exchange.assessment.audit",
];

/// The actor and generation identify the initiating Security session.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub archive_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Trusted tenant ceiling and archive history, independent of the live read.
/// All times are UTC Unix seconds. Use zero for an unset floor or clock.
#[derive(Clone, Copy)]
pub struct Limits {
    pub tenant_id: i64,
    pub maximum_until: i64,
    pub held_floor: i64,
    pub last_now: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    /// Latest retention deadline across the complete archive selection.
    pub retention_until: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Wiped,
    CloneDetected,
    ReplayDetected,
}

/// Trusted server evidence. Report known protections even on partial reads.
/// A missing protection value cannot be treated as clearance.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: State,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Action {
    AutoPurge,
    AutoExpunge,
    ManualPurge,
    ManualExpunge,
}

/// From the signer's own authenticated approval of this exact operation and
/// policy pre-image. Resolve both principals afresh from that session.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub policy: Policy,
    pub action: Action,
}

pub struct Approvals<'a> {
    pub security: Approval<'a>,
    pub audit: Approval<'a>,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    ManualPurge,
    ManualExpunge,
}

/// Internal only. Return a uniform refusal outside the trusted boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    AlreadyConsumed,
    Quarantined,
    IncompleteEvidence,
    InvalidTime,
    InvalidPolicy,
    AutomaticForbidden,
    DualControlRequired,
    Forbidden,
    RetentionActive,
}

#[derive(Clone, Copy)]
enum Role {
    Security,
    Audit,
}

struct Signer<'a> {
    approved: (Policy, Action),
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

impl Signer<'_> {
    fn require_direct_user(
        &self,
        policy: Policy,
        action: Action,
        role: Role,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        if self.approved != (policy, action) {
            return Err(Denial::Forbidden);
        }
        let binding = policy.binding;
        let tenant = binding.tenant_id;
        let (expected, required, allowed) = match role {
            Role::Security => {
                if self.user != (binding.actor_id, binding.generation) {
                    return Err(Denial::Forbidden);
                }
                ("security", WRITE, SECURITY)
            }
            Role::Audit => {
                // A different session of the same person cannot countersign.
                if self.user.0 == binding.actor_id || self.admin_scope.is_some() {
                    return Err(Denial::Forbidden);
                }
                ("audit", EXPORT, AUDIT)
            }
        };
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > allowed.len()
            || !self.permissions.contains(required)
            || self.permissions.iter().any(|p| !allowed.contains(&p.as_str()))
            // An unrelated unconfined role cannot widen an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[required]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Approval<'_> {
    fn verify(self, role: Role, policy: Policy, action: Action) -> Result<(), Denial> {
        let Self { user, admin, .. } = self;
        Signer {
            approved: (self.policy, self.action),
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
        .require_direct_user(policy, action, role, |keys| admin.global_any(keys))
    }
}

pub struct ComplianceArchivePurgeBanGuard {
    binding: Binding,
    maximum_until: i64,
    held_floor: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl ComplianceArchivePurgeBanGuard {
    /// Initialize only for a verified, unconsumed binding.
    pub fn new(binding: Binding, limits: Limits) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.tenant_id != limits.tenant_id
            || binding.archive_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_UNIX_SECONDS).contains(&limits.maximum_until)
            || !(0..=limits.maximum_until).contains(&limits.held_floor)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&limits.last_now) {
            return Err(Denial::InvalidTime);
        }
        Ok(Self {
            binding,
            maximum_until: limits.maximum_until,
            held_floor: limits.held_floor,
            last_now: limits.last_now,
            terminal: None,
        })
    }

    /// Latch the strongest matching fence without a clock, policy or principals.
    /// Success here confers no permission. A clear read never removes a fence.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let revoked = match live.state {
            State::Revoked | State::Wiped | State::CloneDetected | State::ReplayDetected => true,
            State::Active | State::Quarantined => false,
        };
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if live.legal_hold.is_none() || live.immutable.is_none() || live.locked.is_none() {
            return Err(Denial::IncompleteEvidence);
        }
        Ok(())
    }

    /// Both approvals must cover this action and the complete live policy.
    /// Success consumes the binding, including for a different subsequent action.
    pub fn evaluate(
        &mut self,
        live: Live,
        action: Action,
        approvals: Option<Approvals<'_>>,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, action, now, |policy| {
            let votes = approvals.ok_or(Denial::DualControlRequired)?;
            votes.security.verify(Role::Security, policy, action)?;
            votes.audit.verify(Role::Audit, policy, action)
        })
    }

    fn check(
        &mut self,
        live: Live,
        action: Action,
        now: i64,
        authorize: impl FnOnce(Policy) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let decision = match action {
            Action::AutoPurge | Action::AutoExpunge => return Err(Denial::AutomaticForbidden),
            Action::ManualPurge => Decision::ManualPurge,
            Action::ManualExpunge => Decision::ManualExpunge,
        };
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding
            || !(1..=self.maximum_until).contains(&policy.retention_until)
            || policy.retention_until < self.held_floor
        {
            return Err(Denial::InvalidPolicy);
        }
        authorize(policy)?;

        // A premature but otherwise valid request must preserve an extension.
        self.held_floor = policy.retention_until;
        self.last_now = now;
        if now < self.held_floor {
            return Err(Denial::RetentionActive);
        }
        self.terminal = Some(Denial::AlreadyConsumed);
        Ok(decision)
    }
}

#[cfg(test)]
mod tests {
    use super::Action::*;
    use super::Denial::*;
    use super::*;

    const LIMITS: Limits = Limits {
        tenant_id: 7,
        maximum_until: 500,
        held_floor: 50,
        last_now: 10,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            archive_id: 11,
            actor_id: actor(13),
            generation: Generation(3),
        }
    }

    fn policy(until: i64) -> Policy {
        Policy {
            binding: binding(),
            retention_until: until,
        }
    }

    fn clear() -> Live {
        Live {
            binding: binding(),
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            state: State::Active,
            policy: Some(policy(100)),
        }
    }

    fn guard() -> ComplianceArchivePurgeBanGuard {
        ComplianceArchivePurgeBanGuard::new(binding(), LIMITS).unwrap()
    }

    #[test]
    fn invalid_bindings_and_untrusted_history_are_refused() {
        let new = |b, limits| ComplianceArchivePurgeBanGuard::new(b, limits).err();
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                archive_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert_eq!(new(b, LIMITS), Some(BindingMismatch));
        }
        for maximum_until in [0, 49, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                new(
                    binding(),
                    Limits {
                        maximum_until,
                        ..LIMITS
                    }
                ),
                Some(InvalidPolicy)
            );
        }
        for last_now in [-1, i64::MAX] {
            assert_eq!(
                new(binding(), Limits { last_now, ..LIMITS }),
                Some(InvalidTime)
            );
        }
    }

    #[test]
    fn foreign_evidence_neither_sets_nor_probes_a_fence() {
        let mut g = guard();
        let held = Live {
            legal_hold: Some(true),
            ..clear()
        };
        let foreign = [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                archive_id: 12,
                ..binding()
            },
            Binding {
                actor_id: actor(14),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ];
        for binding in foreign {
            assert_eq!(g.observe(Live { binding, ..held }), Err(BindingMismatch));
        }
        assert_eq!(g.observe(clear()), Ok(()));
        assert_eq!(g.observe(held), Err(LegalHold));
        for binding in foreign {
            let other = Live { binding, ..clear() };
            assert_eq!(
                g.evaluate(other, ManualPurge, None, -1),
                Err(BindingMismatch)
            );
        }
        assert_eq!(g.observe(clear()), Err(LegalHold));
    }

    #[test]
    fn revocation_is_per_binding_and_precedes_even_a_bad_clock() {
        for state in [State::Wiped, State::CloneDetected, State::ReplayDetected] {
            let mut g = guard();
            let live = Live { state, ..clear() };
            assert_eq!(g.evaluate(live, ManualPurge, None, -1), Err(Revoked));
            assert_eq!(g.observe(clear()), Err(Revoked));

            let other = Binding {
                archive_id: 12,
                ..binding()
            };
            let mut independent = ComplianceArchivePurgeBanGuard::new(other, LIMITS).unwrap();
            assert_eq!(independent.observe(live), Err(BindingMismatch));
            let separate = Live {
                binding: other,
                policy: None,
                ..clear()
            };
            assert_eq!(independent.observe(separate), Ok(()));
        }
    }

    #[test]
    fn diagnostics_are_fieldless_at_the_epoch_and_at_expiry() {
        let limits = Limits {
            last_now: 0,
            ..LIMITS
        };
        let mut g = ComplianceArchivePurgeBanGuard::new(binding(), limits).unwrap();
        let mut check = |now| g.check(clear(), ManualPurge, now, |_| Ok(()));
        assert_eq!(format!("{:?}", check(0)), "Err(RetentionActive)");
        assert_eq!(format!("{:?}", check(100)), "Ok(ManualPurge)");
        assert_eq!(format!("{:?}", check(100)), "Err(AlreadyConsumed)");
    }

    #[test]
    fn fences_survive_missing_auth_bad_time_bad_policy_and_quarantine() {
        let revoked = Live {
            state: State::Revoked,
            policy: None,
            ..clear()
        };
        let locked = Live {
            locked: Some(true),
            ..revoked
        };
        let immutable = Live {
            immutable: Some(true),
            ..locked
        };
        let held = Live {
            legal_hold: Some(true),
            ..immutable
        };
        let mut escalating = guard();
        for (live, denial) in [
            (revoked, Revoked),
            (locked, Locked),
            (immutable, Immutable),
            (held, LegalHold),
        ] {
            assert_eq!(escalating.observe(live), Err(denial));
            for action in [AutoPurge, AutoExpunge, ManualPurge, ManualExpunge] {
                let mut g = guard();
                assert_eq!(g.evaluate(live, action, None, i64::MAX), Err(denial));
                let transient = Live {
                    state: State::Quarantined,
                    locked: None,
                    ..clear()
                };
                assert_eq!(g.evaluate(transient, action, None, -1), Err(denial));
                assert_eq!(g.evaluate(clear(), action, None, 100), Err(denial));
                assert_eq!((g.last_now, g.held_floor), (10, 50));
            }
        }
        assert_eq!(escalating.observe(revoked), Err(LegalHold));
    }

    #[test]
    fn partial_and_quarantined_reads_deny_without_latching() {
        let mut g = guard();
        let quarantined = Live {
            state: State::Quarantined,
            ..clear()
        };
        assert_eq!(
            g.evaluate(quarantined, ManualPurge, None, 100),
            Err(Quarantined)
        );
        for live in [
            Live {
                legal_hold: None,
                ..clear()
            },
            Live {
                immutable: None,
                ..clear()
            },
            Live {
                locked: None,
                ..clear()
            },
        ] {
            assert_eq!(g.observe(live), Err(IncompleteEvidence));
        }
        assert_eq!(g.observe(clear()), Ok(()));
        let partial_hold = Live {
            legal_hold: Some(true),
            locked: None,
            ..quarantined
        };
        assert_eq!(g.observe(partial_hold), Err(LegalHold));
        assert_eq!(g.observe(clear()), Err(LegalHold));
    }

    #[test]
    fn automatic_paths_never_authorize_and_manual_paths_require_both_votes() {
        let mut g = guard();
        for action in [AutoPurge, AutoExpunge] {
            assert_eq!(
                g.check(clear(), action, 500, |_| panic!(
                    "unexpected approval lookup"
                )),
                Err(AutomaticForbidden)
            );
        }
        for action in [ManualPurge, ManualExpunge] {
            assert_eq!(
                g.evaluate(clear(), action, None, 500),
                Err(DualControlRequired)
            );
            assert_eq!(
                g.check(clear(), action, 500, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!((g.last_now, g.held_floor), (10, 50));
    }

    #[test]
    fn malformed_policy_and_clock_cannot_advance_history_or_resolve_grants() {
        let mut g = guard();
        let unexpected = |_| panic!("unexpected approval lookup");
        for now in [i64::MIN, -1, 0, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check(clear(), ManualPurge, now, unexpected),
                Err(InvalidTime)
            );
        }
        let other = Binding {
            archive_id: 12,
            ..binding()
        };
        for policy in [
            None,
            Some(Policy {
                binding: other,
                ..policy(200)
            }),
            Some(policy(-1)),
            Some(policy(0)),
            Some(policy(49)),
            Some(policy(501)),
            Some(policy(i64::MAX)),
        ] {
            let live = Live { policy, ..clear() };
            assert_eq!(
                g.check(live, ManualPurge, 499, unexpected),
                Err(InvalidPolicy)
            );
            assert_eq!((g.last_now, g.held_floor), (10, 50));
        }
        assert_eq!(
            g.check(clear(), ManualPurge, 100, |_| Ok(())),
            Ok(Decision::ManualPurge)
        );
    }

    #[test]
    fn retention_extension_survives_refusal_and_consumption_is_one_shot() {
        for (action, decision) in [
            (ManualPurge, Decision::ManualPurge),
            (ManualExpunge, Decision::ManualExpunge),
        ] {
            let mut g = guard();
            let extended = Live {
                policy: Some(policy(500)),
                ..clear()
            };
            assert_eq!(
                g.check(extended, action, 499, |_| Ok(())),
                Err(RetentionActive)
            );
            assert_eq!((g.last_now, g.held_floor), (499, 500));
            assert_eq!(g.check(extended, action, 498, |_| Ok(())), Err(InvalidTime));
            assert_eq!(
                g.check(clear(), action, 501, |_| Ok(())),
                Err(InvalidPolicy)
            );
            assert_eq!(g.check(extended, action, 500, |_| Ok(())), Ok(decision));
            assert_eq!(
                g.evaluate(clear(), ManualPurge, None, -1),
                Err(AlreadyConsumed)
            );
            let held = Live {
                locked: Some(true),
                ..clear()
            };
            assert_eq!(g.observe(held), Err(Locked));
        }
    }

    #[test]
    fn permission_columns_match_the_canonical_catalog_exactly() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        for (class, allowed) in [("security", SECURITY), ("audit", AUDIT)] {
            let keys: BTreeSet<_> = table
                .lines()
                .filter_map(|line| line.split_once(", &["))
                .filter(|(_, classes)| classes.split('"').any(|s| s == class))
                .map(|(key, _)| key.split('"').nth(1).unwrap())
                .collect();
            assert_eq!(keys, allowed.iter().copied().collect());
            assert_eq!(keys.len(), allowed.len());
        }
    }

    fn signer<'a>(
        role: Role,
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Signer<'a> {
        let user = match role {
            Role::Security => (binding().actor_id, binding().generation),
            Role::Audit => (actor(17), Generation(5)),
        };
        Signer {
            approved: (policy(100), ManualPurge),
            user,
            admin: user,
            domain: Some(7),
            direct: true,
            admin_scope: None,
            roles: 1,
            unconfined: true,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn both_votes_require_direct_eligible_distinct_sessions_and_exact_intent() {
        for (role, expected, required) in [
            (Role::Security, "security", WRITE),
            (Role::Audit, "audit", EXPORT),
        ] {
            let classes = BTreeSet::from([expected.to_owned()]);
            let permissions = BTreeSet::from([required.to_owned()]);
            let valid = || signer(role, &classes, &permissions);
            let user = valid().user;
            let zero = (user.0, Generation(0));
            let wrong = match role {
                Role::Security => (user.0, Generation(9)),
                Role::Audit => (binding().actor_id, Generation(9)),
            };
            let verify = |s: Signer<'_>| {
                s.require_direct_user(policy(100), ManualPurge, role, |keys| keys == [required])
            };
            assert_eq!(verify(valid()), Ok(()));
            for invalid in [
                Signer {
                    direct: false,
                    ..valid()
                },
                Signer {
                    domain: None,
                    ..valid()
                },
                Signer {
                    domain: Some(8),
                    ..valid()
                },
                Signer {
                    user: zero,
                    admin: zero,
                    ..valid()
                },
                Signer {
                    user: wrong,
                    admin: wrong,
                    ..valid()
                },
                Signer {
                    admin: (actor(99), user.1),
                    ..valid()
                },
                Signer {
                    admin: (user.0, Generation(7)),
                    ..valid()
                },
                Signer {
                    admin_scope: Some(8),
                    ..valid()
                },
                Signer {
                    roles: 0,
                    ..valid()
                },
                Signer {
                    unconfined: false,
                    ..valid()
                },
                Signer {
                    approved: (policy(99), ManualPurge),
                    ..valid()
                },
                Signer {
                    approved: (policy(100), ManualExpunge),
                    ..valid()
                },
            ] {
                assert_eq!(verify(invalid), Err(Forbidden));
            }
        }
    }

    #[test]
    fn disabled_mixed_or_incompatible_grants_fail_even_with_required_permission() {
        for (role, expected, required, other) in [
            (Role::Security, "security", WRITE, EXPORT),
            (Role::Audit, "audit", EXPORT, WRITE),
        ] {
            let classes = BTreeSet::from([expected.to_owned()]);
            let permissions = BTreeSet::from([required.to_owned(), "users.read".into()]);
            let valid = || signer(role, &classes, &permissions);
            let verify =
                |s: Signer<'_>| s.require_direct_user(policy(100), ManualPurge, role, |_| true);
            assert_eq!(verify(valid()), Ok(()));
            for classes in [
                None,
                Some(BTreeSet::new()),
                Some(BTreeSet::from(["system".into()])),
                Some(BTreeSet::from(["audit".into(), "security".into()])),
            ] {
                assert_eq!(
                    verify(Signer {
                        classes: classes.as_ref(),
                        ..valid()
                    }),
                    Err(Forbidden)
                );
            }
            for p in [
                other,
                "users.impersonate",
                "users.delete",
                "audit.export.more",
                "compliance.write.more",
                "unknown",
            ] {
                let mixed = BTreeSet::from([required.to_owned(), p.into()]);
                assert_eq!(verify(signer(role, &classes, &mixed)), Err(Forbidden));
            }
            let read = BTreeSet::from(["compliance.read".into()]);
            assert_eq!(verify(signer(role, &classes, &read)), Err(Forbidden));
        }
    }

    #[test]
    fn unrelated_roles_do_not_widen_ou_grants_and_audit_is_global_only() {
        for (role, expected, required) in [
            (Role::Security, "security", WRITE),
            (Role::Audit, "audit", EXPORT),
        ] {
            let classes = BTreeSet::from([expected.to_owned()]);
            let permissions = BTreeSet::from([required.to_owned()]);
            let verify = |admin_scope, roles, global| {
                Signer {
                    admin_scope,
                    roles,
                    ..signer(role, &classes, &permissions)
                }
                .require_direct_user(policy(100), ManualPurge, role, |keys| {
                    global && keys == [required]
                })
            };
            assert_eq!(verify(None, 1, false), Err(Forbidden));
            assert_eq!(verify(Some(7), 2, false), Err(Forbidden));
            assert_eq!(verify(None, 2, true), Ok(()));
            match role {
                Role::Security => {
                    assert_eq!(verify(Some(7), 1, false), Ok(()));
                    assert_eq!(verify(Some(7), 2, true), Ok(()));
                }
                Role::Audit => assert_eq!(verify(Some(7), 1, true), Err(Forbidden)),
            }
        }
    }
}
