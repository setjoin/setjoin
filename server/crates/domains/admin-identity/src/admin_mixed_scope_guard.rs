//! Stage B preflight for global admin actions. Use fresh sealed principals and a complete
//! locked snapshot on every attempt. The writer rechecks authority and target protection
//! under the same lock and commits revocation, generation change and audit atomically.
#![forbid(unsafe_code)]

use crate::break_glass_account_guard::{valid_line, MAX_REASON_BYTES};
use crate::roles::{is_known, ROLES_MANAGE};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};
use std::fmt;

/// The owner's assignment generation changes on any grant, permission or scope change.
/// It is independent of the authenticated session generation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: ActorId,
    pub assignment_generation: Generation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub scope: Scope,
    pub assignment_id: i64,
}

/// Trusted row projected at the owner's snapshot generation. Resolve expiry and JIT
/// activation in the store. An OU or set restriction makes a row object-scoped.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Assignment<'a> {
    pub target: Target,
    pub role_id: i64,
    pub active: bool,
    pub domain_scope: Option<i64>,
    pub domain_override: Option<i64>,
    pub object_scoped: bool,
    pub permissions: &'a [&'a str],
}

/// Read the current scope, session generation and total independently of the submitted
/// preconditions. A failed read must never be represented as an unrestricted row.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub scope: Scope,
    pub session_generation: Generation,
    pub total: usize,
    pub assignments: &'a [Assignment<'a>],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    StaleGeneration,
    InvalidSnapshot,
    DomainRestricted,
    InvalidTarget,
    InvalidReason,
}

/// Required input for the writer's audit. Admission alone records no durable result.
#[must_use]
pub struct EmergencyRevokeAudit<'a> {
    actor: Scope,
    target: Target,
    reason: &'a str,
}

impl EmergencyRevokeAudit<'_> {
    pub fn actor(&self) -> Scope {
        self.actor
    }

    pub fn target(&self) -> Target {
        self.target
    }

    pub fn reason(&self) -> &str {
        self.reason
    }
}

impl fmt::Debug for EmergencyRevokeAudit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EmergencyRevokeAudit([redacted])")
    }
}

pub struct AdminMixedScopeGuard<'a> {
    expected: Scope,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    enforced_scope: Option<i64>,
    role_ids: &'a [i64],
    global_permissions: &'a BTreeSet<String>,
}

impl<'a> AdminMixedScopeGuard<'a> {
    pub fn new(user: &UserPrincipal, admin: &'a AdminPrincipal, expected: Scope) -> Self {
        Self {
            expected,
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            enforced_scope: admin.enforced_domain_scope(),
            role_ids: admin.role_group_ids(),
            global_permissions: admin.global_permissions(),
        }
    }

    /// The server chooses the exact permission for the action. Never use broadest reach
    /// or combine an object-scoped permission with another role's unrestricted reach.
    pub fn authorize_global(&self, live: Live<'_>, permission: &str) -> Result<(), Denial> {
        if !self.direct
            || self.expected.tenant_id <= 0
            || self.domain != Some(self.expected.tenant_id)
            || self.user != self.admin
            || self.user.0 != self.expected.owner_id
            || live.scope.owner_id != self.expected.owner_id
            || live.scope.tenant_id != self.expected.tenant_id
            || !is_known(permission)
            || !self.global_permissions.contains(permission)
        {
            return Err(Denial::Forbidden);
        }
        if live.session_generation == Generation(0)
            || live.session_generation != self.user.1
            || live.scope.assignment_generation == Generation(0)
            || live.scope.assignment_generation != self.expected.assignment_generation
        {
            return Err(Denial::StaleGeneration);
        }
        if self.enforced_scope.is_some() {
            return Err(Denial::DomainRestricted);
        }
        live.check_assignments(self.role_ids, permission)
    }

    /// Check the requested assignment against a separately locked target row.
    pub fn emergency_revoke<'r>(
        &self,
        live: Live<'_>,
        requested: Target,
        current: Assignment<'_>,
        reason: &'r str,
    ) -> Result<EmergencyRevokeAudit<'r>, Denial> {
        let [manage] = ROLES_MANAGE;
        self.authorize_global(live, manage)?;
        current.validate()?;
        // An assignment ID identifies one owner. A self-revoke must match the
        // actor's snapshot exactly, and a different owner cannot reuse that ID.
        let actor_row = live
            .assignments
            .iter()
            .find(|row| row.target.assignment_id == requested.assignment_id);
        let same_owner = requested.scope.owner_id == live.scope.owner_id;
        if !current.active
            || current.target != requested
            || requested.scope.tenant_id != live.scope.tenant_id
            || actor_row != same_owner.then_some(&current)
            || current
                .domain_scope
                .is_some_and(|id| id != live.scope.tenant_id)
            || current
                .domain_override
                .is_some_and(|id| id != live.scope.tenant_id)
        {
            return Err(Denial::InvalidTarget);
        }
        if !valid_line(reason, MAX_REASON_BYTES) {
            return Err(Denial::InvalidReason);
        }
        Ok(EmergencyRevokeAudit {
            actor: live.scope,
            target: current.target,
            reason,
        })
    }
}

impl Assignment<'_> {
    fn validate(&self) -> Result<(), Denial> {
        if self.target.assignment_id <= 0
            || self.target.scope.tenant_id <= 0
            || self.target.scope.assignment_generation == Generation(0)
            || self.role_id <= 0
            || self.domain_scope.is_some_and(|id| id <= 0)
            || self.domain_override.is_some_and(|id| id <= 0)
        {
            return Err(Denial::InvalidSnapshot);
        }
        Ok(())
    }
}

impl Live<'_> {
    fn check_assignments(&self, role_ids: &[i64], permission: &str) -> Result<(), Denial> {
        if self.total != self.assignments.len()
            || role_ids.is_empty()
            || role_ids.len() > self.total
        {
            return Err(Denial::InvalidSnapshot);
        }
        let mut assignments = HashSet::new();
        let mut roles = HashSet::new();
        assignments
            .try_reserve(self.total)
            .map_err(|_| Denial::InvalidSnapshot)?;
        roles
            .try_reserve(self.total)
            .map_err(|_| Denial::InvalidSnapshot)?;
        let mut active = 0;
        let mut granted = false;
        for row in self.assignments {
            row.validate()?;
            if row.target.scope != self.scope
                || !assignments.insert(row.target.assignment_id)
                || !roles.insert(row.role_id)
            {
                return Err(Denial::InvalidSnapshot);
            }
            if !row.active {
                continue;
            }
            // MIN(COALESCE(override, role scope)) is non-NULL if either is present
            // on ANY active row, including one unrelated to the requested permission.
            if row.domain_override.is_some() || row.domain_scope.is_some() {
                return Err(Denial::DomainRestricted);
            }
            // AdminPrincipal supplies distinct active role IDs in ascending order.
            if role_ids.binary_search(&row.role_id).is_err() {
                return Err(Denial::InvalidSnapshot);
            }
            active += 1;
            granted |= !row.object_scoped && row.permissions.contains(&permission);
        }
        if active != role_ids.len() {
            return Err(Denial::InvalidSnapshot);
        }
        if !granted {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const MANAGE: &str = "roles.manage";

    fn id(raw: i64) -> ActorId {
        ActorId::new(raw).unwrap()
    }

    fn actor() -> Scope {
        Scope {
            tenant_id: 7,
            owner_id: id(11),
            assignment_generation: Generation(13),
        }
    }

    fn grant() -> Assignment<'static> {
        Assignment {
            target: Target {
                scope: actor(),
                assignment_id: 21,
            },
            role_id: 31,
            active: true,
            domain_scope: None,
            domain_override: None,
            object_scoped: false,
            permissions: &[MANAGE],
        }
    }

    fn other() -> Assignment<'static> {
        Assignment {
            target: Target {
                assignment_id: 22,
                ..grant().target
            },
            role_id: 32,
            permissions: &["users.read"],
            ..grant()
        }
    }

    fn victim() -> Assignment<'static> {
        Assignment {
            target: Target {
                scope: Scope {
                    owner_id: id(12),
                    assignment_generation: Generation(8),
                    ..actor()
                },
                assignment_id: 23,
            },
            domain_scope: Some(7),
            ..other()
        }
    }

    fn guard(permissions: &BTreeSet<String>) -> AdminMixedScopeGuard<'_> {
        AdminMixedScopeGuard {
            expected: actor(),
            user: (id(11), Generation(5)),
            admin: (id(11), Generation(5)),
            domain: Some(7),
            direct: true,
            enforced_scope: None,
            role_ids: &[31],
            global_permissions: permissions,
        }
    }

    fn live<'a>(assignments: &'a [Assignment<'a>]) -> Live<'a> {
        Live {
            scope: actor(),
            session_generation: Generation(5),
            total: assignments.len(),
            assignments,
        }
    }

    fn revoke(g: &AdminMixedScopeGuard<'_>, snapshot: Live<'_>) -> Result<(), Denial> {
        g.emergency_revoke(snapshot, victim().target, victim(), "incident confirmed")
            .map(|_| ())
    }

    #[test]
    fn any_active_domain_or_override_vetoes_both_paths_in_either_order() {
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let g = AdminMixedScopeGuard {
            role_ids: &[31, 32],
            ..guard(&permissions)
        };
        for (domain_scope, domain_override) in [
            (Some(7), None),
            (None, Some(7)),
            (Some(7), Some(9)),
            (Some(i64::MAX), None),
        ] {
            let restricted = Assignment {
                domain_scope,
                domain_override,
                ..other()
            };
            for rows in [[grant(), restricted], [restricted, grant()]] {
                assert_eq!(
                    g.authorize_global(live(&rows), MANAGE),
                    Err(DomainRestricted)
                );
                assert_eq!(revoke(&g, live(&rows)), Err(DomainRestricted));
            }
        }
        let confined = AdminMixedScopeGuard {
            enforced_scope: Some(7),
            ..g
        };
        assert_eq!(
            revoke(&confined, live(&[other(), grant()])),
            Err(DomainRestricted)
        );
    }

    #[test]
    fn dormant_rows_neither_grant_nor_veto_and_empty_rosters_fail_closed() {
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let g = guard(&permissions);
        let dormant = Assignment {
            active: false,
            domain_scope: Some(7),
            domain_override: Some(9),
            ..other()
        };
        assert_eq!(revoke(&g, live(&[dormant, grant()])), Ok(()));
        assert_eq!(revoke(&g, live(&[])), Err(InvalidSnapshot));
        assert_eq!(revoke(&g, live(&[dormant])), Err(InvalidSnapshot));
        let no_roles = AdminMixedScopeGuard { role_ids: &[], ..g };
        assert_eq!(revoke(&no_roles, live(&[grant()])), Err(InvalidSnapshot));
        let read_only = AdminMixedScopeGuard {
            role_ids: &[32],
            ..g
        };
        let inactive = Assignment {
            active: false,
            ..grant()
        };
        assert_eq!(
            revoke(&read_only, live(&[inactive, other()])),
            Err(Forbidden)
        );
    }

    #[test]
    fn exact_permission_must_be_global_on_both_principal_and_live_row() {
        let permissions = BTreeSet::from([MANAGE.to_owned(), "users.read".into()]);
        let g = AdminMixedScopeGuard {
            role_ids: &[31, 32],
            ..guard(&permissions)
        };
        assert_eq!(revoke(&g, live(&[other(), grant()])), Ok(()));
        let confined = Assignment {
            object_scoped: true,
            ..grant()
        };
        let rows = [confined, other()];
        assert_eq!(revoke(&g, live(&rows)), Err(Forbidden));
        assert_eq!(g.authorize_global(live(&rows), "users.read"), Ok(()));
        let read_only = BTreeSet::from(["users.read".into()]);
        assert_eq!(revoke(&guard(&read_only), live(&[grant()])), Err(Forbidden));
        for permission in ["", "roles.manage ", "Roles.Manage", "*", "unknown"] {
            let invalid = BTreeSet::from([permission.to_owned()]);
            let keys = [permission];
            let row = Assignment {
                permissions: &keys,
                ..grant()
            };
            assert_eq!(
                guard(&invalid).authorize_global(live(&[row]), permission),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn recheck_denies_changed_permissions_and_new_restrictions_with_unchanged_role_ids() {
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let g = guard(&permissions);
        assert_eq!(g.authorize_global(live(&[grant()]), MANAGE), Ok(()));
        let lost = Assignment {
            permissions: &["users.read"],
            ..grant()
        };
        assert_eq!(revoke(&g, live(&[lost])), Err(Forbidden));
        let restricted = Assignment {
            domain_override: Some(7),
            ..grant()
        };
        assert_eq!(revoke(&g, live(&[restricted])), Err(DomainRestricted));
    }

    #[test]
    fn truncated_duplicate_and_inconsistent_rosters_do_not_authorize() {
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let g = guard(&permissions);
        let duplicate_role = Assignment {
            role_id: 31,
            domain_scope: Some(7),
            ..other()
        };
        let duplicate_id = Assignment {
            target: grant().target,
            ..other()
        };
        let complete = [grant(), duplicate_role];
        let truncated = Live {
            assignments: &complete[..1],
            ..live(&complete)
        };
        assert_eq!(revoke(&g, truncated), Err(InvalidSnapshot));
        assert_eq!(revoke(&g, live(&complete)), Err(InvalidSnapshot));
        assert_eq!(
            revoke(&g, live(&[grant(), duplicate_id])),
            Err(InvalidSnapshot)
        );
        assert_eq!(revoke(&g, live(&[grant(), other()])), Err(InvalidSnapshot));
        let missing = AdminMixedScopeGuard {
            role_ids: &[31, 32],
            ..g
        };
        let dormant = Assignment {
            active: false,
            ..other()
        };
        assert_eq!(
            revoke(&missing, live(&[grant(), dormant])),
            Err(InvalidSnapshot)
        );
        let oversized = Live {
            total: usize::MAX,
            ..live(&complete)
        };
        assert_eq!(revoke(&g, oversized), Err(InvalidSnapshot));
    }

    #[test]
    fn only_a_direct_matching_session_and_positive_tenant_can_act() {
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let g = guard(&permissions);
        let rows = [grant()];
        for changed in [
            AdminMixedScopeGuard { direct: false, ..g },
            AdminMixedScopeGuard { domain: None, ..g },
            AdminMixedScopeGuard {
                domain: Some(8),
                ..g
            },
            AdminMixedScopeGuard {
                user: (id(12), Generation(5)),
                ..g
            },
            AdminMixedScopeGuard {
                admin: (id(12), Generation(5)),
                ..g
            },
            AdminMixedScopeGuard {
                admin: (id(11), Generation(6)),
                ..g
            },
            AdminMixedScopeGuard {
                expected: Scope {
                    owner_id: id(12),
                    ..actor()
                },
                ..g
            },
        ] {
            assert_eq!(revoke(&changed, live(&rows)), Err(Forbidden));
        }
        for raw in [i64::MIN, -1, 0] {
            assert!(ActorId::new(raw).is_err());
            let scope = Scope {
                tenant_id: raw,
                ..actor()
            };
            let invalid = AdminMixedScopeGuard {
                domain: Some(raw),
                expected: scope,
                ..g
            };
            let changed = Assignment {
                target: Target {
                    scope,
                    ..grant().target
                },
                ..grant()
            };
            assert_eq!(
                revoke(
                    &invalid,
                    Live {
                        scope,
                        ..live(&[changed])
                    }
                ),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn both_generations_must_be_positive_current_and_independent() {
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let g = guard(&permissions);
        let rows = [grant()];
        for n in [0, 4, 6, u64::MAX] {
            let stale = Live {
                session_generation: Generation(n),
                ..live(&rows)
            };
            assert_eq!(revoke(&g, stale), Err(StaleGeneration));
        }
        let zero = (id(11), Generation(0));
        let invalid = AdminMixedScopeGuard {
            user: zero,
            admin: zero,
            ..g
        };
        let zero_session = Live {
            session_generation: Generation(0),
            ..live(&rows)
        };
        assert_eq!(revoke(&invalid, zero_session), Err(StaleGeneration));
        for n in [0, 12, 14, u64::MAX] {
            let scope = Scope {
                assignment_generation: Generation(n),
                ..actor()
            };
            let changed = Assignment {
                target: Target {
                    scope,
                    ..grant().target
                },
                ..grant()
            };
            let updated = AdminMixedScopeGuard {
                expected: scope,
                ..g
            };
            let changed_rows = [changed];
            let current = Live {
                scope,
                ..live(&changed_rows)
            };
            assert_eq!(revoke(&g, current), Err(StaleGeneration));
            assert_eq!(revoke(&updated, live(&rows)), Err(StaleGeneration));
            let expected = if n == 0 { Err(StaleGeneration) } else { Ok(()) };
            assert_eq!(revoke(&updated, current), expected);
        }
    }

    #[test]
    fn reject_foreign_or_stale_rows_even_when_inactive() {
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let g = guard(&permissions);
        for scope in [
            Scope {
                owner_id: id(12),
                ..actor()
            },
            Scope {
                tenant_id: 8,
                ..actor()
            },
            Scope {
                assignment_generation: Generation(12),
                ..actor()
            },
        ] {
            let row = Assignment {
                target: Target {
                    scope,
                    ..other().target
                },
                active: false,
                ..other()
            };
            assert_eq!(revoke(&g, live(&[grant(), row])), Err(InvalidSnapshot));
            if scope.assignment_generation == actor().assignment_generation {
                assert_eq!(
                    revoke(
                        &g,
                        Live {
                            scope,
                            ..live(&[grant()])
                        }
                    ),
                    Err(Forbidden)
                );
            }
        }
    }

    #[test]
    fn nonpositive_assignment_role_and_domain_identifiers_are_invalid() {
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let g = guard(&permissions);
        for bad in [i64::MIN, -1, 0] {
            for row in [
                Assignment {
                    target: Target {
                        assignment_id: bad,
                        ..grant().target
                    },
                    ..grant()
                },
                Assignment {
                    role_id: bad,
                    ..grant()
                },
                Assignment {
                    domain_scope: Some(bad),
                    ..grant()
                },
                Assignment {
                    domain_override: Some(bad),
                    ..grant()
                },
            ] {
                assert_eq!(revoke(&g, live(&[row])), Err(InvalidSnapshot));
                assert_eq!(
                    g.emergency_revoke(live(&[grant()]), row.target, row, "incident")
                        .err(),
                    Some(InvalidSnapshot)
                );
            }
        }
    }

    #[test]
    fn target_must_be_active_and_match_tenant_owner_assignment_and_generation() {
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let g = guard(&permissions);
        let rows = [grant()];
        let check = |requested, current| {
            g.emergency_revoke(live(&rows), requested, current, "incident")
                .err()
        };
        let row = victim();
        let target = row.target;
        let scope = target.scope;
        for changed in [
            Scope {
                tenant_id: 8,
                ..scope
            },
            Scope {
                owner_id: id(99),
                ..scope
            },
            Scope {
                assignment_generation: Generation(7),
                ..scope
            },
            Scope {
                assignment_generation: Generation(9),
                ..scope
            },
        ] {
            let different = Target {
                scope: changed,
                ..target
            };
            assert_eq!(check(different, row), Some(InvalidTarget));
            assert_eq!(
                check(
                    target,
                    Assignment {
                        target: different,
                        ..row
                    }
                ),
                Some(InvalidTarget)
            );
        }
        let other_id = Target {
            assignment_id: 24,
            ..target
        };
        assert_eq!(check(other_id, row), Some(InvalidTarget));
        let foreign = Target {
            scope: Scope {
                tenant_id: 8,
                ..scope
            },
            ..target
        };
        assert_eq!(
            check(
                foreign,
                Assignment {
                    target: foreign,
                    domain_scope: None,
                    ..row
                }
            ),
            Some(InvalidTarget)
        );
        let zero = Target {
            scope: Scope {
                assignment_generation: Generation(0),
                ..scope
            },
            ..target
        };
        assert_eq!(
            check(
                zero,
                Assignment {
                    target: zero,
                    ..row
                }
            ),
            Some(InvalidSnapshot)
        );
        assert_eq!(
            check(
                target,
                Assignment {
                    active: false,
                    ..row
                }
            ),
            Some(InvalidTarget)
        );
        assert_eq!(
            check(
                target,
                Assignment {
                    domain_scope: Some(8),
                    ..row
                }
            ),
            Some(InvalidTarget)
        );
        assert_eq!(
            check(
                target,
                Assignment {
                    domain_override: Some(8),
                    ..row
                }
            ),
            Some(InvalidTarget)
        );
        assert_eq!(check(other().target, other()), Some(InvalidTarget));
        assert_eq!(check(grant().target, grant()), None);
        let mut collision = row;
        collision.target.assignment_id = grant().target.assignment_id;
        assert_eq!(check(collision.target, collision), Some(InvalidTarget));
    }

    #[test]
    fn maximum_positive_ids_and_one_byte_reason_survive_audit_projection() {
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let mut g = guard(&permissions);
        let mut row = grant();
        g.expected.tenant_id = i64::MAX;
        g.expected.owner_id = id(i64::MAX);
        g.domain = Some(i64::MAX);
        g.user.0 = g.expected.owner_id;
        g.admin = g.user;
        g.role_ids = &[i64::MAX];
        row.role_id = i64::MAX;
        row.target.scope = g.expected;
        row.target.assignment_id = i64::MAX;
        let rows = [row];
        let snapshot = Live {
            scope: g.expected,
            ..live(&rows)
        };
        let audit = g.emergency_revoke(snapshot, row.target, row, "x").unwrap();
        assert!(audit.actor() == g.expected);
        assert!(audit.target() == row.target);
        assert_eq!(audit.reason(), "x");
    }

    #[test]
    fn audit_needs_an_explicit_visible_bounded_reason_and_redacts_every_field() {
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let g = guard(&permissions);
        let reason = "é".repeat(512);
        let audit = g
            .emergency_revoke(live(&[grant()]), victim().target, victim(), &reason)
            .unwrap();
        assert!(audit.actor() == actor());
        assert!(audit.target() == victim().target);
        assert_eq!(audit.reason(), reason);
        assert_eq!(format!("{audit:#?}"), "EmergencyRevokeAudit([redacted])");
        for bad in [
            "",
            " ",
            "\u{2003}",
            "\u{0301}",
            "\u{200b}",
            "\u{2800}",
            "x\0",
            "x\r\n",
            "x\t",
            "x\u{2028}",
            "x\u{2029}",
            "x\u{202e}",
            &format!("{reason}x"),
        ] {
            assert_eq!(
                g.emergency_revoke(live(&[grant()]), victim().target, victim(), bad)
                    .err(),
                Some(InvalidReason)
            );
        }
    }
}
