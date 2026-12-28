//! Additional domain check for a live administrator. Pin the complete active
//! assignment set from a trusted read, including roles unrelated to the action.
//! Resolve tenant ownership independently of domain scope. Advance the assignment
//! generation on any change to effective grants, including expiry and JIT changes.
//!
//! Serialize checks and invalidation per binding. Read the current generation
//! independently of the snapshot and recheck it with target ownership and
//! object reach at use. Never fall back to cached grants on a failed read.
#![forbid(unsafe_code)]

pub use crate::authz_tenant_cross_role_ban_guard::MAX_ASSIGNMENTS;
use crate::principals::{perm_sod_classes, AdminPrincipal, GLOBAL_ONLY_PERMISSIONS};
use crate::scope_token_binding_guard::MAX_SCOPE_BYTES;
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;
use std::fmt;

/// Internal reasons only. Return a uniform refusal externally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    StaleGeneration,
    InvalidInventory,
    ScopeConflict,
    Forbidden,
}

/// The generation versions the owner's entire assignment set within this tenant.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub owner_id: ActorId,
    pub assignment_generation: Generation,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Binding").finish_non_exhaustive()
    }
}

/// Domain dimension only. Global must be explicit, never inferred from a missing row.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Scope {
    Global,
    Domain(i64),
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => f.write_str("Global"),
            Self::Domain(_) => f.write_str("Domain(..)"),
        }
    }
}

impl Scope {
    /// Different domain IDs are disjoint. Picking the smaller ID would grant
    /// access where the intersection is empty.
    pub fn intersect(self, other: Self) -> Result<Self, Denial> {
        match (self, other) {
            (Self::Global, Self::Global) => Ok(Self::Global),
            (Self::Domain(id), Self::Global) | (Self::Global, Self::Domain(id)) if id > 0 => {
                Ok(Self::Domain(id))
            }
            (Self::Domain(a), Self::Domain(b)) if a > 0 && a == b => Ok(self),
            _ => Err(Denial::ScopeConflict),
        }
    }
}

/// One active assignment after applying its domain override. Multiple
/// assignments to the same role must all participate before deduplication.
#[derive(Clone, Copy)]
pub struct Assignment {
    pub binding: Binding,
    pub assignment_id: i64,
    pub role_group_id: i64,
    pub scope: Scope,
}

/// Server-selected route requirement and independently resolved target domain.
#[derive(Clone, Copy)]
pub enum Action {
    GlobalOnly,
    Domain(i64),
}

pub struct AuthzMixedRoleParityGuard {
    binding: Binding,
    session_generation: Generation,
    roles: BTreeSet<i64>,
    scope: Scope,
    retired: bool,
}

impl fmt::Debug for AuthzMixedRoleParityGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthzMixedRoleParityGuard")
            .finish_non_exhaustive()
    }
}

impl AuthzMixedRoleParityGuard {
    pub fn new(
        binding: Binding,
        session_generation: Generation,
        assignments: &[Assignment],
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.assignment_generation == Generation(0)
            || session_generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_ASSIGNMENTS).contains(&assignments.len()) {
            return Err(Denial::InvalidInventory);
        }
        let mut ids = BTreeSet::new();
        let mut roles = BTreeSet::new();
        let mut scope = Scope::Global;
        for row in assignments {
            if row.binding != binding {
                return Err(Denial::WrongBinding);
            }
            if row.assignment_id <= 0 || row.role_group_id <= 0 || !ids.insert(row.assignment_id) {
                return Err(Denial::InvalidInventory);
            }
            scope = scope.intersect(row.scope)?;
            roles.insert(row.role_group_id);
        }
        Ok(Self {
            binding,
            session_generation,
            roles,
            scope,
            retired: false,
        })
    }

    /// A newer authoritative generation retires this snapshot even if the
    /// triggering request fails. Delayed or unrelated events cannot replace it.
    pub fn observe(&mut self, live: Binding) -> Result<(), Denial> {
        if live.tenant_id != self.binding.tenant_id || live.owner_id != self.binding.owner_id {
            return Err(Denial::WrongBinding);
        }
        self.retired |= live.assignment_generation > self.binding.assignment_generation;
        if self.retired || live.assignment_generation != self.binding.assignment_generation {
            return Err(Denial::StaleGeneration);
        }
        Ok(())
    }

    /// Check one exact route permission. Success is only a precondition for
    /// this action. The caller still needs the family-specific target checks.
    pub fn check(
        &mut self,
        live: Binding,
        admin: &AdminPrincipal,
        action: Action,
        permission: &str,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        self.require_parity(
            admin.actor(),
            admin.generation(),
            admin.role_group_ids(),
            admin.enforced_domain_scope(),
            action,
        )?;
        if permission.len() > MAX_SCOPE_BYTES || perm_sod_classes(permission).is_empty() {
            return Err(Denial::Forbidden);
        }
        match action {
            Action::GlobalOnly => admin.require_global_permission(&[permission]),
            Action::Domain(_) if GLOBAL_ONLY_PERMISSIONS.contains(&permission) => {
                return Err(Denial::Forbidden);
            }
            Action::Domain(_) => admin.require_permission(permission),
        }
        .map(|_| ())
        .map_err(|_| Denial::Forbidden)
    }

    // Compare against the sealed principal's sorted distinct roles and enforced
    // scope. Broadest reach and the union of permissions cannot lift restrictions.
    fn require_parity(
        &self,
        actor: ActorId,
        generation: Generation,
        roles: &[i64],
        enforced_domain: Option<i64>,
        action: Action,
    ) -> Result<(), Denial> {
        if actor != self.binding.owner_id
            || generation != self.session_generation
            || !self.roles.iter().eq(roles)
            || self.scope != enforced_domain.map_or(Scope::Global, Scope::Domain)
        {
            return Err(Denial::Forbidden);
        }
        match (self.scope, action) {
            (Scope::Global, Action::GlobalOnly) => Ok(()),
            (Scope::Global, Action::Domain(id)) if id > 0 => Ok(()),
            (Scope::Domain(id), Action::Domain(target)) if id == target => Ok(()),
            _ => Err(Denial::Forbidden),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Scope::{Domain, Global};

    const SESSION: Generation = Generation(3);

    fn binding() -> Binding {
        Binding {
            tenant_id: 17,
            owner_id: ActorId::new(23).unwrap(),
            assignment_generation: Generation(41),
        }
    }

    fn row(assignment_id: i64, scope: Scope) -> Assignment {
        Assignment {
            binding: binding(),
            assignment_id,
            role_group_id: 7,
            scope,
        }
    }

    fn guard(rows: &[Assignment]) -> Result<AuthzMixedRoleParityGuard, Denial> {
        AuthzMixedRoleParityGuard::new(binding(), SESSION, rows)
    }

    #[test]
    fn intersection_matches_conjunction_for_every_order_and_grouping() {
        let scopes = [Global, Domain(1), Domain(2), Domain(i64::MAX)];
        for a in scopes {
            for b in scopes {
                assert_eq!(a.intersect(b), b.intersect(a));
                assert_eq!(a.intersect(a), Ok(a));
                for c in scopes {
                    let merged = a.intersect(b).and_then(|ab| ab.intersect(c));
                    assert_eq!(merged, b.intersect(c).and_then(|bc| a.intersect(bc)));
                    for target in scopes {
                        let allows = |scope| scope == Global || scope == target;
                        assert_eq!(merged.is_ok_and(allows), [a, b, c].into_iter().all(allows));
                    }
                }
            }
        }
    }

    #[test]
    fn repeated_role_with_distinct_overrides_never_loses_a_restriction() {
        let global = row(1, Global);
        let local = row(2, Domain(5));
        for rows in [[global, local], [local, global]] {
            let guard = guard(&rows).unwrap();
            assert_eq!(guard.scope, Domain(5));
            assert_eq!(guard.roles.len(), 1);
            let check =
                |action| guard.require_parity(binding().owner_id, SESSION, &[7], Some(5), action);
            assert_eq!(check(Action::Domain(5)), Ok(()));
            assert_eq!(check(Action::Domain(6)), Err(Forbidden));
            assert_eq!(check(Action::GlobalOnly), Err(Forbidden));
        }
        for rows in [
            [local, global, row(3, Domain(6))],
            [row(3, Domain(6)), local, global],
        ] {
            assert_eq!(guard(&rows).unwrap_err(), ScopeConflict);
        }
    }

    #[test]
    fn empty_duplicate_and_oversized_inventories_fail_closed() {
        assert_eq!(guard(&[]).unwrap_err(), InvalidInventory);
        let mut rows: Vec<_> = (1..=MAX_ASSIGNMENTS)
            .map(|id| row(id as i64, Global))
            .collect();
        assert_eq!(guard(&rows).unwrap().scope, Global);
        rows.push(row(i64::MAX, Domain(1)));
        assert_eq!(guard(&rows).unwrap_err(), InvalidInventory);
        for duplicate in [row(1, Global), row(1, Domain(1))] {
            assert_eq!(
                guard(&[row(1, Global), duplicate]).unwrap_err(),
                InvalidInventory
            );
        }
    }

    #[test]
    fn reject_nonpositive_ids_and_generations_before_merging() {
        let first = row(1, Global);
        for id in [i64::MIN, -1, 0] {
            assert!(ActorId::new(id).is_err());
            let invalid = Binding {
                tenant_id: id,
                ..binding()
            };
            let assignments = [Assignment {
                binding: invalid,
                ..first
            }];
            assert_eq!(
                AuthzMixedRoleParityGuard::new(invalid, SESSION, &assignments).unwrap_err(),
                InvalidBinding
            );
            let invalid_role = Assignment {
                role_group_id: id,
                ..row(2, Global)
            };
            for invalid_row in [row(id, Global), invalid_role] {
                assert_eq!(guard(&[first, invalid_row]).unwrap_err(), InvalidInventory);
            }
            for scope in [Global, Domain(id), Domain(1)] {
                assert_eq!(scope.intersect(Domain(id)), Err(ScopeConflict));
                assert_eq!(Domain(id).intersect(scope), Err(ScopeConflict));
            }
            assert_eq!(
                guard(&[first, row(2, Domain(id))]).unwrap_err(),
                ScopeConflict
            );
            let guard = guard(&[first]).unwrap();
            assert_eq!(
                guard.require_parity(binding().owner_id, SESSION, &[7], None, Action::Domain(id)),
                Err(Forbidden)
            );
        }
        let zero = Binding {
            assignment_generation: Generation(0),
            ..binding()
        };
        for (key, session) in [(zero, SESSION), (binding(), Generation(0))] {
            let rows = [Assignment {
                binding: key,
                ..first
            }];
            assert_eq!(
                AuthzMixedRoleParityGuard::new(key, session, &rows).unwrap_err(),
                InvalidBinding
            );
        }
    }

    #[test]
    fn foreign_rows_and_events_cannot_change_the_pinned_generation() {
        let first = row(1, Domain(5));
        let mut pinned = guard(&[first]).unwrap();
        let newer = Binding {
            assignment_generation: Generation(42),
            ..binding()
        };
        for foreign in [
            Binding {
                tenant_id: 18,
                ..newer
            },
            Binding {
                owner_id: ActorId::new(24).unwrap(),
                ..newer
            },
        ] {
            assert_eq!(pinned.observe(foreign), Err(WrongBinding));
            for key in [
                foreign,
                Binding {
                    assignment_generation: Generation(41),
                    ..foreign
                },
            ] {
                let other = Assignment {
                    binding: key,
                    ..row(2, Global)
                };
                assert_eq!(guard(&[first, other]).unwrap_err(), WrongBinding);
            }
        }
        for generation in [0, 40, 42, u64::MAX] {
            let key = Binding {
                assignment_generation: Generation(generation),
                ..binding()
            };
            let other = Assignment {
                binding: key,
                ..row(2, Global)
            };
            assert_eq!(guard(&[first, other]).unwrap_err(), WrongBinding);
            if generation < 41 {
                assert_eq!(pinned.observe(key), Err(StaleGeneration));
            }
        }
        assert_eq!(pinned.observe(binding()), Ok(()));
        assert_eq!(pinned.observe(newer), Err(StaleGeneration));
        assert_eq!(pinned.observe(binding()), Err(StaleGeneration));
    }

    #[test]
    fn extreme_positive_values_are_lossless_and_never_wrap() {
        for (id, generation) in [(1, 1), (i64::MAX, u64::MAX)] {
            let key = Binding {
                tenant_id: id,
                owner_id: ActorId::new(id).unwrap(),
                assignment_generation: Generation(generation),
            };
            let assignment = Assignment {
                binding: key,
                assignment_id: id,
                role_group_id: id,
                scope: Domain(id),
            };
            let mut guard = AuthzMixedRoleParityGuard::new(key, SESSION, &[assignment]).unwrap();
            assert_eq!(guard.observe(key), Ok(()));
            assert_eq!(
                guard.require_parity(key.owner_id, SESSION, &[id], Some(id), Action::Domain(id)),
                Ok(())
            );
            if generation == u64::MAX {
                let wrapped = Binding {
                    assignment_generation: Generation(1),
                    ..key
                };
                assert_eq!(guard.observe(wrapped), Err(StaleGeneration));
                assert_eq!(guard.observe(key), Ok(()));
            }
        }
    }

    #[test]
    fn debug_omits_identity_generation_and_domain_values() {
        let guard = guard(&[row(1, Domain(5))]).unwrap();
        assert_eq!(format!("{:?}", binding()), "Binding { .. }");
        assert_eq!(format!("{:?}", Domain(5)), "Domain(..)");
        assert_eq!(format!("{guard:?}"), "AuthzMixedRoleParityGuard { .. }");
    }
}
