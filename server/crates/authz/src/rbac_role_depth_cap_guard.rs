//! Resolve one active role against a complete, trusted snapshot of its closure.
//! The authority supplies the tenant, policy, edges and aggregate state for
//! this generation. Serialize use and events per binding, persist terminal
//! evidence and clock continuity, and rotate generation on hierarchy changes.
//! No grant can exceed the pinned ceiling or the caller's live permissions.
//! Routes still enforce target reach and revalidate before use.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap, HashSet};

/// Match directory group expansion. Count the root as level one.
pub const MAX_DEPTH: usize = 8;
pub const MAX_NODES: usize = 4_096;
pub const MAX_EDGES: usize = 16_384;
const MAX_ACTIVE_ROLES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub root_role_id: i64,
    pub generation: Generation,
}

/// All limits are positive and inclusive. The live policy may narrow the
/// pinned limits and permissions, but must retain the same SoD class.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_edges: usize,
    pub sod_class: &'a str,
    pub allowed_permissions: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Compromised,
}

/// Include terminal evidence from any dependency, even if reading the
/// hierarchy or minting a principal failed. In that case, call
/// [`RbacRoleDepthCapGuard::observe`] directly.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy<'a>,
}

/// Roles and nested groups share one positive ID namespace per tenant.
#[derive(Clone, Copy)]
pub struct RoleRef {
    pub tenant_id: i64,
    pub role_id: i64,
}

/// A group may have no direct permissions. Supply every inherited role once
/// in the snapshot and identify each outgoing edge with its own tenant.
#[derive(Clone, Copy)]
pub struct Role<'a> {
    pub key: RoleRef,
    pub sod_class: &'a str,
    pub permissions: &'a [&'a str],
    pub inherits: &'a [RoleRef],
}

/// Only canonical permission keys and aggregate statistics leave the guard.
pub struct Resolution<'a> {
    pub permissions: Vec<&'a str>,
    pub depth: usize,
    pub nodes: usize,
    pub edges: usize,
}

/// Internal reasons only. Return a uniform refusal externally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Revoked,
    Compromised,
    Quarantined,
    InvalidTime,
    InvalidPolicy,
    Forbidden,
    SodConflict,
    PrivilegeExceeded,
    CrossTenant,
    InvalidGraph,
    Cycle,
    DepthLimit,
    NodeLimit,
    EdgeLimit,
    Capacity,
}

// Exact PERM_CLASSES mirror shared with the principal issuer. Unknown keys
// and users.impersonate have no class. Shared reads still need the same
// declared class on every node.
fn in_class(permission: &str, expected: &str) -> bool {
    permission.len() <= MAX_SCOPE_BYTES && perm_sod_classes(permission).contains(&expected)
}

impl Policy<'_> {
    fn validate(&self) -> Result<(), Denial> {
        if !(1..=MAX_DEPTH).contains(&self.max_depth)
            || !(1..=MAX_NODES).contains(&self.max_nodes)
            || !(1..=MAX_EDGES).contains(&self.max_edges)
            || !(1..=MAX_SCOPES).contains(&self.allowed_permissions.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut keys = self.allowed_permissions;
        while let Some((&key, rest)) = keys.split_first() {
            if !in_class(key, self.sod_class) || rest.contains(&key) {
                return Err(Denial::InvalidPolicy);
            }
            keys = rest;
        }
        Ok(())
    }

    fn check_ceiling(&self, ceiling: Policy<'_>) -> Result<(), Denial> {
        self.validate()?;
        if self.max_depth > ceiling.max_depth
            || self.max_nodes > ceiling.max_nodes
            || self.max_edges > ceiling.max_edges
            || self.sod_class != ceiling.sod_class
            || self.allowed_permissions.len() > ceiling.allowed_permissions.len()
            || self
                .allowed_permissions
                .iter()
                .any(|p| !ceiling.allowed_permissions.contains(p))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

fn require_direct_user(
    user: &UserPrincipal,
    binding: Binding,
    admin: (ActorId, Generation),
) -> Result<(), Denial> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.generation() != binding.generation
        || (user.user(), user.generation()) != admin
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_sod(
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    expected: &str,
) -> Result<(), Denial> {
    if classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || !(1..=MAX_SCOPES).contains(&permissions.len())
        || permissions.iter().any(|p| !in_class(p, expected))
    {
        return Err(Denial::SodConflict);
    }
    Ok(())
}

fn require_scope(
    binding: Binding,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: &[i64],
) -> Result<bool, Denial> {
    let tenant = binding.tenant_id;
    if admin_scope.is_some_and(|id| id != tenant)
        || !unconfined
        || !(1..=MAX_ACTIVE_ROLES).contains(&roles.len())
        || !roles.contains(&binding.root_role_id)
    {
        return Err(Denial::Forbidden);
    }
    // A different unconfined assignment can mask an OU-only grant.
    Ok(roles.len() > 1 || admin_scope.is_none())
}

pub struct RbacRoleDepthCapGuard<'a> {
    binding: Binding,
    ceiling: Policy<'a>,
    terminal: Option<Denial>,
    last_now: i64,
}

impl<'a> RbacRoleDepthCapGuard<'a> {
    pub fn new(binding: Binding, ceiling: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.root_role_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate()?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless authority event. No stale or foreign event can read or
    /// overwrite the terminal decision for this binding.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Quarantined => return Err(Denial::Quarantined),
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Both sealed principals must match the bound generation. The root
    /// must be an active assignment. Time is nondecreasing Unix seconds.
    /// An error never exposes a partially expanded grant.
    pub fn resolve<'g>(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        roles: &[Role<'g>],
        now: i64,
    ) -> Result<Resolution<'g>, Denial> {
        self.preflight(live, now)?;
        require_direct_user(user, self.binding, (admin.actor(), admin.generation()))?;
        let require_global = require_scope(
            self.binding,
            admin.enforced_domain_scope(),
            admin.is_unconfined(),
            admin.role_group_ids(),
        )?;
        require_sod(
            admin.sod_enforced().then(|| admin.active_sod_classes()),
            admin.permissions(),
            self.ceiling.sod_class,
        )?;
        self.finish(
            live.policy,
            roles,
            now,
            require_global,
            |p| admin.has_permission(p) && !admin.refused_for_scope(&[p]),
            |wanted| admin.global_any(wanted),
        )
    }

    fn finish<'g>(
        &mut self,
        policy: Policy<'_>,
        roles: &[Role<'g>],
        now: i64,
        require_global: bool,
        permitted: impl Fn(&str) -> bool,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<Resolution<'g>, Denial> {
        let result = expand(self.binding, policy, roles)?;
        if result
            .permissions
            .iter()
            .any(|&p| !permitted(p) || (require_global && !global_any(&[p])))
        {
            return Err(Denial::Forbidden);
        }
        self.last_now = now;
        Ok(result)
    }

    fn preflight(&mut self, live: Live<'_>, now: i64) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        if !(0..i64::MAX).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        live.policy.check_ceiling(self.ceiling)
    }
}

impl RoleRef {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant {
            return Err(Denial::CrossTenant);
        }
        if self.role_id <= 0 {
            return Err(Denial::InvalidGraph);
        }
        Ok(())
    }
}

enum Visit {
    Unseen,
    Visiting,
    Done(usize),
}

struct Node<'a> {
    inherits: &'a [RoleRef],
    visit: Visit,
}

// Charge every raw edge before indexing. The supplied graph must be exactly
// the root closure, so a disconnected role can never contribute a permission.
fn expand<'g>(
    binding: Binding,
    policy: Policy<'_>,
    roles: &[Role<'g>],
) -> Result<Resolution<'g>, Denial> {
    if roles.len() > policy.max_nodes {
        return Err(Denial::NodeLimit);
    }
    let mut edges = 0usize;
    for role in roles {
        role.key.validate(binding.tenant_id)?;
        edges = edges
            .checked_add(role.inherits.len())
            .ok_or(Denial::EdgeLimit)?;
        if edges > policy.max_edges {
            return Err(Denial::EdgeLimit);
        }
        for &child in role.inherits {
            child.validate(binding.tenant_id)?;
            if child.role_id == role.key.role_id {
                return Err(Denial::Cycle);
            }
        }
    }

    let mut graph = HashMap::new();
    graph
        .try_reserve(roles.len())
        .map_err(|_| Denial::Capacity)?;
    let mut children = HashSet::new();
    let mut permissions = Vec::new();
    permissions
        .try_reserve(policy.allowed_permissions.len())
        .map_err(|_| Denial::Capacity)?;
    for role in roles {
        let node = Node {
            inherits: role.inherits,
            visit: Visit::Unseen,
        };
        if graph.insert(role.key.role_id, node).is_some() {
            return Err(Denial::InvalidGraph);
        }
        children.clear();
        children
            .try_reserve(role.inherits.len())
            .map_err(|_| Denial::Capacity)?;
        if role
            .inherits
            .iter()
            .any(|child| !children.insert(child.role_id))
        {
            return Err(Denial::InvalidGraph);
        }
        if role.sod_class != policy.sod_class {
            return Err(Denial::SodConflict);
        }
        if role.permissions.len() > policy.allowed_permissions.len() {
            return Err(Denial::PrivilegeExceeded);
        }
        let mut keys = role.permissions;
        while let Some((&key, rest)) = keys.split_first() {
            if !in_class(key, policy.sod_class) {
                return Err(Denial::SodConflict);
            }
            if !policy.allowed_permissions.contains(&key) {
                return Err(Denial::PrivilegeExceeded);
            }
            if rest.contains(&key) {
                return Err(Denial::InvalidGraph);
            }
            if !permissions.contains(&key) {
                permissions.push(key);
            }
            keys = rest;
        }
    }
    let depth = height(&mut graph, binding.root_role_id, policy.max_depth)?;
    if graph
        .values()
        .any(|node| !matches!(node.visit, Visit::Done(_)))
    {
        return Err(Denial::InvalidGraph);
    }
    if permissions.is_empty() {
        return Err(Denial::Forbidden);
    }
    permissions.sort_unstable();
    Ok(Resolution {
        permissions,
        depth,
        nodes: roles.len(),
        edges,
    })
}

// Each descent consumes a level before recursing. Recheck cached heights
// against the remaining budget on longer paths through a shared subtree.
fn height(graph: &mut HashMap<i64, Node<'_>>, id: i64, remaining: usize) -> Result<usize, Denial> {
    let node = graph.get_mut(&id).ok_or(Denial::InvalidGraph)?;
    match node.visit {
        Visit::Visiting => return Err(Denial::Cycle),
        Visit::Done(depth) if depth > remaining => return Err(Denial::DepthLimit),
        Visit::Done(depth) => return Ok(depth),
        Visit::Unseen => node.visit = Visit::Visiting,
    }
    let budget = remaining.checked_sub(1).ok_or(Denial::DepthLimit)?;
    let mut depth = 1;
    for child in node.inherits {
        let subtree = height(graph, child.role_id, budget)?;
        depth = depth.max(subtree.checked_add(1).ok_or(Denial::DepthLimit)?);
    }
    graph.get_mut(&id).ok_or(Denial::InvalidGraph)?.visit = Visit::Done(depth);
    Ok(depth)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        root_role_id: 1,
        generation: Generation(5),
    };
    const POLICY: Policy<'static> = Policy {
        max_depth: MAX_DEPTH,
        max_nodes: 16,
        max_edges: 32,
        sod_class: "security",
        allowed_permissions: &["users.read", "roles.manage"],
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
    };

    const fn key(role_id: i64) -> RoleRef {
        RoleRef {
            tenant_id: 7,
            role_id,
        }
    }

    fn role(role_id: i64, inherits: &[RoleRef]) -> Role<'_> {
        Role {
            key: key(role_id),
            sod_class: "security",
            permissions: &["users.read"],
            inherits,
        }
    }

    fn guard() -> RbacRoleDepthCapGuard<'static> {
        RbacRoleDepthCapGuard::new(BINDING, POLICY).unwrap()
    }

    #[test]
    fn binding_is_checked_before_observing_or_disclosing_a_latch() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                root_role_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                RbacRoleDepthCapGuard::new(binding, POLICY).err(),
                Some(InvalidBinding)
            );
        }
        for other in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                root_role_id: 2,
                ..BINDING
            },
            Binding {
                generation: Generation(6),
                ..BINDING
            },
        ] {
            let mut g = guard();
            assert_eq!(g.observe(other, State::Compromised), Err(WrongBinding));
            assert_eq!(g.observe(BINDING, State::Active), Ok(()));
            assert_eq!(g.observe(BINDING, State::Revoked), Err(Revoked));
            assert_eq!(g.observe(other, State::Active), Err(WrongBinding));
            assert_eq!(g.observe(BINDING, State::Active), Err(Revoked));
        }
    }

    #[test]
    fn terminal_evidence_wins_over_policy_clock_and_later_quarantine() {
        for (state, reason) in [(State::Revoked, Revoked), (State::Compromised, Compromised)] {
            let mut g = guard();
            assert_eq!(g.observe(BINDING, State::Quarantined), Err(Quarantined));
            assert_eq!(g.preflight(LIVE, 0), Ok(()));
            let bad = Live {
                state,
                policy: Policy {
                    max_depth: 9,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(g.preflight(bad, -1), Err(reason));
            assert_eq!(g.preflight(LIVE, i64::MAX), Err(reason));
            assert_eq!(g.observe(BINDING, State::Quarantined), Err(reason));
            assert_eq!(g.preflight(LIVE, 1), Err(reason));
        }
    }

    #[test]
    fn bad_policy_or_clock_cannot_move_the_watermark() {
        let mut g = guard();
        g.preflight(LIVE, 10).unwrap();
        g.finish(POLICY, &[role(1, &[])], 10, false, |_| true, |_| false)
            .unwrap();
        for now in [-1, 9, i64::MAX] {
            assert_eq!(g.preflight(LIVE, now), Err(InvalidTime));
        }
        for policy in [
            Policy {
                max_depth: 0,
                ..POLICY
            },
            Policy {
                max_depth: MAX_DEPTH + 1,
                ..POLICY
            },
            Policy {
                max_nodes: 0,
                ..POLICY
            },
            Policy {
                max_nodes: MAX_NODES + 1,
                ..POLICY
            },
            Policy {
                max_nodes: POLICY.max_nodes + 1,
                ..POLICY
            },
            Policy {
                max_edges: 0,
                ..POLICY
            },
            Policy {
                max_edges: MAX_EDGES + 1,
                ..POLICY
            },
            Policy {
                max_edges: POLICY.max_edges + 1,
                ..POLICY
            },
            Policy {
                allowed_permissions: &[],
                ..POLICY
            },
            Policy {
                allowed_permissions: &["users.read", "users.read"],
                ..POLICY
            },
            Policy {
                allowed_permissions: &["users.impersonate"],
                ..POLICY
            },
            Policy {
                allowed_permissions: &["identity.write"],
                ..POLICY
            },
            Policy {
                sod_class: "system",
                allowed_permissions: &["users.read"],
                ..POLICY
            },
        ] {
            assert_eq!(
                g.preflight(Live { policy, ..LIVE }, 100),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 10);
        assert_eq!(g.preflight(LIVE, 10), Ok(()));
        let narrow = Policy {
            max_depth: 1,
            allowed_permissions: &["users.read"],
            ..POLICY
        };
        assert_eq!(
            g.preflight(
                Live {
                    policy: narrow,
                    ..LIVE
                },
                11
            ),
            Ok(())
        );
        assert_eq!(POLICY.check_ceiling(narrow), Err(InvalidPolicy));
    }

    #[test]
    fn longest_path_counts_root_and_rechecks_shared_subtrees() {
        let children = [key(2), key(3)];
        let to_two = [key(2)];
        let to_four = [key(4)];
        let roles = [
            role(1, &children),
            role(2, &to_four),
            role(3, &to_two),
            Role {
                permissions: &["roles.manage"],
                ..role(4, &[])
            },
        ];
        let exact = Policy {
            max_depth: 4,
            max_nodes: 4,
            max_edges: 4,
            ..POLICY
        };
        let result = expand(BINDING, exact, &roles).unwrap();
        assert_eq!((result.depth, result.nodes, result.edges), (4, 4, 4));
        assert_eq!(result.permissions, ["roles.manage", "users.read"]);
        for (policy, reason) in [
            (
                Policy {
                    max_depth: 3,
                    ..exact
                },
                DepthLimit,
            ),
            (
                Policy {
                    max_nodes: 3,
                    ..exact
                },
                NodeLimit,
            ),
            (
                Policy {
                    max_edges: 3,
                    ..exact
                },
                EdgeLimit,
            ),
        ] {
            assert_eq!(expand(BINDING, policy, &roles).err(), Some(reason));
        }
    }

    #[test]
    fn full_snapshot_charges_shared_edges_once_per_parent() {
        let policy = Policy {
            max_nodes: MAX_NODES,
            max_edges: MAX_EDGES,
            ..POLICY
        };
        let leaves: Vec<_> = (6..=4096).map(key).collect();
        let parents: Vec<_> = (2..=5).map(key).collect();
        let shared: Vec<_> = (6..=3077).map(key).collect();
        let last = [key(4096)];
        let root_links: Vec<_> = parents.iter().chain(&leaves).copied().collect();
        let mut roles = vec![Role {
            permissions: &[],
            ..role(1, &root_links)
        }];
        roles.extend((2..=5).map(|id| role(id, &shared)));
        roles.push(role(6, &last));
        roles.extend((7..=4096).map(|id| role(id, &[])));
        let result = expand(BINDING, policy, &roles).unwrap();
        assert_eq!((result.nodes, result.edges), (MAX_NODES, MAX_EDGES));
        assert_eq!(result.permissions, ["users.read"]);
        let extra = [key(7)];
        roles.last_mut().unwrap().inherits = &extra;
        assert_eq!(expand(BINDING, policy, &roles).err(), Some(EdgeLimit));
        roles.push(role(4097, &[]));
        assert_eq!(expand(BINDING, policy, &roles).err(), Some(NodeLimit));
    }

    #[test]
    fn eighth_level_allowed_ninth_refused() {
        let links: Vec<_> = (2..=9).map(|id| [key(id)]).collect();
        let mut chain: Vec<_> = (1..=8)
            .zip(&links)
            .map(|(id, edge)| role(id, edge))
            .collect();
        chain.push(role(9, &[]));
        assert_eq!(expand(BINDING, POLICY, &chain).err(), Some(DepthLimit));
        chain.pop();
        chain.last_mut().unwrap().inherits = &[];
        assert_eq!(expand(BINDING, POLICY, &chain).unwrap().depth, 8);
    }

    #[test]
    fn reject_cycles_missing_ambiguous_and_unreachable_nodes() {
        let check = |roles: &[Role<'_>]| expand(BINDING, POLICY, roles).err();
        assert_eq!(check(&[role(1, &[key(1)])]), Some(Cycle));
        assert_eq!(
            check(&[role(1, &[key(2)]), role(2, &[key(3)]), role(3, &[key(2)])]),
            Some(Cycle)
        );
        assert_eq!(check(&[]), Some(InvalidGraph));
        assert_eq!(check(&[role(2, &[])]), Some(InvalidGraph));
        assert_eq!(check(&[role(1, &[key(2)])]), Some(InvalidGraph));
        assert_eq!(check(&[role(1, &[]), role(1, &[])]), Some(InvalidGraph));
        assert_eq!(check(&[role(1, &[]), role(2, &[])]), Some(InvalidGraph));
        assert_eq!(
            check(&[role(1, &[key(2), key(2)]), role(2, &[])]),
            Some(InvalidGraph)
        );
        assert_eq!(check(&[role(1, &[key(0)])]), Some(InvalidGraph));
        let foreign = RoleRef {
            tenant_id: 8,
            role_id: 2,
        };
        assert_eq!(
            check(&[role(1, &[foreign]), role(2, &[])]),
            Some(CrossTenant)
        );
        assert_eq!(
            check(&[
                role(1, &[key(2)]),
                Role {
                    key: foreign,
                    ..role(2, &[])
                }
            ]),
            Some(CrossTenant)
        );
    }

    #[test]
    fn class_and_ceiling_apply_even_to_indirect_grants() {
        let child = [key(2)];
        let grandchild = [key(3)];
        let check = |leaf: Role<'_>| {
            expand(
                BINDING,
                POLICY,
                &[role(1, &child), role(2, &grandchild), leaf],
            )
            .err()
        };
        let leaf = role(3, &[]);
        assert_eq!(
            check(Role {
                sod_class: "audit",
                ..leaf
            }),
            Some(SodConflict)
        );
        for p in [
            "users.impersonate",
            "roles.manage.all",
            "roles",
            "users.create",
            "Users.read",
            "audit.read",
            "users.read\u{fe00}",
            "",
        ] {
            assert_eq!(
                check(Role {
                    permissions: &[p],
                    ..leaf
                }),
                Some(SodConflict)
            );
        }
        assert_eq!(
            check(Role {
                permissions: &["identity.write"],
                ..leaf
            }),
            Some(PrivilegeExceeded)
        );
        assert_eq!(
            check(Role {
                permissions: &["users.read", "users.read"],
                ..leaf
            }),
            Some(InvalidGraph)
        );
        for class in ["system", "security", "audit"] {
            assert!(in_class("users.read", class));
            assert!(!in_class("users.impersonate", class));
        }
    }

    #[test]
    fn admin_requires_enforcement_and_one_matching_class() {
        let security = BTreeSet::from(["security".to_owned()]);
        let grants = BTreeSet::from(["roles.manage".to_owned(), "users.read".to_owned()]);
        assert_eq!(require_sod(Some(&security), &grants, "security"), Ok(()));
        for classes in [
            None,
            Some(&BTreeSet::new()),
            Some(&BTreeSet::from(["system".to_owned()])),
            Some(&BTreeSet::from(["security".to_owned(), "audit".to_owned()])),
        ] {
            assert_eq!(require_sod(classes, &grants, "security"), Err(SodConflict));
        }
        for p in ["users.impersonate", "users.create", "roles.manage.extra"] {
            assert_eq!(
                require_sod(Some(&security), &BTreeSet::from([p.to_owned()]), "security"),
                Err(SodConflict)
            );
        }
    }

    #[test]
    fn require_fresh_direct_principals_in_the_bound_domain() {
        let actor = ActorId::new(10).unwrap();
        let other = ActorId::new(11).unwrap();
        let admin = (actor, BINDING.generation);
        let user = |domain, guest, generation, impersonator| {
            UserPrincipal::new(
                actor,
                guest,
                domain,
                Default::default(),
                Default::default(),
                generation,
                impersonator,
                AuditMeta::new("", ""),
            )
        };
        let generation = BINDING.generation;
        let direct = user(Some(7), false, generation, None);
        assert_eq!(require_direct_user(&direct, BINDING, admin), Ok(()));
        for invalid in [
            user(None, false, generation, None),
            user(Some(8), false, generation, None),
            user(Some(7), true, generation, None),
            user(Some(7), false, Generation(0), None),
            user(Some(7), false, generation, Some(other)),
            direct.clone().with_agent_grant_id(Some("grant".into())),
        ] {
            assert_eq!(
                require_direct_user(&invalid, BINDING, admin),
                Err(Forbidden)
            );
        }
        for proof in [(other, generation), (actor, Generation(4))] {
            assert_eq!(require_direct_user(&direct, BINDING, proof), Err(Forbidden));
        }
    }

    #[test]
    fn a_second_role_cannot_lend_unconfined_reach() {
        assert_eq!(require_scope(BINDING, Some(8), true, &[1]), Err(Forbidden));
        assert_eq!(require_scope(BINDING, Some(7), false, &[1]), Err(Forbidden));
        assert_eq!(require_scope(BINDING, Some(7), true, &[2]), Err(Forbidden));
        assert_eq!(require_scope(BINDING, Some(7), true, &[1]), Ok(false));
        assert_eq!(require_scope(BINDING, None, true, &[1]), Ok(true));
        let global = require_scope(BINDING, Some(7), true, &[1, 2]).unwrap();
        assert!(global);
        let child = [key(2)];
        let roles = [
            role(1, &child),
            Role {
                permissions: &["roles.manage"],
                ..role(2, &[])
            },
        ];
        let mut g = guard();
        assert_eq!(
            g.finish(
                POLICY,
                &roles,
                100,
                global,
                |_| true,
                |keys| keys.contains(&"users.read")
            )
            .err(),
            Some(Forbidden)
        );
        assert_eq!(
            g.finish(POLICY, &roles, 100, false, |p| p == "users.read", |_| true)
                .err(),
            Some(Forbidden)
        );
        assert_eq!(g.last_now, 0);
        assert!(g
            .finish(POLICY, &roles, 1, global, |_| true, |_| true)
            .is_ok());
        assert_eq!(g.last_now, 1);
    }
}
