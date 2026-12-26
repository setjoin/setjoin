//! Preflight one atomic group membership replacement. Supply a complete live
//! tenant graph from one consistent read, including incoming links and local
//! privilege assignments. Never take object metadata from the proposed change.
//! Recheck under the writer's authority and source generation fences. Keep one
//! guard per tenant across requests. Replay terminal rows before accepting
//! changes on restart. A batch containing any such row is denied in full.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap, HashSet};

// Match LDAP expansion bounds. Count groups including the root, never users.
pub const MAX_DEPTH: usize = 8;
pub const MAX_FAN_OUT: usize = 1_000;
pub const MAX_OBJECTS: usize = 4_096;
pub const MAX_EDGES: usize = 16_384;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_depth: usize,
    pub max_fan_out: usize,
    pub max_tenant_edges: usize,
}

/// Immutable, never reused, in a single namespace for groups and users.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ObjectRef {
    pub tenant_id: i64,
    pub id: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Active,
    Revoked,
    Tombstoned,
}

#[derive(Clone, Copy)]
pub struct Object<'a> {
    pub key: ObjectRef,
    pub status: Status,
    pub sid: &'a str,
    /// Includes custom admin roles, break-glass accounts and other grants
    /// that cannot be inferred from the account RID.
    pub privileged: bool,
    /// None for a user, Some even for an empty group.
    pub members: Option<&'a [ObjectRef]>,
}

#[derive(Clone, Copy)]
pub struct Replacement<'a> {
    pub target: ObjectRef,
    pub members: &'a [ObjectRef],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidScope,
    Revoked,
    InvalidClock,
    InvalidPolicy,
    InvalidSnapshot,
    InvalidSid,
    ProtectedMembership,
    DuplicateMember,
    Cycle,
    DepthLimit,
    FanOutLimit,
    TenantLimit,
    Capacity,
}

use Denial::*;

// Only populated from sealed principals in the public API.
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.guest
            || self.impersonated
            || self.agent
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || tenant <= 0
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self
                .enforced_classes
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
        {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn require_write(&self, identity_write: bool, global_write: bool) -> Result<(), Denial> {
        // A different unrestricted role cannot lift an OU restriction on
        // identity.write. Only a single domain role proves that association.
        let single_domain = self.roles == 1 && self.admin_scope.is_some();
        if !identity_write || (!single_domain && !global_write) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

pub struct GroupNestingGuard {
    tenant_id: i64,
    // No eviction. If terminal evidence cannot be retained, seal this guard.
    revoked: Option<HashSet<i64>>,
}

impl GroupNestingGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(InvalidScope);
        }
        Ok(Self {
            tenant_id,
            revoked: Some(HashSet::new()),
        })
    }

    /// Use freshly minted principals from the same session. Time is Unix
    /// seconds. An empty replacement clears a group.
    pub fn validate_replacement(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        change: Replacement<'_>,
        live: &[Object<'_>],
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        let access = Access {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        };
        access.require_direct_user(self.tenant_id)?;
        access.require_write(
            admin.require_permission("identity.write").is_ok(),
            admin.global_any(&crate::IDENTITY_WRITE),
        )?;
        self.check(change, live, policy, now)
    }

    fn check(
        &mut self,
        change: Replacement<'_>,
        live: &[Object<'_>],
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        let tenant = self.tenant_id;
        change.target.check_scope(tenant)?;
        self.observe(change, live)?;
        if !(0..=253_402_300_799).contains(&now) {
            return Err(InvalidClock);
        }
        if !(1..=MAX_DEPTH).contains(&policy.max_depth)
            || !(1..=MAX_FAN_OUT).contains(&policy.max_fan_out)
            || !(1..=MAX_EDGES).contains(&policy.max_tenant_edges)
            || policy.max_fan_out > policy.max_tenant_edges
        {
            return Err(InvalidPolicy);
        }
        check_edges(tenant, change.members, policy)?;
        let mut edges = 0usize;
        let mut old_count = None;
        for object in live {
            object.key.check_scope(tenant)?;
            if let Some(members) = object.members {
                check_edges(tenant, members, policy)?;
                edges = edges.checked_add(members.len()).ok_or(TenantLimit)?;
                if edges > policy.max_tenant_edges {
                    return Err(TenantLimit);
                }
                if object.key == change.target {
                    old_count = Some(members.len());
                }
            }
        }
        let remaining = edges
            .checked_sub(old_count.ok_or(InvalidSnapshot)?)
            .ok_or(InvalidSnapshot)?;
        if remaining
            .checked_add(change.members.len())
            .ok_or(TenantLimit)?
            > policy.max_tenant_edges
        {
            return Err(TenantLimit);
        }
        check_graph(live, change, policy.max_depth)
    }

    // Inspect every matching terminal row, even after a prior latch or a
    // malformed sibling. No clock, SID, policy or active-state check here.
    fn observe(&mut self, change: Replacement<'_>, live: &[Object<'_>]) -> Result<(), Denial> {
        let revoked = self.revoked.as_mut().ok_or(Revoked)?;
        let mut denied = revoked.contains(&change.target.id);
        if live.len() > MAX_OBJECTS {
            return Err(if denied { Revoked } else { TenantLimit });
        }
        for object in live {
            if object.key.check_scope(self.tenant_id).is_err() {
                continue;
            }
            let id = object.key.id;
            if revoked.contains(&id) {
                denied = true;
            } else if object.status != Status::Active {
                if revoked.len() >= MAX_OBJECTS || revoked.try_reserve(1).is_err() {
                    self.revoked = None;
                    return Err(Revoked);
                }
                revoked.insert(id);
                denied = true;
            }
        }
        if change.members.len() <= MAX_FAN_OUT {
            denied |= change.members.iter().any(|member| {
                member.check_scope(self.tenant_id).is_ok() && revoked.contains(&member.id)
            });
        }
        if denied {
            return Err(Revoked);
        }
        Ok(())
    }
}

impl ObjectRef {
    fn check_scope(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant || self.id <= 0 {
            return Err(InvalidScope);
        }
        Ok(())
    }
}

fn check_edges(tenant: i64, members: &[ObjectRef], policy: Policy) -> Result<(), Denial> {
    if members.len() > policy.max_fan_out {
        return Err(FanOutLimit);
    }
    for member in members {
        member.check_scope(tenant)?;
    }
    Ok(())
}

// Admit only canonical AD account or BUILTIN SIDs. The entire BUILTIN
// namespace and all reserved domain RIDs (including admin groups) are fenced.
fn protected_sid(sid: &str) -> Result<bool, Denial> {
    fn number(part: &str) -> Result<u32, Denial> {
        if !part.bytes().all(|b| b.is_ascii_digit()) || (part.len() > 1 && part.starts_with('0')) {
            return Err(InvalidSid);
        }
        part.parse().map_err(|_| InvalidSid)
    }
    if sid.len() > 64 {
        return Err(InvalidSid);
    }
    if let Some(rid) = sid.strip_prefix("S-1-5-32-") {
        number(rid)?;
        return Ok(true);
    }
    let mut parts = sid.strip_prefix("S-1-5-21-").ok_or(InvalidSid)?.split('-');
    for _ in 0..3 {
        number(parts.next().ok_or(InvalidSid)?)?;
    }
    let rid = number(parts.next().ok_or(InvalidSid)?)?;
    if parts.next().is_some() {
        return Err(InvalidSid);
    }
    Ok(rid < 1_000)
}

#[derive(Clone, Copy, Default)]
struct Summary {
    height: usize,
    contains_target: bool,
    protected: bool,
}

#[derive(Clone, Copy)]
enum Visit {
    Unseen,
    Visiting,
    Done(Summary),
}

#[derive(Clone, Copy)]
struct Node<'a> {
    members: Option<&'a [ObjectRef]>,
    protected: bool,
    visit: Visit,
}

fn check_graph(
    live: &[Object<'_>],
    change: Replacement<'_>,
    max_depth: usize,
) -> Result<(), Denial> {
    let mut graph = HashMap::new();
    graph.try_reserve(live.len()).map_err(|_| Capacity)?;
    let mut sids = HashSet::new();
    sids.try_reserve(live.len()).map_err(|_| Capacity)?;
    let mut seen = HashSet::new();
    for object in live {
        let protected = protected_sid(object.sid)? || object.privileged;
        let node = Node {
            members: object.members,
            protected,
            visit: Visit::Unseen,
        };
        if !sids.insert(object.sid) || graph.insert(object.key.id, node).is_some() {
            return Err(InvalidSnapshot);
        }
        if let Some(members) = object.members {
            unique_members(members, &mut seen)?;
        }
    }
    unique_members(change.members, &mut seen)?;
    let target = change.target.id;
    // Refuse corrupt baselines too. Replace only the target's outgoing edges
    // and recompute all heights, including those of its ancestors.
    for object in live {
        visit(&mut graph, object.key.id, target, max_depth)?;
    }
    for node in graph.values_mut() {
        node.visit = Visit::Unseen;
    }
    graph.get_mut(&target).ok_or(InvalidSnapshot)?.members = Some(change.members);
    for object in live {
        visit(&mut graph, object.key.id, target, max_depth)?;
    }
    Ok(())
}

fn unique_members(members: &[ObjectRef], seen: &mut HashSet<i64>) -> Result<(), Denial> {
    seen.clear();
    seen.try_reserve(members.len()).map_err(|_| Capacity)?;
    if members.iter().any(|m| !seen.insert(m.id)) {
        return Err(DuplicateMember);
    }
    Ok(())
}

// Recursion is bounded before descent by MAX_DEPTH, plus one leaf. Memoize
// subtree height, not just reachability: a later, longer path through a shared
// child still consumes the full height of that child.
fn visit(
    graph: &mut HashMap<i64, Node<'_>>,
    id: i64,
    target: i64,
    remaining: usize,
) -> Result<Summary, Denial> {
    let node = graph.get_mut(&id).ok_or(InvalidSnapshot)?;
    match node.visit {
        Visit::Visiting => return Err(Cycle),
        Visit::Done(summary) if summary.height > remaining => return Err(DepthLimit),
        Visit::Done(summary) => return Ok(summary),
        Visit::Unseen => node.visit = Visit::Visiting,
    }
    let protected = node.protected;
    let mut summary = Summary {
        height: 0,
        contains_target: id == target,
        protected,
    };
    if let Some(members) = node.members {
        let budget = remaining.checked_sub(1).ok_or(DepthLimit)?;
        summary.height = 1;
        for member in members {
            let child = visit(graph, member.id, target, budget)?;
            summary.height = summary
                .height
                .max(child.height.checked_add(1).ok_or(DepthLimit)?);
            summary.contains_target |= child.contains_target;
            summary.protected |= child.protected;
        }
    }
    // An ordinary-looking subgroup can grant its members an ancestor's
    // privileges. Also forbid importing protected principals via a subgroup.
    if (protected && summary.contains_target) || (id == target && summary.protected) {
        return Err(ProtectedMembership);
    }
    graph.get_mut(&id).ok_or(InvalidSnapshot)?.visit = Visit::Done(summary);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: i64 = 7;
    const POLICY: Policy = Policy {
        max_depth: MAX_DEPTH,
        max_fan_out: MAX_FAN_OUT,
        max_tenant_edges: MAX_EDGES,
    };

    fn access() -> Access<'static> {
        let identity = (ActorId::new(11).unwrap(), Generation(1));
        Access {
            user: identity,
            admin: identity,
            domain: Some(TENANT),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(TENANT),
            unconfined: true,
            roles: 1,
            enforced_classes: None,
        }
    }

    #[test]
    fn only_direct_matching_nonzero_authority() {
        assert_eq!(access().require_direct_user(TENANT), Ok(()));
        let zero = (access().user.0, Generation(0));
        for denied in [
            Access {
                guest: true,
                ..access()
            },
            Access {
                impersonated: true,
                ..access()
            },
            Access {
                agent: true,
                ..access()
            },
            Access {
                user: zero,
                admin: zero,
                ..access()
            },
            Access {
                admin: (access().user.0, Generation(2)),
                ..access()
            },
            Access {
                admin: (ActorId::new(12).unwrap(), Generation(1)),
                ..access()
            },
            Access {
                domain: None,
                ..access()
            },
            Access {
                domain: Some(8),
                ..access()
            },
            Access {
                admin_scope: Some(8),
                ..access()
            },
            Access {
                unconfined: false,
                ..access()
            },
            Access {
                roles: 0,
                ..access()
            },
        ] {
            assert_eq!(denied.require_direct_user(TENANT), Err(Forbidden));
        }
        assert!(matches!(GroupNestingGuard::new(0), Err(InvalidScope)));
    }

    #[test]
    fn mixed_roles_cannot_lift_ou_confinement() {
        assert_eq!(access().require_write(true, false), Ok(()));
        assert_eq!(access().require_write(false, false), Err(Forbidden));
        for actor in [
            Access {
                roles: 2,
                ..access()
            },
            Access {
                admin_scope: None,
                ..access()
            },
        ] {
            assert_eq!(actor.require_write(true, false), Err(Forbidden));
            assert_eq!(actor.require_write(false, true), Err(Forbidden));
            assert_eq!(actor.require_write(true, true), Ok(()));
        }
    }

    #[test]
    fn sod_requires_exact_security_class() {
        for (classes, expected) in [
            (vec!["security"], Ok(())),
            (vec![], Err(Forbidden)),
            (vec!["Security"], Err(Forbidden)),
            (vec!["system"], Err(Forbidden)),
            (vec!["audit"], Err(Forbidden)),
            (vec!["security", "system"], Err(Forbidden)),
        ] {
            let classes = classes.into_iter().map(String::from).collect();
            let actor = Access {
                roles: 2,
                enforced_classes: Some(&classes),
                ..access()
            };
            assert_eq!(actor.require_direct_user(TENANT), expected);
        }
    }

    const fn key(id: i64) -> ObjectRef {
        ObjectRef {
            tenant_id: TENANT,
            id,
        }
    }

    fn group(id: i64, members: &[ObjectRef]) -> Object<'_> {
        Object {
            key: key(id),
            status: Status::Active,
            sid: match id {
                1 => "S-1-5-21-1-2-3-1000",
                2 => "S-1-5-21-1-2-3-1001",
                3 => "S-1-5-21-1-2-3-1002",
                4 => "S-1-5-21-1-2-3-1003",
                _ => "S-1-5-21-1-2-3-1004",
            },
            privileged: false,
            members: Some(members),
        }
    }

    fn user() -> Object<'static> {
        Object {
            members: None,
            ..group(5, &[])
        }
    }

    fn replace(members: &[ObjectRef]) -> Replacement<'_> {
        Replacement {
            target: key(1),
            members,
        }
    }

    fn check(live: &[Object<'_>], members: &[ObjectRef], policy: Policy) -> Result<(), Denial> {
        GroupNestingGuard::new(TENANT)
            .unwrap()
            .check(replace(members), live, policy, 0)
    }

    #[test]
    fn detects_self_indirect_and_preexisting_cycles() {
        assert_eq!(check(&[group(1, &[])], &[key(1)], POLICY), Err(Cycle));
        assert_eq!(
            check(
                &[group(1, &[]), group(2, &[key(3)]), group(3, &[key(1)])],
                &[key(2)],
                POLICY
            ),
            Err(Cycle)
        );
        assert_eq!(
            check(
                &[group(1, &[]), group(2, &[key(3)]), group(3, &[key(2)])],
                &[],
                POLICY
            ),
            Err(Cycle)
        );
    }

    #[test]
    fn shared_subtree_height_counts_on_longer_path_and_above_target() {
        let leaf = [key(5)];
        let shared = [key(3)];
        let root = [key(1)];
        let live = [
            group(3, &leaf),
            group(2, &shared),
            group(1, &[]),
            group(4, &root),
            user(),
        ];
        let proposed = [key(3), key(2)];
        for max_depth in [3, 4] {
            let policy = Policy {
                max_depth,
                ..POLICY
            };
            let expected = if max_depth == 3 {
                Err(DepthLimit)
            } else {
                Ok(())
            };
            assert_eq!(check(&live, &proposed, policy), expected);
            assert_eq!(check(&live, &[key(2), key(3)], policy), expected);
        }
    }

    #[test]
    fn depth_is_inclusive_and_a_long_chain_cannot_exhaust_the_stack() {
        let sids: Vec<_> = (0..MAX_OBJECTS)
            .map(|n| format!("S-1-5-21-1-2-3-{}", 1000 + n))
            .collect();
        let links: Vec<_> = (0..MAX_OBJECTS).map(|n| [key(n as i64 + 2)]).collect();
        for (count, expected) in [
            (MAX_DEPTH, Ok(())),
            (MAX_DEPTH + 1, Err(DepthLimit)),
            (MAX_OBJECTS, Err(DepthLimit)),
        ] {
            let live: Vec<_> = (0..count)
                .map(|i| Object {
                    key: key(i as i64 + 1),
                    sid: &sids[i],
                    members: Some(if i == 0 || i + 1 == count {
                        &[]
                    } else {
                        &links[i]
                    }),
                    ..group(1, &[])
                })
                .collect();
            assert_eq!(check(&live, &[key(2)], POLICY), expected);
        }
    }

    #[test]
    fn raw_fan_out_and_tenant_total_credit_only_replaced_edges() {
        let current = [key(5)];
        let live = [group(1, &current), group(2, &current), user()];
        let policy = Policy {
            max_fan_out: 2,
            max_tenant_edges: 2,
            ..POLICY
        };
        assert_eq!(check(&live, &[key(2)], policy), Ok(()));
        assert_eq!(check(&live, &[], policy), Ok(()));
        assert_eq!(check(&live, &[key(2), key(5)], policy), Err(TenantLimit));
        assert_eq!(check(&live, &[key(2); 3], policy), Err(FanOutLimit));
        assert_eq!(check(&live, &[key(2); 2], POLICY), Err(DuplicateMember));
        assert_eq!(
            check(&[group(1, &[]), group(2, &[key(1); 3])], &[], policy),
            Err(FanOutLimit)
        );
        assert_eq!(
            check(&vec![group(1, &[]); MAX_OBJECTS + 1], &[], POLICY),
            Err(TenantLimit)
        );
    }

    #[test]
    fn invalid_limits_and_clocks_are_never_repaired() {
        let live = [group(1, &[])];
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
                max_fan_out: 0,
                ..POLICY
            },
            Policy {
                max_fan_out: MAX_FAN_OUT + 1,
                ..POLICY
            },
            Policy {
                max_tenant_edges: 0,
                ..POLICY
            },
            Policy {
                max_tenant_edges: usize::MAX,
                ..POLICY
            },
            Policy {
                max_tenant_edges: 1,
                ..POLICY
            },
        ] {
            assert_eq!(check(&live, &[], policy), Err(InvalidPolicy));
        }
        let mut guard = GroupNestingGuard::new(TENANT).unwrap();
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.check(replace(&[]), &live, POLICY, now),
                Err(InvalidClock)
            );
        }
        assert_eq!(guard.check(replace(&[]), &live, POLICY, 1), Ok(()));
    }

    #[test]
    fn no_foreign_aliases_missing_objects_or_ambiguous_identities() {
        let foreign = ObjectRef {
            tenant_id: 8,
            id: 1,
        };
        let target = group(1, &[]);
        assert_eq!(check(&[target], &[foreign], POLICY), Err(InvalidScope));
        assert_eq!(
            check(&[target, group(2, &[foreign])], &[], POLICY),
            Err(InvalidScope)
        );
        assert_eq!(check(&[target], &[key(0)], POLICY), Err(InvalidScope));
        assert_eq!(check(&[target], &[key(2)], POLICY), Err(InvalidSnapshot));
        assert_eq!(
            check(&[target, group(2, &[key(3)])], &[], POLICY),
            Err(InvalidSnapshot)
        );
        assert_eq!(check(&[target, target], &[], POLICY), Err(InvalidSnapshot));
        assert_eq!(
            check(
                &[
                    target,
                    Object {
                        key: key(2),
                        ..target
                    }
                ],
                &[],
                POLICY
            ),
            Err(InvalidSnapshot)
        );
        assert_eq!(
            check(
                &[Object {
                    key: key(1),
                    ..user()
                }],
                &[],
                POLICY
            ),
            Err(InvalidSnapshot)
        );
        assert_eq!(check(&[], &[], POLICY), Err(InvalidSnapshot));
    }

    #[test]
    fn protected_sids_block_both_directions_and_transitive_membership() {
        for sid in [
            "S-1-5-32-544",
            "S-1-5-32-551",
            "S-1-5-21-1-2-3-500",
            "S-1-5-21-1-2-3-512",
            "S-1-5-21-1-2-3-518",
            "S-1-5-21-1-2-3-519",
        ] {
            let protected = Object {
                sid,
                ..group(3, &[])
            };
            assert_eq!(
                check(&[group(1, &[]), protected], &[key(3)], POLICY),
                Err(ProtectedMembership)
            );
            assert_eq!(
                check(
                    &[
                        Object {
                            sid,
                            ..group(1, &[])
                        },
                        user()
                    ],
                    &[key(5)],
                    POLICY
                ),
                Err(ProtectedMembership)
            );
            assert_eq!(
                check(
                    &[group(1, &[]), group(2, &[key(3)]), protected],
                    &[key(2)],
                    POLICY
                ),
                Err(ProtectedMembership)
            );
        }
    }

    #[test]
    fn custom_privileged_ancestor_blocks_gain_but_unrelated_role_does_not() {
        let links = [key(2)];
        let admin = Object {
            privileged: true,
            ..group(3, &links)
        };
        assert_eq!(
            check(
                &[group(1, &[]), group(2, &[key(1)]), admin, user()],
                &[key(5)],
                POLICY
            ),
            Err(ProtectedMembership)
        );
        assert_eq!(
            check(
                &[admin, group(2, &[]), group(1, &[]), user()],
                &[key(5)],
                POLICY
            ),
            Ok(())
        );
    }

    #[test]
    fn malformed_or_disguised_sids_fail_without_echo() {
        for sid in [
            "CN=private,DC=example",
            "s-1-5-32-544",
            "S-1-5-32-0544",
            "S-1-5-18",
            "S-1-5-21-1-2-3-0512",
            "S-1-5-21-1-2-3-+1001",
            "S-1-5-21-1-2-3-4294967296",
            "S-1-5-21-1-2-3-1000-1",
            "S-1-5-21-1-2-3-1001\u{115f}",
            "S-1-5-21-1-2-3-1001\u{fe0f}",
            "S-1-5-21-1-2-3-1001\u{e0100}",
            "S-1-5-21-1-2-3-1001\u{202e}",
            "S-1-5-21-1-2-3-1001\n",
        ] {
            let result = check(
                &[Object {
                    sid,
                    ..group(1, &[])
                }],
                &[],
                POLICY,
            );
            assert_eq!(result, Err(InvalidSid));
            assert_eq!(format!("{result:?}"), "Err(InvalidSid)");
        }
    }

    #[test]
    fn latch_all_terminal_rows_before_clock_policy_or_graph_validation() {
        let bad = Policy {
            max_depth: 0,
            ..POLICY
        };
        for status in [Status::Revoked, Status::Tombstoned] {
            let mut guard = GroupNestingGuard::new(TENANT).unwrap();
            let terminal = Object {
                status,
                sid: "",
                ..group(1, &[])
            };
            assert_eq!(
                guard.check(replace(&[]), &[terminal], bad, -1),
                Err(Revoked)
            );
            let live = [
                group(1, &[]),
                Object {
                    status,
                    ..group(2, &[])
                },
            ];
            assert_eq!(
                guard.check(replace(&[]), &live, bad, i64::MAX),
                Err(Revoked)
            );
            assert_eq!(
                guard.check(replace(&[]), &[group(1, &[])], POLICY, 1),
                Err(Revoked)
            );
            let second = Replacement {
                target: key(2),
                members: &[],
            };
            assert_eq!(guard.check(second, &[], bad, -1), Err(Revoked));
            assert_eq!(
                guard.check(second, &[group(2, &[])], POLICY, 1),
                Err(Revoked)
            );
        }
    }

    #[test]
    fn terminal_member_stays_blocked_even_if_omitted_from_a_retry() {
        let mut guard = GroupNestingGuard::new(TENANT).unwrap();
        let target = group(1, &[]);
        let removed = Object {
            status: Status::Tombstoned,
            ..group(2, &[])
        };
        let member = [key(2)];
        assert_eq!(
            guard.check(replace(&member), &[target, removed], POLICY, -1),
            Err(Revoked)
        );
        assert_eq!(
            guard.check(replace(&member), &[target], POLICY, -1),
            Err(Revoked)
        );
        assert_eq!(
            guard.check(replace(&member), &[target, group(2, &[])], POLICY, 2),
            Err(Revoked)
        );
        assert_eq!(guard.check(replace(&[]), &[target], POLICY, 2), Ok(()));
    }

    #[test]
    fn terminal_capacity_never_evicts_a_latch() {
        let mut guard = GroupNestingGuard::new(TENANT).unwrap();
        let terminal = Object {
            status: Status::Revoked,
            ..group(1, &[])
        };
        let full: Vec<_> = (1..=MAX_OBJECTS)
            .map(|n| Object {
                key: key(n as i64),
                ..terminal
            })
            .collect();
        let next = Object {
            key: key(MAX_OBJECTS as i64 + 1),
            ..terminal
        };
        assert_eq!(guard.check(replace(&[]), &full, POLICY, 1), Err(Revoked));
        assert_eq!(guard.check(replace(&[]), &[next], POLICY, -1), Err(Revoked));
        assert_eq!(guard.check(replace(&[]), &[], POLICY, 1), Err(Revoked));
        let other = Replacement {
            target: key(MAX_OBJECTS as i64 + 2),
            members: &[],
        };
        assert_eq!(guard.check(other, &[], POLICY, 1), Err(Revoked));
    }

    #[test]
    fn foreign_terminal_evidence_cannot_poison_local_group() {
        let mut guard = GroupNestingGuard::new(TENANT).unwrap();
        let foreign = Object {
            key: ObjectRef {
                tenant_id: 8,
                id: 1,
            },
            status: Status::Revoked,
            ..group(1, &[])
        };
        assert_eq!(
            guard.check(replace(&[]), &[foreign], POLICY, 1),
            Err(InvalidScope)
        );
        assert_eq!(
            guard.check(replace(&[]), &[group(1, &[])], POLICY, 1),
            Ok(())
        );
    }
}
