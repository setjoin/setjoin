//! SCIM/LDAP preflight for a complete post-merge graph under the source lease.
//! Resolve immutable IDs, object types, dynamic rules and effective privileges
//! from authoritative data. Include incoming links and all affected ancestors.
//! Never check pages independently or use a DN spelling as an identity.
//!
//! Keep one guard per connector generation. Persist fences and tightened floors
//! even on refusal. Require a fresh generation after state loss. Recheck reach
//! and generation at atomic apply. Only the exact checked graph is admitted.
#![forbid(unsafe_code)]

pub use crate::dirsync_delta_cursor_guard::{Binding, Protection};
pub use crate::group_nesting_cycle_guard::{MAX_DEPTH, MAX_EDGES, MAX_OBJECTS};
pub use crate::scim_group_member_cap_guard::{MAX_GROUP_MEMBERS, MAX_ID_BYTES};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Wiped,
    Cloned,
    Replay,
}

/// Positive inclusive limits. Depth counts groups including the root. Charge
/// each membership edge once across the graph. Count expanded user occurrences
/// per group, including every path through a shared subgroup.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub max_depth: usize,
    pub max_edges: usize,
    pub max_expanded_members: usize,
    /// Deny a group whose expansion (including itself) combines a dynamic
    /// group with any privilege-bearing object.
    pub forbid_privileged_dynamic: bool,
}

const HARD_LIMITS: Policy = Policy {
    max_depth: MAX_DEPTH,
    max_edges: MAX_EDGES,
    max_expanded_members: MAX_GROUP_MEMBERS,
    forbid_privileged_dynamic: false,
};

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_edges).contains(&self.max_edges)
            || !(1..=ceiling.max_expanded_members).contains(&self.max_expanded_members)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(&mut self, live: Self) {
        self.max_depth = self.max_depth.min(live.max_depth);
        self.max_edges = self.max_edges.min(live.max_edges);
        self.max_expanded_members = self.max_expanded_members.min(live.max_expanded_members);
        self.forbid_privileged_dynamic |= live.forbid_privileged_dynamic;
    }
}

/// Trusted owner evidence. Disablement is independent of token revocation.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub disabled: bool,
    pub state: State,
    pub protection: Option<Protection>,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct ObjectRef<'a> {
    pub binding: Binding,
    pub id: &'a str,
}

#[derive(Clone, Copy)]
pub enum Kind<'a> {
    User,
    Group {
        dynamic: bool,
        members: &'a [ObjectRef<'a>],
    },
}

#[derive(Clone, Copy)]
pub struct Object<'a> {
    pub key: ObjectRef<'a>,
    pub privileged: bool,
    pub kind: Kind<'a>,
}

/// One namespace for users and groups. Every reference must resolve exactly
/// once within this snapshot, including users and empty groups.
#[derive(Clone, Copy)]
pub struct Graph<'a> {
    pub binding: Binding,
    pub objects: &'a [Object<'a>],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    Forbidden,
    Quarantined,
    Disabled,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    LegalHold,
    Immutable,
    Locked,
    InvalidId,
    InvalidGraph,
    DuplicateMember,
    Cycle,
    DepthLimit,
    EdgeLimit,
    FanOutLimit,
    PrivilegedDynamic,
    AllocationFailed,
}

use Denial::*;

// Security column (including shared reads) of admin-identity's private
// roles::PERM_CLASSES. The catalog parity test guards this exact projection.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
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

// Private so that only sealed principals can supply authority.
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        let [permission] = crate::IDENTITY_WRITE;
        if self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        // An unconfined read role cannot lift an OU-only write.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
}

impl Guard {
    /// Numeric ceilings and the initial tenant restriction can only tighten
    /// over this generation, even when a later live policy is more permissive.
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        ceiling.validate(HARD_LIMITS)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
        })
    }

    /// Record matching terminal evidence even without a clock or session.
    /// Success grants no access. Quarantine is checked only at admission.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match (live.protection, live.disabled, live.state) {
            (Some(Protection::LegalHold), _, _) => LegalHold,
            (Some(Protection::Immutable), _, _) => Immutable,
            (Some(Protection::Locked), _, _) => Locked,
            (None, true, _) => Disabled,
            (None, false, State::Revoked) => Revoked,
            (None, false, State::Wiped) => Wiped,
            (None, false, State::Cloned) => Cloned,
            (None, false, State::Replay) => Replay,
            (None, false, State::Active | State::Quarantined) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply fresh direct-session principals and trusted Unix seconds.
    /// The session generation is independent of the source generation.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        graph: Graph<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, graph, now, |tenant| {
            Writer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |keys| admin.global_any(keys))
        })
    }

    fn check_with(
        &mut self,
        live: Live,
        graph: Graph<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A misrouted proposal cannot suppress or learn a matching fence.
        let bound = graph.binding == self.binding;
        let observation = self.observe(live);
        if !bound {
            return Err(InvalidBinding);
        }
        observation?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(InvalidClock);
        }
        authorize(self.binding.tenant_id)?;
        if matches!(live.state, State::Quarantined) {
            return Err(Quarantined);
        }
        live.policy.validate(self.ceiling)?;

        let mut floor = self.held_floor;
        floor.tighten(live.policy);
        let result = graph.validate(floor);
        // Valid owner restrictions survive a rejected, in-scope merge.
        if result != Err(InvalidBinding) {
            self.held_floor = floor;
            self.last_now = now;
        }
        result
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

impl ObjectRef<'_> {
    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.binding != binding {
            return Err(InvalidBinding);
        }
        if self.id.is_empty() || self.id.len() > MAX_ID_BYTES || self.id.chars().any(forbidden) {
            return Err(InvalidId);
        }
        Ok(())
    }
}

impl<'a> Object<'a> {
    fn members(self) -> &'a [ObjectRef<'a>] {
        match self.kind {
            Kind::User => &[],
            Kind::Group { members, .. } => members,
        }
    }
}

#[derive(Clone, Copy)]
struct Expansion {
    depth: usize,
    users: usize,
    dynamic: bool,
    privileged: bool,
}

impl Expansion {
    fn new(object: Object<'_>) -> Self {
        Self {
            depth: usize::from(matches!(object.kind, Kind::Group { .. })),
            users: usize::from(matches!(object.kind, Kind::User)),
            dynamic: matches!(object.kind, Kind::Group { dynamic: true, .. }),
            privileged: object.privileged,
        }
    }

    fn include(&mut self, child: Self, policy: Policy) -> Result<(), Denial> {
        self.depth = self
            .depth
            .max(child.depth.checked_add(1).ok_or(DepthLimit)?);
        if self.depth > policy.max_depth {
            return Err(DepthLimit);
        }
        self.users = self.users.checked_add(child.users).ok_or(FanOutLimit)?;
        if self.users > policy.max_expanded_members {
            return Err(FanOutLimit);
        }
        self.dynamic |= child.dynamic;
        self.privileged |= child.privileged;
        Ok(())
    }
}

struct Node {
    parents: Vec<usize>,
    pending: usize,
    expansion: Expansion,
}

impl Graph<'_> {
    // Bound the whole batch before allocation. A shared child is indexed once,
    // but each incoming link still costs an edge and its full expansion.
    fn check_inputs(self, policy: Policy) -> Result<(), Denial> {
        if self.objects.is_empty() || self.objects.len() > MAX_OBJECTS {
            return Err(InvalidGraph);
        }
        let mut edges = 0usize;
        let mut has_group = false;
        for object in self.objects {
            object.key.validate(self.binding)?;
            has_group |= matches!(object.kind, Kind::Group { .. });
            let members = object.members();
            edges = edges.checked_add(members.len()).ok_or(EdgeLimit)?;
            if edges > policy.max_edges {
                return Err(EdgeLimit);
            }
            for member in members {
                member.validate(self.binding)?;
            }
        }
        if !has_group {
            return Err(InvalidGraph);
        }
        Ok(())
    }

    fn validate(self, policy: Policy) -> Result<(), Denial> {
        self.check_inputs(policy)?;
        let count = self.objects.len();
        let mut index = HashMap::new();
        let mut nodes = Vec::new();
        let mut ready = Vec::new();
        index.try_reserve(count).map_err(|_| AllocationFailed)?;
        nodes.try_reserve(count).map_err(|_| AllocationFailed)?;
        ready.try_reserve(count).map_err(|_| AllocationFailed)?;

        for (id, object) in self.objects.iter().enumerate() {
            if index.insert(object.key.id, id).is_some() {
                return Err(InvalidGraph);
            }
            let pending = object.members().len();
            if pending == 0 {
                ready.push(id);
            }
            nodes.push(Node {
                parents: Vec::new(),
                pending,
                expansion: Expansion::new(*object),
            });
        }
        for (parent, object) in self.objects.iter().enumerate() {
            for member in object.members() {
                let child = *index.get(member.id).ok_or(InvalidGraph)?;
                if child == parent {
                    return Err(Cycle);
                }
                let parents = &mut nodes.get_mut(child).ok_or(InvalidGraph)?.parents;
                // Process each parent's links together, even nonadjacent duplicates.
                if parents.last() == Some(&parent) {
                    return Err(DuplicateMember);
                }
                parents.try_reserve(1).map_err(|_| AllocationFailed)?;
                parents.push(parent);
            }
        }
        expand(&mut nodes, ready, policy)
    }
}

// Kahn's algorithm from the leaves. Each node becomes ready exactly once.
// A cycle leaves unfinished nodes, even in a component with no apparent root.
fn expand(nodes: &mut [Node], mut ready: Vec<usize>, policy: Policy) -> Result<(), Denial> {
    // After a policy refusal, finish only the bounded cycle check. A cycle
    // always wins, regardless of which component supplied a leaf first.
    let mut admission = Ok(());
    while let Some(id) = ready.pop() {
        let node = nodes.get_mut(id).ok_or(InvalidGraph)?;
        let child = node.expansion;
        if admission.is_ok()
            && policy.forbid_privileged_dynamic
            && child.dynamic
            && child.privileged
        {
            admission = Err(PrivilegedDynamic);
        }
        for parent in std::mem::take(&mut node.parents) {
            let group = nodes.get_mut(parent).ok_or(InvalidGraph)?;
            if admission.is_ok() {
                admission = group.expansion.include(child, policy);
            }
            group.pending = group.pending.checked_sub(1).ok_or(InvalidGraph)?;
            if group.pending == 0 {
                ready.push(parent);
            }
        }
    }
    if nodes.iter().any(|node| node.pending != 0) {
        return Err(Cycle);
    }
    admission
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 11,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        max_depth: 4,
        max_edges: 8,
        max_expanded_members: 6,
        forbid_privileged_dynamic: false,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        disabled: false,
        state: State::Active,
        protection: None,
        policy: POLICY,
    };
    const SIMPLE: Graph<'static> = graph(&[group("root", &[key("user")]), user("user")]);

    const fn key(id: &str) -> ObjectRef<'_> {
        ObjectRef {
            binding: BINDING,
            id,
        }
    }

    const fn group<'a>(id: &'a str, members: &'a [ObjectRef<'a>]) -> Object<'a> {
        Object {
            key: key(id),
            privileged: false,
            kind: Kind::Group {
                dynamic: false,
                members,
            },
        }
    }

    const fn user(id: &str) -> Object<'_> {
        Object {
            key: key(id),
            privileged: false,
            kind: Kind::User,
        }
    }

    const fn graph<'a>(objects: &'a [Object<'a>]) -> Graph<'a> {
        Graph {
            binding: BINDING,
            objects,
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn self_loop_and_disconnected_cycles_cannot_hide_behind_leaves() {
        assert_eq!(
            graph(&[group("a", &[key("a")])]).validate(POLICY),
            Err(Cycle)
        );
        const OBJECTS: [Object<'static>; 5] = [
            group("root", &[key("u")]),
            user("u"),
            group("a", &[key("b"), key("u")]),
            group("b", &[key("c")]),
            group("c", &[key("a")]),
        ];
        let mut objects = OBJECTS;
        for _ in 0..objects.len() {
            assert_eq!(graph(&objects).validate(POLICY), Err(Cycle));
            objects.rotate_left(1);
        }
    }

    #[test]
    fn cycle_precedes_a_separate_over_budget_expansion() {
        const OBJECTS: [Object<'static>; 5] = [
            group("a", &[key("b")]),
            group("b", &[key("a")]),
            group("wide", &[key("u"), key("v")]),
            user("u"),
            user("v"),
        ];
        let mut objects = OBJECTS;
        let policy = Policy {
            max_expanded_members: 1,
            ..POLICY
        };
        for _ in 0..objects.len() {
            assert_eq!(graph(&objects).validate(policy), Err(Cycle));
            objects.rotate_left(1);
        }
    }

    #[test]
    fn longest_chain_and_ring_use_bounded_heap_space() {
        let ids: Vec<_> = (0..MAX_OBJECTS).map(|i| i.to_string()).collect();
        let links: Vec<_> = ids.iter().map(|id| [key(id)]).collect();
        let mut objects: Vec<_> = ids
            .iter()
            .zip(links.iter().cycle().skip(1))
            .map(|(id, next)| group(id, next))
            .collect();
        assert_eq!(graph(&objects).validate(HARD_LIMITS), Err(Cycle));
        *objects.last_mut().unwrap() = group(ids.last().unwrap(), &[]);
        assert_eq!(graph(&objects).validate(HARD_LIMITS), Err(DepthLimit));
        objects.push(user("extra"));
        assert_eq!(graph(&objects).validate(HARD_LIMITS), Err(InvalidGraph));
    }

    #[test]
    fn shared_subgraph_charges_each_path_and_preserves_the_longest_depth() {
        // Two users reached by a short and a long path, six stored edges.
        const OBJECTS: [Object<'static>; 6] = [
            group("root", &[key("shared"), key("a")]),
            group("a", &[key("b")]),
            group("b", &[key("shared")]),
            group("shared", &[key("u"), key("v")]),
            user("u"),
            user("v"),
        ];
        let mut objects = OBJECTS;
        let exact = Policy {
            max_edges: 6,
            max_expanded_members: 4,
            ..POLICY
        };
        for _ in 0..2 {
            let g = graph(&objects);
            assert_eq!(g.validate(exact), Ok(()));
            assert_eq!(
                g.validate(Policy {
                    max_depth: 3,
                    ..exact
                }),
                Err(DepthLimit)
            );
            assert_eq!(
                g.validate(Policy {
                    max_edges: 5,
                    ..exact
                }),
                Err(EdgeLimit)
            );
            assert_eq!(
                g.validate(Policy {
                    max_expanded_members: 3,
                    ..exact
                }),
                Err(FanOutLimit)
            );
            objects.reverse();
        }
        let single = Policy {
            max_depth: 1,
            max_edges: 1,
            max_expanded_members: 1,
            ..POLICY
        };
        assert_eq!(SIMPLE.validate(single), Ok(()));
        assert_eq!(graph(&[group("empty", &[])]).validate(single), Ok(()));
        assert_eq!(
            graph(&[group("g", &[key("h")]), group("h", &[])]).validate(single),
            Err(DepthLimit)
        );
    }

    #[test]
    fn incomplete_ambiguous_or_duplicate_memberships_fail_closed() {
        for g in [
            graph(&[]),
            graph(&[user("u")]),
            graph(&[group("root", &[key("unknown")])]),
            graph(&[group("root", &[]), user("root")]),
            graph(&[group("root", &[]), group("root", &[])]),
        ] {
            assert_eq!(g.validate(POLICY), Err(InvalidGraph));
        }
        const DUPLICATE: Graph<'static> = graph(&[
            group("g", &[key("a"), key("b"), key("a")]),
            user("a"),
            user("b"),
        ]);
        assert_eq!(DUPLICATE.validate(POLICY), Err(DuplicateMember));
    }

    #[test]
    fn canonical_ids_only_and_closed_diagnostics() {
        assert_eq!(key(&"a".repeat(MAX_ID_BYTES)).validate(BINDING), Ok(()));
        assert_eq!(key("研究组").validate(BINDING), Ok(()));
        for bad in ["", " ", &"a".repeat(MAX_ID_BYTES + 1)] {
            assert_eq!(key(bad).validate(BINDING), Err(InvalidId));
        }
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{000c}',
            '\u{007f}',
            '\u{0085}',
            '\u{009f}',
            '\u{00a0}',
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{200b}',
            '\u{200e}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let bad = format!("prefix{c}suffix");
            assert_eq!(graph(&[group(&bad, &[])]).validate(POLICY), Err(InvalidId));
            assert_eq!(
                graph(&[group("g", &[key(&bad)])]).validate(POLICY),
                Err(InvalidId)
            );
            assert_eq!(
                graph(&[group("g", &[]), user(&bad)]).validate(POLICY),
                Err(InvalidId)
            );
        }
        let result = graph(&[group("cn=private,dc=example", &[key("sensitive")])]).validate(POLICY);
        assert_eq!(format!("{result:?}"), "Err(InvalidGraph)");
    }

    #[test]
    fn matching_terminal_evidence_beats_time_auth_and_policy() {
        let revoked = Live {
            state: State::Revoked,
            policy: Policy {
                max_depth: 0,
                ..POLICY
            },
            ..LIVE
        };
        for (live, reason) in [
            (revoked, Revoked),
            (
                Live {
                    disabled: true,
                    ..revoked
                },
                Disabled,
            ),
            (
                Live {
                    state: State::Wiped,
                    ..LIVE
                },
                Wiped,
            ),
            (
                Live {
                    state: State::Cloned,
                    ..LIVE
                },
                Cloned,
            ),
            (
                Live {
                    state: State::Replay,
                    ..LIVE
                },
                Replay,
            ),
            (
                Live {
                    protection: Some(Protection::LegalHold),
                    ..revoked
                },
                LegalHold,
            ),
            (
                Live {
                    protection: Some(Protection::Immutable),
                    ..revoked
                },
                Immutable,
            ),
            (
                Live {
                    protection: Some(Protection::Locked),
                    ..revoked
                },
                Locked,
            ),
        ] {
            let mut g = guard();
            assert_eq!(
                g.check_with(live, SIMPLE, -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(LIVE), Err(reason));
            let transient = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(
                g.check_with(transient, SIMPLE, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.last_now, 0);
            assert!(g.held_floor == POLICY);
        }
    }

    #[test]
    fn quarantine_and_denied_sessions_leave_no_state() {
        let mut g = guard();
        let transient = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(g.observe(transient), Ok(()));
        assert_eq!(g.check_with(transient, SIMPLE, 9, allow), Err(Quarantined));
        let strict = Live {
            policy: Policy {
                max_edges: 1,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            g.check_with(strict, SIMPLE, 9, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert!(g.held_floor == POLICY);
        assert_eq!(g.check_with(LIVE, SIMPLE, 0, allow), Ok(()));
    }

    #[test]
    fn binding_precedes_latches_and_foreign_proposals_cannot_hide_disable() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                connector_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(binding, POLICY), Err(InvalidBinding)));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                connector_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let disabled = Live {
                disabled: true,
                ..LIVE
            };
            let foreign = Live {
                binding,
                ..disabled
            };
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            let wrong = ObjectRef {
                binding,
                id: "user",
            };
            assert_eq!(
                g.check_with(LIVE, graph(&[group("g", &[wrong])]), 20, allow),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.check_with(
                    LIVE,
                    graph(&[Object {
                        key: wrong,
                        ..user("user")
                    }]),
                    20,
                    allow
                ),
                Err(InvalidBinding)
            );
            assert_eq!(g.check_with(LIVE, SIMPLE, 0, allow), Ok(()));
            let proposal = Graph { binding, ..SIMPLE };
            assert_eq!(
                g.check_with(disabled, proposal, -1, |_| unreachable!()),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.observe(LIVE), Err(Disabled));
        }
    }

    #[test]
    fn malformed_limits_and_time_cannot_poison_the_floor_or_clock() {
        let mut g = guard();
        assert_eq!(g.check_with(LIVE, SIMPLE, 5, allow), Ok(()));
        let tight = Policy {
            max_depth: 1,
            max_edges: 1,
            max_expanded_members: 1,
            forbid_privileged_dynamic: true,
        };
        for now in [-1, 4, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check_with(
                    Live {
                        policy: tight,
                        ..LIVE
                    },
                    SIMPLE,
                    now,
                    |_| unreachable!()
                ),
                Err(InvalidClock)
            );
        }
        for policy in [
            Policy {
                max_depth: 0,
                ..tight
            },
            Policy {
                max_edges: 0,
                ..tight
            },
            Policy {
                max_expanded_members: 0,
                ..tight
            },
            Policy {
                max_depth: POLICY.max_depth + 1,
                ..tight
            },
            Policy {
                max_edges: POLICY.max_edges + 1,
                ..tight
            },
            Policy {
                max_expanded_members: POLICY.max_expanded_members + 1,
                ..tight
            },
        ] {
            assert_eq!(
                g.check_with(Live { policy, ..LIVE }, SIMPLE, 9, allow),
                Err(InvalidPolicy)
            );
            assert!(g.held_floor == POLICY);
            assert_eq!(g.last_now, 5);
        }
        for invalid in [
            Policy {
                max_depth: MAX_DEPTH + 1,
                ..POLICY
            },
            Policy {
                max_edges: MAX_EDGES + 1,
                ..POLICY
            },
            Policy {
                max_expanded_members: usize::MAX,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(BINDING, invalid), Err(InvalidPolicy)));
        }
        assert_eq!(g.check_with(LIVE, SIMPLE, 5, allow), Ok(()));
        assert_eq!(g.check_with(LIVE, SIMPLE, MAX_UNIX_SECONDS, allow), Ok(()));
    }

    #[test]
    fn dynamic_and_privileged_merges_are_fenced_transitively_even_after_denial() {
        const DYNAMIC: Object<'static> = Object {
            kind: Kind::Group {
                dynamic: true,
                members: &[key("u")],
            },
            ..group("dynamic", &[])
        };
        const MERGE: Graph<'static> = graph(&[
            Object {
                privileged: true,
                ..group("admin", &[key("middle")])
            },
            group("middle", &[key("dynamic")]),
            DYNAMIC,
            user("u"),
        ]);
        let strict = Policy {
            forbid_privileged_dynamic: true,
            max_edges: 3,
            max_depth: 3,
            max_expanded_members: 1,
        };
        let mut g = guard();
        assert_eq!(g.check_with(LIVE, MERGE, 1, allow), Ok(()));
        assert_eq!(
            g.check_with(
                Live {
                    policy: strict,
                    ..LIVE
                },
                MERGE,
                2,
                allow
            ),
            Err(PrivilegedDynamic)
        );
        assert_eq!(g.check_with(LIVE, MERGE, 3, allow), Err(PrivilegedDynamic));
        assert!(g.held_floor == strict);
        assert_eq!(g.check_with(LIVE, SIMPLE, 2, allow), Err(InvalidClock));
        assert_eq!(g.check_with(LIVE, SIMPLE, 3, allow), Ok(()));
        assert_eq!(
            graph(&[
                DYNAMIC,
                Object {
                    privileged: true,
                    ..user("u")
                }
            ])
            .validate(strict),
            Err(PrivilegedDynamic)
        );
        assert_eq!(
            graph(&[
                Object {
                    privileged: true,
                    ..DYNAMIC
                },
                user("u")
            ])
            .validate(strict),
            Err(PrivilegedDynamic)
        );
        assert_eq!(
            graph(&[
                DYNAMIC,
                user("u"),
                Object {
                    privileged: true,
                    ..group("other", &[])
                }
            ])
            .validate(strict),
            Ok(())
        );
        assert_eq!(
            g.check_with(
                LIVE,
                graph(&[group("g", &[key("u"), key("v")]), user("u"), user("v")]),
                3,
                allow
            ),
            Err(FanOutLimit)
        );
    }

    #[test]
    fn exact_security_catalog() {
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

    #[test]
    fn direct_session_scope_and_exact_enforced_security_class() {
        let tenant = BINDING.tenant_id;
        let session = (ActorId::new(4).unwrap(), Generation(2));
        let set = |keys: &[&str]| keys.iter().map(|k| k.to_string()).collect::<BTreeSet<_>>();
        let permissions = set(SECURITY_PERMISSIONS);
        let security = set(&["security"]);
        let writer = || Writer {
            user: session,
            admin: session,
            domain: Some(tenant),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
            permissions: &permissions,
        };
        assert_eq!(writer().require_direct_user(tenant, |_| false), Ok(()));
        let zero = (session.0, Generation(0));
        for wrong in [
            Writer {
                user: zero,
                admin: zero,
                ..writer()
            },
            Writer {
                admin: (session.0, Generation(1)),
                ..writer()
            },
            Writer {
                user: (ActorId::new(5).unwrap(), session.1),
                ..writer()
            },
            Writer {
                domain: None,
                ..writer()
            },
            Writer {
                domain: Some(8),
                ..writer()
            },
            Writer {
                admin_scope: Some(8),
                ..writer()
            },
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
                roles: 0,
                ..writer()
            },
            Writer {
                unconfined: false,
                ..writer()
            },
            Writer {
                classes: None,
                ..writer()
            },
            Writer {
                classes: Some(&set(&["system"])),
                ..writer()
            },
            Writer {
                classes: Some(&set(&["security", "audit"])),
                ..writer()
            },
            Writer {
                permissions: &set(&["users.read"]),
                ..writer()
            },
        ] {
            assert_eq!(wrong.require_direct_user(tenant, |_| true), Err(Forbidden));
        }
        for key in [
            "users.impersonate",
            "users.create",
            "identity.write.extra",
            "audit.read",
        ] {
            let grants = set(&["identity.write", key]);
            let wrong = Writer {
                permissions: &grants,
                ..writer()
            };
            assert_eq!(wrong.require_direct_user(tenant, |_| true), Err(Forbidden));
        }
        for restricted in [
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
                restricted.require_direct_user(tenant, |_| false),
                Err(Forbidden)
            );
            assert_eq!(
                restricted.require_direct_user(tenant, |keys| keys == crate::IDENTITY_WRITE),
                Ok(())
            );
        }
    }
}
