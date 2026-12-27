//! Preflight one complete post-sync directory graph under the source lease.
//! Supply locally resolved objects and fresh connector evidence independently.
//! Check all groups together, including unchanged ancestors, never one page at
//! a time. Recheck reach and generation at the writer before applying the plan.
//! Keep one guard per binding, persist terminal observations even on denial
//! and require a fresh generation if the guard state is lost.
#![forbid(unsafe_code)]

pub use crate::dirsync_delta_cursor_guard::{Binding, Protection, State};
use crate::group_nesting_cycle_guard::{MAX_DEPTH, MAX_EDGES, MAX_FAN_OUT, MAX_OBJECTS};
use crate::group_writeback_cap_guard::MAX_DN_BYTES;
use crate::scim_group_member_cap_guard::{MAX_ID_BYTES, MAX_NAME_BYTES};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Positive inclusive limits. Depth counts groups including the root. Expand
/// every group once as a root, charging shared descendants again on each path.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_depth: usize,
    pub max_members_per_group: usize,
    pub max_expanded_edges: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_depth: MAX_DEPTH,
        max_members_per_group: MAX_FAN_OUT,
        max_expanded_edges: MAX_EDGES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_members_per_group).contains(&self.max_members_per_group)
            || !(1..=ceiling.max_expanded_edges).contains(&self.max_expanded_edges)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub protection: Option<Protection>,
    pub policy: Policy,
}

/// Canonical, case-sensitive immutable IDs share one namespace. Resolve DN
/// aliases before building the graph. Decoded DNs and names are metadata only.
/// Every member must have a row. Only an authoritative user has no member list.
#[derive(Clone, Copy)]
pub struct Object<'a> {
    pub binding: Binding,
    pub id: &'a str,
    pub dn: &'a str,
    pub name: &'a str,
    pub members: Option<&'a [&'a str]>,
}

/// Internal refusal codes only. No object text or identifiers are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    Forbidden,
    Suspended,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    LegalHold,
    Immutable,
    Locked,
    Quarantined,
    InvalidSnapshot,
    InvalidField,
    DuplicateObject,
    DuplicateEdge,
    UnresolvedMember,
    Cycle,
    DepthLimit,
    MemberLimit,
    EdgeLimit,
    Capacity,
}

use Denial::*;

pub struct DirSyncGroupCycleCapGuard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl DirSyncGroupCycleCapGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record trusted terminal evidence without a clock, session or graph.
    /// Success alone grants no access.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match (live.protection, live.state) {
            (Some(Protection::LegalHold), _) => LegalHold,
            (Some(Protection::Immutable), _) => Immutable,
            (Some(Protection::Locked), _) => Locked,
            (None, State::Suspended) => Suspended,
            (None, State::Revoked) => Revoked,
            (None, State::Wiped) => Wiped,
            (None, State::Cloned) => Cloned,
            (None, State::Replay) => Replay,
            (None, State::Active | State::Quarantined) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Require fresh sealed principals from the same direct session. The
    /// connector generation is independent of the session generation.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        objects: &[Object<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, objects, now, |tenant| {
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
        objects: &[Object<'_>],
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A foreign row cannot suppress independent terminal evidence or
        // learn the reason for another connector's refusal.
        let observed = self.observe(live);
        if objects.len() > MAX_OBJECTS {
            observed?;
            return Err(Capacity);
        }
        if objects.iter().any(|row| row.binding != self.binding) {
            return Err(InvalidBinding);
        }
        observed?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(InvalidClock);
        }
        live.policy.validate(self.ceiling)?;
        if matches!(live.state, State::Quarantined) {
            return Err(Quarantined);
        }
        authorize(self.binding.tenant_id)?;
        validate_graph(objects, live.policy)?;
        self.last_now = now;
        Ok(())
    }
}

// Exact security rows (including shared reads) of admin-identity's private
// roles::PERM_CLASSES. Unknown and unclassifiable grants have no entry.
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

// Only sealed principals can supply this private projection.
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
        // An unrelated unrestricted role cannot lift an OU-only write.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

fn invisible(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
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

fn valid_line(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value.trim() == value
        && !value.chars().any(invisible)
}

fn valid_id(value: &str) -> bool {
    valid_line(value, MAX_ID_BYTES) && !value.contains(' ')
}

#[derive(Clone, Copy)]
struct Node<'a> {
    members: Option<&'a [&'a str]>,
    last_parent: Option<&'a str>,
    incoming: usize,
    depth: usize,
    paths: usize,
}

fn validate_graph(objects: &[Object<'_>], policy: Policy) -> Result<(), Denial> {
    if objects.is_empty() {
        return Err(InvalidSnapshot);
    }
    // Every direct edge costs at least one expansion. Bound all member
    // slices before allocating the index or resolving the first reference.
    let mut remaining = policy.max_expanded_edges;
    for object in objects {
        if let Some(members) = object.members {
            if members.len() > policy.max_members_per_group {
                return Err(MemberLimit);
            }
            remaining = remaining.checked_sub(members.len()).ok_or(EdgeLimit)?;
        }
    }

    let mut graph = HashMap::new();
    graph.try_reserve(objects.len()).map_err(|_| Capacity)?;
    for object in objects {
        if !valid_id(object.id)
            || !valid_line(object.dn, MAX_DN_BYTES)
            || !valid_line(object.name, MAX_NAME_BYTES)
        {
            return Err(InvalidField);
        }
        let node = Node {
            members: object.members,
            last_parent: None,
            incoming: 0,
            depth: 1,
            paths: 1,
        };
        if graph.insert(object.id, node).is_some() {
            return Err(DuplicateObject);
        }
    }

    for object in objects {
        for &id in object.members.into_iter().flatten() {
            if !valid_id(id) {
                return Err(InvalidField);
            }
            let child = graph.get_mut(id).ok_or(UnresolvedMember)?;
            // All edges from a parent arrive together, even when repeated
            // targets aren't adjacent. Distinct parents may share a member.
            if child.last_parent == Some(object.id) {
                return Err(DuplicateEdge);
            }
            child.last_parent = Some(object.id);
            child.incoming = child.incoming.checked_add(1).ok_or(EdgeLimit)?;
        }
    }
    check_expansion(graph, policy)
}

// Kahn's algorithm over all components. A node becomes ready exactly once,
// after its longest path and total multiplicity are known. Never materialize
// the expansion, even for a DAG with exponentially many distinct paths.
fn check_expansion(mut graph: HashMap<&str, Node<'_>>, policy: Policy) -> Result<(), Denial> {
    let mut ready = Vec::new();
    ready.try_reserve(graph.len()).map_err(|_| Capacity)?;
    for node in graph.values() {
        if node.incoming == 0 {
            ready.push(*node);
        }
    }
    let mut remaining = policy.max_expanded_edges;
    while let Some(parent) = ready.pop() {
        let Some(members) = parent.members else {
            continue;
        };
        let cost = parent.paths.checked_mul(members.len()).ok_or(EdgeLimit)?;
        remaining = remaining.checked_sub(cost).ok_or(EdgeLimit)?;
        for &id in members {
            let child = graph.get_mut(id).ok_or(UnresolvedMember)?;
            child.incoming = child.incoming.checked_sub(1).ok_or(InvalidSnapshot)?;
            if child.members.is_some() {
                child.depth = child
                    .depth
                    .max(parent.depth.checked_add(1).ok_or(DepthLimit)?);
                if child.depth > policy.max_depth {
                    return Err(DepthLimit);
                }
                child.paths = child.paths.checked_add(parent.paths).ok_or(EdgeLimit)?;
            }
            if child.incoming == 0 {
                ready.push(*child);
            }
        }
    }
    if graph.values().any(|node| node.incoming != 0) {
        return Err(Cycle);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 8,
        generation: Generation(9),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        protection: None,
        policy: Policy::MAX,
    };
    const USER: Object<'static> = Object {
        binding: BINDING,
        id: "u",
        dn: "CN=Private User,DC=example",
        name: "Private User",
        members: None,
    };

    fn group<'a>(id: &'a str, members: &'a [&'a str]) -> Object<'a> {
        Object {
            id,
            dn: "CN=Private Group,DC=example",
            name: "Private Group",
            members: Some(members),
            ..USER
        }
    }

    fn guard() -> DirSyncGroupCycleCapGuard {
        DirSyncGroupCycleCapGuard::new(BINDING, Policy::MAX).unwrap()
    }

    fn check(objects: &[Object<'_>], policy: Policy) -> Result<(), Denial> {
        guard().check_with(Live { policy, ..LIVE }, objects, 0, |_| Ok(()))
    }

    #[test]
    fn rejects_self_indirect_and_disconnected_cycles() {
        let cycle = [group("a", &["b"]), group("b", &["c"]), group("c", &["a"])];
        assert_eq!(check(&[group("a", &["a"])], Policy::MAX), Err(Cycle));
        assert_eq!(check(&cycle, Policy::MAX), Err(Cycle));
        let mut mixed = vec![USER, group("other", &["u"])];
        mixed.extend(cycle);
        assert_eq!(check(&mixed, Policy::MAX), Err(Cycle));
    }

    #[test]
    fn full_size_ring_and_chain_have_bounded_stack_use() {
        let ids: Vec<_> = (0..MAX_OBJECTS).map(|i| i.to_string()).collect();
        let links: Vec<_> = ids
            .iter()
            .cycle()
            .skip(1)
            .take(MAX_OBJECTS)
            .map(|id| [id.as_str()])
            .collect();
        let mut rows: Vec<_> = ids
            .iter()
            .zip(&links)
            .map(|(id, link)| group(id, link))
            .collect();
        assert_eq!(check(&rows, Policy::MAX), Err(Cycle));
        rows.last_mut().unwrap().members = Some(&[]);
        assert_eq!(check(&rows, Policy::MAX), Err(DepthLimit));
        rows.push(USER);
        assert_eq!(check(&rows, Policy::MAX), Err(Capacity));
    }

    #[test]
    fn counts_longest_group_path_including_empty_groups_but_not_users() {
        let mut rows = [
            group("shared", &["u"]),
            group("short", &["shared"]),
            group("long", &["middle"]),
            group("middle", &["shared"]),
            USER,
        ];
        let limit = |max_depth| Policy {
            max_depth,
            ..Policy::MAX
        };
        assert_eq!(check(&rows, limit(3)), Ok(()));
        assert_eq!(check(&rows, limit(2)), Err(DepthLimit));
        rows.reverse();
        assert_eq!(check(&rows, limit(2)), Err(DepthLimit));
        assert_eq!(check(&[group("a", &["u"]), USER], limit(1)), Ok(()));
        assert_eq!(
            check(&[group("a", &["b"]), group("b", &[])], limit(1)),
            Err(DepthLimit)
        );
    }

    #[test]
    fn diamond_charges_every_path_and_every_root() {
        // Five direct edges. The roots a, b, c and d expand to 6, 2, 2
        // and 1 edges respectively, including both paths from a through d.
        let rows = [
            group("a", &["b", "c"]),
            group("b", &["d"]),
            group("c", &["d"]),
            group("d", &["u"]),
            USER,
        ];
        let exact = Policy {
            max_depth: 3,
            max_members_per_group: 2,
            max_expanded_edges: 11,
        };
        assert_eq!(check(&rows, exact), Ok(()));
        assert_eq!(
            check(
                &rows,
                Policy {
                    max_expanded_edges: 10,
                    ..exact
                }
            ),
            Err(EdgeLimit)
        );
        assert_eq!(
            check(
                &rows,
                Policy {
                    max_members_per_group: 1,
                    ..exact
                }
            ),
            Err(MemberLimit)
        );
        assert_eq!(
            check(
                &rows,
                Policy {
                    max_expanded_edges: 4,
                    ..exact
                }
            ),
            Err(EdgeLimit)
        );
    }

    #[test]
    fn layered_graph_exceeds_the_hard_expansion_limit_with_few_direct_edges() {
        // Four groups per level, each pointing to the next four. Seven
        // transitions already cost 4^7 edges for just one top-level root.
        let levels: Vec<_> = (0..8)
            .map(|level| (0..4).map(|i| format!("g{level}-{i}")).collect::<Vec<_>>())
            .collect();
        let ids: Vec<Vec<_>> = levels
            .iter()
            .map(|level| level.iter().map(String::as_str).collect())
            .collect();
        let mut rows = Vec::new();
        for (level, groups) in ids.iter().enumerate() {
            let children: &[&str] = ids.get(level + 1).map_or(&[], Vec::as_slice);
            for group_id in groups {
                rows.push(group(group_id, children));
            }
        }
        assert_eq!(check(&rows, Policy::MAX), Err(EdgeLimit));
    }

    #[test]
    fn rejects_duplicate_and_missing_evidence_without_echoing_fields() {
        assert_eq!(check(&[], Policy::MAX), Err(InvalidSnapshot));
        assert_eq!(
            check(&[USER, group("u", &[])], Policy::MAX),
            Err(DuplicateObject)
        );
        let rows = [USER, group("a", &["u", "b", "u"]), group("b", &[])];
        assert_eq!(check(&rows, Policy::MAX), Err(DuplicateEdge));
        let result = check(&[group("private", &["missing"])], Policy::MAX);
        assert_eq!(result, Err(UnresolvedMember));
        assert_eq!(format!("{result:?}"), "Err(UnresolvedMember)");
    }

    #[test]
    fn validates_all_directory_fields_before_use() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{1f}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let bad = format!("a{c}b");
            for row in [
                Object { name: &bad, ..USER },
                Object { dn: &bad, ..USER },
                Object { id: &bad, ..USER },
                group("g", &[&bad]),
            ] {
                assert_eq!(check(&[row], Policy::MAX), Err(InvalidField));
            }
        }
        for bad in ["", " ", " leading", "trailing "] {
            assert!(!valid_line(bad, MAX_NAME_BYTES));
        }
        assert!(!valid_id("two words"));
        assert!(valid_line("研发 团队", MAX_NAME_BYTES));
        for limit in [MAX_NAME_BYTES, MAX_ID_BYTES, MAX_DN_BYTES] {
            assert!(valid_line(&"x".repeat(limit), limit));
            assert!(!valid_line(&"x".repeat(limit + 1), limit));
        }
    }

    #[test]
    fn binding_is_checked_before_latches_and_foreign_rows_cannot_hide_evidence() {
        for bad in [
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
            assert!(matches!(
                DirSyncGroupCycleCapGuard::new(bad, Policy::MAX),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 6,
                ..BINDING
            },
            Binding {
                connector_id: 88,
                ..BINDING
            },
            Binding {
                generation: Generation(10),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let revoked = Live {
                state: State::Revoked,
                ..LIVE
            };
            let foreign = Live { binding, ..revoked };
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.observe(LIVE), Ok(()));
            let rows = [group("g", &["u"]), Object { binding, ..USER }];
            assert_eq!(
                g.check_with(revoked, &rows, -1, |_| Err(Forbidden)),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.observe(LIVE), Err(Revoked));
        }
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_authority_and_transient_state() {
        for (state, protection, reason) in [
            (State::Suspended, None, Suspended),
            (State::Revoked, None, Revoked),
            (State::Wiped, None, Wiped),
            (State::Cloned, None, Cloned),
            (State::Replay, None, Replay),
            (State::Revoked, Some(Protection::LegalHold), LegalHold),
            (State::Revoked, Some(Protection::Immutable), Immutable),
            (State::Revoked, Some(Protection::Locked), Locked),
        ] {
            let live = Live {
                state,
                protection,
                policy: Policy {
                    max_depth: 0,
                    ..Policy::MAX
                },
                ..LIVE
            };
            let mut g = guard();
            assert_eq!(
                g.check_with(live, &[], i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            let transient = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(
                g.check_with(transient, &[USER], -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(LIVE), Err(reason));
            let mut clockless = guard();
            assert_eq!(clockless.observe(live), Err(reason));
            assert_eq!(clockless.observe(LIVE), Err(reason));
        }
    }

    #[test]
    fn policies_are_positive_bounded_and_never_clamped() {
        let ceiling = Policy {
            max_depth: 2,
            max_members_per_group: 3,
            max_expanded_edges: 4,
        };
        let mut g = DirSyncGroupCycleCapGuard::new(BINDING, ceiling).unwrap();
        let live = Live {
            policy: ceiling,
            ..LIVE
        };
        for bad in [
            Policy {
                max_depth: 0,
                ..ceiling
            },
            Policy {
                max_members_per_group: 0,
                ..ceiling
            },
            Policy {
                max_expanded_edges: 0,
                ..ceiling
            },
            Policy {
                max_depth: MAX_DEPTH + 1,
                ..ceiling
            },
            Policy {
                max_members_per_group: MAX_FAN_OUT + 1,
                ..ceiling
            },
            Policy {
                max_expanded_edges: usize::MAX,
                ..ceiling
            },
        ] {
            assert!(matches!(
                DirSyncGroupCycleCapGuard::new(BINDING, bad),
                Err(InvalidPolicy)
            ));
        }
        for policy in [
            Policy {
                max_depth: 3,
                ..ceiling
            },
            Policy {
                max_members_per_group: 4,
                ..ceiling
            },
            Policy {
                max_expanded_edges: 5,
                ..ceiling
            },
            Policy {
                max_expanded_edges: 0,
                ..ceiling
            },
        ] {
            assert_eq!(
                g.check_with(Live { policy, ..live }, &[USER], MAX_UNIX_SECONDS, |_| Ok(
                    ()
                )),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.check_with(live, &[USER], 0, |_| Ok(())), Ok(()));
    }

    #[test]
    fn only_admission_moves_the_clock() {
        let mut g = guard();
        let quarantined = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(g.check_with(LIVE, &[USER], 1, |_| Ok(())), Ok(()));
        for now in [-1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check_with(LIVE, &[USER], now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            g.check_with(quarantined, &[USER], 10, |_| Ok(())),
            Err(Quarantined)
        );
        assert_eq!(
            g.check_with(LIVE, &[USER], 10, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            g.check_with(LIVE, &[group("g", &["g"])], 10, |_| Ok(())),
            Err(Cycle)
        );
        assert_eq!(g.check_with(LIVE, &[USER], 1, |_| Ok(())), Ok(()));
        assert_eq!(
            g.check_with(LIVE, &[USER], MAX_UNIX_SECONDS, |_| Ok(())),
            Ok(())
        );
    }

    #[test]
    fn only_a_direct_matching_session_with_enforced_security_authority_passes() {
        let tenant = BINDING.tenant_id;
        let session = (ActorId::new(11).unwrap(), Generation(1));
        let permissions = BTreeSet::from(["identity.write".to_owned(), "users.read".to_owned()]);
        let classes = BTreeSet::from(["security".to_owned()]);
        let writer = Writer {
            user: session,
            admin: session,
            domain: Some(tenant),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(writer.require_direct_user(tenant, |_| false), Ok(()));
        let zero = (session.0, Generation(0));
        for bad in [
            Writer {
                guest: true,
                ..writer
            },
            Writer {
                impersonated: true,
                ..writer
            },
            Writer {
                agent: true,
                ..writer
            },
            Writer {
                user: zero,
                admin: zero,
                ..writer
            },
            Writer {
                admin: (session.0, Generation(2)),
                ..writer
            },
            Writer {
                admin: (ActorId::new(12).unwrap(), session.1),
                ..writer
            },
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(8),
                ..writer
            },
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::new()),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["audit".into()])),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..writer
            },
            Writer {
                permissions: &BTreeSet::from(["users.read".into()]),
                ..writer
            },
        ] {
            assert_eq!(bad.require_direct_user(tenant, |_| true), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "users.create",
            "identity.write.extra",
            "audit.read",
        ] {
            let mut grants = permissions.clone();
            grants.insert(extra.into());
            let bad = Writer {
                permissions: &grants,
                ..writer
            };
            assert_eq!(bad.require_direct_user(tenant, |_| true), Err(Forbidden));
        }
        for multi in [
            Writer { roles: 2, ..writer },
            Writer {
                admin_scope: None,
                ..writer
            },
        ] {
            assert_eq!(multi.require_direct_user(tenant, |_| false), Err(Forbidden));
            assert_eq!(
                multi.require_direct_user(tenant, |keys| keys == ["identity.write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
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
}
