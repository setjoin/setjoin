//! Directory preflight for one user's complete, expanded group claim.
//! Keep a guard per binding. Restore terminal observations before reuse and
//! persist them even on refusal. A new generation requires a fresh binding.
//!
//! Only `Ok(())` admits the exact supplied list. On `Denial::Overage` omit the
//! entire list and signal overage explicitly. Resolve membership authoritatively
//! before granting access. Never turn a refusal into an empty or partial list.
#![forbid(unsafe_code)]

pub use crate::ad_uac_sync_guard::GroupKind;
use crate::group_nesting_cycle_guard::{MAX_EDGES, MAX_FAN_OUT, MAX_OBJECTS};
use crate::scim_group_member_cap_guard::MAX_ID_BYTES;
pub use crate::upn_suffix_allow_guard::Protection;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const MAX_GROUP_CLAIMS: usize = 200;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub connector_id: i64,
    pub user_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive, 1..=200. Live policy may only tighten the configured ceiling.
    pub max_group_claims: usize,
}

impl Policy {
    fn validate(self, ceiling: usize) -> Result<(), Denial> {
        if !(1..=ceiling).contains(&self.max_group_claims) {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Suspended,
    Revoked,
    Wiped,
    Cloned,
    Replay,
}

/// Fresh connector evidence independent of the proposed claim.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub protection: Option<Protection>,
    pub policy: Policy,
    /// Exact effective privileged and admin-role IDs for this user, including
    /// inherited grants. Resolve locally, never derive from the proposed list.
    pub privileged_pins: &'a [&'a str],
}

/// One effective membership, including nested memberships as separate rows.
/// Use canonical, case-sensitive opaque IDs and locally resolved kinds.
/// Every immediate parent must itself appear in the same expansion.
#[derive(Clone, Copy)]
pub struct Group<'a> {
    pub id: &'a str,
    pub kind: GroupKind,
    pub parents: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Claims<'a> {
    pub binding: Binding,
    /// An upstream overage marker invalidates even a short inline list.
    pub overage: bool,
    pub groups: &'a [Group<'a>],
}

/// Internal reasons only. No group, user, token or directory text escapes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidClock,
    InvalidPolicy,
    Forbidden,
    Quarantined,
    Suspended,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    LegalHold,
    Immutable,
    Locked,
    Overage,
    InvalidGroupId,
    DuplicateGroup,
    UnresolvedGroup,
    PrivilegedMismatch,
    Cycle,
    LimitExceeded,
    AllocationFailed,
}

use Denial::*;

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. A parity test guards against drift across the crate boundary.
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

// Private projection of the sealed session. No caller-supplied role claims.
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    enforced_classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "security";
        let [permission] = crate::IDENTITY_WRITE;
        if self.user != (binding.user_id, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.enforced_classes.is_none()
            || self
                .enforced_classes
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
        // An unrelated unconfined role cannot lift an OU-only identity grant.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

pub struct GroupClaimOverageGuard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl GroupClaimOverageGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        ceiling.validate(MAX_GROUP_CLAIMS)?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless, allocation-free observation. Only the first matching terminal
    /// observation sticks. Success here grants no permission to issue a token.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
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

    /// Use the bound user's fresh direct session and its sealed identity.write
    /// authority. Supply trusted Unix seconds. Only admission advances the clock.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        claims: Claims<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, claims, now, |binding| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, |keys| admin.global_any(keys))
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        claims: Claims<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // Foreign claims cannot suppress trusted evidence or learn its status.
        let bound = claims.binding == self.binding;
        let observed = self.observe(live);
        if !bound {
            return Err(InvalidBinding);
        }
        observed?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(InvalidClock);
        }
        authorize(self.binding)?;
        if matches!(live.state, State::Quarantined) {
            return Err(Quarantined);
        }
        live.policy.validate(self.ceiling.max_group_claims)?;
        if claims.overage {
            return Err(Overage);
        }
        validate_expansion(claims.groups, live.privileged_pins)?;
        if claims.groups.len() > live.policy.max_group_claims {
            return Err(Overage);
        }
        self.last_now = now;
        Ok(())
    }
}

fn check_id(id: &str) -> Result<(), Denial> {
    if id.is_empty() || id.len() > MAX_ID_BYTES || id.chars().any(|c| {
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
    }) {
        return Err(InvalidGroupId);
    }
    Ok(())
}

struct Node<'a> {
    parents: &'a [&'a str],
    children: usize,
    last_child: Option<&'a str>,
}

fn validate_expansion(groups: &[Group<'_>], pins: &[&str]) -> Result<(), Denial> {
    // Beyond the graph budget the list is necessarily over the token
    // limit. Do not allocate or inspect a prefix of an oversized list.
    if groups.len() > MAX_OBJECTS {
        return Err(Overage);
    }
    if pins.len() > MAX_OBJECTS {
        return Err(LimitExceeded);
    }
    let mut remaining = MAX_EDGES;
    for group in groups {
        if group.parents.len() > MAX_FAN_OUT {
            return Err(LimitExceeded);
        }
        remaining = remaining
            .checked_sub(group.parents.len())
            .ok_or(LimitExceeded)?;
    }

    let mut required = HashSet::new();
    required
        .try_reserve(pins.len())
        .map_err(|_| AllocationFailed)?;
    for &pin in pins {
        check_id(pin)?;
        if !required.insert(pin) {
            return Err(DuplicateGroup);
        }
    }

    let mut graph = HashMap::new();
    graph
        .try_reserve(groups.len())
        .map_err(|_| AllocationFailed)?;
    for group in groups {
        check_id(group.id)?;
        let node = Node {
            parents: group.parents,
            children: 0,
            last_child: None,
        };
        if graph.insert(group.id, node).is_some() {
            return Err(DuplicateGroup);
        }
        let privileged = match group.kind {
            GroupKind::Privileged | GroupKind::AdminRole => true,
            GroupKind::Ordinary => false,
            GroupKind::Unknown => return Err(UnresolvedGroup),
        };
        if required.remove(group.id) != privileged {
            return Err(PrivilegedMismatch);
        }
    }
    if !required.is_empty() {
        return Err(PrivilegedMismatch);
    }

    for group in groups {
        for &id in group.parents {
            check_id(id)?;
            let parent = graph.get_mut(id).ok_or(UnresolvedGroup)?;
            // Each child's edges arrive together. The same parent may be
            // shared by distinct children, but never repeated by one child.
            if parent.last_child == Some(group.id) {
                return Err(DuplicateGroup);
            }
            parent.last_child = Some(group.id);
            parent.children = parent.children.checked_add(1).ok_or(LimitExceeded)?;
        }
    }

    // Peel leaves iteratively across all components. Each row becomes ready
    // at most once, even on a deep chain or a diamond with a shared ancestor.
    let mut ready = Vec::new();
    ready
        .try_reserve(groups.len())
        .map_err(|_| AllocationFailed)?;
    for node in graph.values() {
        if node.children == 0 {
            ready.push(node.parents);
        }
    }
    while let Some(parents) = ready.pop() {
        for &id in parents {
            let parent = graph.get_mut(id).ok_or(UnresolvedGroup)?;
            parent.children = parent.children.checked_sub(1).ok_or(UnresolvedGroup)?;
            if parent.children == 0 {
                ready.push(parent.parents);
            }
        }
    }
    if graph.values().any(|node| node.children != 0) {
        return Err(Cycle);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CEILING: Policy = Policy {
        max_group_claims: MAX_GROUP_CLAIMS,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            connector_id: 12,
            user_id: ActorId::new(19).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> GroupClaimOverageGuard {
        GroupClaimOverageGuard::new(binding(), CEILING).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            state: State::Active,
            protection: None,
            policy: CEILING,
            privileged_pins: &[],
        }
    }

    fn claims<'a>(groups: &'a [Group<'a>]) -> Claims<'a> {
        Claims {
            binding: binding(),
            overage: false,
            groups,
        }
    }

    fn group<'a>(id: &'a str, parents: &'a [&'a str]) -> Group<'a> {
        Group {
            id,
            parents,
            kind: GroupKind::Ordinary,
        }
    }

    fn allow(_: Binding) -> Result<(), Denial> {
        Ok(())
    }

    fn unexpected(_: Binding) -> Result<(), Denial> {
        panic!("authorization ran before the binding, terminal or clock check")
    }

    #[test]
    fn inclusive_limit_never_drops_a_late_admin_or_accepts_a_partial_list() {
        let ids: Vec<_> = (0..MAX_GROUP_CLAIMS).map(|i| format!("g{i}")).collect();
        let mut rows: Vec<_> = ids.iter().map(|id| group(id, &[])).collect();
        let mut g = guard();
        assert_eq!(g.check_with(live(), claims(&[]), 0, allow), Ok(()));
        assert_eq!(g.check_with(live(), claims(&rows), 1, allow), Ok(()));
        let pinned = Live {
            privileged_pins: &["p"],
            ..live()
        };
        assert_eq!(
            g.check_with(pinned, claims(&rows), 2, allow),
            Err(PrivilegedMismatch)
        );
        rows.push(Group {
            kind: GroupKind::AdminRole,
            ..group("p", &[])
        });
        assert_eq!(g.check_with(pinned, claims(&rows), 2, allow), Err(Overage));
        rows.remove(0);
        assert_eq!(g.check_with(pinned, claims(&rows), 2, allow), Ok(()));
        let partial = Claims {
            overage: true,
            ..claims(&[])
        };
        assert_eq!(g.check_with(pinned, partial, 3, allow), Err(Overage));
        let strict = Live {
            policy: Policy {
                max_group_claims: 1,
            },
            ..live()
        };
        assert_eq!(
            g.check_with(strict, claims(&[group("g", &[])]), 3, allow),
            Ok(())
        );
        let nested = [group("g", &["h"]), group("h", &[])];
        assert_eq!(
            g.check_with(strict, claims(&nested), 4, allow),
            Err(Overage)
        );
    }

    #[test]
    fn exact_privileged_pins_cover_inherited_grants_in_both_directions() {
        let admin = Group {
            kind: GroupKind::AdminRole,
            ..group("a", &[])
        };
        let privileged = Group {
            kind: GroupKind::Privileged,
            ..group("b", &["a"])
        };
        let rows = [group("c", &["b"]), privileged, admin];
        assert_eq!(validate_expansion(&rows, &["a", "b"]), Ok(()));
        for pins in [&["a"][..], &["b"], &["a", "B"], &["a", "b", "c"]] {
            assert_eq!(validate_expansion(&rows, pins), Err(PrivilegedMismatch));
        }
        assert_eq!(
            validate_expansion(&rows, &["a", "b", "a"]),
            Err(DuplicateGroup)
        );
        let unknown = Group {
            kind: GroupKind::Unknown,
            ..admin
        };
        assert_eq!(validate_expansion(&[unknown], &["a"]), Err(UnresolvedGroup));
    }

    #[test]
    fn checks_every_component_before_deciding_overage() {
        let diamond = [
            group("a", &["b", "c"]),
            group("b", &["d"]),
            group("c", &["d"]),
            group("d", &[]),
        ];
        assert_eq!(validate_expansion(&diamond, &[]), Ok(()));
        let strict = Live {
            policy: Policy {
                max_group_claims: 1,
            },
            ..live()
        };
        let a = group("a", &[]);
        let b = group("b", &["c"]);
        for (rows, reason) in [
            (vec![a, a], DuplicateGroup),
            (vec![a, b], UnresolvedGroup),
            (vec![a, group("b", &["b"])], Cycle),
            (vec![a, b, group("c", &["b"])], Cycle),
            (vec![a, b, group("c", &["a", "b", "a"])], DuplicateGroup),
            (vec![a, group("", &[])], InvalidGroupId),
        ] {
            assert_eq!(
                guard().check_with(strict, claims(&rows), 0, allow),
                Err(reason)
            );
        }
    }

    #[test]
    fn bounded_iterative_traversal_handles_long_paths_and_rejects_oversize_graphs() {
        let ids: Vec<_> = (0..MAX_OBJECTS).map(|n| n.to_string()).collect();
        let links: Vec<_> = ids.iter().map(|s| [s.as_str()]).collect();
        let mut rows: Vec<_> = ids
            .iter()
            .zip(links.iter().cycle().skip(1))
            .map(|(id, parents)| group(id, parents))
            .collect();
        assert_eq!(validate_expansion(&rows, &[]), Err(Cycle));
        rows.last_mut().unwrap().parents = &[];
        assert_eq!(
            guard().check_with(live(), claims(&rows), 0, allow),
            Err(Overage)
        );
        rows.push(group("extra", &[]));
        assert_eq!(
            guard().check_with(live(), claims(&rows), 0, allow),
            Err(Overage)
        );
        assert_eq!(
            validate_expansion(&[], &vec!["x"; MAX_OBJECTS + 1]),
            Err(LimitExceeded)
        );
        let parents = vec!["x"; MAX_FAN_OUT + 1];
        assert_eq!(
            validate_expansion(&[group("x", &parents)], &[]),
            Err(LimitExceeded)
        );
        let parents = vec!["x"; MAX_FAN_OUT];
        let many = vec![group("x", &parents); MAX_EDGES / MAX_FAN_OUT + 1];
        assert_eq!(validate_expansion(&many, &[]), Err(LimitExceeded));
    }

    #[test]
    fn opaque_ids_checked_on_every_input_without_reflecting_text() {
        assert_eq!(check_id(&"x".repeat(MAX_ID_BYTES)), Ok(()));
        assert_eq!(check_id(&"x".repeat(MAX_ID_BYTES + 1)), Err(InvalidGroupId));
        assert_eq!(check_id(""), Err(InvalidGroupId));
        for c in [
            ' ',
            '\t',
            '\n',
            '\u{000c}',
            '\u{0085}',
            '\u{00a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let bad = format!("private{c}id");
            for result in [
                validate_expansion(&[group(&bad, &[])], &[]),
                validate_expansion(&[group("g", &[&bad])], &[]),
                validate_expansion(&[], &[&bad]),
            ] {
                assert_eq!(result, Err(InvalidGroupId));
                assert_eq!(format!("{result:?}"), "Err(InvalidGroupId)");
            }
        }
    }

    #[test]
    fn bad_policy_or_clock_never_advances_time() {
        for max_group_claims in [0, 201, usize::MAX] {
            assert!(matches!(
                GroupClaimOverageGuard::new(binding(), Policy { max_group_claims }),
                Err(InvalidPolicy)
            ));
        }
        let mut g = GroupClaimOverageGuard::new(
            binding(),
            Policy {
                max_group_claims: 10,
            },
        )
        .unwrap();
        let mut l = live();
        for max in [0, 11, 200, 201, usize::MAX] {
            l.policy.max_group_claims = max;
            assert_eq!(
                g.check_with(l, claims(&[]), MAX_UNIX_SECONDS, allow),
                Err(InvalidPolicy)
            );
        }
        l.policy.max_group_claims = 10;
        assert_eq!(g.check_with(l, claims(&[]), 5, allow), Ok(()));
        for now in [i64::MIN, -1, 4, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check_with(l, claims(&[]), now, unexpected),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            g.check_with(l, claims(&[]), 9, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(g.check_with(l, claims(&[]), 5, allow), Ok(()));
        assert_eq!(
            g.check_with(l, claims(&[]), MAX_UNIX_SECONDS, allow),
            Ok(())
        );
    }

    #[test]
    fn binding_precedes_latch_and_foreign_claims_cannot_hide_trusted_evidence() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                connector_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert!(matches!(
                GroupClaimOverageGuard::new(bad, CEILING),
                Err(InvalidBinding)
            ));
        }
        for other in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                connector_id: 1,
                ..binding()
            },
            Binding {
                user_id: ActorId::new(20).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ] {
            let mut g = guard();
            let revoked = Live {
                state: State::Revoked,
                ..live()
            };
            let foreign = Live {
                binding: other,
                ..revoked
            };
            let proposal = Claims {
                binding: other,
                ..claims(&[])
            };
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(g.check_with(live(), claims(&[]), 0, allow), Ok(()));
            assert_eq!(
                g.check_with(revoked, proposal, -1, unexpected),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            assert_eq!(
                g.check_with(live(), proposal, 0, unexpected),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(live()), Err(Revoked));
        }
    }

    #[test]
    fn terminal_observation_precedes_clock_policy_and_auth_even_on_recovery() {
        for (state, reason) in [
            (State::Revoked, Revoked),
            (State::Suspended, Suspended),
            (State::Wiped, Wiped),
            (State::Cloned, Cloned),
            (State::Replay, Replay),
        ] {
            let bad = Live {
                state,
                policy: Policy {
                    max_group_claims: 0,
                },
                ..live()
            };
            let mut g = guard();
            assert_eq!(g.check_with(bad, claims(&[]), -1, unexpected), Err(reason));
            assert_eq!(
                g.check_with(live(), claims(&[]), i64::MAX, unexpected),
                Err(reason)
            );
            assert_eq!(
                g.check_with(live(), claims(&[]), 1, unexpected),
                Err(reason)
            );
            let mut fresh = guard();
            assert_eq!(fresh.observe(bad), Err(reason));
            assert_eq!(fresh.observe(live()), Err(reason));
        }
        for (p, reason) in [
            (Protection::LegalHold, LegalHold),
            (Protection::Immutable, Immutable),
            (Protection::Locked, Locked),
        ] {
            let mut g = guard();
            assert_eq!(
                g.observe(Live {
                    protection: Some(p),
                    state: State::Revoked,
                    ..live()
                }),
                Err(reason)
            );
            assert_eq!(g.observe(live()), Err(reason));
        }
        let mut g = guard();
        let temporary = Live {
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(
            g.check_with(temporary, claims(&[]), 3, allow),
            Err(Quarantined)
        );
        assert_eq!(g.check_with(live(), claims(&[]), 1, allow), Ok(()));
    }

    #[test]
    fn security_permissions_match_canonical_catalog() {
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

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn direct_session_mandatory_and_unrelated_roles_cannot_lift_ou_restrictions() {
        let permissions = set(SECURITY_PERMISSIONS);
        let classes = set(&["security"]);
        let principal = (binding().user_id, binding().generation);
        let access = || Access {
            user: principal,
            admin: principal,
            domain: Some(binding().tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(binding().tenant_id),
            roles: 1,
            unconfined: true,
            enforced_classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(access().require_direct_user(binding(), |_| false), Ok(()));
        let stale = (principal.0, Generation(0));
        let other = (ActorId::new(20).unwrap(), principal.1);
        for invalid in [
            Access {
                user: stale,
                admin: stale,
                ..access()
            },
            Access {
                user: other,
                admin: other,
                ..access()
            },
            Access {
                admin: other,
                ..access()
            },
            Access {
                domain: None,
                ..access()
            },
            Access {
                domain: Some(9),
                ..access()
            },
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
                admin_scope: Some(9),
                ..access()
            },
            Access {
                roles: 0,
                ..access()
            },
            Access {
                unconfined: false,
                ..access()
            },
            Access {
                enforced_classes: None,
                ..access()
            },
            Access {
                enforced_classes: Some(&set(&[])),
                ..access()
            },
            Access {
                enforced_classes: Some(&set(&["system"])),
                ..access()
            },
            Access {
                enforced_classes: Some(&set(&["security", "audit"])),
                ..access()
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(binding(), |_| panic!("premature lookup")),
                Err(Forbidden)
            );
        }
        for grants in [
            &["users.read"][..],
            &["identity.write.extra"],
            &["identity.write", "users.impersonate"],
            &["identity.write", "security.other"],
            &["identity.write", "audit.read"],
            &["identity.write", "domains.read"],
        ] {
            assert_eq!(
                Access {
                    permissions: &set(grants),
                    ..access()
                }
                .require_direct_user(binding(), |_| true),
                Err(Forbidden)
            );
        }
        for mixed in [
            Access {
                roles: 2,
                ..access()
            },
            Access {
                admin_scope: None,
                ..access()
            },
        ] {
            assert_eq!(
                mixed.require_direct_user(binding(), |_| false),
                Err(Forbidden)
            );
            assert_eq!(
                mixed.require_direct_user(binding(), |keys| keys == ["identity.write"]),
                Ok(())
            );
        }
    }
}
