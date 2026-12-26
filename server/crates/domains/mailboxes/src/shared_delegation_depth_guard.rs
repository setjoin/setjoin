//! Preflight one additional mailbox right against the complete live tenant graph.
//! Resolve ownership, eligibility and effective grants from trusted storage. Keep
//! the check and reducer write serialized with grant and directory changes.
//! A passing check conveys no right to read, send or re-delegate.
#![forbid(unsafe_code)]

use crate::delegation_drift_diff::{Grantee, Mailbox, MAX_ROWS};
use setjoin_authz::principals::{
    AdminPrincipal, DelegatePermission, MailboxPrincipal, UserPrincipal,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::HashMap;

pub const MAX_DEPTH: usize = 32;
pub const MAX_DELEGATES_PER_MAILBOX: usize = 256;
pub const MAX_DELEGATES_PER_TENANT: usize = 4096;
/// Bound the raw inventory after the change, including duplicates.
pub const MAX_GRANTS: usize = MAX_ROWS;

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Inclusive number of edges. One permits direct delegation only.
    pub max_depth: usize,
    pub max_per_mailbox: usize,
    pub max_per_tenant: usize,
}

pub enum Authority<'a> {
    Owner(&'a MailboxPrincipal),
    Admin {
        principal: &'a AdminPrincipal,
        /// Live mail_delegation_admin_allowed for this actor and mailbox.
        /// An unrelated unrestricted assignment cannot widen a scoped grant.
        check_reach: &'a dyn Fn(ActorId, Mailbox) -> bool,
    },
}

/// One directory-resolved right. None means confirmed ownerless. Never use
/// None for an unknown owner or infer ownership from a numeric mailbox ID.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Grant {
    pub tenant_id: i64,
    pub mailbox: Mailbox,
    pub mailbox_enabled: bool,
    pub owner: Option<Grantee>,
    pub delegate: Grantee,
    pub guest: bool,
    pub agent: bool,
    pub permission: DelegatePermission,
}

pub struct Snapshot<'a> {
    pub tenant_id: i64,
    pub as_of: i64,
    pub grants: &'a [Grant],
}

/// Fixed audit codes only. Do not expose graph diagnostics to other users.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidScope,
    InvalidTime,
    InvalidPolicy,
    InvalidSnapshot,
    IneligibleDelegate,
    SelfDelegation,
    TooManyGrants,
    MailboxLimit,
    TenantLimit,
    Cycle,
    DepthLimit,
    AllocationFailed,
}

fn require_direct_user(
    user: (ActorId, Generation),
    authority: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Denial> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() || user != authority {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn owner_allowed(
    actor: ActorId,
    mailbox: MailboxId,
    proposed: Grant,
    has_owner: impl FnOnce() -> bool,
) -> bool {
    mailbox == proposed.mailbox.mailbox_id
        && proposed.owner.is_some_and(|owner| owner.actor_id == actor)
        && has_owner()
}

fn admin_allowed(
    tenant_id: i64,
    domain_scope: Option<i64>,
    unconfined: bool,
    sod_enforced: bool,
    security_class: bool,
    has_permission: impl FnOnce(&str) -> bool,
) -> bool {
    domain_scope.is_none_or(|id| id == tenant_id)
        && unconfined
        && (!sod_enforced || security_class)
        && has_permission("sharing.manage")
}

/// Use fresh principals from the same authenticated request. Load only after
/// authorization. Return None for partial, stale, ambiguous or failed reads,
/// including truncation at MAX_GRANTS. An empty slice confirms no live grants.
/// The timestamp is in Unix seconds.
pub fn evaluate<'a>(
    user: &UserPrincipal,
    authority: Authority<'_>,
    policy: Policy,
    proposed: Grant,
    now: i64,
    load: impl FnOnce(i64, i64) -> Option<Snapshot<'a>>,
) -> Result<(), Denial> {
    let identity = match &authority {
        Authority::Owner(owner) => (owner.actor(), owner.generation()),
        Authority::Admin { principal, .. } => (principal.actor(), principal.generation()),
    };
    require_direct_user(
        (user.user(), user.generation()),
        identity,
        user.is_guest(),
        user.impersonator(),
        user.agent_grant_id(),
    )?;
    let tenant = user
        .domain_id()
        .filter(|id| *id > 0)
        .ok_or(Denial::Forbidden)?;
    let (principal_ok, check_reach) = match authority {
        Authority::Owner(owner) => (
            owner_allowed(user.user(), owner.mailbox(), proposed, || {
                owner.impersonator().is_none()
                    && owner.agent_grant_id().is_none()
                    && owner.require_owner().is_ok()
            }),
            None,
        ),
        Authority::Admin {
            principal,
            check_reach,
        } => (
            admin_allowed(
                tenant,
                principal.enforced_domain_scope(),
                principal.is_unconfined(),
                principal.sod_enforced(),
                principal.active_sod_classes().contains("security"),
                |permission| principal.require_permission(permission).is_ok(),
            ),
            Some(check_reach),
        ),
    };
    if !principal_ok || user.user() == proposed.delegate.actor_id {
        return Err(Denial::Forbidden);
    }
    let authorize = || check_reach.is_none_or(|f| f(user.user(), proposed.mailbox));
    evaluate_for(
        (tenant, user.user()),
        authorize,
        policy,
        proposed,
        now,
        load,
    )
}

impl Grant {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || self.mailbox.tenant_id != tenant
            || self.delegate.tenant_id != tenant
            || self
                .owner
                .is_some_and(|owner| owner.tenant_id != tenant || !owner.active)
            || !self.mailbox_enabled
        {
            return Err(Denial::InvalidScope);
        }
        if !self.delegate.active || self.guest || self.agent {
            return Err(Denial::IneligibleDelegate);
        }
        if self
            .owner
            .is_some_and(|owner| owner.actor_id == self.delegate.actor_id)
        {
            return Err(Denial::SelfDelegation);
        }
        Ok(())
    }
}

fn evaluate_for<'a>(
    (tenant, actor): (i64, ActorId),
    authorize: impl FnOnce() -> bool,
    policy: Policy,
    proposed: Grant,
    now: i64,
    load: impl FnOnce(i64, i64) -> Option<Snapshot<'a>>,
) -> Result<(), Denial> {
    if tenant <= 0 || tenant != policy.tenant_id {
        return Err(Denial::InvalidScope);
    }
    if now < 0 {
        return Err(Denial::InvalidTime);
    }
    if !(1..=MAX_DEPTH).contains(&policy.max_depth)
        || !(1..=MAX_DELEGATES_PER_MAILBOX).contains(&policy.max_per_mailbox)
        || !(1..=MAX_DELEGATES_PER_TENANT).contains(&policy.max_per_tenant)
    {
        return Err(Denial::InvalidPolicy);
    }
    proposed.validate(tenant)?;
    // Even an administrator may not issue a grant to themselves.
    if actor == proposed.delegate.actor_id || !authorize() {
        return Err(Denial::Forbidden);
    }
    let snapshot = load(tenant, now).ok_or(Denial::InvalidSnapshot)?;
    if snapshot.tenant_id != tenant || snapshot.as_of != now {
        return Err(Denial::InvalidSnapshot);
    }
    let rows = snapshot.grants;
    if rows.len() > MAX_GRANTS {
        return Err(Denial::TooManyGrants);
    }
    let mut additional = true;
    for row in rows {
        row.validate(tenant)?;
        if *row == proposed {
            additional = false;
        }
    }
    let size = rows
        .len()
        .checked_add(usize::from(additional))
        .filter(|size| *size <= MAX_GRANTS)
        .ok_or(Denial::TooManyGrants)?;
    let mut grants = Vec::new();
    grants
        .try_reserve(size)
        .map_err(|_| Denial::AllocationFailed)?;
    grants.extend(rows.iter());
    if additional {
        grants.push(&proposed);
    }
    // Group by mailbox before folding rights. A second right for the same
    // person adds neither a slot nor a hop. No right implies another.
    grants.sort_unstable_by_key(|g| (g.mailbox.mailbox_id, g.delegate.actor_id));

    let mut graph = HashMap::new();
    let mut total = 0usize;
    for group in grants.chunk_by(|a, b| a.mailbox == b.mailbox) {
        let first = group.first().ok_or(Denial::InvalidSnapshot)?;
        if group.iter().any(|row| row.owner != first.owner) {
            return Err(Denial::InvalidSnapshot);
        }
        let mut count = 0usize;
        for pair in group.chunk_by(|a, b| a.delegate.actor_id == b.delegate.actor_id) {
            count = count.checked_add(1).ok_or(Denial::MailboxLimit)?;
            total = total.checked_add(1).ok_or(Denial::TenantLimit)?;
            if count > policy.max_per_mailbox {
                return Err(Denial::MailboxLimit);
            }
            if total > policy.max_per_tenant {
                return Err(Denial::TenantLimit);
            }
            add_edge(&mut graph, pair.first().ok_or(Denial::InvalidSnapshot)?)?;
        }
    }
    check_depth(graph, policy.max_depth)
}

#[derive(Default)]
struct Node {
    incoming: usize,
    outgoing: Vec<ActorId>,
    depth: usize,
}

type Graph = HashMap<ActorId, Node>;

fn add_edge(graph: &mut Graph, grant: &Grant) -> Result<(), Denial> {
    graph.try_reserve(2).map_err(|_| Denial::AllocationFailed)?;
    let delegate = grant.delegate.actor_id;
    let target = graph.entry(delegate).or_default();
    if let Some(owner) = grant.owner {
        target.incoming = target
            .incoming
            .checked_add(1)
            .ok_or(Denial::TooManyGrants)?;
        let edges = &mut graph.entry(owner.actor_id).or_default().outgoing;
        edges.try_reserve(1).map_err(|_| Denial::AllocationFailed)?;
        edges.push(delegate);
    } else {
        // An ownerless mailbox can originate a chain but cannot be a grantee.
        target.depth = 1;
    }
    Ok(())
}

// Topological traversal across every component. Finalize a node only after
// its longest incoming path is known, including paths through the new edge.
fn check_depth(mut graph: Graph, limit: usize) -> Result<(), Denial> {
    let mut ready = Vec::new();
    ready
        .try_reserve(graph.len())
        .map_err(|_| Denial::AllocationFailed)?;
    for (&actor, node) in &graph {
        if node.incoming == 0 {
            ready.push(actor);
        }
    }
    let mut longest = 0;
    while let Some(actor) = ready.pop() {
        let node = graph.remove(&actor).ok_or(Denial::InvalidSnapshot)?;
        longest = longest.max(node.depth);
        for delegate in node.outgoing {
            let child = graph.get_mut(&delegate).ok_or(Denial::InvalidSnapshot)?;
            child.depth = child
                .depth
                .max(node.depth.checked_add(1).ok_or(Denial::DepthLimit)?);
            child.incoming = child
                .incoming
                .checked_sub(1)
                .ok_or(Denial::InvalidSnapshot)?;
            if child.incoming == 0 {
                ready.push(delegate);
            }
        }
    }
    if !graph.is_empty() {
        return Err(Denial::Cycle);
    }
    if longest > limit {
        return Err(Denial::DepthLimit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use DelegatePermission::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 10,
        max_depth: 3,
        max_per_mailbox: 2,
        max_per_tenant: 6,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).expect("positive actor")
    }

    fn member(id: i64) -> Grantee {
        Grantee {
            actor_id: actor(id),
            tenant_id: 10,
            active: true,
        }
    }

    fn grant(from: i64, to: i64, permission: DelegatePermission) -> Grant {
        Grant {
            tenant_id: 10,
            mailbox: Mailbox {
                tenant_id: 10,
                mailbox_id: MailboxId::new(100 + from).expect("positive mailbox"),
            },
            mailbox_enabled: true,
            owner: Some(member(from)),
            delegate: member(to),
            guest: false,
            agent: false,
            permission,
        }
    }

    fn check(policy: Policy, proposed: Grant, grants: &[Grant]) -> Result<(), Denial> {
        evaluate_for(
            (10, actor(99)),
            || true,
            policy,
            proposed,
            42,
            |tenant_id, as_of| {
                assert_eq!((tenant_id, as_of), (10, 42));
                Some(Snapshot {
                    tenant_id,
                    as_of,
                    grants,
                })
            },
        )
    }

    #[test]
    fn requires_same_direct_session_and_exact_authority() {
        let session = (actor(1), Generation(2));
        assert_eq!(
            require_direct_user(session, session, false, None, None),
            Ok(())
        );
        for (identity, guest, impersonator, agent) in [
            ((actor(2), Generation(2)), false, None, None),
            ((actor(1), Generation(3)), false, None, None),
            (session, true, None, None),
            (session, false, Some(actor(2)), None),
            (session, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(session, identity, guest, impersonator, agent),
                Err(Forbidden)
            );
        }

        let g = grant(1, 2, SendAs);
        let mailbox = g.mailbox.mailbox_id;
        assert!(owner_allowed(actor(1), mailbox, g, || true));
        assert!(!owner_allowed(actor(1), mailbox, g, || false));
        assert!(!owner_allowed(actor(3), mailbox, g, || true));
        assert!(!owner_allowed(
            actor(1),
            grant(3, 2, Read).mailbox.mailbox_id,
            g,
            || true
        ));

        let manage = |name: &str| name == "sharing.manage";
        assert!(admin_allowed(10, Some(10), true, true, true, manage));
        assert!(admin_allowed(10, None, true, false, false, manage));
        assert!(!admin_allowed(10, Some(11), true, true, true, manage));
        assert!(!admin_allowed(10, None, false, true, true, manage));
        assert!(!admin_allowed(10, None, true, true, false, manage));
        for other in [
            "sharing.read",
            "users.create",
            "mail.security",
            "sharing.manage ",
            "*",
        ] {
            assert!(!admin_allowed(10, None, true, true, true, |name| name == other));
        }
    }

    #[test]
    fn unauthorized_or_invalid_inputs_never_load_the_graph() {
        let proposed = grant(1, 2, FullAccess);
        let run = |tenant, user, authorized, policy, now| {
            evaluate_for(
                (tenant, actor(user)),
                || authorized,
                policy,
                proposed,
                now,
                |_, _| panic!("unexpected graph read"),
            )
        };
        assert_eq!(run(10, 1, false, POLICY, 0), Err(Forbidden));
        assert_eq!(run(10, 2, true, POLICY, 0), Err(Forbidden));
        assert_eq!(run(11, 1, true, POLICY, 0), Err(InvalidScope));
        assert_eq!(run(10, 1, true, POLICY, -1), Err(InvalidTime));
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
                max_per_mailbox: 0,
                ..POLICY
            },
            Policy {
                max_per_mailbox: MAX_DELEGATES_PER_MAILBOX + 1,
                ..POLICY
            },
            Policy {
                max_per_tenant: 0,
                ..POLICY
            },
            Policy {
                max_per_tenant: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(run(10, 1, true, policy, 0), Err(InvalidPolicy));
        }
    }

    #[test]
    fn rejects_foreign_or_ineligible_rows_even_on_duplicate_rights() {
        let live = grant(1, 2, FullAccess);
        let mut other = live;
        other.permission = SendAs;
        for (bad, denial) in [
            (
                Grant {
                    owner: Some(Grantee {
                        tenant_id: 11,
                        ..member(1)
                    }),
                    ..other
                },
                InvalidScope,
            ),
            (
                Grant {
                    owner: Some(Grantee {
                        active: false,
                        ..member(1)
                    }),
                    ..other
                },
                InvalidScope,
            ),
            (
                Grant {
                    tenant_id: 11,
                    ..other
                },
                InvalidScope,
            ),
            (
                Grant {
                    mailbox: Mailbox {
                        tenant_id: 11,
                        ..other.mailbox
                    },
                    ..other
                },
                InvalidScope,
            ),
            (
                Grant {
                    delegate: Grantee {
                        tenant_id: 11,
                        ..other.delegate
                    },
                    ..other
                },
                InvalidScope,
            ),
            (
                Grant {
                    mailbox_enabled: false,
                    ..other
                },
                InvalidScope,
            ),
            (
                Grant {
                    delegate: Grantee {
                        active: false,
                        ..other.delegate
                    },
                    ..other
                },
                IneligibleDelegate,
            ),
            (
                Grant {
                    guest: true,
                    ..other
                },
                IneligibleDelegate,
            ),
            (
                Grant {
                    agent: true,
                    ..other
                },
                IneligibleDelegate,
            ),
            (grant(1, 1, Read), SelfDelegation),
        ] {
            assert_eq!(
                evaluate_for(
                    (10, actor(99)),
                    || panic!("unexpected reach check"),
                    POLICY,
                    bad,
                    0,
                    |_, _| panic!("unexpected read")
                ),
                Err(denial)
            );
            assert_eq!(check(POLICY, live, &[bad]), Err(denial));
        }
        for owner in [None, Some(member(3))] {
            assert_eq!(
                check(POLICY, live, &[Grant { owner, ..other }]),
                Err(InvalidSnapshot)
            );
        }
    }

    #[test]
    fn missing_stale_foreign_and_oversized_snapshots_fail_closed() {
        let proposed = grant(1, 2, Read);
        for snapshot in [
            None,
            Some(Snapshot {
                tenant_id: 11,
                as_of: 42,
                grants: &[],
            }),
            Some(Snapshot {
                tenant_id: 10,
                as_of: 41,
                grants: &[],
            }),
        ] {
            assert_eq!(
                evaluate_for(
                    (10, actor(1)),
                    || true,
                    POLICY,
                    proposed,
                    42,
                    |_, _| snapshot
                ),
                Err(InvalidSnapshot)
            );
        }
        let mut full = vec![proposed; MAX_GRANTS];
        assert_eq!(check(POLICY, proposed, &full), Ok(()));
        assert_eq!(
            check(POLICY, grant(1, 2, SendAs), &full),
            Err(TooManyGrants)
        );
        full.push(proposed);
        assert_eq!(check(POLICY, proposed, &full), Err(TooManyGrants));
    }

    #[test]
    fn cycles_span_rights_and_disconnected_components() {
        let ab = grant(1, 2, SendAs);
        assert_eq!(check(POLICY, ab, &[grant(2, 1, FullAccess)]), Err(Cycle));
        assert_eq!(
            check(POLICY, ab, &[grant(2, 3, Read), grant(3, 1, SendOnBehalf)]),
            Err(Cycle)
        );
        assert_eq!(
            check(
                POLICY,
                ab,
                &[grant(3, 4, ManageCalendar), grant(4, 3, FullAccess)]
            ),
            Err(Cycle)
        );
    }

    #[test]
    fn joining_paths_checks_longest_prefix_and_suffix_in_any_order() {
        let bridge = grant(2, 3, FullAccess);
        let mut rows = [
            grant(1, 2, Read),
            grant(1, 3, SendAs),
            grant(3, 4, SendOnBehalf),
        ];
        for _ in 0..2 {
            assert_eq!(check(POLICY, bridge, &rows), Ok(()));
            assert_eq!(
                check(
                    Policy {
                        max_depth: 2,
                        ..POLICY
                    },
                    bridge,
                    &rows
                ),
                Err(DepthLimit)
            );
            rows.reverse();
        }
        let direct = Policy {
            max_depth: 1,
            ..POLICY
        };
        assert_eq!(check(direct, bridge, &[]), Ok(()));
        assert_eq!(check(direct, bridge, &[grant(1, 2, Read)]), Err(DepthLimit));
    }

    #[test]
    fn depth_ceiling_is_inclusive_and_long_chains_do_not_recurse() {
        let policy = Policy {
            max_depth: MAX_DEPTH,
            max_per_tenant: MAX_DELEGATES_PER_TENANT,
            ..POLICY
        };
        let first = grant(1, 2, Read);
        let mut rows = Vec::new();
        for hop in 2..=MAX_DELEGATES_PER_TENANT {
            let from = i64::try_from(hop).expect("bounded hop");
            rows.push(grant(from, from + 1, FullAccess));
            if hop == MAX_DEPTH {
                assert_eq!(check(policy, first, &rows), Ok(()));
            }
            if hop == MAX_DEPTH + 1 {
                assert_eq!(check(policy, first, &rows), Err(DepthLimit));
            }
        }
        assert_eq!(check(policy, first, &rows), Err(DepthLimit));
    }

    #[test]
    fn ownerless_sources_count_one_hop_and_ids_are_independent() {
        let mut shared = grant(1, 101, FullAccess);
        shared.owner = None;
        assert_eq!(check(POLICY, shared, &[]), Ok(()));
        let rows = [grant(101, 2, SendAs), grant(2, 1, Read)];
        assert_eq!(check(POLICY, shared, &rows), Ok(()));
        assert_eq!(
            check(
                Policy {
                    max_depth: 2,
                    ..POLICY
                },
                shared,
                &rows
            ),
            Err(DepthLimit)
        );
    }

    #[test]
    fn counts_mailbox_delegate_pairs_once_including_the_proposal() {
        let policy = Policy {
            max_per_tenant: 3,
            ..POLICY
        };
        let rows = [
            grant(1, 2, FullAccess),
            grant(1, 3, Read),
            grant(4, 2, SendAs),
        ];
        assert_eq!(check(policy, grant(1, 2, SendAs), &rows), Ok(()));
        assert_eq!(check(policy, rows[0], &rows), Ok(()));
        assert_eq!(check(policy, grant(1, 5, Read), &rows), Err(MailboxLimit));
        assert_eq!(check(policy, grant(5, 2, Read), &rows), Err(TenantLimit));
    }
}
