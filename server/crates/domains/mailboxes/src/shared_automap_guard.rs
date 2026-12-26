//! Exchange discovery for one authenticated client. Recompute on every grant,
//! directory or policy change. Purge evictions before publishing the replacement
//! list and recheck live authority on use. Mounts confer no access or send rights.
#![forbid(unsafe_code)]

use crate::delegation_drift_diff::{Grantee, Mailbox};
use crate::permission_migrator::ExchangePermission;
use crate::shared_mailbox_automap::{
    plan_auto_mapping, AutoMappingPlan, AutoMappingScope, DiscoveryRow, MAX_DISCOVERY_ROWS,
};
use setjoin_contracts::ids::MailboxId;
use std::collections::{BTreeMap, BTreeSet};

/// One individual right joined to the live delegation for the same principal
/// and target. Retain the original Exchange spelling and permission family.
#[derive(Clone, Copy)]
pub struct MappingGrant<'a> {
    pub permission: ExchangePermission<'a>,
    pub discovery: DiscoveryRow<'a>,
    pub suspended: bool,
}

/// A live automatic mount from another mailbox. Links can only veto a mount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountLink {
    pub source: Mailbox,
    pub target: Mailbox,
    pub grant_tenant_id: i64,
}

/// Complete directory read, including all reachable links from candidate
/// mailboxes. Resolve groups, denies and disabled links before supplying it.
pub struct ClientSnapshot<'a> {
    pub actor: Grantee,
    pub grants: &'a [MappingGrant<'a>],
    pub links: &'a [MountLink],
}

/// Use the client's trusted limit on additional mounts and only this client's
/// previous automatic mounts. Pass None for a failed or incomplete read.
/// Collapse duplicates and apply all denials before choosing the lowest IDs.
pub fn resolve_auto_mapping(
    scope: AutoMappingScope,
    snapshot: Option<ClientSnapshot<'_>>,
    previous: &[MailboxId],
) -> AutoMappingPlan {
    let Some(snapshot) = snapshot else {
        return AutoMappingPlan::EvictAll;
    };
    if scope.tenant_id <= 0
        || !snapshot.actor.active
        || snapshot.actor.actor_id != scope.actor_id
        || snapshot.actor.tenant_id != scope.tenant_id
        || scope.mount_cap > MAX_DISCOVERY_ROWS
        || previous.len() > MAX_DISCOVERY_ROWS
        || snapshot.grants.len() > MAX_DISCOVERY_ROWS
        || snapshot.links.len() > MAX_DISCOVERY_ROWS
    {
        return AutoMappingPlan::EvictAll;
    }

    let blocked = cycle_sources(scope, snapshot.links);
    let mut rows = Vec::new();
    for grant in snapshot.grants {
        // Other rights, including revoked send rights, are independent.
        if grant.permission != ExchangePermission::MailboxPermission("FullAccess") {
            continue;
        }
        let mut row = grant.discovery;
        // Keep negative evidence so a stale duplicate cannot restore access.
        row.revoked |= grant.suspended || blocked.contains(&row.mailbox_id);
        rows.push(row);
    }
    plan_auto_mapping(scope, &rows, previous)
}

/// Strip safe leaves iteratively. The primary is never a safe leaf because
/// adding a direct mount would close a path back to it. The remaining sources
/// reach either the primary or an existing cycle (including a self-loop).
fn cycle_sources(scope: AutoMappingScope, links: &[MountLink]) -> BTreeSet<MailboxId> {
    let mut children = BTreeMap::<_, BTreeSet<_>>::new();
    let mut parents = BTreeMap::<_, Vec<_>>::new();
    for link in links {
        if link.grant_tenant_id != scope.tenant_id
            || link.source.tenant_id != scope.tenant_id
            || link.target.tenant_id != scope.tenant_id
        {
            continue;
        }
        let source = link.source.mailbox_id;
        let target = link.target.mailbox_id;
        if children.entry(source).or_default().insert(target) {
            parents.entry(target).or_default().push(source);
        }
    }

    let mut safe: Vec<_> = parents
        .keys()
        .copied()
        .filter(|id| *id != scope.primary_mailbox_id && !children.contains_key(id))
        .collect();
    while let Some(leaf) = safe.pop() {
        for parent in parents.remove(&leaf).into_iter().flatten() {
            if let Some(targets) = children.get_mut(&parent) {
                targets.remove(&leaf);
                if targets.is_empty() && parent != scope.primary_mailbox_id {
                    children.remove(&parent);
                    safe.push(parent);
                }
            }
        }
    }
    children.into_keys().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegate_send_policy::LiveDelegation;
    use setjoin_contracts::ids::ActorId;
    use ExchangePermission::{MailboxPermission, RecipientPermission};

    fn mailbox(id: i64) -> MailboxId {
        MailboxId::new(id).expect("positive mailbox ID")
    }

    fn scope(mount_cap: usize) -> AutoMappingScope {
        AutoMappingScope {
            tenant_id: 1,
            actor_id: ActorId::new(7).expect("positive actor ID"),
            primary_mailbox_id: mailbox(2),
            mount_cap,
        }
    }

    fn grant(id: i64) -> MappingGrant<'static> {
        MappingGrant {
            permission: MailboxPermission("FullAccess"),
            suspended: false,
            discovery: DiscoveryRow {
                mailbox_id: mailbox(id),
                mailbox_tenant_id: 1,
                mailbox_enabled: true,
                shared_tag: true,
                grant_tenant_id: 1,
                delegation: LiveDelegation {
                    actor_id: scope(1).actor_id,
                    mailbox_id: mailbox(id),
                    actor_address: "user@example.test",
                    mailbox_address: "shared@example.test",
                    send_as: None,
                    send_on_behalf: None,
                    full_access: true,
                },
                auto_mapping: Some(true),
                revoked: false,
            },
        }
    }

    fn link(from: i64, to: i64) -> MountLink {
        let local = |id| Mailbox {
            mailbox_id: mailbox(id),
            tenant_id: 1,
        };
        MountLink {
            source: local(from),
            target: local(to),
            grant_tenant_id: 1,
        }
    }

    fn snapshot<'a>(
        grants: &'a [MappingGrant<'a>],
        links: &'a [MountLink],
    ) -> Option<ClientSnapshot<'a>> {
        Some(ClientSnapshot {
            actor: Grantee {
                actor_id: scope(1).actor_id,
                tenant_id: 1,
                active: true,
            },
            grants,
            links,
        })
    }

    fn plan(mounted: &[i64], evicted: &[i64]) -> AutoMappingPlan {
        AutoMappingPlan::Reconcile {
            mounted: mounted.iter().copied().map(mailbox).collect(),
            evicted: evicted.iter().copied().map(mailbox).collect(),
        }
    }

    #[test]
    fn requires_exact_mailbox_right_and_live_full_access() {
        let mut row = grant(3);
        for permission in [
            MailboxPermission("fullaccess"),
            MailboxPermission(" FullAccess"),
            MailboxPermission("FullAccess\0"),
            MailboxPermission("FullAccess,SendAs"),
            RecipientPermission("FullAccess"),
            RecipientPermission("SendAs"),
            ExchangePermission::GrantSendOnBehalfTo,
        ] {
            row.permission = permission;
            assert_eq!(
                resolve_auto_mapping(scope(1), snapshot(&[row], &[]), &[mailbox(3)]),
                plan(&[], &[3])
            );
        }
        row = grant(3);
        row.discovery.delegation.full_access = false;
        row.discovery.delegation.send_as = Some("aaaaaaaa-1111-4222-8333-444444444444");
        assert_eq!(
            resolve_auto_mapping(scope(1), snapshot(&[row], &[]), &[]),
            plan(&[], &[])
        );
    }

    #[test]
    fn stale_duplicates_and_missing_grants_free_slots_on_this_refresh() {
        let active = grant(3);
        let mut revoked = active;
        revoked.discovery.revoked = true;
        let mut suspended = active;
        suspended.suspended = true;
        let mut disabled = active;
        disabled.discovery.mailbox_enabled = false;
        let mut opted_out = active;
        opted_out.discovery.auto_mapping = None;
        let previous = [mailbox(3), mailbox(4)];
        for denied in [revoked, suspended, disabled, opted_out] {
            for rows in [[active, grant(5), denied], [denied, grant(5), active]] {
                assert_eq!(
                    resolve_auto_mapping(scope(1), snapshot(&rows, &[]), &previous),
                    plan(&[5], &[3, 4])
                );
            }
        }
        revoked.permission = RecipientPermission("SendAs");
        assert_eq!(
            resolve_auto_mapping(scope(1), snapshot(&[revoked, active], &[]), &previous),
            plan(&[3], &[4])
        );
    }

    #[test]
    fn caps_are_per_client_and_count_distinct_direct_mounts_only() {
        let rows = [grant(9), grant(7), grant(5), grant(5)];
        let previous = [mailbox(9), mailbox(9)];
        for (cap, expected) in [
            (0, plan(&[], &[9])),
            (1, plan(&[5], &[9])),
            (2, plan(&[5, 7], &[9])),
            (3, plan(&[5, 7, 9], &[])),
        ] {
            assert_eq!(
                resolve_auto_mapping(scope(cap), snapshot(&rows, &[link(5, 3)]), &previous),
                expected
            );
        }
    }

    #[test]
    fn foreign_rows_cannot_admit_or_displace_local_mounts() {
        let mut other_actor = grant(3);
        other_actor.discovery.delegation.actor_id = ActorId::new(8).expect("positive actor ID");
        let mut other_grant = grant(4);
        other_grant.discovery.grant_tenant_id = 2;
        let mut other_target = grant(5);
        other_target.discovery.mailbox_tenant_id = 2;
        let mut mismatched = grant(6);
        mismatched.discovery.delegation.mailbox_id = mailbox(8);
        let mut foreign_revoke = grant(7);
        foreign_revoke.discovery.grant_tenant_id = 2;
        foreign_revoke.discovery.revoked = true;
        let rows = [
            other_actor,
            other_grant,
            other_target,
            mismatched,
            foreign_revoke,
            grant(7),
        ];
        let mut links = [link(7, 2); 3];
        links[0].source.tenant_id = 2;
        links[1].target.tenant_id = 2;
        links[2].grant_tenant_id = 2;
        assert_eq!(
            resolve_auto_mapping(scope(8), snapshot(&rows, &links), &[]),
            plan(&[7], &[])
        );
    }

    #[test]
    fn refuses_self_and_cycles_but_keeps_acyclic_branches() {
        let rows = [grant(2), grant(3), grant(4), grant(5), grant(6), grant(7)];
        let links = [
            link(3, 3),
            link(4, 8),
            link(8, 2),
            link(5, 9),
            link(9, 10),
            link(10, 9),
            link(5, 11),
            link(6, 11),
            link(6, 11),
            link(7, 6),
            link(7, 11),
        ];
        let previous = [mailbox(3), mailbox(4), mailbox(5)];
        assert_eq!(
            resolve_auto_mapping(scope(2), snapshot(&rows, &links), &previous),
            plan(&[6, 7], &[3, 4, 5])
        );
    }

    #[test]
    fn inactive_mismatched_or_unavailable_directory_actor_purges_cache() {
        let rows = [grant(3)];
        let previous = [mailbox(3)];
        let mut inactive = snapshot(&rows, &[]).expect("complete snapshot");
        inactive.actor.active = false;
        let mut foreign = snapshot(&rows, &[]).expect("complete snapshot");
        foreign.actor.tenant_id = 2;
        let mut other = snapshot(&rows, &[]).expect("complete snapshot");
        other.actor.actor_id = ActorId::new(8).expect("positive actor ID");
        for read in [None, Some(inactive), Some(foreign), Some(other)] {
            assert_eq!(
                resolve_auto_mapping(scope(1), read, &previous),
                AutoMappingPlan::EvictAll
            );
        }
    }

    #[test]
    fn bounded_deep_graph_and_oversized_snapshots_fail_closed() {
        let mut links: Vec<_> = (0..MAX_DISCOVERY_ROWS)
            .map(|i| {
                let from = i64::try_from(i).expect("small index") + 3;
                link(from, from + 1)
            })
            .collect();
        let mut rows = vec![grant(3); MAX_DISCOVERY_ROWS];
        let previous = [mailbox(3)];
        assert_eq!(
            resolve_auto_mapping(
                scope(MAX_DISCOVERY_ROWS),
                snapshot(&rows, &links),
                &previous
            ),
            plan(&[3], &[])
        );
        links.push(link(3, 2));
        assert_eq!(
            resolve_auto_mapping(scope(1), snapshot(&rows, &links), &previous),
            AutoMappingPlan::EvictAll
        );
        rows.push(MappingGrant {
            suspended: true,
            ..grant(3)
        });
        assert_eq!(
            resolve_auto_mapping(scope(1), snapshot(&rows, &[]), &previous),
            AutoMappingPlan::EvictAll
        );
        assert_eq!(
            resolve_auto_mapping(scope(usize::MAX), snapshot(&[], &[]), &previous),
            AutoMappingPlan::EvictAll
        );
        let oversized = vec![mailbox(3); MAX_DISCOVERY_ROWS + 1];
        assert_eq!(
            resolve_auto_mapping(scope(1), snapshot(&[], &[]), &oversized),
            AutoMappingPlan::EvictAll
        );
    }
}
