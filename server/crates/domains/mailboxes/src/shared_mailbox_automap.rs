//! Shared-tag discovery for ordinary mailboxes (ARCH-044). Replan from a
//! complete directory snapshot on every grant change, including revocation.
//! Mounts are visibility hints only. Recheck access on use and resolve each
//! send independently through [`crate::delegate_send_policy`].
#![forbid(unsafe_code)]

use crate::delegate_send_policy::LiveDelegation;
use setjoin_contracts::ids::{ActorId, MailboxId};
use std::collections::{BTreeMap, BTreeSet};

/// Bound each input before allocating. A truncated snapshot could omit a revoke.
pub const MAX_DISCOVERY_ROWS: usize = 4096;

/// Authenticated account and its configured limit on additional mounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoMappingScope {
    pub tenant_id: i64,
    pub actor_id: ActorId,
    pub primary_mailbox_id: MailboxId,
    pub mount_cap: usize,
}

/// A directory mailbox joined to the individual delegate's effective grant.
/// The shared tag is a mailbox categorization label, independent of ownership.
#[derive(Clone, Copy)]
pub struct DiscoveryRow<'a> {
    pub mailbox_id: MailboxId,
    pub mailbox_tenant_id: i64,
    pub mailbox_enabled: bool,
    pub shared_tag: bool,
    pub grant_tenant_id: i64,
    pub delegation: LiveDelegation<'a>,
    /// A missing flag leaves AutoMapping off.
    pub auto_mapping: Option<bool>,
    pub revoked: bool,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use = "Apply evictions before exposing the replacement mounts"]
pub enum AutoMappingPlan {
    /// Purge this account's entire automatic mount cache on invalid input.
    EvictAll,
    Reconcile {
        /// Complete replacement set, including any retained mounts.
        mounted: BTreeSet<MailboxId>,
        /// Purge these previous mounts and their cached data immediately.
        evicted: BTreeSet<MailboxId>,
    },
}

/// Supply only this account's previous automatic mounts. Missing grants
/// disappear on this refresh. Pass an empty snapshot if discovery failed.
/// Resolve all denials before taking the lowest distinct mailbox IDs up to
/// the user's cap, so neither row order nor stale mounts can reserve a slot.
pub fn plan_auto_mapping(
    scope: AutoMappingScope,
    rows: &[DiscoveryRow<'_>],
    previous: &[MailboxId],
) -> AutoMappingPlan {
    if scope.tenant_id <= 0
        || scope.mount_cap > MAX_DISCOVERY_ROWS
        || rows.len() > MAX_DISCOVERY_ROWS
        || previous.len() > MAX_DISCOVERY_ROWS
    {
        return AutoMappingPlan::EvictAll;
    }

    let mut eligible = BTreeMap::new();
    for row in rows {
        let grant = row.delegation;
        if row.grant_tenant_id != scope.tenant_id
            || grant.actor_id != scope.actor_id
            || grant.mailbox_id == scope.primary_mailbox_id
        {
            continue;
        }
        let allowed = row.mailbox_tenant_id == scope.tenant_id
            && row.mailbox_id == grant.mailbox_id
            && row.mailbox_enabled
            && row.shared_tag
            && grant.full_access
            && row.auto_mapping == Some(true)
            && !row.revoked;
        // A conflicting duplicate must never resurrect a revoked grant.
        *eligible.entry(grant.mailbox_id).or_insert(true) &= allowed;
    }

    let mounted: BTreeSet<_> = eligible
        .into_iter()
        .filter_map(|(id, allowed)| allowed.then_some(id))
        .take(scope.mount_cap)
        .collect();
    let evicted = previous
        .iter()
        .copied()
        .filter(|id| !mounted.contains(id))
        .collect();
    AutoMappingPlan::Reconcile { mounted, evicted }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mailbox(id: i64) -> MailboxId {
        MailboxId::new(id).expect("positive mailbox ID")
    }

    fn scope(cap: usize) -> AutoMappingScope {
        AutoMappingScope {
            tenant_id: 1,
            actor_id: ActorId::new(17).expect("positive actor ID"),
            primary_mailbox_id: mailbox(2),
            mount_cap: cap,
        }
    }

    fn row(id: i64) -> DiscoveryRow<'static> {
        DiscoveryRow {
            mailbox_id: mailbox(id),
            mailbox_tenant_id: 1,
            mailbox_enabled: true,
            shared_tag: true,
            grant_tenant_id: 1,
            delegation: LiveDelegation {
                actor_id: scope(1).actor_id,
                mailbox_id: mailbox(id),
                actor_address: "delegate@example.test",
                mailbox_address: "team@example.test",
                send_as: None,
                send_on_behalf: None,
                full_access: true,
            },
            auto_mapping: Some(true),
            revoked: false,
        }
    }

    fn plan(mounted: &[i64], evicted: &[i64]) -> AutoMappingPlan {
        AutoMappingPlan::Reconcile {
            mounted: mounted.iter().copied().map(mailbox).collect(),
            evicted: evicted.iter().copied().map(mailbox).collect(),
        }
    }

    #[test]
    fn send_grants_neither_enable_nor_block_mounts() {
        let mut candidate = row(8);
        for send_as in [None, Some("aaaaaaaa-1111-4222-8333-444444444444")] {
            for behalf in [None, Some("bbbbbbbb-1111-4222-8333-444444444444")] {
                candidate.delegation.send_as = send_as;
                candidate.delegation.send_on_behalf = behalf;
                candidate.delegation.full_access = false;
                assert_eq!(
                    plan_auto_mapping(scope(1), &[candidate], &[mailbox(8)]),
                    plan(&[], &[8])
                );
                candidate.delegation.full_access = true;
                assert_eq!(
                    plan_auto_mapping(scope(1), &[candidate], &[]),
                    plan(&[8], &[])
                );
            }
        }
    }

    #[test]
    fn only_the_authenticated_delegates_same_tenant_mailboxes_are_visible() {
        let mut foreign_actor = row(3);
        foreign_actor.delegation.actor_id = ActorId::new(18).expect("positive actor ID");
        let mut foreign_grant = row(4);
        foreign_grant.grant_tenant_id = 2;
        let mut foreign_mailbox = row(5);
        foreign_mailbox.mailbox_tenant_id = 2;
        let mut mismatched = row(6);
        mismatched.delegation.mailbox_id = mailbox(7);
        let rows = [
            row(2),
            foreign_actor,
            foreign_grant,
            foreign_mailbox,
            mismatched,
            row(8),
        ];
        assert_eq!(plan_auto_mapping(scope(10), &rows, &[]), plan(&[8], &[]));
    }

    #[test]
    fn unrelated_revocations_leave_the_users_mount_intact() {
        let active = row(8);
        let mut other_actor = active;
        other_actor.delegation.actor_id = ActorId::new(18).expect("positive actor ID");
        other_actor.revoked = true;
        let other_tenant = DiscoveryRow {
            mailbox_tenant_id: 2,
            grant_tenant_id: 2,
            revoked: true,
            ..active
        };
        let rows = [other_actor, active, other_tenant];
        assert_eq!(
            plan_auto_mapping(scope(1), &rows, &[mailbox(8)]),
            plan(&[8], &[])
        );
    }

    #[test]
    fn lost_label_disabled_mailbox_or_missing_opt_in_evicts() {
        let active = row(8);
        for unavailable in [
            DiscoveryRow {
                shared_tag: false,
                ..active
            },
            DiscoveryRow {
                mailbox_enabled: false,
                ..active
            },
            DiscoveryRow {
                auto_mapping: None,
                ..active
            },
            DiscoveryRow {
                auto_mapping: Some(false),
                ..active
            },
        ] {
            assert_eq!(
                plan_auto_mapping(scope(1), &[unavailable], &[mailbox(8)]),
                plan(&[], &[8])
            );
        }
    }

    #[test]
    fn explicit_and_absent_revocations_free_slots_immediately() {
        let active = row(3);
        let revoked = DiscoveryRow {
            revoked: true,
            ..active
        };
        let previous = [mailbox(3), mailbox(4)];
        for rows in [[active, row(5), revoked], [revoked, row(5), active]] {
            assert_eq!(
                plan_auto_mapping(scope(2), &rows, &previous),
                plan(&[5], &[3, 4])
            );
        }
        assert_eq!(
            plan_auto_mapping(scope(2), &[], &previous),
            plan(&[], &[3, 4])
        );
    }

    #[test]
    fn cap_is_deterministic_counts_unique_mounts_and_can_shrink_to_zero() {
        let rows = [row(9), row(5), row(3), row(3)];
        let previous = [mailbox(9), mailbox(5), mailbox(9)];
        assert_eq!(
            plan_auto_mapping(scope(2), &rows, &previous),
            plan(&[3, 5], &[9])
        );
        assert_eq!(
            plan_auto_mapping(scope(0), &rows, &previous),
            plan(&[], &[5, 9])
        );
    }

    #[test]
    fn invalid_scope_or_oversized_inputs_require_a_full_purge() {
        let previous = [mailbox(3)];
        for invalid in [
            AutoMappingScope {
                tenant_id: 0,
                ..scope(1)
            },
            scope(usize::MAX),
        ] {
            assert_eq!(
                plan_auto_mapping(invalid, &[row(3)], &previous),
                AutoMappingPlan::EvictAll
            );
        }
        let mut rows = vec![row(3); MAX_DISCOVERY_ROWS];
        assert_eq!(
            plan_auto_mapping(scope(MAX_DISCOVERY_ROWS), &rows, &previous),
            plan(&[3], &[])
        );
        rows.push(DiscoveryRow {
            revoked: true,
            ..row(3)
        });
        assert_eq!(
            plan_auto_mapping(scope(1), &rows, &previous),
            AutoMappingPlan::EvictAll
        );
        let oversized = vec![mailbox(3); MAX_DISCOVERY_ROWS + 1];
        assert_eq!(
            plan_auto_mapping(scope(1), &[row(3)], &oversized),
            AutoMappingPlan::EvictAll
        );
    }
}
