//! Offline audit of complete, effective Exchange grants against an RBAC baseline.
//! Resolve groups, inheritance and denies before comparing. Use the same trusted
//! directory snapshot for both sides, with globally unique Setjoin IDs. A failed
//! or partial directory read must never be supplied as an empty directory.
//!
//! Plans describe logical changes only. Recheck authority, scope and live grant
//! instances before applying changes. This module neither authorizes nor writes.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, MailboxId};
use std::collections::{BTreeMap, BTreeSet};

/// Per input slice, including duplicates. All rows have fixed size.
pub const MAX_ROWS: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mailbox {
    pub mailbox_id: MailboxId,
    pub tenant_id: i64,
}

/// Include inactive accounts so stale grants can be distinguished from orphans.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grantee {
    pub actor_id: ActorId,
    pub tenant_id: i64,
    pub active: bool,
}

/// FullAccess conveys neither send right. AutoMapping is a setting on
/// FullAccess, represented separately so a toggle changes only that setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Permission {
    FullAccess,
    SendAs,
    SendOnBehalf,
    AutoMapping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Grant {
    pub mailbox_id: MailboxId,
    pub grantee_id: ActorId,
    pub permission: Permission,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drift {
    OrphanedGrantee,
    StaleGrantee,
    CrossTenant,
    AutoMappingWithoutFullAccess,
    PrivilegeEscalation,
    UnexpectedAutoMapping,
    MissingGrant,
}

/// A grant may have several findings. Preserve both observations even when
/// an unsafe baseline entry is excluded from remediation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finding {
    pub grant: Grant,
    pub desired: bool,
    pub live: bool,
    pub drift: Drift,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Revoke(Grant),
    Grant(Grant),
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct Report {
    pub findings: Vec<Finding>,
    pub plan: Vec<Change>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffError {
    TooManyRows,
    InvalidTenant,
    ConflictingMailbox,
    ConflictingGrantee,
    UnknownMailbox,
}

/// Compare sets of (mailbox, grantee, permission). Identical rows collapse.
/// Missing directory actors are orphans. Unknown mailbox scope and conflicting
/// directory facts reject the entire audit without a partial plan.
///
/// Only active, same-tenant actors are eligible. Revoke unsafe live rights even
/// if requested. A baseline-only violation yields findings but no change.
/// Finish all revokes successfully before any grant. For AutoMapping, revoke
/// means disable and grant means enable, subject to the FullAccess dependency.
pub fn diff_delegation(
    mailboxes: &[Mailbox],
    directory: &[Grantee],
    desired: &[Grant],
    live: &[Grant],
) -> Result<Report, DiffError> {
    use DiffError::*;
    use Drift::*;

    if [mailboxes.len(), directory.len(), desired.len(), live.len()]
        .into_iter()
        .any(|len| len > MAX_ROWS)
    {
        return Err(TooManyRows);
    }
    if mailboxes.iter().any(|m| m.tenant_id <= 0) || directory.iter().any(|g| g.tenant_id <= 0) {
        return Err(InvalidTenant);
    }
    let mut tenants = BTreeMap::new();
    for mailbox in mailboxes {
        if tenants
            .insert(mailbox.mailbox_id, mailbox.tenant_id)
            .is_some_and(|old| old != mailbox.tenant_id)
        {
            return Err(ConflictingMailbox);
        }
    }
    let mut actors = BTreeMap::new();
    for actor in directory {
        if actors
            .insert(actor.actor_id, actor)
            .is_some_and(|old| old != actor)
        {
            return Err(ConflictingGrantee);
        }
    }

    let desired: BTreeSet<_> = desired.iter().copied().collect();
    let live: BTreeSet<_> = live.iter().copied().collect();
    let mut findings = Vec::new();
    let mut plan = Vec::new();
    for &grant in desired.union(&live) {
        let tenant = tenants.get(&grant.mailbox_id).ok_or(UnknownMailbox)?;
        let requested = desired.contains(&grant);
        let present = live.contains(&grant);
        let mut flag = |drift| {
            findings.push(Finding {
                grant,
                desired: requested,
                live: present,
                drift,
            });
        };
        let eligible = match actors.get(&grant.grantee_id) {
            None => {
                flag(OrphanedGrantee);
                false
            }
            Some(actor) => {
                if !actor.active {
                    flag(StaleGrantee);
                }
                if actor.tenant_id != *tenant {
                    flag(CrossTenant);
                }
                actor.active && actor.tenant_id == *tenant
            }
        };

        let mapping = grant.permission == Permission::AutoMapping;
        let full_access = Grant {
            permission: Permission::FullAccess,
            ..grant
        };
        let invalid_request = mapping && requested && !desired.contains(&full_access);
        if invalid_request || (mapping && present && !live.contains(&full_access)) {
            flag(AutoMappingWithoutFullAccess);
        }
        let allowed = requested && eligible && !invalid_request;
        if present && !allowed {
            flag(if mapping {
                UnexpectedAutoMapping
            } else {
                PrivilegeEscalation
            });
            plan.push(Change::Revoke(grant));
        } else if allowed && !present {
            flag(MissingGrant);
            plan.push(Change::Grant(grant));
        }
    }

    // Keep the sorted grant order within each phase. Clear mappings before
    // removing access and establish access before enabling mappings.
    plan.sort_by_key(|change| match change {
        Change::Revoke(g) if g.permission == Permission::AutoMapping => 0,
        Change::Revoke(_) => 1,
        Change::Grant(g) if g.permission == Permission::AutoMapping => 3,
        Change::Grant(_) => 2,
    });
    Ok(Report { findings, plan })
}

#[cfg(test)]
mod tests {
    use super::Drift::*;
    use super::Permission::*;
    use super::*;

    fn mailbox(id: i64, tenant_id: i64) -> Mailbox {
        Mailbox {
            mailbox_id: MailboxId::new(id).expect("positive mailbox"),
            tenant_id,
        }
    }

    fn actor(id: i64, tenant_id: i64, active: bool) -> Grantee {
        Grantee {
            actor_id: ActorId::new(id).expect("positive actor"),
            tenant_id,
            active,
        }
    }

    fn grant(mailbox: Mailbox, actor: Grantee, permission: Permission) -> Grant {
        Grant {
            mailbox_id: mailbox.mailbox_id,
            grantee_id: actor.actor_id,
            permission,
        }
    }

    #[test]
    fn send_as_cannot_substitute_for_on_behalf_or_hide_behind_full_access() -> Result<(), DiffError>
    {
        let m = mailbox(1, 10);
        let a = actor(7, 10, true);
        let access = grant(m, a, FullAccess);
        let send = grant(m, a, SendAs);
        let behalf = grant(m, a, SendOnBehalf);
        let report = diff_delegation(&[m], &[a], &[access, behalf], &[access, send])?;
        assert_eq!(
            report.findings,
            [
                Finding {
                    grant: send,
                    desired: false,
                    live: true,
                    drift: PrivilegeEscalation,
                },
                Finding {
                    grant: behalf,
                    desired: true,
                    live: false,
                    drift: MissingGrant,
                },
            ]
        );
        assert_eq!(report.plan, [Change::Revoke(send), Change::Grant(behalf)]);
        Ok(())
    }

    #[test]
    fn unsafe_baseline_never_preserves_or_creates_grants() -> Result<(), DiffError> {
        let m = mailbox(1, 10);
        let stale = actor(1, 10, false);
        let missing = actor(2, 10, true);
        let foreign = actor(3, 20, true);
        let both = actor(4, 20, false);
        let directory = [stale, foreign, both];
        for (a, reasons) in [
            (stale, &[StaleGrantee][..]),
            (missing, &[OrphanedGrantee]),
            (foreign, &[CrossTenant]),
            (both, &[StaleGrantee, CrossTenant]),
        ] {
            let g = grant(m, a, SendAs);
            let blocked = diff_delegation(&[m], &directory, &[g], &[])?;
            assert!(blocked.plan.is_empty());
            let mut expected: Vec<_> = reasons
                .iter()
                .map(|&drift| Finding {
                    grant: g,
                    desired: true,
                    live: false,
                    drift,
                })
                .collect();
            assert_eq!(blocked.findings, expected);
            let unsafe_live = diff_delegation(&[m], &directory, &[g], &[g])?;
            for finding in &mut expected {
                finding.live = true;
            }
            expected.push(Finding {
                grant: g,
                desired: true,
                live: true,
                drift: PrivilegeEscalation,
            });
            assert_eq!(unsafe_live.findings, expected);
            assert_eq!(unsafe_live.plan, [Change::Revoke(g)]);
        }
        Ok(())
    }

    #[test]
    fn global_order_is_stable_across_tenants_permutations_and_duplicates() -> Result<(), DiffError>
    {
        let local = mailbox(1, 10);
        let foreign = mailbox(2, 20);
        let a = actor(7, 10, true);
        let b = actor(8, 20, true);
        let add = grant(local, a, FullAccess);
        let enable = grant(local, a, AutoMapping);
        let remove = grant(foreign, a, FullAccess);
        let disable = grant(foreign, a, AutoMapping);
        let keep = grant(foreign, b, SendAs);
        let report = diff_delegation(
            &[local, foreign],
            &[a, b],
            &[add, enable, keep],
            &[remove, disable, keep],
        )?;
        assert_eq!(
            report.plan,
            [
                Change::Revoke(disable),
                Change::Revoke(remove),
                Change::Grant(add),
                Change::Grant(enable),
            ]
        );
        assert_eq!(
            report,
            diff_delegation(
                &[foreign, local, local],
                &[b, a, b],
                &[keep, enable, add, enable],
                &[keep, disable, remove, remove],
            )?
        );
        Ok(())
    }

    #[test]
    fn mapping_is_a_setting_and_cannot_create_access() -> Result<(), DiffError> {
        let m = mailbox(1, 10);
        let a = actor(7, 10, true);
        let access = grant(m, a, FullAccess);
        let mapping = grant(m, a, AutoMapping);
        let report = diff_delegation(&[m], &[a], &[access], &[access, mapping])?;
        assert_eq!(report.plan, [Change::Revoke(mapping)]);
        assert_eq!(
            report.findings,
            [Finding {
                grant: mapping,
                desired: false,
                live: true,
                drift: UnexpectedAutoMapping,
            }]
        );
        let dangling = diff_delegation(&[m], &[a], &[mapping], &[mapping])?;
        assert_eq!(dangling.plan, [Change::Revoke(mapping)]);
        assert!(dangling
            .findings
            .iter()
            .any(|f| f.drift == AutoMappingWithoutFullAccess));
        Ok(())
    }

    #[test]
    fn all_permission_subsets_converge_in_the_minimum_number_of_changes() -> Result<(), DiffError> {
        let m = mailbox(1, 10);
        let a = actor(7, 10, true);
        let access = grant(m, a, FullAccess);
        let mapping = grant(m, a, AutoMapping);
        let subset = |mask: u8| {
            [
                access,
                grant(m, a, SendAs),
                grant(m, a, SendOnBehalf),
                mapping,
            ]
            .into_iter()
            .zip([1, 2, 4, 8])
            .filter_map(|(g, bit)| (mask & bit != 0).then_some(g))
            .collect::<Vec<_>>()
        };
        for desired in (0..16).map(subset) {
            let mut target: BTreeSet<_> = desired.iter().copied().collect();
            if !target.contains(&access) {
                target.remove(&mapping);
            }
            for live in (0..16).map(subset) {
                let report = diff_delegation(&[m], &[a], &desired, &live)?;
                let mut state: BTreeSet<_> = live.into_iter().collect();
                assert_eq!(
                    report.plan.len(),
                    target.symmetric_difference(&state).count()
                );
                let mut granting = false;
                for change in report.plan {
                    match change {
                        Change::Revoke(g) => {
                            assert!(!granting);
                            assert!(state.remove(&g));
                        }
                        Change::Grant(g) => {
                            granting = true;
                            assert!(state.insert(g));
                        }
                    }
                }
                assert_eq!(state, target);
                let applied: Vec<_> = state.into_iter().collect();
                let retry = diff_delegation(&[m], &[a], &desired, &applied)?;
                assert!(retry.plan.is_empty());
                assert_eq!(retry.findings.is_empty(), desired == applied);
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_or_ambiguous_scope_rejects_the_whole_diff() {
        use DiffError::*;
        let m = mailbox(1, 10);
        let a = actor(7, 10, true);
        let g = grant(m, a, FullAccess);
        assert_eq!(diff_delegation(&[], &[a], &[g], &[]), Err(UnknownMailbox));
        assert_eq!(
            diff_delegation(&[m], &[a], &[g], &[grant(mailbox(2, 10), a, SendAs)]),
            Err(UnknownMailbox)
        );
        for bad in [0, -1] {
            assert_eq!(
                diff_delegation(&[mailbox(1, bad)], &[a], &[], &[g]),
                Err(InvalidTenant)
            );
            assert_eq!(
                diff_delegation(&[m], &[actor(7, bad, true)], &[g], &[]),
                Err(InvalidTenant)
            );
        }
        assert_eq!(
            diff_delegation(&[m, mailbox(1, 20)], &[a], &[], &[g]),
            Err(ConflictingMailbox)
        );
        for conflict in [actor(7, 20, true), actor(7, 10, false)] {
            assert_eq!(
                diff_delegation(&[m], &[a, conflict], &[g], &[]),
                Err(ConflictingGrantee)
            );
        }
    }

    #[test]
    fn row_limits_apply_before_deduplication() -> Result<(), DiffError> {
        let m = mailbox(1, 10);
        let a = actor(7, 10, true);
        let g = grant(m, a, FullAccess);
        let mut rows = vec![g; MAX_ROWS];
        let report = diff_delegation(&[m], &[a], &rows, &rows)?;
        assert!(report.findings.is_empty() && report.plan.is_empty());
        rows.push(g);
        let too_many = Err(DiffError::TooManyRows);
        assert_eq!(diff_delegation(&[m], &[a], &rows, &[]), too_many);
        assert_eq!(diff_delegation(&[m], &[a], &[], &rows), too_many);
        assert_eq!(
            diff_delegation(&vec![m; rows.len()], &[a], &[], &[]),
            too_many
        );
        assert_eq!(
            diff_delegation(&[m], &vec![a; rows.len()], &[], &[]),
            too_many
        );
        Ok(())
    }
}
