//! All-or-nothing preflight for an explicit batch of revisions on one page.
//! After Notes admission, supply a fresh ACL and complete storage snapshot.
//! The writer must recheck the same scope, grants, head, history and protections
//! under its lock and commit the audit with deletion. This guard deletes nothing.
#![forbid(unsafe_code)]

use crate::hierarchy_cycle_guard::Id;
pub use crate::page_history_gc_guard::{MAX_BATCH_COUNT, MAX_REVISIONS};
use crate::recovery::Policy;
use setjoin_authz::principals::UserPrincipal;
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub notebook_id: Id,
    pub page_id: Id,
}

/// Trusted live grant. Populate `prune_admin_id` only after RBAC and
/// separation-of-duties checks for permanent version pruning on this page.
/// Notebook edit, trash purge and generic administrator grants do not qualify.
#[derive(Clone, Copy)]
pub struct PageAcl {
    pub scope: Scope,
    pub owner_id: i64,
    pub prune_admin_id: Option<i64>,
}

pub struct Access {
    tenant_id: Option<i64>,
    actor_id: i64,
    guest: bool,
    impersonated: bool,
    agent: bool,
    acl: Option<PageAcl>,
}

impl Access {
    pub fn from_principal(user: &UserPrincipal, acl: Option<PageAcl>) -> Self {
        Self {
            tenant_id: user.domain_id(),
            actor_id: user.user().get(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            acl,
        }
    }

    fn require_direct_user(&self, scope: Scope) -> Result<(), PruneError> {
        if self.guest
            || self.impersonated
            || self.agent
            || self.actor_id <= 0
            || scope.tenant_id <= 0
            || self.tenant_id != Some(scope.tenant_id)
            || scope.notebook_id == [0; 16]
            || scope.page_id == [0; 16]
        {
            return Err(PruneError::Forbidden);
        }
        let acl = self.acl.ok_or(PruneError::Forbidden)?;
        if acl.scope != scope
            || acl.owner_id <= 0
            || acl.prune_admin_id.is_some_and(|id| id <= 0)
            || (self.actor_id != acl.owner_id && acl.prune_admin_id != Some(self.actor_id))
        {
            return Err(PruneError::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct PrunePolicy {
    /// Count actual stored revisions, including the current head.
    pub keep_latest: usize,
    /// Positive minimum age in seconds. The exact deadline is eligible.
    pub grace_secs: i64,
    pub max_batch_count: usize,
}

#[derive(Clone, Copy)]
pub struct PruneRequest<'a> {
    pub scope: Scope,
    pub expected_head: i64,
    pub revisions: &'a [i64],
}

/// Trusted metadata only. Leave unknown pin or policy decisions as None.
#[derive(Clone, Copy)]
pub struct Version {
    pub scope: Scope,
    pub number: i64,
    pub created_at_utc: i64,
    pub pinned: Option<bool>,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct PageHistory<'a> {
    pub scope: Scope,
    pub head_revision: i64,
    /// Effective page-wide restrictions, including inherited holds.
    pub policy: Option<Policy>,
    /// Strictly increasing revision numbers, with gaps allowed.
    pub versions: &'a [Version],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PruneError {
    Forbidden,
    InvalidTimestamp,
    InvalidPolicy,
    CountLimit,
    InvalidHistory,
    StaleHead,
    InvalidBatch,
    ProtectedHead,
    KeepLatest,
    Pinned,
    PolicyBlocked(Policy),
    UnknownProtection,
    GracePeriod,
    Overflow,
    AllocationFailed,
    AuditUnavailable,
}

/// Decision only. No identifiers, content, timestamps or partial counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditSummary {
    Admitted { count: usize },
    Denied(PruneError),
}

/// Check the exact requested set at trusted UTC Unix time. Require one
/// acknowledged audit decision before returning admission.
pub fn admit_batch(
    access: Access,
    request: PruneRequest<'_>,
    policy: PrunePolicy,
    now_utc: i64,
    history: PageHistory<'_>,
    audit: impl FnOnce(AuditSummary) -> bool,
) -> Result<(), PruneError> {
    let decision = check_batch(&access, request, policy, now_utc, history);
    let summary = match decision {
        Ok(()) => AuditSummary::Admitted {
            count: request.revisions.len(),
        },
        Err(error) => AuditSummary::Denied(error),
    };
    if !audit(summary) {
        return Err(PruneError::AuditUnavailable);
    }
    decision
}

fn check_batch(
    access: &Access,
    request: PruneRequest<'_>,
    policy: PrunePolicy,
    now_utc: i64,
    history: PageHistory<'_>,
) -> Result<(), PruneError> {
    access.require_direct_user(request.scope)?;
    if history.scope != request.scope {
        return Err(PruneError::Forbidden);
    }
    if now_utc < 0 {
        return Err(PruneError::InvalidTimestamp);
    }
    if history.versions.len() > MAX_REVISIONS {
        return Err(PruneError::CountLimit);
    }
    // Check every scope before reporting any revision or protection details.
    if history.versions.iter().any(|v| v.scope != request.scope) {
        return Err(PruneError::Forbidden);
    }
    if !(1..=MAX_REVISIONS).contains(&policy.keep_latest)
        || !(1..=MAX_BATCH_COUNT).contains(&policy.max_batch_count)
        || policy.grace_secs <= 0
    {
        return Err(PruneError::InvalidPolicy);
    }
    if !(1..=policy.max_batch_count).contains(&request.revisions.len()) {
        return Err(PruneError::CountLimit);
    }
    history.validate(now_utc)?;
    if request.expected_head != history.head_revision {
        return Err(PruneError::StaleHead);
    }
    require_clear(history.policy.ok_or(PruneError::UnknownProtection)?)?;

    let mut targets = HashSet::new();
    targets
        .try_reserve(request.revisions.len())
        .map_err(|_| PruneError::AllocationFailed)?;
    for &number in request.revisions {
        if number <= 0 || !targets.insert(number) {
            return Err(PruneError::InvalidBatch);
        }
    }

    check_versions(history, policy, now_utc, targets)
}

impl PageHistory<'_> {
    // Validate the entire sequence before relying on a revision's rank.
    fn validate(self, now_utc: i64) -> Result<(), PruneError> {
        let mut previous = 0;
        for version in self.versions {
            if version.number <= previous {
                return Err(PruneError::InvalidHistory);
            }
            previous = version.number;
            if !(0..=now_utc).contains(&version.created_at_utc) {
                return Err(PruneError::InvalidTimestamp);
            }
            if version.pinned.is_none() || version.policy.is_none() {
                return Err(PruneError::UnknownProtection);
            }
        }
        if previous == 0 || previous != self.head_revision {
            return Err(PruneError::InvalidHistory);
        }
        Ok(())
    }
}

fn check_versions(
    history: PageHistory<'_>,
    policy: PrunePolicy,
    now_utc: i64,
    mut targets: HashSet<i64>,
) -> Result<(), PruneError> {
    // Rank from the live head, independent of gaps, creation times or batch order.
    for (rank, version) in history.versions.iter().rev().enumerate() {
        if !targets.remove(&version.number) {
            continue;
        }
        if version.number == history.head_revision {
            return Err(PruneError::ProtectedHead);
        }
        if rank < policy.keep_latest {
            return Err(PruneError::KeepLatest);
        }
        require_clear(version.policy.ok_or(PruneError::UnknownProtection)?)?;
        if version.pinned.ok_or(PruneError::UnknownProtection)? {
            return Err(PruneError::Pinned);
        }
        let deadline = version
            .created_at_utc
            .checked_add(policy.grace_secs)
            .ok_or(PruneError::Overflow)?;
        if now_utc < deadline {
            return Err(PruneError::GracePeriod);
        }
    }
    if !targets.is_empty() {
        return Err(PruneError::InvalidBatch);
    }
    Ok(())
}

fn require_clear(policy: Policy) -> Result<(), PruneError> {
    match policy {
        Policy::Clear => Ok(()),
        blocked => Err(PruneError::PolicyBlocked(blocked)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        notebook_id: [8; 16],
        page_id: [9; 16],
    };
    const ACL: PageAcl = PageAcl {
        scope: SCOPE,
        owner_id: 11,
        prune_admin_id: Some(12),
    };
    const POLICY: PrunePolicy = PrunePolicy {
        keep_latest: 2,
        grace_secs: 10,
        max_batch_count: 2,
    };

    fn access(actor_id: i64) -> Access {
        Access {
            tenant_id: Some(SCOPE.tenant_id),
            actor_id,
            guest: false,
            impersonated: false,
            agent: false,
            acl: Some(ACL),
        }
    }

    const fn version(number: i64) -> Version {
        Version {
            scope: SCOPE,
            number,
            created_at_utc: 0,
            pinned: Some(false),
            policy: Some(Policy::Clear),
        }
    }

    const HISTORY: PageHistory<'static> = PageHistory {
        scope: SCOPE,
        head_revision: 90,
        policy: Some(Policy::Clear),
        versions: &[version(1), version(3), version(8), version(90)],
    };

    fn request(revisions: &[i64]) -> PruneRequest<'_> {
        PruneRequest {
            scope: SCOPE,
            expected_head: HISTORY.head_revision,
            revisions,
        }
    }

    fn check(
        actor: Access,
        batch: PruneRequest<'_>,
        policy: PrunePolicy,
        now: i64,
        history: PageHistory<'_>,
    ) -> Result<(), PruneError> {
        let mut audit = None;
        let result = admit_batch(actor, batch, policy, now, history, |event| {
            audit = Some(event);
            true
        });
        let expected = match result {
            Ok(()) => AuditSummary::Admitted {
                count: batch.revisions.len(),
            },
            Err(error) => AuditSummary::Denied(error),
        };
        assert_eq!(audit, Some(expected));
        result
    }

    #[test]
    fn only_direct_owner_or_explicit_prune_admin_before_diagnostics() {
        for actor in [11, 12] {
            assert_eq!(
                check(access(actor), request(&[3, 1]), POLICY, 10, HISTORY),
                Ok(())
            );
        }
        for actor in [
            access(0),
            access(13),
            Access {
                tenant_id: None,
                ..access(11)
            },
            Access {
                tenant_id: Some(8),
                ..access(12)
            },
            Access {
                guest: true,
                ..access(11)
            },
            Access {
                impersonated: true,
                ..access(12)
            },
            Access {
                agent: true,
                ..access(12)
            },
            Access {
                acl: None,
                ..access(11)
            },
            Access {
                acl: Some(PageAcl { owner_id: 0, ..ACL }),
                ..access(12)
            },
            Access {
                acl: Some(PageAcl {
                    prune_admin_id: None,
                    ..ACL
                }),
                ..access(12)
            },
        ] {
            assert_eq!(
                check(actor, request(&[]), POLICY, -1, HISTORY),
                Err(PruneError::Forbidden)
            );
        }
    }

    #[test]
    fn matching_zero_identifiers_never_authorize() {
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                notebook_id: [0; 16],
                ..SCOPE
            },
            Scope {
                page_id: [0; 16],
                ..SCOPE
            },
        ] {
            let actor = Access {
                tenant_id: Some(scope.tenant_id),
                acl: Some(PageAcl { scope, ..ACL }),
                ..access(11)
            };
            assert_eq!(actor.require_direct_user(scope), Err(PruneError::Forbidden));
        }
    }

    #[test]
    fn acl_snapshot_and_every_version_must_match_all_scope_fields() {
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                notebook_id: [1; 16],
                ..SCOPE
            },
            Scope {
                page_id: [2; 16],
                ..SCOPE
            },
        ] {
            let actor = Access {
                acl: Some(PageAcl { scope, ..ACL }),
                ..access(12)
            };
            let foreign = PageHistory { scope, ..HISTORY };
            let mixed = PageHistory {
                versions: &[
                    Version {
                        scope,
                        ..version(1)
                    },
                    version(90),
                ],
                policy: Some(Policy::LegalHold),
                ..HISTORY
            };
            for (actor, history) in [(actor, HISTORY), (access(11), foreign), (access(12), mixed)] {
                assert_eq!(
                    check(actor, request(&[90]), POLICY, 10, history),
                    Err(PruneError::Forbidden)
                );
            }
        }
    }

    #[test]
    fn head_and_latest_floor_count_real_revisions_even_with_gaps_and_tied_times() {
        for (target, keep_latest, error) in [
            (90, 1, PruneError::ProtectedHead),
            (8, 2, PruneError::KeepLatest),
            (3, 3, PruneError::KeepLatest),
            (1, MAX_REVISIONS, PruneError::KeepLatest),
        ] {
            let policy = PrunePolicy {
                keep_latest,
                ..POLICY
            };
            assert_eq!(
                check(access(12), request(&[target]), policy, 10, HISTORY),
                Err(error)
            );
        }
        let stale = PruneRequest {
            expected_head: 8,
            ..request(&[1])
        };
        assert_eq!(
            check(access(11), stale, POLICY, 10, HISTORY),
            Err(PruneError::StaleHead)
        );
    }

    #[test]
    fn any_protected_target_vetoes_the_whole_batch_for_either_role() {
        for actor in [11, 12] {
            for (policy, error) in [
                (None, PruneError::UnknownProtection),
                (
                    Some(Policy::Retention),
                    PruneError::PolicyBlocked(Policy::Retention),
                ),
                (
                    Some(Policy::LegalHold),
                    PruneError::PolicyBlocked(Policy::LegalHold),
                ),
            ] {
                let page = PageHistory { policy, ..HISTORY };
                let row = PageHistory {
                    versions: &[
                        Version {
                            policy,
                            ..version(1)
                        },
                        version(3),
                        version(8),
                        version(90),
                    ],
                    ..HISTORY
                };
                for history in [page, row] {
                    assert_eq!(
                        check(access(actor), request(&[3, 1]), POLICY, 10, history),
                        Err(error)
                    );
                }
            }
            for (pinned, error) in [
                (None, PruneError::UnknownProtection),
                (Some(true), PruneError::Pinned),
            ] {
                let history = PageHistory {
                    versions: &[
                        Version {
                            pinned,
                            ..version(1)
                        },
                        version(3),
                        version(8),
                        version(90),
                    ],
                    ..HISTORY
                };
                assert_eq!(
                    check(access(actor), request(&[3, 1]), POLICY, 10, history),
                    Err(error)
                );
            }
        }
    }

    #[test]
    fn invalid_policy_and_batches_never_get_clamped_or_truncated() {
        for policy in [
            PrunePolicy {
                keep_latest: 0,
                ..POLICY
            },
            PrunePolicy {
                keep_latest: MAX_REVISIONS + 1,
                ..POLICY
            },
            PrunePolicy {
                max_batch_count: 0,
                ..POLICY
            },
            PrunePolicy {
                max_batch_count: MAX_BATCH_COUNT + 1,
                ..POLICY
            },
            PrunePolicy {
                grace_secs: 0,
                ..POLICY
            },
            PrunePolicy {
                grace_secs: -1,
                ..POLICY
            },
        ] {
            assert_eq!(
                check(access(11), request(&[1]), policy, 10, HISTORY),
                Err(PruneError::InvalidPolicy)
            );
        }
        for ids in [&[] as &[i64], &[1, 3, 8]] {
            assert_eq!(
                check(access(11), request(ids), POLICY, 10, HISTORY),
                Err(PruneError::CountLimit)
            );
        }
        for ids in [[1, 1], [0, 1], [1, 2], [1, -1]] {
            assert_eq!(
                check(access(11), request(&ids), POLICY, 10, HISTORY),
                Err(PruneError::InvalidBatch)
            );
        }
    }

    #[test]
    fn hard_batch_and_history_limits() -> Result<(), Box<dyn std::error::Error>> {
        let policy = PrunePolicy {
            max_batch_count: MAX_BATCH_COUNT,
            ..POLICY
        };
        let head = i64::try_from(MAX_REVISIONS)?;
        let batch = i64::try_from(MAX_BATCH_COUNT)?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(MAX_REVISIONS + 1)?;
        rows.extend((1..=head).map(version));
        let mut ids = Vec::new();
        ids.try_reserve_exact(MAX_BATCH_COUNT + 1)?;
        ids.extend(1..=batch);
        let run = |versions: &[Version], revisions: &[i64]| {
            let history = PageHistory {
                versions,
                head_revision: head,
                ..HISTORY
            };
            let batch = PruneRequest {
                expected_head: head,
                ..request(revisions)
            };
            check(access(11), batch, policy, 10, history)
        };
        assert_eq!(run(&rows, &ids), Ok(()));
        ids.push(batch + 1);
        assert_eq!(run(&rows, &ids), Err(PruneError::CountLimit));
        rows.push(version(head + 1));
        assert_eq!(run(&rows, &[1]), Err(PruneError::CountLimit));
        Ok(())
    }

    #[test]
    fn missing_head_duplicate_and_unsorted_history_fail_closed() {
        for versions in [
            &[] as &[Version],
            &[version(1), version(3)],
            &[version(0), version(1), version(90)],
            &[version(1), version(3), version(3), version(90)],
            &[version(1), version(8), version(3), version(90)],
        ] {
            let history = PageHistory {
                versions,
                ..HISTORY
            };
            assert_eq!(
                check(access(12), request(&[1]), POLICY, 10, history),
                Err(PruneError::InvalidHistory)
            );
        }
    }

    #[test]
    fn grace_uses_each_timestamp_and_checked_deadline() {
        for (created_at_utc, now, expected) in [
            (0, -1, Err(PruneError::InvalidTimestamp)),
            (-1, 10, Err(PruneError::InvalidTimestamp)),
            (11, 10, Err(PruneError::InvalidTimestamp)),
            (1, 10, Err(PruneError::GracePeriod)),
            (1, 11, Ok(())),
            (i64::MAX - 10, i64::MAX, Ok(())),
            (i64::MAX - 9, i64::MAX, Err(PruneError::Overflow)),
        ] {
            let history = PageHistory {
                versions: &[
                    version(1),
                    Version {
                        created_at_utc,
                        ..version(3)
                    },
                    version(8),
                    version(90),
                ],
                ..HISTORY
            };
            assert_eq!(
                check(access(11), request(&[1, 3]), POLICY, now, history),
                expected
            );
        }
    }

    #[test]
    fn audit_failure_never_admits_a_batch() {
        let decision = admit_batch(access(11), request(&[1]), POLICY, 10, HISTORY, |event| {
            assert_eq!(event, AuditSummary::Admitted { count: 1 });
            false
        });
        assert_eq!(decision, Err(PruneError::AuditUnavailable));
    }
}
