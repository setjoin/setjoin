//! Preview one tenant's logical recording purge from a complete, trusted snapshot.
//! Use server time and current grants. Never accept policy, approval or protection
//! facts from the request. Recheck all facts under the writer's lock and consume
//! approvals atomically with disposition and audit. Only blob GC can delete bytes.
#![forbid(unsafe_code)]

use crate::retention_gc_planner::{ArchiveConsent, MAX_BATCH_SIZE, MAX_RECORDINGS};
use crate::transcript_retention_plan::LegalHold;
use setjoin_contracts::{
    ids::{ActorId, Generation, RecordingId},
    recording::RecordingState,
};
use std::collections::HashSet;

/// Authenticated executor and live grant for this tenant's automatic purge job.
#[derive(Clone, Copy)]
pub struct PurgeAuthority {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub may_auto_purge: bool,
}

#[derive(Clone, Copy)]
pub struct PurgePolicy {
    pub tenant_id: i64,
    pub retention_secs: i64,
    pub grace_secs: i64,
    pub batch_cap: usize,
}

/// Advance the generation on any change to the recording, applicable policy,
/// protection, classification or purge request. Never reuse it after release.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PurgeTarget {
    pub tenant_id: i64,
    pub recording: RecordingId,
    pub generation: Generation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    DirectUser,
    Guest,
    Impersonation,
    Agent,
}

/// A current, affirmative, unconsumed vote for this exact purge. Project the
/// signer's tenant and origin from their own authenticated user principal.
#[derive(Clone, Copy)]
pub struct Approval {
    pub target: PurgeTarget,
    pub signer_tenant_id: i64,
    pub signer: ActorId,
    pub origin: Origin,
}

impl Approval {
    fn require_direct_user(&self, target: PurgeTarget, executor: ActorId) -> Result<(), PlanError> {
        if self.target != target
            || self.signer_tenant_id != target.tenant_id
            || self.signer == executor
            || self.origin != Origin::DirectUser
        {
            return Err(PlanError::Unauthorized);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RetentionLock {
    Unknown,
    Active,
    Clear,
}

/// Aggregate every applicable hold, dispute and lock, including inherited ones.
/// Supply a pair only when both explicit votes exist. A single vote is pending.
#[derive(Clone, Copy)]
pub struct RecordingSnapshot {
    pub target: PurgeTarget,
    pub created_at_secs: i64,
    pub state: RecordingState,
    pub hold: LegalHold,
    pub consent: ArchiveConsent,
    pub retention_lock: RetentionLock,
    pub pinned: bool,
    pub executive: bool,
    pub approvals: Option<[Approval; 2]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    Unauthorized,
    InvalidPolicy,
    InvalidTime,
    TimestampOverflow,
    TooManyRecordings,
    DuplicateRecording,
    UnknownProtection,
    Capacity,
}

/// Mutually exclusive counts of planned outcomes. No identities or timestamps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditSummary {
    pub protected: usize,
    pub not_ready: usize,
    pub retained: usize,
    pub in_grace: usize,
    pub awaiting_approval: usize,
    pub scheduled: usize,
    pub deferred_by_cap: usize,
}

#[must_use]
pub struct PurgePlan {
    targets: Vec<PurgeTarget>,
    summary: AuditSummary,
}

impl PurgePlan {
    pub fn targets(&self) -> &[PurgeTarget] {
        &self.targets
    }

    pub fn summary(&self) -> AuditSummary {
        self.summary
    }
}

impl RecordingSnapshot {
    fn check_scope(&self, authority: PurgeAuthority) -> Result<(), PlanError> {
        if self.target.tenant_id != authority.tenant_id
            || !(1..=i64::MAX as u64).contains(&self.target.generation.0)
        {
            return Err(PlanError::Unauthorized);
        }
        if let Some([first, second]) = &self.approvals {
            first.require_direct_user(self.target, authority.actor)?;
            second.require_direct_user(self.target, authority.actor)?;
            if first.signer == second.signer {
                return Err(PlanError::Unauthorized);
            }
        }
        Ok(())
    }

    fn deadlines(&self, policy: PurgePolicy, now_secs: i64) -> Result<(i64, i64), PlanError> {
        if !(0..=now_secs).contains(&self.created_at_secs) {
            return Err(PlanError::InvalidTime);
        }
        let expires = self
            .created_at_secs
            .checked_add(policy.retention_secs)
            .ok_or(PlanError::TimestampOverflow)?;
        let purge_at = expires
            .checked_add(policy.grace_secs)
            .ok_or(PlanError::TimestampOverflow)?;
        Ok((expires, purge_at))
    }
}

/// Preserve the tenant's scan order. Only eligible recordings consume slots.
/// Validate even rows beyond the cap. Any error discards the complete plan.
///
/// For every supplied vote, `verify_approval` must confirm the live vote for
/// this target and signer, matching user and admin principals, and the exact
/// global permission after separation-of-duties checks. It must be read-only.
pub fn plan_auto_purge(
    authority: PurgeAuthority,
    policy: PurgePolicy,
    now_secs: i64,
    recordings: &[RecordingSnapshot],
    mut verify_approval: impl FnMut(PurgeTarget, ActorId, &'static str) -> bool,
) -> Result<PurgePlan, PlanError> {
    if authority.tenant_id <= 0
        || !authority.may_auto_purge
        || policy.tenant_id != authority.tenant_id
    {
        return Err(PlanError::Unauthorized);
    }
    if now_secs < 0 {
        return Err(PlanError::InvalidTime);
    }
    if policy.retention_secs <= 0
        || policy.grace_secs <= 0
        || !(1..=MAX_BATCH_SIZE).contains(&policy.batch_cap)
    {
        return Err(PlanError::InvalidPolicy);
    }
    if recordings.len() > MAX_RECORDINGS {
        return Err(PlanError::TooManyRecordings);
    }
    for row in recordings {
        row.check_scope(authority)?;
    }
    policy
        .retention_secs
        .checked_add(policy.grace_secs)
        .ok_or(PlanError::TimestampOverflow)?;

    let mut seen = HashSet::new();
    seen.try_reserve(recordings.len())
        .map_err(|_| PlanError::Capacity)?;
    let mut targets = Vec::new();
    targets
        .try_reserve_exact(policy.batch_cap.min(recordings.len()))
        .map_err(|_| PlanError::Capacity)?;
    let mut summary = AuditSummary::default();
    for row in recordings {
        let (expires, purge_at) = row.deadlines(policy, now_secs)?;
        if row.hold == LegalHold::Unknown
            || row.consent == ArchiveConsent::Unknown
            || row.retention_lock == RetentionLock::Unknown
        {
            return Err(PlanError::UnknownProtection);
        }
        if !seen.insert(row.target.recording) {
            return Err(PlanError::DuplicateRecording);
        }
        let count = if row.hold != LegalHold::Clear
            || row.consent != ArchiveConsent::Clear
            || row.retention_lock != RetentionLock::Clear
        {
            &mut summary.protected
        } else if row.state != RecordingState::Ready {
            &mut summary.not_ready
        } else if now_secs < expires {
            &mut summary.retained
        } else if now_secs < purge_at {
            &mut summary.in_grace
        } else if (row.pinned || row.executive) && row.approvals.is_none() {
            &mut summary.awaiting_approval
        } else if targets.len() >= policy.batch_cap {
            &mut summary.deferred_by_cap
        } else {
            targets.push(row.target);
            &mut summary.scheduled
        };
        *count = count.checked_add(1).ok_or(PlanError::Capacity)?;
    }

    // No grant lookups until the complete batch has passed local validation.
    for row in recordings {
        if let Some(votes) = &row.approvals {
            for vote in votes {
                if !verify_approval(row.target, vote.signer, "compliance.write") {
                    return Err(PlanError::Unauthorized);
                }
            }
        }
    }
    Ok(PurgePlan { targets, summary })
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: PurgePolicy = PurgePolicy {
        tenant_id: 700_001,
        retention_secs: 60,
        grace_secs: 10,
        batch_cap: 2,
    };
    const CREATED: i64 = 800_002;
    const EXPIRES: i64 = CREATED + POLICY.retention_secs;
    const DUE: i64 = EXPIRES + POLICY.grace_secs;

    fn authority() -> PurgeAuthority {
        PurgeAuthority {
            tenant_id: POLICY.tenant_id,
            actor: ActorId::new(900_003).unwrap(),
            may_auto_purge: true,
        }
    }

    fn recording(id: i64) -> RecordingSnapshot {
        RecordingSnapshot {
            target: PurgeTarget {
                tenant_id: POLICY.tenant_id,
                recording: RecordingId::new(id).unwrap(),
                generation: Generation(4),
            },
            created_at_secs: CREATED,
            state: RecordingState::Ready,
            hold: LegalHold::Clear,
            consent: ArchiveConsent::Clear,
            retention_lock: RetentionLock::Clear,
            pinned: false,
            executive: false,
            approvals: None,
        }
    }

    fn votes(target: PurgeTarget) -> [Approval; 2] {
        [500_004, 500_005].map(|id| Approval {
            target,
            signer_tenant_id: target.tenant_id,
            signer: ActorId::new(id).unwrap(),
            origin: Origin::DirectUser,
        })
    }

    fn preview(
        auth: PurgeAuthority,
        policy: PurgePolicy,
        now: i64,
        rows: &[RecordingSnapshot],
    ) -> Result<PurgePlan, PlanError> {
        plan_auto_purge(auth, policy, now, rows, |_, _, permission| {
            permission == "compliance.write"
        })
    }

    fn plan(rows: &[RecordingSnapshot]) -> Result<PurgePlan, PlanError> {
        preview(authority(), POLICY, DUE, rows)
    }

    #[test]
    fn retention_and_grace_run_from_creation_and_include_the_deadline() -> Result<(), PlanError> {
        let row = recording(1);
        for now in [CREATED, EXPIRES - 1, EXPIRES, DUE - 1, DUE, DUE + 1] {
            let result = preview(authority(), POLICY, now, &[row])?;
            assert_eq!(result.targets().len(), usize::from(now >= DUE));
            assert_eq!(
                result.summary(),
                AuditSummary {
                    retained: usize::from(now < EXPIRES),
                    in_grace: usize::from((EXPIRES..DUE).contains(&now)),
                    scheduled: usize::from(now >= DUE),
                    ..AuditSummary::default()
                }
            );
        }
        Ok(())
    }

    #[test]
    fn protection_always_vetoes_even_with_two_approvals() -> Result<(), PlanError> {
        let mut row = recording(1);
        row.pinned = true;
        row.executive = true;
        row.approvals = Some(votes(row.target));
        for blocked in [
            RecordingSnapshot {
                hold: LegalHold::Active,
                ..row
            },
            RecordingSnapshot {
                consent: ArchiveConsent::Disputed,
                ..row
            },
            RecordingSnapshot {
                retention_lock: RetentionLock::Active,
                ..row
            },
        ] {
            let result = preview(authority(), POLICY, i64::MAX, &[blocked])?;
            assert!(result.targets().is_empty());
            assert_eq!(result.summary().protected, 1);
        }
        for state in [
            RecordingState::Requested,
            RecordingState::Active,
            RecordingState::Stopping,
            RecordingState::PendingIngest,
            RecordingState::Failed,
        ] {
            let result = plan(&[RecordingSnapshot { state, ..row }])?;
            assert!(result.targets().is_empty());
            assert_eq!(result.summary().not_ready, 1);
        }
        Ok(())
    }

    #[test]
    fn each_sensitive_class_requires_both_votes() -> Result<(), PlanError> {
        for (pinned, executive) in [(true, false), (false, true), (true, true)] {
            let mut row = RecordingSnapshot {
                pinned,
                executive,
                ..recording(1)
            };
            let pending = plan(&[row])?;
            assert!(pending.targets().is_empty());
            assert_eq!(pending.summary().awaiting_approval, 1);
            row.approvals = Some(votes(row.target));
            assert!(preview(authority(), POLICY, DUE - 1, &[row])?
                .targets()
                .is_empty());
            assert!(plan(&[row])?.targets() == [row.target]);
        }
        Ok(())
    }

    #[test]
    fn reject_self_duplicate_indirect_and_misbound_votes() {
        let mut row = recording(1);
        row.pinned = true;
        let [first, second] = votes(row.target);
        for invalid in [
            first,
            Approval {
                signer: authority().actor,
                ..second
            },
            Approval {
                origin: Origin::Guest,
                ..second
            },
            Approval {
                origin: Origin::Agent,
                ..second
            },
            Approval {
                origin: Origin::Impersonation,
                ..second
            },
            Approval {
                signer_tenant_id: 2,
                ..second
            },
            Approval {
                target: recording(2).target,
                ..second
            },
            Approval {
                target: PurgeTarget {
                    generation: Generation(3),
                    ..row.target
                },
                ..second
            },
            Approval {
                target: PurgeTarget {
                    tenant_id: 2,
                    ..row.target
                },
                ..second
            },
        ] {
            for pair in [[first, invalid], [invalid, first]] {
                row.approvals = Some(pair);
                let denied =
                    plan_auto_purge(authority(), POLICY, DUE, &[row], |_, _, _| unreachable!());
                assert_eq!(denied.err(), Some(PlanError::Unauthorized));
            }
        }
    }

    #[test]
    fn both_live_votes_need_global_write_and_only_after_complete_preflight() {
        let mut row = recording(1);
        row.executive = true;
        let pair = votes(row.target);
        row.approvals = Some(pair);
        for revoked in pair {
            let denied = plan_auto_purge(
                authority(),
                POLICY,
                DUE,
                &[row],
                |target, signer, required| {
                    assert!(target == row.target);
                    assert_eq!(required, "compliance.write");
                    signer != revoked.signer
                },
            );
            assert_eq!(denied.err(), Some(PlanError::Unauthorized));
        }
        let mut invalid = recording(2);
        invalid.created_at_secs = i64::MAX;
        let denied = plan_auto_purge(
            authority(),
            POLICY,
            i64::MAX,
            &[row, invalid],
            |_, _, _| unreachable!(),
        );
        assert_eq!(denied.err(), Some(PlanError::TimestampOverflow));
    }

    #[test]
    fn cap_counts_only_eligible_rows_and_audit_is_aggregate() -> Result<(), PlanError> {
        let mut held = recording(1);
        held.hold = LegalHold::Active;
        let mut pending = recording(2);
        pending.executive = true;
        let mut first = recording(400_006);
        first.pinned = true;
        first.approvals = Some(votes(first.target));
        let second = recording(3);
        let result = plan(&[held, first, pending, second, recording(4)])?;
        assert!(result.targets() == [first.target, second.target]);
        let summary = result.summary();
        assert_eq!(
            summary,
            AuditSummary {
                protected: 1,
                awaiting_approval: 1,
                scheduled: 2,
                deferred_by_cap: 1,
                ..AuditSummary::default()
            }
        );
        let audit = format!("{summary:?}");
        for sensitive in [
            POLICY.tenant_id,
            CREATED,
            DUE,
            authority().actor.get(),
            400_006,
            500_004,
            500_005,
        ] {
            assert!(!audit.contains(&sensitive.to_string()));
        }
        Ok(())
    }

    #[test]
    fn unauthorized_scope_precedes_any_metadata_error() {
        for auth in [
            PurgeAuthority {
                tenant_id: 0,
                ..authority()
            },
            PurgeAuthority {
                tenant_id: 2,
                ..authority()
            },
            PurgeAuthority {
                may_auto_purge: false,
                ..authority()
            },
        ] {
            assert_eq!(
                preview(auth, POLICY, -1, &[]).err(),
                Some(PlanError::Unauthorized)
            );
        }
        let mut invalid = recording(1);
        invalid.created_at_secs = -1;
        let mut tail = recording(3);
        for generation in [0, i64::MAX as u64 + 1] {
            tail.target.generation = Generation(generation);
            assert_eq!(plan(&[invalid, tail]).err(), Some(PlanError::Unauthorized));
        }
        tail = recording(3);
        tail.target.tenant_id = 2;
        assert_eq!(
            plan(&[invalid, recording(2), tail]).err(),
            Some(PlanError::Unauthorized)
        );
    }

    #[test]
    fn invalid_tail_discards_even_a_full_batch() {
        let row = recording(3);
        let error = |tail| plan(&[recording(1), recording(2), tail]).err();
        for unknown in [
            RecordingSnapshot {
                hold: LegalHold::Unknown,
                ..row
            },
            RecordingSnapshot {
                consent: ArchiveConsent::Unknown,
                ..row
            },
            RecordingSnapshot {
                retention_lock: RetentionLock::Unknown,
                ..row
            },
        ] {
            assert_eq!(error(unknown), Some(PlanError::UnknownProtection));
        }
        let mut duplicate = recording(1);
        duplicate.hold = LegalHold::Active;
        assert_eq!(error(duplicate), Some(PlanError::DuplicateRecording));
        for created_at_secs in [-1, DUE + 1] {
            assert_eq!(
                error(RecordingSnapshot {
                    created_at_secs,
                    ..row
                }),
                Some(PlanError::InvalidTime)
            );
        }
    }

    #[test]
    fn reject_invalid_clock_policy_and_both_addition_overflows() -> Result<(), PlanError> {
        let run = |policy| preview(authority(), policy, DUE, &[]).err();
        assert_eq!(
            preview(authority(), POLICY, -1, &[]).err(),
            Some(PlanError::InvalidTime)
        );
        for n in [-1, 0] {
            assert_eq!(
                run(PurgePolicy {
                    retention_secs: n,
                    ..POLICY
                }),
                Some(PlanError::InvalidPolicy)
            );
            assert_eq!(
                run(PurgePolicy {
                    grace_secs: n,
                    ..POLICY
                }),
                Some(PlanError::InvalidPolicy)
            );
        }
        for batch_cap in [0, MAX_BATCH_SIZE + 1, usize::MAX] {
            assert_eq!(
                run(PurgePolicy {
                    batch_cap,
                    ..POLICY
                }),
                Some(PlanError::InvalidPolicy)
            );
        }
        assert_eq!(
            run(PurgePolicy {
                retention_secs: i64::MAX,
                ..POLICY
            }),
            Some(PlanError::TimestampOverflow)
        );
        let at_max = |created_at_secs| {
            let row = RecordingSnapshot {
                created_at_secs,
                ..recording(1)
            };
            preview(authority(), POLICY, i64::MAX, &[row])
        };
        let latest_expiry = i64::MAX - POLICY.retention_secs;
        for created in [i64::MAX, latest_expiry] {
            assert_eq!(at_max(created).err(), Some(PlanError::TimestampOverflow));
        }
        assert_eq!(
            at_max(latest_expiry - POLICY.grace_secs)?.targets().len(),
            1
        );
        Ok(())
    }

    #[test]
    fn hard_limits_bound_the_entire_scan_and_each_tenant_batch() -> Result<(), PlanError> {
        let policy = PurgePolicy {
            batch_cap: MAX_BATCH_SIZE,
            ..POLICY
        };
        let mut rows: Vec<_> = (1..=MAX_RECORDINGS).map(|n| recording(n as i64)).collect();
        let result = preview(authority(), policy, DUE, &rows)?;
        assert_eq!(result.targets().len(), MAX_BATCH_SIZE);
        assert_eq!(
            result.summary().deferred_by_cap,
            MAX_RECORDINGS - MAX_BATCH_SIZE
        );
        rows.push(recording(1));
        assert_eq!(plan(&rows).err(), Some(PlanError::TooManyRecordings));
        assert!(plan(&[])?.targets().is_empty());
        Ok(())
    }
}
