//! All-or-nothing admission for one complete incremental DirSync window.
//! Enforce the same budgets while reading, across all pages. Never split a
//! refused window, infer deletions from absence, or advance a partial cookie.
//! Apply only the admitted changes and commit both cookies with them, conditional
//! on the original checkpoint still being current.
#![forbid(unsafe_code)]

use super::dirsync_cookie_plan::{
    Change, Delta, DeltaBatch, DeltaWindow, DirSyncCookie, SyncError, MAX_BATCH_SIZE,
    MAX_TOMBSTONES,
};

pub const MAX_DELTA_BYTES: usize = 8 * 1024 * 1024;

/// Trusted, inclusive limits for this source. Zero unapproved tombstones
/// requires an operator token for every deletion. The planner's absolute
/// object and tombstone ceilings always apply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeltaLimits {
    pub max_objects: usize,
    pub max_bytes: usize,
    pub max_unapproved_tombstones: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeltaError {
    InvalidLimits,
    TooManyObjects,
    InvalidEntrySize,
    TooManyBytes,
    Sync(SyncError),
    ApprovalRequired { tombstones: usize },
    InvalidApproval,
}

/// The exact window reviewed by the operator, from trusted approval storage.
pub struct ApprovedDelta<'a> {
    pub from: DirSyncCookie<'a>,
    pub through_usn: i64,
    pub changes: &'a [Delta<'a>],
}

/// Authenticate and atomically consume a single-use operator grant for this
/// tenant. Check expiry and current operator authority. Return None on any
/// failure, including replay. Never derive the approval from the incoming rows.
pub trait OperatorTokenVerifier {
    fn consume(&mut self, tenant_id: i64, token: &[u8; 32]) -> Option<ApprovedDelta<'_>>;
}

/// The verifier is server-owned. Keep the opaque token out of diagnostics.
pub struct OperatorToken<'a> {
    pub value: &'a [u8; 32],
    pub verifier: &'a mut dyn OperatorTokenVerifier,
}

#[derive(Debug, Eq, PartialEq)]
pub struct AdmittedDelta<'a> {
    pub next: DirSyncCookie<'a>,
    pub objects: usize,
    pub bytes: usize,
    pub tombstones: usize,
    pub approval_used: bool,
}

/// Supply a window from `plan_dirsync` and one measured encoded entry size per
/// change in wire order, including all attributes. The decoder must measure
/// consumed bytes itself, never trust a directory-supplied size attribute.
/// A token is consulted only for an otherwise valid deletion spike. A consumed
/// grant stays spent even when the reviewed window differs or the apply fails.
pub fn admit_delta<'a>(
    window: DeltaWindow<'a>,
    batch: DeltaBatch<'_>,
    entry_bytes: &[usize],
    limits: DeltaLimits,
    operator: Option<OperatorToken<'_>>,
) -> Result<AdmittedDelta<'a>, DeltaError> {
    use DeltaError::*;

    if !(1..=MAX_BATCH_SIZE).contains(&limits.max_objects)
        || !(1..=MAX_DELTA_BYTES).contains(&limits.max_bytes)
        || limits.max_unapproved_tombstones > MAX_TOMBSTONES
    {
        return Err(InvalidLimits);
    }
    let changes = batch.changes;
    if changes.len() > limits.max_objects {
        return Err(TooManyObjects);
    }
    if entry_bytes.len() != changes.len() {
        return Err(InvalidEntrySize);
    }
    let mut bytes = 0_usize;
    let mut tombstones = 0_usize;
    for (delta, &size) in changes.iter().zip(entry_bytes) {
        let dn = match delta.change {
            Change::Upsert { dn } => dn,
            Change::Tombstone { last_known_parent } => {
                tombstones = tombstones.checked_add(1).ok_or(TooManyObjects)?;
                last_known_parent
            }
        };
        // Even a stripped tombstone must carry its GUID and original parent.
        let minimum = dn
            .len()
            .checked_add(delta.object_guid.len())
            .ok_or(InvalidEntrySize)?;
        if size < minimum {
            return Err(InvalidEntrySize);
        }
        bytes = bytes.checked_add(size).ok_or(TooManyBytes)?;
        if bytes > limits.max_bytes {
            return Err(TooManyBytes);
        }
    }

    let from = batch.from;
    let next = window.validate_batch(batch).map_err(Sync)?;
    let approval_used = tombstones > limits.max_unapproved_tombstones;
    if approval_used {
        let operator = operator.ok_or(ApprovalRequired { tombstones })?;
        if *operator.value == [0; 32] {
            return Err(InvalidApproval);
        }
        let approved = operator
            .verifier
            .consume(from.tenant_id, operator.value)
            .ok_or(InvalidApproval)?;
        if approved.from != from
            || approved.through_usn != next.highest_usn
            || approved.changes != changes
        {
            return Err(InvalidApproval);
        }
    }
    Ok(AdmittedDelta {
        next,
        objects: changes.len(),
        bytes,
        tombstones,
        approval_used,
    })
}

#[cfg(test)]
mod tests {
    use super::{DeltaError::*, *};
    use crate::dirsync_cookie_plan::{plan_dirsync, DirSyncSource, ResyncReason};

    const SOURCE: DirSyncSource<'static> = DirSyncSource {
        tenant_id: 7,
        base_dn: "OU=People,DC=example,DC=org",
        dc_invocation_id: [1; 16],
        highest_committed_usn: 2_000,
    };
    const FROM: DirSyncCookie<'static> = DirSyncCookie {
        tenant_id: SOURCE.tenant_id,
        base_dn: SOURCE.base_dn,
        dc_invocation_id: SOURCE.dc_invocation_id,
        highest_usn: 40,
        issued_at: 100,
    };
    const LIMITS: DeltaLimits = DeltaLimits {
        max_objects: 2,
        max_bytes: 256,
        max_unapproved_tombstones: 1,
    };
    const LIVE: Delta<'static> = Delta {
        tenant_id: SOURCE.tenant_id,
        object_guid: [2; 16],
        usn_changed: 41,
        change: Change::Upsert {
            dn: "CN=Ada,OU=People,DC=example,DC=org",
        },
    };
    const DELETED: Delta<'static> = Delta {
        object_guid: [3; 16],
        usn_changed: 48,
        change: Change::Tombstone {
            last_known_parent: SOURCE.base_dn,
        },
        ..LIVE
    };
    const SPIKE: [Delta<'static>; 2] = [
        Delta {
            change: DELETED.change,
            ..LIVE
        },
        DELETED,
    ];

    fn batch<'a>(changes: &'a [Delta<'a>]) -> DeltaBatch<'a> {
        DeltaBatch {
            from: FROM,
            through_usn: SOURCE.highest_committed_usn,
            dc_invocation_id: SOURCE.dc_invocation_id,
            complete: true,
            changes,
        }
    }

    fn check(
        batch: DeltaBatch<'_>,
        sizes: &[usize],
        limits: DeltaLimits,
        token: Option<OperatorToken<'_>>,
    ) -> Result<AdmittedDelta<'static>, DeltaError> {
        let window = plan_dirsync(SOURCE, Some(FROM), 110, 60).map_err(Sync)?;
        admit_delta(window, batch, sizes, limits, token)
    }

    struct Grants(Option<ApprovedDelta<'static>>);

    impl OperatorTokenVerifier for Grants {
        fn consume(&mut self, tenant_id: i64, token: &[u8; 32]) -> Option<ApprovedDelta<'_>> {
            assert_eq!(tenant_id, SOURCE.tenant_id);
            assert_ne!(token, &[0; 32]);
            if token != &[9; 32] {
                return None;
            }
            self.0.take()
        }
    }

    impl Grants {
        fn token(&mut self) -> Option<OperatorToken<'_>> {
            Some(OperatorToken {
                value: &[9; 32],
                verifier: self,
            })
        }
    }

    const APPROVED: ApprovedDelta<'static> = ApprovedDelta {
        from: FROM,
        through_usn: SOURCE.highest_committed_usn,
        changes: &SPIKE,
    };

    #[test]
    fn inclusive_limits_and_empty_completed_windows_advance_over_gaps() -> Result<(), DeltaError> {
        let next = DirSyncCookie {
            highest_usn: SOURCE.highest_committed_usn,
            issued_at: 110,
            ..FROM
        };
        let mut grants = Grants(Some(APPROVED));
        assert_eq!(
            check(batch(&[LIVE, DELETED]), &[160, 96], LIMITS, grants.token())?,
            AdmittedDelta {
                next,
                objects: 2,
                bytes: 256,
                tombstones: 1,
                approval_used: false,
            }
        );
        assert!(grants.0.is_some());
        assert_eq!(check(batch(&[]), &[], LIMITS, None)?.next, next);
        Ok(())
    }

    #[test]
    fn refuses_invalid_policy_even_for_empty_batches() {
        for limits in [
            DeltaLimits {
                max_objects: 0,
                ..LIMITS
            },
            DeltaLimits {
                max_objects: MAX_BATCH_SIZE + 1,
                ..LIMITS
            },
            DeltaLimits {
                max_bytes: 0,
                ..LIMITS
            },
            DeltaLimits {
                max_bytes: MAX_DELTA_BYTES + 1,
                ..LIMITS
            },
            DeltaLimits {
                max_unapproved_tombstones: MAX_TOMBSTONES + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(check(batch(&[]), &[], limits, None), Err(InvalidLimits));
        }
    }

    #[test]
    fn every_entry_needs_a_plausible_size_and_all_bytes_count() {
        for sizes in [&[128][..], &[128, 128, 128], &[0, 128], &[128, 16]] {
            assert_eq!(
                check(batch(&SPIKE), sizes, LIMITS, None),
                Err(InvalidEntrySize)
            );
        }
        let mut grants = Grants(Some(APPROVED));
        for sizes in [[128, 129], [128, usize::MAX]] {
            assert_eq!(
                check(batch(&SPIKE), &sizes, LIMITS, grants.token()),
                Err(TooManyBytes)
            );
        }
        let one = DeltaLimits {
            max_objects: 1,
            ..LIMITS
        };
        assert_eq!(
            check(batch(&SPIKE), &[128; 2], one, grants.token()),
            Err(TooManyObjects)
        );
        assert!(grants.0.is_some());
    }

    #[test]
    fn spikes_require_an_explicit_single_use_token() -> Result<(), DeltaError> {
        let strict = DeltaLimits {
            max_unapproved_tombstones: 0,
            ..LIMITS
        };
        assert_eq!(
            check(batch(&[DELETED]), &[96], strict, None),
            Err(ApprovalRequired { tombstones: 1 })
        );
        assert_eq!(
            check(batch(&SPIKE), &[128; 2], LIMITS, None),
            Err(ApprovalRequired { tombstones: 2 })
        );
        let mut grants = Grants(Some(APPROVED));
        for value in [&[0; 32], &[8; 32]] {
            let token = OperatorToken {
                value,
                verifier: &mut grants,
            };
            assert_eq!(
                check(batch(&SPIKE), &[128; 2], LIMITS, Some(token)),
                Err(InvalidApproval)
            );
        }
        let result = check(batch(&SPIKE), &[128; 2], LIMITS, grants.token())?;
        assert!(result.approval_used);
        assert_eq!(result.tombstones, 2);
        assert_eq!(result.next.highest_usn, SOURCE.highest_committed_usn);
        assert_eq!(
            check(batch(&SPIKE), &[128; 2], LIMITS, grants.token()),
            Err(InvalidApproval)
        );
        Ok(())
    }

    #[test]
    fn grant_must_match_tenant_checkpoint_upper_bound_and_exact_rows() {
        for grant in [
            ApprovedDelta {
                from: DirSyncCookie {
                    tenant_id: 8,
                    ..FROM
                },
                ..APPROVED
            },
            ApprovedDelta {
                from: DirSyncCookie {
                    highest_usn: 39,
                    ..FROM
                },
                ..APPROVED
            },
            ApprovedDelta {
                through_usn: 1_999,
                ..APPROVED
            },
            ApprovedDelta {
                changes: &[LIVE, DELETED],
                ..APPROVED
            },
            ApprovedDelta {
                changes: &[
                    SPIKE[0],
                    Delta {
                        object_guid: [4; 16],
                        ..DELETED
                    },
                ],
                ..APPROVED
            },
        ] {
            let mut grants = Grants(Some(grant));
            assert_eq!(
                check(batch(&SPIKE), &[128; 2], LIMITS, grants.token()),
                Err(InvalidApproval)
            );
        }
    }

    #[test]
    fn invalid_rows_never_reach_operator_verification() {
        use SyncError::*;
        let mut grants = Grants(Some(APPROVED));
        for (last, reason) in [
            (
                Delta {
                    tenant_id: 8,
                    ..DELETED
                },
                TenantMismatch,
            ),
            (
                Delta {
                    usn_changed: 40,
                    ..DELETED
                },
                UsnRegression,
            ),
            (
                Delta {
                    usn_changed: 41,
                    ..DELETED
                },
                UsnRegression,
            ),
            (
                Delta {
                    usn_changed: 2_001,
                    ..DELETED
                },
                UsnAboveWindow,
            ),
            (
                Delta {
                    object_guid: [0; 16],
                    ..DELETED
                },
                InvalidObjectGuid,
            ),
            (
                Delta {
                    object_guid: LIVE.object_guid,
                    ..DELETED
                },
                DuplicateObject,
            ),
        ] {
            assert_eq!(
                check(batch(&[SPIKE[0], last]), &[128; 2], LIMITS, grants.token()),
                Err(Sync(reason))
            );
        }
        for last_known_parent in [
            "",
            "OU=Other,DC=example,DC=org",
            "CN=Deleted Objects,OU=People,DC=example,DC=org",
        ] {
            let last = Delta {
                change: Change::Tombstone { last_known_parent },
                ..DELETED
            };
            assert_eq!(
                check(batch(&[SPIKE[0], last]), &[128; 2], LIMITS, grants.token()),
                Err(Sync(OutOfScope))
            );
        }
        assert!(grants.0.is_some());
    }

    #[test]
    fn approval_cannot_override_incomplete_or_mismatched_reads() {
        let mut grants = Grants(Some(APPROVED));
        for (read, reason) in [
            (
                DeltaBatch {
                    complete: false,
                    ..batch(&SPIKE)
                },
                SyncError::IncompleteBatch,
            ),
            (
                DeltaBatch {
                    from: DirSyncCookie {
                        tenant_id: 8,
                        ..FROM
                    },
                    ..batch(&SPIKE)
                },
                SyncError::WindowMismatch,
            ),
            (
                DeltaBatch {
                    dc_invocation_id: [2; 16],
                    ..batch(&SPIKE)
                },
                SyncError::FullResyncRequired(ResyncReason::InvocationChanged),
            ),
        ] {
            assert_eq!(
                check(read, &[128; 2], LIMITS, grants.token()),
                Err(Sync(reason))
            );
        }
        assert!(grants.0.is_some());
    }

    #[test]
    fn absolute_ceilings_are_inclusive_and_cannot_be_overridden() -> Result<(), DeltaError> {
        let mut changes: Vec<_> = (41_i64..)
            .take(MAX_BATCH_SIZE)
            .enumerate()
            .map(|(index, usn_changed)| Delta {
                usn_changed,
                object_guid: i128::from(usn_changed).to_be_bytes(),
                change: if index < MAX_TOMBSTONES {
                    DELETED.change
                } else {
                    LIVE.change
                },
                ..DELETED
            })
            .collect();
        let limits = DeltaLimits {
            max_objects: MAX_BATCH_SIZE,
            max_bytes: MAX_DELTA_BYTES,
            max_unapproved_tombstones: MAX_TOMBSTONES,
        };
        let mut sizes = [MAX_DELTA_BYTES / MAX_BATCH_SIZE; MAX_BATCH_SIZE];
        sizes[0] += MAX_DELTA_BYTES % MAX_BATCH_SIZE;
        let admitted = check(batch(&changes), &sizes, limits, None)?;
        assert_eq!(admitted.objects, MAX_BATCH_SIZE);
        assert_eq!(admitted.bytes, MAX_DELTA_BYTES);
        assert_eq!(admitted.tombstones, MAX_TOMBSTONES);

        changes[MAX_TOMBSTONES].change = DELETED.change;
        let mut grants = Grants(Some(APPROVED));
        assert_eq!(
            check(batch(&changes), &sizes, limits, grants.token()),
            Err(Sync(SyncError::TooManyTombstones))
        );
        assert!(grants.0.is_some());
        Ok(())
    }
}
