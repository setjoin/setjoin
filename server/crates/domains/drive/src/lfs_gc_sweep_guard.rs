//! In-memory sweep planning for one tenant's Git LFS payloads. Supply the
//! verified tenant separately from a consistent storage and index snapshot.
//! Resolve Git pointers through the full retained graph before aggregating by
//! bare SHA-256. A failed or partial traversal means the index is unavailable.
//! Global blob GC must recheck ownership, references, uploads and holds under
//! lock before deleting any bytes. This module performs no I/O.
#![forbid(unsafe_code)]

use crate::{git_blob_gc_plan::BlobDigest, lfs_multipart_plan::GcReference};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BLOBS: usize = 65_536;
pub const MAX_UPLOADS: usize = 65_536;
pub const MAX_BATCH_DELETES: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LfsBlob {
    pub tenant_id: i64,
    /// Storage creation time in Unix seconds, independent of commit dates.
    pub created_at_secs: u64,
}

/// Global ownership of the physical digest, including other tenants' claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    Exclusive(i64),
    Shared,
    Unknown,
}

/// Union across all repositories and aliases, including held versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobReferences {
    pub active_ref: bool,
    pub git_history: bool,
    pub trash: bool,
    /// Only an explicit Some(false) clears the hold check.
    pub legal_hold: Option<bool>,
    pub ownership: Ownership,
}

pub struct SweepIndex<'a> {
    pub tenant_id: i64,
    /// Exactly one complete row per inventory digest, even for orphans.
    pub references: Option<&'a BTreeMap<BlobDigest, BlobReferences>>,
    /// All sessions from MultipartUpload::gc_reference, including expiries
    /// through the grace window. Use None for an incomplete read.
    pub multipart: Option<&'a [GcReference]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepError {
    InvalidTenant,
    CrossTenant,
    MissingIndex,
    UnknownHold,
    UnknownOwnership,
    InvalidGrace,
    InvalidBatchSize,
    InputLimit,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SweepPlan {
    pub tenant_id: i64,
    pub pinned: BTreeSet<BlobDigest>,
    /// Unique orphans in ascending digest order, scoped to tenant_id.
    pub sweep_candidates: Vec<BlobDigest>,
    pub has_more_orphans: bool,
}

fn within_grace(now_secs: u64, since_secs: u64, grace_secs: u64) -> bool {
    now_secs
        .checked_sub(since_secs)
        .is_none_or(|age| age < grace_secs)
}

/// Active sessions always pin. Both creation and the last session expiry
/// must be at least grace_secs old. Clock rollback extends protection.
/// Validate the entire snapshot even when the batch fills early.
pub fn plan_sweep(
    tenant_id: i64,
    inventory: &BTreeMap<BlobDigest, LfsBlob>,
    index: SweepIndex<'_>,
    now_secs: u64,
    grace_secs: u64,
    max_deletes: usize,
) -> Result<SweepPlan, SweepError> {
    if tenant_id <= 0 {
        return Err(SweepError::InvalidTenant);
    }
    if index.tenant_id != tenant_id {
        return Err(SweepError::CrossTenant);
    }
    if grace_secs == 0 {
        return Err(SweepError::InvalidGrace);
    }
    if !(1..=MAX_BATCH_DELETES).contains(&max_deletes) {
        return Err(SweepError::InvalidBatchSize);
    }
    let references = index.references.ok_or(SweepError::MissingIndex)?;
    let uploads = index.multipart.ok_or(SweepError::MissingIndex)?;
    if inventory.len() > MAX_BLOBS || references.len() > MAX_BLOBS || uploads.len() > MAX_UPLOADS {
        return Err(SweepError::InputLimit);
    }
    if inventory.len() != references.len() {
        return Err(SweepError::MissingIndex);
    }

    let mut plan = SweepPlan {
        tenant_id,
        pinned: BTreeSet::new(),
        sweep_candidates: Vec::new(),
        has_more_orphans: false,
    };
    for &upload in uploads {
        let digest = match upload {
            GcReference::InFlight(oid) => oid,
            GcReference::Expired {
                oid,
                expires_at_secs,
                ..
            } if within_grace(now_secs, expires_at_secs, grace_secs) => oid,
            GcReference::Expired { .. } => continue,
        };
        // A staged upload can precede its first canonical storage row.
        if inventory.contains_key(&digest) {
            plan.pinned.insert(digest);
        }
    }

    for (&digest, blob) in inventory {
        if blob.tenant_id != tenant_id {
            return Err(SweepError::CrossTenant);
        }
        let refs = references.get(&digest).ok_or(SweepError::MissingIndex)?;
        let held = refs.legal_hold.ok_or(SweepError::UnknownHold)?;
        let shared = match refs.ownership {
            Ownership::Exclusive(owner) if owner != tenant_id => {
                return Err(SweepError::CrossTenant)
            }
            Ownership::Exclusive(_) => false,
            Ownership::Shared => true,
            Ownership::Unknown => return Err(SweepError::UnknownOwnership),
        };
        if shared
            || held
            || refs.active_ref
            || refs.git_history
            || refs.trash
            || within_grace(now_secs, blob.created_at_secs, grace_secs)
        {
            plan.pinned.insert(digest);
        } else if !plan.pinned.contains(&digest) {
            if plan.sweep_candidates.len() < max_deletes {
                plan.sweep_candidates.push(digest);
            } else {
                plan.has_more_orphans = true;
            }
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::OperationId;

    const TENANT: i64 = 7;
    const OTHER: i64 = 8;
    const OLD: LfsBlob = LfsBlob {
        tenant_id: TENANT,
        created_at_secs: 1,
    };
    const CLEAR: BlobReferences = BlobReferences {
        active_ref: false,
        git_history: false,
        trash: false,
        legal_hold: Some(false),
        ownership: Ownership::Exclusive(TENANT),
    };

    fn index(references: &BTreeMap<BlobDigest, BlobReferences>) -> SweepIndex<'_> {
        SweepIndex {
            tenant_id: TENANT,
            references: Some(references),
            multipart: Some(&[]),
        }
    }

    fn expired(n: u8, expires_at_secs: u64) -> GcReference {
        GcReference::Expired {
            upload_id: OperationId([n; 16]),
            oid: [n; 32],
            expires_at_secs,
        }
    }

    #[test]
    fn each_retention_reason_pins_the_physical_digest() {
        let inventory = (1..=6).map(|n| ([n; 32], OLD)).collect();
        let mut active = CLEAR;
        active.active_ref = true;
        let mut history = CLEAR;
        history.git_history = true;
        let mut trash = CLEAR;
        trash.trash = true;
        let mut held = CLEAR;
        held.legal_hold = Some(true);
        let mut shared = CLEAR;
        shared.ownership = Ownership::Shared;
        let refs = BTreeMap::from([
            ([1; 32], active),
            ([2; 32], history),
            ([3; 32], trash),
            ([4; 32], held),
            ([5; 32], shared),
            ([6; 32], CLEAR),
        ]);
        let plan = plan_sweep(TENANT, &inventory, index(&refs), 100, 10, 1).unwrap();
        assert_eq!(plan.tenant_id, TENANT);
        assert_eq!(plan.pinned, (1..=5).map(|n| [n; 32]).collect());
        assert_eq!(plan.sweep_candidates, [[6; 32]]);
        assert!(!plan.has_more_orphans);
    }

    #[test]
    fn active_upload_wins_over_expired_sessions_in_either_order() {
        let inventory = (1..=4).map(|n| ([n; 32], OLD)).collect();
        let refs = (1..=4).map(|n| ([n; 32], CLEAR)).collect();
        let mut uploads = [
            GcReference::InFlight([1; 32]),
            expired(1, 10),
            expired(2, 91),
            expired(3, 90),
            expired(4, u64::MAX),
            GcReference::InFlight([5; 32]),
        ];
        let run = |sessions: &[GcReference]| {
            let snapshot = SweepIndex {
                multipart: Some(sessions),
                ..index(&refs)
            };
            plan_sweep(TENANT, &inventory, snapshot, 100, 10, 10).unwrap()
        };
        let plan = run(&uploads);
        assert_eq!(plan.pinned, BTreeSet::from([[1; 32], [2; 32], [4; 32]]));
        assert_eq!(plan.sweep_candidates, [[3; 32]]);
        uploads.reverse();
        assert_eq!(run(&uploads), plan);
    }

    #[test]
    fn creation_grace_is_checked_even_with_no_uploads() {
        let inventory = [90, 91, u64::MAX].map(|created_at_secs| LfsBlob {
            created_at_secs,
            ..OLD
        });
        let blobs = (1..=3).map(|n| [n; 32]).zip(inventory).collect();
        let refs = (1..=3).map(|n| ([n; 32], CLEAR)).collect();
        let plan = plan_sweep(TENANT, &blobs, index(&refs), 100, 10, 3).unwrap();
        assert_eq!(plan.sweep_candidates, [[1; 32]]);
        assert_eq!(plan.pinned, BTreeSet::from([[2; 32], [3; 32]]));
    }

    #[test]
    fn unavailable_or_mismatched_indexes_never_mean_no_references() {
        let inventory = BTreeMap::from([([1; 32], OLD)]);
        let refs = BTreeMap::from([([1; 32], CLEAR)]);
        let wrong_digest = BTreeMap::from([([2; 32], CLEAR)]);
        let empty = BTreeMap::new();
        for snapshot in [
            SweepIndex {
                references: None,
                ..index(&refs)
            },
            SweepIndex {
                multipart: None,
                ..index(&refs)
            },
            index(&empty),
            index(&wrong_digest),
        ] {
            assert_eq!(
                plan_sweep(TENANT, &inventory, snapshot, 100, 10, 1),
                Err(SweepError::MissingIndex)
            );
        }
    }

    #[test]
    fn unknown_or_foreign_evidence_after_the_cap_invalidates_the_whole_batch() {
        let inventory = BTreeMap::from([([1; 32], OLD), ([2; 32], OLD)]);
        for (legal_hold, ownership, error) in [
            (None, Ownership::Shared, SweepError::UnknownHold),
            (Some(true), Ownership::Unknown, SweepError::UnknownOwnership),
            (
                Some(false),
                Ownership::Exclusive(OTHER),
                SweepError::CrossTenant,
            ),
        ] {
            let last = BlobReferences {
                legal_hold,
                ownership,
                ..CLEAR
            };
            let refs = BTreeMap::from([([1; 32], CLEAR), ([2; 32], last)]);
            assert_eq!(
                plan_sweep(TENANT, &inventory, index(&refs), 100, 10, 1),
                Err(error)
            );
        }
    }

    #[test]
    fn tenant_must_match_both_the_index_and_every_storage_row() {
        let refs = (1..=2).map(|n| ([n; 32], CLEAR)).collect();
        let mut inventory = BTreeMap::from([([1; 32], OLD), ([2; 32], OLD)]);
        let foreign = SweepIndex {
            tenant_id: OTHER,
            ..index(&refs)
        };
        assert_eq!(
            plan_sweep(TENANT, &inventory, foreign, 100, 10, 1),
            Err(SweepError::CrossTenant)
        );
        inventory.insert(
            [2; 32],
            LfsBlob {
                tenant_id: OTHER,
                ..OLD
            },
        );
        assert_eq!(
            plan_sweep(TENANT, &inventory, index(&refs), 100, 10, 1),
            Err(SweepError::CrossTenant)
        );
    }

    #[test]
    fn cap_selects_only_the_first_unique_orphans_in_digest_order() {
        let inventory = (1..=4).rev().map(|n| ([n; 32], OLD)).collect();
        let refs = (1..=4).map(|n| ([n; 32], CLEAR)).collect();
        let uploads = [GcReference::InFlight([2; 32]); 2];
        let snapshot = SweepIndex {
            multipart: Some(&uploads),
            ..index(&refs)
        };
        let plan = plan_sweep(TENANT, &inventory, snapshot, 100, 10, 2).unwrap();
        assert_eq!(plan.sweep_candidates, [[1; 32], [3; 32]]);
        assert_eq!(plan.pinned, BTreeSet::from([[2; 32]]));
        assert!(plan.has_more_orphans);
    }

    #[test]
    fn reject_invalid_policy_and_oversized_inputs_before_marking() {
        let refs = BTreeMap::new();
        let inventory = BTreeMap::new();
        for (tenant, grace, cap, error) in [
            (0, 10, 1, SweepError::InvalidTenant),
            (TENANT, 0, 1, SweepError::InvalidGrace),
            (TENANT, 10, 0, SweepError::InvalidBatchSize),
            (
                TENANT,
                10,
                MAX_BATCH_DELETES + 1,
                SweepError::InvalidBatchSize,
            ),
        ] {
            assert_eq!(
                plan_sweep(tenant, &inventory, index(&refs), 100, grace, cap),
                Err(error)
            );
        }
        let uploads = vec![GcReference::InFlight([1; 32]); MAX_UPLOADS + 1];
        let snapshot = SweepIndex {
            multipart: Some(&uploads),
            ..index(&refs)
        };
        assert_eq!(
            plan_sweep(TENANT, &inventory, snapshot, 100, 10, 1),
            Err(SweepError::InputLimit)
        );
        let oversized = (0..=MAX_BLOBS)
            .map(|n| {
                let mut digest = [0; 32];
                for (byte, value) in digest.iter_mut().zip(n.to_be_bytes()) {
                    *byte = value;
                }
                (digest, OLD)
            })
            .collect();
        assert_eq!(
            plan_sweep(TENANT, &oversized, index(&refs), 100, 10, 1),
            Err(SweepError::InputLimit)
        );
    }
}
