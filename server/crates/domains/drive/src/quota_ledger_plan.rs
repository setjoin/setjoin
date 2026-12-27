//! In-memory Drive quota projection for one tenant. Supply a consistent
//! snapshot and owner policies from trusted records. A digest grants no
//! access. Reducers must recheck quota and authority at the write boundary.
#![forbid(unsafe_code)]

use crate::git_blob_gc_plan::BlobDigest;
use std::collections::{btree_map::Entry, BTreeMap};

pub const MAX_OWNERS: usize = 4_096;
pub const MAX_REFERENCES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaError {
    InputLimit,
    InvalidIdentity,
    CrossTenant,
    DuplicateOwner,
    UnknownOwner,
    InvalidThresholds,
    NegativeDelta,
    ConflictingSize,
    Overflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub tenant_id: i64,
    pub user_id: i64,
}

impl Owner {
    fn validate(self, tenant_id: i64) -> Result<(), QuotaError> {
        if self.tenant_id != tenant_id {
            return Err(QuotaError::CrossTenant);
        }
        if self.user_id <= 0 {
            return Err(QuotaError::InvalidIdentity);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerQuota {
    pub owner: Owner,
    pub soft_bytes: u64,
    pub hard_bytes: u64,
}

/// Reasons may overlap on a single reference. All false denotes live data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Retention {
    pub legal_hold: bool,
    pub trash: bool,
    pub git_history: bool,
}

/// One logical reference, including each separately charged version or copy.
/// Use the bare storage SHA-256 and full byte length. A signed input lets us
/// reject credits before conversion while admitting the full LFS u64 range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaEntry {
    pub owner: Owner,
    pub digest: BlobDigest,
    pub delta_bytes: i128,
    pub retention: Retention,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub total_bytes: u64,
    /// Union of all retention reasons, already included in total_bytes.
    pub retained_bytes: u64,
    pub legal_hold_bytes: u64,
    pub trash_bytes: u64,
    pub git_history_bytes: u64,
}

fn add(total: &mut u64, bytes: u64) -> Result<(), QuotaError> {
    *total = total.checked_add(bytes).ok_or(QuotaError::Overflow)?;
    Ok(())
}

impl Usage {
    fn record(&mut self, bytes: u64, reasons: Retention) -> Result<(), QuotaError> {
        add(&mut self.total_bytes, bytes)?;
        if reasons.legal_hold || reasons.trash || reasons.git_history {
            add(&mut self.retained_bytes, bytes)?;
        }
        if reasons.legal_hold {
            add(&mut self.legal_hold_bytes, bytes)?;
        }
        if reasons.trash {
            add(&mut self.trash_bytes, bytes)?;
        }
        if reasons.git_history {
            add(&mut self.git_history_bytes, bytes)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[must_use]
pub enum QuotaDecision {
    Allow,
    SoftWarn,
    HardDeny,
}

#[derive(Debug, PartialEq, Eq)]
pub struct OwnerPlan {
    pub quota: OwnerQuota,
    pub logical: Usage,
    pub added_bytes: u64,
}

impl OwnerPlan {
    /// Warn at the soft threshold. Drive permits filling the hard limit exactly.
    pub fn decision(&self) -> QuotaDecision {
        if self.logical.total_bytes > self.quota.hard_bytes {
            QuotaDecision::HardDeny
        } else if self.logical.total_bytes >= self.quota.soft_bytes {
            QuotaDecision::SoftWarn
        } else {
            QuotaDecision::Allow
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct QuotaLedgerPlan {
    pub tenant_id: i64,
    /// Unique referenced bytes within this inventory. A shared digest carries
    /// the union of its protections, even when a live copy also exists.
    pub physical: Usage,
    pub added_physical_bytes: u64,
    pub logical: Usage,
    /// Keyed by user ID in the verified tenant.
    pub owners: BTreeMap<i64, OwnerPlan>,
}

impl QuotaLedgerPlan {
    /// Apply the strictest verdict for owners gaining logical bytes. An
    /// unrelated over-quota owner cannot block another owner's upload.
    pub fn decision(&self) -> QuotaDecision {
        self.owners
            .values()
            .filter(|owner| owner.added_bytes > 0)
            .map(OwnerPlan::decision)
            .max()
            .unwrap_or(QuotaDecision::Allow)
    }
}

/// Project all additions together. Every row charges its owner in full,
/// including held, trashed and historical versions. Supply each reference
/// once with all its reasons. Rebuild the snapshot for releases or moves.
/// A hard denial leaves the projection available for diagnostics only.
pub fn plan_quota_ledger(
    tenant_id: i64,
    quotas: &[OwnerQuota],
    existing: &[QuotaEntry],
    additions: &[QuotaEntry],
) -> Result<QuotaLedgerPlan, QuotaError> {
    if tenant_id <= 0 {
        return Err(QuotaError::InvalidIdentity);
    }
    if quotas.len() > MAX_OWNERS
        || existing
            .len()
            .checked_add(additions.len())
            .is_none_or(|count| count > MAX_REFERENCES)
    {
        return Err(QuotaError::InputLimit);
    }
    let mut owners = BTreeMap::new();
    for &quota in quotas {
        quota.owner.validate(tenant_id)?;
        if quota.soft_bytes > quota.hard_bytes {
            return Err(QuotaError::InvalidThresholds);
        }
        let owner = OwnerPlan {
            quota,
            logical: Usage::default(),
            added_bytes: 0,
        };
        if owners.insert(quota.owner.user_id, owner).is_some() {
            return Err(QuotaError::DuplicateOwner);
        }
    }

    let mut blobs = BTreeMap::new();
    let mut logical = Usage::default();
    let mut added_physical_bytes = 0;
    for (rows, incoming) in [(existing, false), (additions, true)] {
        for row in rows {
            row.owner.validate(tenant_id)?;
            let owner = owners
                .get_mut(&row.owner.user_id)
                .ok_or(QuotaError::UnknownOwner)?;
            if row.delta_bytes < 0 {
                return Err(QuotaError::NegativeDelta);
            }
            let bytes = u64::try_from(row.delta_bytes).map_err(|_| QuotaError::Overflow)?;
            match blobs.entry(row.digest) {
                Entry::Vacant(slot) => {
                    slot.insert((bytes, row.retention));
                    if incoming {
                        add(&mut added_physical_bytes, bytes)?;
                    }
                }
                Entry::Occupied(mut slot) => {
                    let (size, reasons) = slot.get_mut();
                    if *size != bytes {
                        return Err(QuotaError::ConflictingSize);
                    }
                    reasons.legal_hold |= row.retention.legal_hold;
                    reasons.trash |= row.retention.trash;
                    reasons.git_history |= row.retention.git_history;
                }
            }
            owner.logical.record(bytes, row.retention)?;
            logical.record(bytes, row.retention)?;
            if incoming {
                add(&mut owner.added_bytes, bytes)?;
            }
        }
    }
    let mut physical = Usage::default();
    for (bytes, reasons) in blobs.into_values() {
        physical.record(bytes, reasons)?;
    }
    Ok(QuotaLedgerPlan {
        tenant_id,
        physical,
        added_physical_bytes,
        logical,
        owners,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: i64 = 7;
    const ALICE: Owner = Owner {
        tenant_id: TENANT,
        user_id: 1,
    };
    const BOB: Owner = Owner {
        tenant_id: TENANT,
        user_id: 2,
    };

    fn quota(owner: Owner) -> OwnerQuota {
        OwnerQuota {
            owner,
            soft_bytes: 80,
            hard_bytes: 100,
        }
    }

    fn entry(owner: Owner, digest: u8, delta_bytes: i128) -> QuotaEntry {
        QuotaEntry {
            owner,
            digest: [digest; 32],
            delta_bytes,
            retention: Retention::default(),
        }
    }

    #[test]
    fn copies_charge_each_owner_even_when_no_new_storage_is_needed() -> Result<(), QuotaError> {
        let alice = entry(ALICE, 1, 40);
        let bob = entry(BOB, 1, 40);
        let policies = [quota(ALICE), quota(BOB)];
        let plan = plan_quota_ledger(TENANT, &policies, &[alice], &[alice, bob])?;
        assert_eq!(plan.physical.total_bytes, 40);
        assert_eq!(plan.added_physical_bytes, 0);
        assert_eq!(plan.logical.total_bytes, 120);
        assert_eq!(plan.owners[&1].logical.total_bytes, 80);
        assert_eq!(plan.owners[&1].added_bytes, 40);
        assert_eq!(plan.owners[&2].logical.total_bytes, 40);
        assert_eq!(plan.owners[&2].decision(), QuotaDecision::Allow);
        assert_eq!(plan.decision(), QuotaDecision::SoftWarn);
        let denied = plan_quota_ledger(TENANT, &policies, &[alice], &[alice, alice, bob])?;
        assert_eq!(denied.added_physical_bytes, 0);
        assert_eq!(denied.decision(), QuotaDecision::HardDeny);
        Ok(())
    }

    #[test]
    fn retention_is_a_union_per_reference_and_per_digest() -> Result<(), QuotaError> {
        let mut held = entry(ALICE, 1, 30);
        held.retention.legal_hold = true;
        held.retention.trash = true;
        let mut history = entry(BOB, 1, 30);
        history.retention.git_history = true;
        let mut trash = entry(ALICE, 2, 15);
        trash.retention.trash = true;
        let live = entry(ALICE, 1, 30);
        let other = entry(BOB, 3, 10);
        let policies = [quota(ALICE), quota(BOB)];
        let mut rows = [live, held, history, trash, other];
        let plan = plan_quota_ledger(TENANT, &policies, &[], &rows)?;
        assert_eq!(
            plan.physical,
            Usage {
                total_bytes: 55,
                retained_bytes: 45,
                legal_hold_bytes: 30,
                trash_bytes: 45,
                git_history_bytes: 30,
            }
        );
        assert_eq!(plan.added_physical_bytes, 55);
        assert_eq!(plan.logical.total_bytes, 115);
        assert_eq!(plan.logical.retained_bytes, 75);
        assert_eq!(plan.owners[&1].logical.retained_bytes, 45);
        assert_eq!(plan.owners[&1].logical.git_history_bytes, 0);
        assert_eq!(plan.owners[&2].logical.legal_hold_bytes, 0);
        assert_eq!(plan.owners[&2].logical.git_history_bytes, 30);
        rows.reverse();
        assert_eq!(plan_quota_ledger(TENANT, &policies, &[], &rows)?, plan);
        Ok(())
    }

    #[test]
    fn projected_limits_include_retained_versions() -> Result<(), QuotaError> {
        let mut old = entry(ALICE, 1, 70);
        old.retention.git_history = true;
        for (incoming, expected) in [
            (9, QuotaDecision::Allow),
            (10, QuotaDecision::SoftWarn),
            (30, QuotaDecision::SoftWarn),
            (31, QuotaDecision::HardDeny),
        ] {
            let rows = [entry(ALICE, 2, incoming)];
            let plan = plan_quota_ledger(TENANT, &[quota(ALICE)], &[old], &rows)?;
            assert_eq!(plan.decision(), expected);
        }
        Ok(())
    }

    #[test]
    fn an_over_limit_owner_does_not_block_another_owner() -> Result<(), QuotaError> {
        let plan = plan_quota_ledger(
            TENANT,
            &[quota(ALICE), quota(BOB)],
            &[entry(ALICE, 1, 101)],
            &[entry(ALICE, 2, 0), entry(BOB, 3, 1)],
        )?;
        assert_eq!(plan.owners[&1].decision(), QuotaDecision::HardDeny);
        assert_eq!(plan.decision(), QuotaDecision::Allow);
        assert_eq!(plan.added_physical_bytes, 1);
        Ok(())
    }

    #[test]
    fn foreign_tenant_cannot_reuse_a_local_user_id_or_digest() {
        let foreign = Owner {
            tenant_id: 8,
            ..ALICE
        };
        let local = entry(ALICE, 1, 20);
        let remote = entry(foreign, 1, 20);
        for result in [
            plan_quota_ledger(TENANT, &[quota(foreign)], &[], &[local]),
            plan_quota_ledger(TENANT, &[quota(ALICE)], &[remote], &[local]),
            plan_quota_ledger(TENANT, &[quota(ALICE)], &[local], &[remote]),
        ] {
            assert_eq!(result, Err(QuotaError::CrossTenant));
        }
    }

    #[test]
    fn requires_unambiguous_owner_policies_and_valid_scope() {
        let policy = quota(ALICE);
        let invalid = OwnerQuota {
            soft_bytes: 101,
            ..policy
        };
        let nobody = Owner { user_id: 0, ..BOB };
        assert_eq!(
            plan_quota_ledger(0, &[], &[], &[]),
            Err(QuotaError::InvalidIdentity)
        );
        assert_eq!(
            plan_quota_ledger(TENANT, &[quota(nobody)], &[], &[]),
            Err(QuotaError::InvalidIdentity)
        );
        assert_eq!(
            plan_quota_ledger(TENANT, &[policy], &[], &[entry(BOB, 1, 10)]),
            Err(QuotaError::UnknownOwner)
        );
        assert_eq!(
            plan_quota_ledger(TENANT, &[policy, policy], &[], &[]),
            Err(QuotaError::DuplicateOwner)
        );
        assert_eq!(
            plan_quota_ledger(TENANT, &[invalid], &[], &[]),
            Err(QuotaError::InvalidThresholds)
        );
    }

    #[test]
    fn reject_bad_deltas_before_deduplication_or_netting() {
        let policies = [quota(ALICE), quota(BOB)];
        let existing = [entry(ALICE, 1, 10)];
        for (bytes, error) in [
            (-1, QuotaError::NegativeDelta),
            (i128::MIN, QuotaError::NegativeDelta),
            (i128::from(u64::MAX) + 1, QuotaError::Overflow),
            (11, QuotaError::ConflictingSize),
        ] {
            let rows = [entry(BOB, 2, 10), entry(BOB, 1, bytes)];
            assert_eq!(
                plan_quota_ledger(TENANT, &policies, &existing, &rows),
                Err(error)
            );
        }
    }

    #[test]
    fn full_width_sizes_and_checked_totals() -> Result<(), QuotaError> {
        let full = entry(ALICE, 1, i128::from(u64::MAX));
        let policies = [quota(ALICE), quota(BOB)];
        let plan = plan_quota_ledger(TENANT, &policies, &[], &[full])?;
        assert_eq!(plan.physical.total_bytes, u64::MAX);
        assert_eq!(plan.logical.total_bytes, u64::MAX);
        for row in [full, entry(ALICE, 2, 1), entry(BOB, 2, 1)] {
            assert_eq!(
                plan_quota_ledger(TENANT, &policies, &[full], &[row]),
                Err(QuotaError::Overflow)
            );
        }
        Ok(())
    }

    #[test]
    fn bound_raw_rows_across_both_inputs_before_deduplication() {
        let row = entry(ALICE, 1, 0);
        let rows = vec![row; MAX_REFERENCES];
        assert_eq!(
            plan_quota_ledger(TENANT, &[quota(ALICE)], &rows, &[row]),
            Err(QuotaError::InputLimit)
        );
        let policies = vec![quota(ALICE); MAX_OWNERS + 1];
        assert_eq!(
            plan_quota_ledger(TENANT, &policies, &[], &[]),
            Err(QuotaError::InputLimit)
        );
    }
}
