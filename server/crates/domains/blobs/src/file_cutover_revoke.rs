//! Offline H10 recovery for a single trusted cutover. Seed with the baseline
//! adds and all known revocations, then replay file revisions in source order.
//! Grant tombstones are independent of file ordering and content changes.
//! This projection performs no I/O and cannot authorize a live download.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{NodeId, SpaceId};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub type Checksum = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutoverScope {
    pub tenant_id: i64,
    pub space_id: SpaceId,
    pub cutover_epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryError {
    InvalidIdentity,
    CrossTenant,
    WrongSpace,
    EpochRegression,
    FutureEpoch,
    ConflictingRevision,
    AlreadyExists,
    MissingFile,
    ChecksumMismatch,
    CountOverflow,
}

/// Ownership comes from the blob record, independently of the event scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Blob {
    pub tenant_id: i64,
    pub sha256: Checksum,
}

impl Blob {
    pub fn measure(tenant_id: i64, bytes: &[u8]) -> Self {
        Self {
            tenant_id,
            sha256: Sha256::digest(bytes).into(),
        }
    }
}

/// Adds and updates carry the complete set of grant instances for the file.
/// A reissue must use a fresh ID. Deletes name the last live checksum.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileChange {
    Add { grants: BTreeSet<i64> },
    Update { grants: BTreeSet<i64> },
    Delete,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileDelta {
    pub revision: u64,
    pub blob: Blob,
    pub change: FileChange,
}

impl FileDelta {
    fn grants(&self) -> Option<&BTreeSet<i64>> {
        match &self.change {
            FileChange::Add { grants } | FileChange::Update { grants } => Some(grants),
            FileChange::Delete => None,
        }
    }
}

/// Physical copies in the recovered inventory, grouped by measured digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlobCount {
    pub blob: Blob,
    pub copies: u64,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub struct Reconciliation {
    pub expected: u64,
    pub observed: u64,
    pub missing: BTreeSet<Checksum>,
    pub extra: BTreeMap<Checksum, u64>,
}

impl Reconciliation {
    pub fn matches(&self) -> bool {
        self.missing.is_empty() && self.extra.is_empty()
    }
}

pub struct FileCutover {
    scope: CutoverScope,
    files: BTreeMap<NodeId, FileDelta>,
    revoked: BTreeSet<(NodeId, i64)>,
}

impl FileCutover {
    pub fn new(scope: CutoverScope) -> Result<Self, RecoveryError> {
        if scope.tenant_id <= 0 || scope.cutover_epoch == 0 {
            return Err(RecoveryError::InvalidIdentity);
        }
        Ok(Self {
            scope,
            files: BTreeMap::new(),
            revoked: BTreeSet::new(),
        })
    }

    fn check_scope(&self, scope: CutoverScope) -> Result<(), RecoveryError> {
        if scope.tenant_id != self.scope.tenant_id {
            return Err(RecoveryError::CrossTenant);
        }
        if scope.space_id != self.scope.space_id {
            return Err(RecoveryError::WrongSpace);
        }
        if scope.cutover_epoch < self.scope.cutover_epoch {
            return Err(RecoveryError::EpochRegression);
        }
        if scope.cutover_epoch > self.scope.cutover_epoch {
            return Err(RecoveryError::FutureEpoch);
        }
        Ok(())
    }

    /// Returns true only for an applied revision. Keep deletes in the index
    /// so a replay from before deletion cannot recreate the file.
    pub fn apply(
        &mut self,
        scope: CutoverScope,
        file_id: NodeId,
        delta: FileDelta,
    ) -> Result<bool, RecoveryError> {
        self.check_scope(scope)?;
        if delta.blob.tenant_id != self.scope.tenant_id {
            return Err(RecoveryError::CrossTenant);
        }
        if delta.revision == 0
            || delta
                .grants()
                .and_then(BTreeSet::first)
                .is_some_and(|&id| id <= 0)
        {
            return Err(RecoveryError::InvalidIdentity);
        }
        let previous = self.files.get(&file_id);
        if let Some(last) = previous {
            if delta.revision < last.revision || delta == *last {
                return Ok(false);
            }
            if delta.revision == last.revision {
                return Err(RecoveryError::ConflictingRevision);
            }
            if matches!(delta.change, FileChange::Delete) && delta.blob != last.blob {
                return Err(RecoveryError::ChecksumMismatch);
            }
        }
        let live = previous.filter(|last| !matches!(last.change, FileChange::Delete));
        match (&delta.change, live) {
            (FileChange::Add { .. }, Some(_)) => return Err(RecoveryError::AlreadyExists),
            (FileChange::Update { .. }, None) => return Err(RecoveryError::MissingFile),
            _ => {}
        }
        self.files.insert(file_id, delta);
        Ok(true)
    }

    /// Record even before an add or after a delete. Never wait for blob
    /// verification or a particular content revision to withdraw a grant.
    pub fn revoke(
        &mut self,
        scope: CutoverScope,
        file_id: NodeId,
        grant_id: i64,
    ) -> Result<bool, RecoveryError> {
        self.check_scope(scope)?;
        if grant_id <= 0 {
            return Err(RecoveryError::InvalidIdentity);
        }
        Ok(self.revoked.insert((file_id, grant_id)))
    }

    pub fn grant_active(&self, scope: CutoverScope, file_id: NodeId, grant_id: i64) -> bool {
        scope == self.scope
            && !self.revoked.contains(&(file_id, grant_id))
            && self
                .files
                .get(&file_id)
                .and_then(FileDelta::grants)
                .is_some_and(|ids| ids.contains(&grant_id))
    }

    /// Compare a complete scoped inventory with one physical blob per live
    /// digest. Grant loss alone never removes a file's storage reference.
    pub fn reconcile(
        &self,
        scope: CutoverScope,
        inventory: &[BlobCount],
    ) -> Result<Reconciliation, RecoveryError> {
        self.check_scope(scope)?;
        let mut missing: BTreeSet<_> = self
            .files
            .values()
            .filter(|file| !matches!(file.change, FileChange::Delete))
            .map(|file| file.blob.sha256)
            .collect();
        let expected = u64::try_from(missing.len()).map_err(|_| RecoveryError::CountOverflow)?;
        let mut observed = 0_u64;
        let mut extra = BTreeMap::<Checksum, u64>::new();
        for &BlobCount { blob, copies } in inventory {
            if blob.tenant_id != self.scope.tenant_id {
                return Err(RecoveryError::CrossTenant);
            }
            observed = observed
                .checked_add(copies)
                .ok_or(RecoveryError::CountOverflow)?;
            if copies == 0 {
                continue;
            }
            let surplus = copies
                .checked_sub(u64::from(missing.remove(&blob.sha256)))
                .ok_or(RecoveryError::CountOverflow)?;
            if surplus > 0 {
                let count = extra.entry(blob.sha256).or_default();
                *count = count
                    .checked_add(surplus)
                    .ok_or(RecoveryError::CountOverflow)?;
            }
        }
        Ok(Reconciliation {
            expected,
            observed,
            missing,
            extra,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Result<(FileCutover, CutoverScope, NodeId), RecoveryError> {
        let scope = CutoverScope {
            tenant_id: 7,
            space_id: SpaceId::new(11).map_err(|_| RecoveryError::InvalidIdentity)?,
            cutover_epoch: 5,
        };
        let file = NodeId::new(13).map_err(|_| RecoveryError::InvalidIdentity)?;
        Ok((FileCutover::new(scope)?, scope, file))
    }

    fn add() -> FileDelta {
        FileDelta {
            revision: 1,
            blob: Blob::measure(7, b"abc"),
            change: FileChange::Add {
                grants: BTreeSet::from([21, 22]),
            },
        }
    }

    fn update() -> FileDelta {
        FileDelta {
            revision: 2,
            blob: Blob::measure(7, b"abd"),
            change: FileChange::Update {
                grants: BTreeSet::from([21, 22]),
            },
        }
    }

    fn single(blob: Blob) -> BlobCount {
        BlobCount { blob, copies: 1 }
    }

    #[test]
    fn detects_sha256_drift_even_with_equal_counts() -> Result<(), RecoveryError> {
        let (mut state, scope, file) = fixture()?;
        state.apply(scope, file, add())?;
        let original = add().blob;
        let drift = update().blob;
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(
            setjoin_contracts::ids::Digest::from_hex(abc).map(|digest| digest.0),
            Ok(original.sha256)
        );
        let report = state.reconcile(scope, &[single(drift)])?;
        assert_eq!((report.expected, report.observed), (1, 1));
        assert_eq!(report.missing, BTreeSet::from([original.sha256]));
        assert_eq!(report.extra, BTreeMap::from([(drift.sha256, 1)]));
        assert!(!report.matches());
        let conflict = FileDelta {
            blob: drift,
            ..add()
        };
        assert_eq!(
            state.apply(scope, file, conflict),
            Err(RecoveryError::ConflictingRevision)
        );
        assert!(state.reconcile(scope, &[single(original)])?.matches());
        Ok(())
    }

    #[test]
    fn revocation_dominates_replay_and_new_content() -> Result<(), RecoveryError> {
        let (mut state, scope, file) = fixture()?;
        assert!(state.apply(scope, file, add())?);
        assert!(state.grant_active(scope, file, 21));
        assert!(state.revoke(scope, file, 21)?);
        assert!(!state.grant_active(scope, file, 21));
        assert!(!state.revoke(scope, file, 21)?);
        assert!(!state.apply(scope, file, add())?);
        assert!(!state.grant_active(scope, file, 21));
        assert!(state.apply(scope, file, update())?);
        assert!(!state.apply(scope, file, update())?);
        assert!(!state.apply(scope, file, add())?);
        assert!(!state.grant_active(scope, file, 21));
        assert!(state.grant_active(scope, file, 22));
        assert_eq!(
            state.reconcile(scope, &[])?.missing,
            BTreeSet::from([update().blob.sha256])
        );
        Ok(())
    }

    #[test]
    fn early_revoke_and_delete_tombstones_survive_recovery() -> Result<(), RecoveryError> {
        let (mut state, scope, file) = fixture()?;
        state.revoke(scope, file, 21)?;
        state.apply(scope, file, add())?;
        assert!(!state.grant_active(scope, file, 21));
        let delete = FileDelta {
            revision: 3,
            blob: add().blob,
            change: FileChange::Delete,
        };
        let wrong = FileDelta {
            blob: update().blob,
            ..delete.clone()
        };
        assert_eq!(
            state.apply(scope, file, wrong),
            Err(RecoveryError::ChecksumMismatch)
        );
        assert!(state.grant_active(scope, file, 22));
        assert!(state.apply(scope, file, delete.clone())?);
        assert!(!state.apply(scope, file, delete)?);
        let conflicting_delete = FileDelta {
            revision: 4,
            blob: update().blob,
            change: FileChange::Delete,
        };
        assert_eq!(
            state.apply(scope, file, conflicting_delete),
            Err(RecoveryError::ChecksumMismatch)
        );
        assert!(!state.apply(scope, file, add())?);
        assert!(!state.apply(scope, file, update())?);
        assert!(!state.grant_active(scope, file, 22));
        assert!(state.reconcile(scope, &[])?.matches());
        state.apply(
            scope,
            file,
            FileDelta {
                revision: 4,
                ..add()
            },
        )?;
        assert!(!state.grant_active(scope, file, 21));
        assert!(state.grant_active(scope, file, 22));
        Ok(())
    }

    #[test]
    fn identical_bytes_do_not_transfer_ownership() -> Result<(), RecoveryError> {
        let (mut state, scope, file) = fixture()?;
        let foreign = Blob::measure(8, b"abc");
        assert_eq!(foreign.sha256, add().blob.sha256);
        let adoption = FileDelta {
            blob: foreign,
            ..add()
        };
        assert_eq!(
            state.apply(scope, file, adoption),
            Err(RecoveryError::CrossTenant)
        );
        assert!(state.apply(scope, file, add())?);
        assert_eq!(
            state.reconcile(scope, &[single(foreign)]),
            Err(RecoveryError::CrossTenant)
        );
        Ok(())
    }

    #[test]
    fn rejects_foreign_scope_and_epoch_regression_before_replay() -> Result<(), RecoveryError> {
        let (mut state, scope, file) = fixture()?;
        state.apply(scope, file, add())?;
        let other = SpaceId::new(12).map_err(|_| RecoveryError::InvalidIdentity)?;
        for (wrong, error) in [
            (
                CutoverScope {
                    tenant_id: 8,
                    ..scope
                },
                RecoveryError::CrossTenant,
            ),
            (
                CutoverScope {
                    space_id: other,
                    ..scope
                },
                RecoveryError::WrongSpace,
            ),
            (
                CutoverScope {
                    cutover_epoch: 4,
                    ..scope
                },
                RecoveryError::EpochRegression,
            ),
            (
                CutoverScope {
                    cutover_epoch: 6,
                    ..scope
                },
                RecoveryError::FutureEpoch,
            ),
        ] {
            assert_eq!(state.apply(wrong, file, add()), Err(error));
            assert_eq!(state.revoke(wrong, file, 21), Err(error));
            assert_eq!(state.reconcile(wrong, &[]), Err(error));
            assert!(!state.grant_active(wrong, file, 21));
            assert!(state.grant_active(scope, file, 21));
        }
        Ok(())
    }

    #[test]
    fn checked_counts_deduplicate_references_and_report_surplus() -> Result<(), RecoveryError> {
        let (mut state, scope, file) = fixture()?;
        let second = NodeId::new(14).map_err(|_| RecoveryError::InvalidIdentity)?;
        state.apply(scope, file, add())?;
        state.apply(scope, second, add())?;
        state.revoke(scope, file, 21)?;
        assert!(state.grant_active(scope, second, 21));
        let blob = add().blob;
        let one = single(blob);
        assert!(state.reconcile(scope, &[one])?.matches());
        let zero = BlobCount { blob, copies: 0 };
        assert_eq!(
            state.reconcile(scope, &[zero])?.missing,
            BTreeSet::from([blob.sha256])
        );
        let report = state.reconcile(scope, &[zero, one, one, one])?;
        assert_eq!((report.expected, report.observed), (1, 3));
        assert_eq!(report.extra, BTreeMap::from([(blob.sha256, 2)]));
        let max = BlobCount {
            blob,
            copies: u64::MAX,
        };
        assert_eq!(
            state.reconcile(scope, &[max, one]),
            Err(RecoveryError::CountOverflow)
        );
        Ok(())
    }
}
