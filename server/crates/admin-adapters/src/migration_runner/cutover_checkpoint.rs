//! Offline checkpoint journal for one Exchange migration run. Use one ordered
//! stream across waves. Folder SyncStates remain in protected storage and
//! require their own delta_checkpoint validation.
//!
//! The trusted caller serializes writers, commits effects and checkpoints
//! atomically, and protects the latest head independently of the journal.
//! SHA-256 alone cannot authenticate a replacement history. Record observed
//! MX changes before considering rollback, even between delta batches.
#![forbid(unsafe_code)]

use super::delta_checkpoint::Progress;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Maximum number of delta batches, excluding the reserved MX slot.
pub const MAX_BATCHES: usize = 65_536;
const MAX_JOURNAL_ENTRIES: usize = MAX_BATCHES + 1;
pub type Sha256Digest = [u8; 32];

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum MigrationMode {
    Phased,
    Cutover,
}

/// Opaque, nonzero identifiers from the authorized run. Never reuse a run
/// for another plan or a new sync generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct MigrationScope {
    pub tenant_id: u64,
    pub run_id: u64,
    pub mode: MigrationMode,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DeltaBatch {
    /// Unique within the run, including across waves.
    pub batch_id: u64,
    /// Run-wide progress. Positive, strictly increasing sequences may share
    /// a watermark. Watermarks cannot decrease.
    pub progress: Progress,
    /// Caller-computed digest of the immutable batch manifest, including
    /// wave membership, changes and cursor fingerprints.
    pub manifest_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Event {
    Delta(DeltaBatch),
    /// Confirmed DNS change, independent of the planned cutover phase.
    MxCommit,
}

/// Storage record. Only receipts and error codes are intended for logging.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CutoverCheckpoint {
    pub event: Event,
    pub sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointError {
    InvalidScope,
    InvalidBatch,
    BatchConflict,
    StaleProgress,
    JournalFull,
    IntegrityMismatch,
    UnknownTarget,
    MxOverrideRequired,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumeDecision {
    Apply,
    SkipDuplicate,
}

/// Aggregate state after the call. Replays always report the current head's
/// counts, including any later work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitReceipt {
    pub replayed: bool,
    pub batches: usize,
    pub mx_committed: bool,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RollbackReceipt {
    pub mx_override_used: bool,
}

// V1 uses fixed-width, big-endian fields and distinct domains for the
// initial state and each event type. Every event commits to its predecessor.
fn origin(scope: MigrationScope) -> Result<Sha256Digest, CheckpointError> {
    if scope.tenant_id == 0 || scope.run_id == 0 {
        return Err(CheckpointError::InvalidScope);
    }
    let mut hash = Sha256::new();
    hash.update(b"setjoin.exchange.cutover-checkpoint.scope/v1\0");
    hash.update(scope.tenant_id.to_be_bytes());
    hash.update(scope.run_id.to_be_bytes());
    hash.update([match scope.mode {
        MigrationMode::Phased => 1,
        MigrationMode::Cutover => 2,
    }]);
    Ok(hash.finalize().into())
}

fn extend(previous: Sha256Digest, event: Event) -> Sha256Digest {
    let mut hash = Sha256::new();
    match event {
        Event::Delta(batch) => {
            hash.update(b"setjoin.exchange.cutover-checkpoint.delta/v1\0");
            hash.update(previous);
            hash.update(batch.batch_id.to_be_bytes());
            hash.update(batch.progress.watermark.to_be_bytes());
            hash.update(batch.progress.sequence.to_be_bytes());
            hash.update(batch.manifest_sha256);
        }
        Event::MxCommit => {
            hash.update(b"setjoin.exchange.cutover-checkpoint.mx/v1\0");
            hash.update(previous);
        }
    }
    hash.finalize().into()
}

pub struct ResumeGuard {
    origin: Sha256Digest,
    journal: Vec<CutoverCheckpoint>,
    batches: BTreeMap<u64, usize>,
    mx_index: Option<usize>,
    progress: Option<Progress>,
}

impl ResumeGuard {
    /// For a fresh run only. Resume existing runs with `restore`.
    pub fn new(scope: MigrationScope) -> Result<Self, CheckpointError> {
        Ok(Self {
            origin: origin(scope)?,
            journal: Vec::new(),
            batches: BTreeMap::new(),
            mx_index: None,
            progress: None,
        })
    }

    /// Rebuild replay and MX state only from a complete, verified journal.
    /// The independently trusted head also detects truncation to a valid prefix.
    pub fn restore(
        scope: MigrationScope,
        journal: &[CutoverCheckpoint],
        trusted_head: Sha256Digest,
    ) -> Result<Self, CheckpointError> {
        if journal.len() > MAX_JOURNAL_ENTRIES {
            return Err(CheckpointError::JournalFull);
        }
        let mut guard = Self::new(scope)?;
        guard
            .journal
            .try_reserve_exact(journal.len())
            .map_err(|_| CheckpointError::JournalFull)?;
        for checkpoint in journal {
            let receipt = guard.record_committed(checkpoint.event)?;
            if receipt.replayed || checkpoint.sha256 != guard.head() {
                return Err(CheckpointError::IntegrityMismatch);
            }
        }
        if guard.head() != trusted_head {
            return Err(CheckpointError::IntegrityMismatch);
        }
        Ok(guard)
    }

    pub fn journal(&self) -> &[CutoverCheckpoint] {
        &self.journal
    }

    pub fn head(&self) -> Sha256Digest {
        self.journal.last().map_or(self.origin, |cp| cp.sha256)
    }

    pub fn progress(&self) -> Option<Progress> {
        self.progress
    }

    /// Check before applying effects. An exact replay of any committed batch
    /// is a no-op even after subsequent batches or an MX commit.
    pub fn check(&self, event: Event) -> Result<ResumeDecision, CheckpointError> {
        let Event::Delta(batch) = event else {
            return Ok(if self.mx_index.is_some() {
                ResumeDecision::SkipDuplicate
            } else {
                ResumeDecision::Apply
            });
        };
        if batch.batch_id == 0 || batch.progress.sequence == 0 || batch.manifest_sha256 == [0; 32] {
            return Err(CheckpointError::InvalidBatch);
        }
        if let Some(&index) = self.batches.get(&batch.batch_id) {
            return match self.journal.get(index) {
                Some(saved) if saved.event == event => Ok(ResumeDecision::SkipDuplicate),
                Some(_) => Err(CheckpointError::BatchConflict),
                None => Err(CheckpointError::IntegrityMismatch),
            };
        }
        if self.progress.is_some_and(|last| {
            batch.progress.watermark < last.watermark || batch.progress.sequence <= last.sequence
        }) {
            return Err(CheckpointError::StaleProgress);
        }
        if self.batches.len() >= MAX_BATCHES {
            return Err(CheckpointError::JournalFull);
        }
        Ok(ResumeDecision::Apply)
    }

    /// Stage the record with its effects. Discard the in-memory guard and
    /// reload durable state if the transaction fails or its outcome is unknown.
    pub fn record_committed(&mut self, event: Event) -> Result<CommitReceipt, CheckpointError> {
        let replayed = self.check(event)? == ResumeDecision::SkipDuplicate;
        if !replayed {
            let index = self.journal.len();
            let sha256 = extend(self.head(), event);
            match event {
                Event::Delta(batch) => {
                    self.batches.insert(batch.batch_id, index);
                    self.progress = Some(batch.progress);
                }
                Event::MxCommit => self.mx_index = Some(index),
            }
            self.journal.push(CutoverCheckpoint { event, sha256 });
        }
        Ok(CommitReceipt {
            replayed,
            batches: self.batches.len(),
            mx_committed: self.mx_index.is_some(),
        })
    }

    /// Verify an exact checkpoint in this run (including its empty origin).
    /// The caller authorizes the explicit override for this head and target.
    /// A decision never rewinds progress or clears the confirmed MX boundary.
    pub fn verify_rollback(
        &self,
        target: Sha256Digest,
        override_mx: bool,
    ) -> Result<RollbackReceipt, CheckpointError> {
        let crosses_mx = if target == self.origin {
            self.mx_index.is_some()
        } else {
            let index = self
                .journal
                .iter()
                .position(|cp| cp.sha256 == target)
                .ok_or(CheckpointError::UnknownTarget)?;
            self.mx_index.is_some_and(|mx| index < mx)
        };
        if crosses_mx && !override_mx {
            return Err(CheckpointError::MxOverrideRequired);
        }
        Ok(RollbackReceipt {
            mx_override_used: crosses_mx,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CheckpointError::*;

    const SCOPE: MigrationScope = MigrationScope {
        tenant_id: 11,
        run_id: 22,
        mode: MigrationMode::Phased,
    };
    const FIRST: DeltaBatch = DeltaBatch {
        batch_id: 33,
        progress: Progress {
            watermark: 42,
            sequence: 1,
        },
        manifest_sha256: [7; 32],
    };

    fn delta(id: u64, watermark: u64, sequence: u64) -> Event {
        Event::Delta(DeltaBatch {
            batch_id: id,
            progress: Progress {
                watermark,
                sequence,
            },
            ..FIRST
        })
    }

    #[test]
    fn v1_chain_binds_scope_mode_and_each_event() {
        let mut guard = ResumeGuard::new(SCOPE).unwrap();
        guard.record_committed(Event::Delta(FIRST)).unwrap();
        guard.record_committed(Event::MxCommit).unwrap();
        assert_eq!(
            guard.head(),
            [
                0x06, 0x50, 0xe0, 0x38, 0xc6, 0x55, 0xd9, 0xe1, 0xa3, 0x11, 0xcd, 0x44, 0xf7, 0xb2,
                0xa4, 0x88, 0xbe, 0x8e, 0x8a, 0x51, 0xb3, 0x9d, 0x0a, 0x09, 0xd7, 0x0f, 0xd9, 0x7e,
                0x4d, 0x17, 0xa3, 0xa2
            ]
        );
        for other in [
            MigrationScope {
                tenant_id: 12,
                ..SCOPE
            },
            MigrationScope {
                run_id: 23,
                ..SCOPE
            },
            MigrationScope {
                mode: MigrationMode::Cutover,
                ..SCOPE
            },
        ] {
            assert_eq!(
                ResumeGuard::restore(other, guard.journal(), guard.head()).err(),
                Some(IntegrityMismatch)
            );
        }
    }

    #[test]
    fn restore_rejects_modified_reordered_repeated_and_truncated_records() {
        let mut guard = ResumeGuard::new(SCOPE).unwrap();
        guard.record_committed(Event::Delta(FIRST)).unwrap();
        guard.record_committed(Event::MxCommit).unwrap();
        let head = guard.head();
        let [first, mx] = *guard.journal() else {
            panic!("expected two checkpoints");
        };
        let changed = CutoverCheckpoint {
            event: delta(33, 43, 1),
            ..first
        };
        let corrupt = CutoverCheckpoint {
            sha256: [0; 32],
            ..first
        };
        for invalid in [
            &[changed, mx][..],
            &[corrupt, mx],
            &[mx, first],
            &[first, first, mx],
            &[first, mx, mx],
            &[first],
            &[],
        ] {
            assert_eq!(
                ResumeGuard::restore(SCOPE, invalid, head).err(),
                Some(IntegrityMismatch)
            );
        }
        // An internally consistent alternative chain still needs its own trusted head.
        let mut alternate = ResumeGuard::new(SCOPE).unwrap();
        alternate.record_committed(changed.event).unwrap();
        alternate.record_committed(Event::MxCommit).unwrap();
        assert_eq!(
            ResumeGuard::restore(SCOPE, alternate.journal(), head).err(),
            Some(IntegrityMismatch)
        );
    }

    #[test]
    fn matching_hashes_cannot_waive_progress_or_batch_identity_checks() {
        let mut guard = ResumeGuard::new(SCOPE).unwrap();
        guard.record_committed(Event::Delta(FIRST)).unwrap();
        let first = *guard.journal().first().unwrap();
        for (event, error) in [
            (delta(34, 41, 2), StaleProgress),
            (delta(34, 43, 1), StaleProgress),
            (delta(33, 43, 2), BatchConflict),
        ] {
            let sha256 = extend(first.sha256, event);
            let journal = [first, CutoverCheckpoint { event, sha256 }];
            assert_eq!(
                ResumeGuard::restore(SCOPE, &journal, sha256).err(),
                Some(error)
            );
        }
    }

    #[test]
    fn resume_replays_old_batches_without_rewinding_or_accepting_conflicts() {
        let mut guard = ResumeGuard::new(SCOPE).unwrap();
        let first = Event::Delta(FIRST);
        assert_eq!(guard.check(first), Ok(ResumeDecision::Apply));
        assert!(!guard.record_committed(first).unwrap().replayed);
        guard.record_committed(Event::MxCommit).unwrap();
        guard.record_committed(delta(34, 42, 2)).unwrap();
        let mut restored = ResumeGuard::restore(SCOPE, guard.journal(), guard.head()).unwrap();
        for duplicate in [first, Event::MxCommit, delta(34, 42, 2)] {
            assert_eq!(restored.check(duplicate), Ok(ResumeDecision::SkipDuplicate));
            let receipt = restored.record_committed(duplicate).unwrap();
            assert_eq!(
                format!("{receipt:?}"),
                "CommitReceipt { replayed: true, batches: 2, mx_committed: true }"
            );
        }
        for conflict in [
            delta(33, 43, 1),
            delta(33, 42, 3),
            Event::Delta(DeltaBatch {
                manifest_sha256: [8; 32],
                ..FIRST
            }),
        ] {
            assert_eq!(restored.record_committed(conflict), Err(BatchConflict));
        }
        assert_eq!(restored.head(), guard.head());
        assert_eq!(restored.journal().len(), 3);
        assert_eq!(
            restored.progress(),
            Some(Progress {
                watermark: 42,
                sequence: 2
            })
        );
        assert_eq!(restored.check(delta(35, 41, 3)), Err(StaleProgress));
        assert_eq!(restored.check(delta(35, 43, 2)), Err(StaleProgress));
        assert_eq!(restored.check(delta(35, 44, 1)), Err(StaleProgress));
        restored.record_committed(delta(35, 43, 3)).unwrap();
    }

    #[test]
    fn mx_requires_override_only_for_earlier_verified_targets() {
        let mut guard = ResumeGuard::new(SCOPE).unwrap();
        let origin = guard.head();
        guard.record_committed(Event::Delta(FIRST)).unwrap();
        let before = guard.head();
        assert!(
            !guard
                .verify_rollback(origin, false)
                .unwrap()
                .mx_override_used
        );
        guard.record_committed(Event::MxCommit).unwrap();
        let boundary = guard.head();
        guard.record_committed(delta(34, 43, 2)).unwrap();
        let restored = ResumeGuard::restore(SCOPE, guard.journal(), guard.head()).unwrap();
        for target in [origin, before] {
            assert_eq!(
                restored.verify_rollback(target, false),
                Err(MxOverrideRequired)
            );
            assert!(
                restored
                    .verify_rollback(target, true)
                    .unwrap()
                    .mx_override_used
            );
            assert_eq!(
                restored.verify_rollback(target, false),
                Err(MxOverrideRequired)
            );
        }
        for target in [boundary, restored.head()] {
            assert!(
                !restored
                    .verify_rollback(target, false)
                    .unwrap()
                    .mx_override_used
            );
        }
        assert_eq!(restored.verify_rollback([9; 32], true), Err(UnknownTarget));
        assert_eq!(restored.head(), guard.head());
    }

    #[test]
    fn immediate_cutover_can_precede_all_deltas_and_never_wraps_sequence() {
        let scope = MigrationScope {
            mode: MigrationMode::Cutover,
            ..SCOPE
        };
        let mut guard = ResumeGuard::new(scope).unwrap();
        let origin = guard.head();
        guard.record_committed(Event::MxCommit).unwrap();
        assert_eq!(guard.progress(), None);
        assert_eq!(
            guard.verify_rollback(origin, false),
            Err(MxOverrideRequired)
        );
        guard
            .record_committed(delta(1, u64::MAX, u64::MAX))
            .unwrap();
        let restored = ResumeGuard::restore(scope, guard.journal(), guard.head()).unwrap();
        assert_eq!(restored.check(delta(2, u64::MAX, 1)), Err(StaleProgress));
        assert_eq!(
            restored.check(delta(2, u64::MAX, u64::MAX)),
            Err(StaleProgress)
        );
    }

    #[test]
    fn invalid_inputs_do_not_consume_a_batch_id() {
        for invalid in [
            MigrationScope {
                tenant_id: 0,
                ..SCOPE
            },
            MigrationScope { run_id: 0, ..SCOPE },
        ] {
            assert_eq!(ResumeGuard::new(invalid).err(), Some(InvalidScope));
        }
        let mut guard = ResumeGuard::new(SCOPE).unwrap();
        for invalid in [
            delta(0, 42, 1),
            delta(33, 42, 0),
            Event::Delta(DeltaBatch {
                manifest_sha256: [0; 32],
                ..FIRST
            }),
        ] {
            assert_eq!(guard.record_committed(invalid), Err(InvalidBatch));
        }
        assert!(guard.journal().is_empty());
        assert_eq!(guard.check(Event::Delta(FIRST)), Ok(ResumeDecision::Apply));
    }

    #[test]
    fn full_journal_preserves_replays_and_space_for_the_mx_boundary() {
        let mut guard = ResumeGuard::new(SCOPE).unwrap();
        for n in 1..=u64::try_from(MAX_BATCHES).unwrap() {
            guard.record_committed(delta(n, n, n)).unwrap();
        }
        assert_eq!(
            guard.check(delta(u64::MAX, u64::MAX, u64::MAX)),
            Err(JournalFull)
        );
        assert_eq!(
            guard.check(delta(1, 1, 1)),
            Ok(ResumeDecision::SkipDuplicate)
        );
        guard.record_committed(Event::MxCommit).unwrap();
        assert_eq!(guard.journal().len(), MAX_JOURNAL_ENTRIES);
        assert!(ResumeGuard::restore(SCOPE, guard.journal(), guard.head()).is_ok());
        let mut oversized = guard.journal().to_vec();
        oversized.push(*guard.journal().last().unwrap());
        assert_eq!(
            ResumeGuard::restore(SCOPE, &oversized, guard.head()).err(),
            Some(JournalFull)
        );
    }
}
