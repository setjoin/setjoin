//! In-memory V1B model for one Exchange mailbox and its fixed folder inventory.
//! The caller owns authorization, signed checkpoints, write fences and durable
//! reconciliation. This module performs no I/O and grants no write permissions.

use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Assessment,
    InitialCopy,
    Shadow,
    Cutover,
    Completed,
    RolledBack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    Exchange,
    Setjoin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transition {
    StartCopy,
    EnterShadow,
    Cutover,
    Complete,
    Rollback {
        within_window: bool,
        journal_reversible: bool,
        source_checkpoint_reconciled: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationError {
    InvalidInventory,
    InvalidTransition,
    StaleEpoch,
    EpochOverflow,
    RollbackBlocked,
    SyncIncomplete,
    SyncDisabled,
    UnknownFolder,
    PagePending,
    StaleWatermark,
    InvalidPage,
    UnexpectedTombstone,
    ResetExhausted,
}

impl fmt::Display for MigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Exchange migration: {self:?}")
    }
}

impl std::error::Error for MigrationError {}

/// Local, per-folder replay position. EWS SyncState is opaque and is only
/// compared for equality. The sequence keeps increasing across a full rescan.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Watermark {
    pub sequence: u64,
    pub sync_state: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tombstone {
    pub sequence: u64,
    pub source_id: String,
    pub version: String,
}

/// All non-delete work through this sequence must already be committed or
/// durably classified. Advance the local sequence even for an empty page.
/// Multiple deletions may share a sequence.
pub struct SyncPage {
    pub through: u64,
    pub sync_state: String,
    pub more_changes: bool,
    pub tombstones: Vec<Tombstone>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResetStatus {
    #[default]
    Unused,
    Restarted,
    Exhausted,
}

#[derive(Default)]
struct Folder {
    watermark: Watermark,
    pending: Option<SyncPage>,
    caught_up: bool,
    reset: ResetStatus,
}

impl Folder {
    fn check_cursor(&self, from: &Watermark) -> Result<(), MigrationError> {
        if self.reset == ResetStatus::Exhausted {
            return Err(MigrationError::ResetExhausted);
        }
        if self.pending.is_some() {
            return Err(MigrationError::PagePending);
        }
        if from != &self.watermark {
            return Err(MigrationError::StaleWatermark);
        }
        Ok(())
    }

    fn publish_if_ready(&mut self) {
        if let Some(page) = self.pending.take_if(|p| p.tombstones.is_empty()) {
            self.watermark = Watermark {
                sequence: page.through,
                sync_state: Some(page.sync_state),
            };
            self.caught_up = !page.more_changes;
        }
    }
}

pub struct MigrationShadow {
    phase: Phase,
    authority_epoch: u64,
    folders: BTreeMap<String, Folder>,
}

impl MigrationShadow {
    /// Start with the current Exchange authority epoch, even for a new run.
    pub fn new(
        authority_epoch: u64,
        folders: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, MigrationError> {
        let mut inventory = BTreeMap::new();
        for id in folders {
            let id = id.into();
            if id.trim().is_empty() || inventory.insert(id, Folder::default()).is_some() {
                return Err(MigrationError::InvalidInventory);
            }
        }
        if inventory.is_empty() {
            return Err(MigrationError::InvalidInventory);
        }
        Ok(Self {
            phase: Phase::Assessment,
            authority_epoch,
            folders: inventory,
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn authority_epoch(&self) -> u64 {
        self.authority_epoch
    }

    pub fn authority(&self) -> Authority {
        match self.phase {
            Phase::Cutover | Phase::Completed => Authority::Setjoin,
            Phase::Assessment | Phase::InitialCopy | Phase::Shadow | Phase::RolledBack => {
                Authority::Exchange
            }
        }
    }

    /// Apply an authorized transition at the caller's checkpoint epoch.
    /// Only transfers of authority consume an epoch. Neither terminal state
    /// admits another transition, including a retry of the terminal action.
    pub fn transition(
        &mut self,
        expected_epoch: u64,
        action: Transition,
    ) -> Result<(), MigrationError> {
        if expected_epoch != self.authority_epoch {
            return Err(MigrationError::StaleEpoch);
        }
        let next = match (self.phase, action) {
            (Phase::Assessment, Transition::StartCopy) => Phase::InitialCopy,
            (Phase::InitialCopy, Transition::EnterShadow) => Phase::Shadow,
            (Phase::Shadow, Transition::Cutover) => Phase::Cutover,
            (Phase::Cutover, Transition::Complete) => Phase::Completed,
            (
                Phase::Cutover,
                Transition::Rollback {
                    within_window: true,
                    journal_reversible: true,
                    source_checkpoint_reconciled: true,
                },
            ) => Phase::RolledBack,
            (Phase::Cutover, Transition::Rollback { .. }) => {
                return Err(MigrationError::RollbackBlocked)
            }
            _ => return Err(MigrationError::InvalidTransition),
        };
        if matches!(next, Phase::Shadow | Phase::Cutover)
            && self.folders.values().any(|folder| !folder.caught_up)
        {
            return Err(MigrationError::SyncIncomplete);
        }
        if matches!(next, Phase::Cutover | Phase::RolledBack) {
            self.authority_epoch = self
                .authority_epoch
                .checked_add(1)
                .ok_or(MigrationError::EpochOverflow)?;
        }
        self.phase = next;
        Ok(())
    }

    fn folder(&self, id: &str) -> Result<&Folder, MigrationError> {
        self.folders.get(id).ok_or(MigrationError::UnknownFolder)
    }

    fn syncing_folder(&mut self, id: &str) -> Result<&mut Folder, MigrationError> {
        if !matches!(self.phase, Phase::InitialCopy | Phase::Shadow) {
            return Err(MigrationError::SyncDisabled);
        }
        self.folders
            .get_mut(id)
            .ok_or(MigrationError::UnknownFolder)
    }

    pub fn watermark(&self, folder: &str) -> Result<&Watermark, MigrationError> {
        Ok(&self.folder(folder)?.watermark)
    }

    pub fn reset_status(&self, folder: &str) -> Result<ResetStatus, MigrationError> {
        Ok(self.folder(folder)?.reset)
    }

    /// Stage a response against the exact cursor used to request it. Publish
    /// immediately for a delete-free page, otherwise wait for ordered replay.
    pub fn stage_page(
        &mut self,
        folder: &str,
        from: &Watermark,
        mut page: SyncPage,
    ) -> Result<(), MigrationError> {
        let folder = self.syncing_folder(folder)?;
        folder.check_cursor(from)?;
        if page.through <= from.sequence
            || page.sync_state.trim().is_empty()
            || page.tombstones.iter().any(|t| {
                t.sequence <= from.sequence
                    || t.sequence > page.through
                    || t.source_id.trim().is_empty()
                    || t.version.trim().is_empty()
            })
        {
            return Err(MigrationError::InvalidPage);
        }

        // Store in reverse order so the earliest delete can be popped in O(1).
        page.tombstones.sort_unstable_by(|a, b| {
            b.sequence
                .cmp(&a.sequence)
                .then_with(|| b.source_id.cmp(&a.source_id))
        });
        page.tombstones.dedup();
        // Conflicting versions of the same event have no safe replay order.
        if page
            .tombstones
            .array_windows()
            .any(|[a, b]| a.sequence == b.sequence && a.source_id == b.source_id)
        {
            return Err(MigrationError::InvalidPage);
        }
        folder.caught_up = false;
        folder.pending = Some(page);
        folder.publish_if_ready();
        Ok(())
    }

    /// Replay by ascending sequence, then stable source ID within a sequence.
    pub fn next_tombstone(&self, folder: &str) -> Result<Option<&Tombstone>, MigrationError> {
        Ok(self
            .folder(folder)?
            .pending
            .as_ref()
            .and_then(|p| p.tombstones.last()))
    }

    /// Acknowledge only after the corresponding target deletion is durable.
    pub fn acknowledge(&mut self, folder: &str, applied: &Tombstone) -> Result<(), MigrationError> {
        let folder = self.syncing_folder(folder)?;
        let page = folder
            .pending
            .as_mut()
            .ok_or(MigrationError::UnexpectedTombstone)?;
        if page.tombstones.last() != Some(applied) {
            return Err(MigrationError::UnexpectedTombstone);
        }
        page.tombstones.pop();
        folder.publish_if_ready();
        Ok(())
    }

    /// Invalidate only the affected folder's token. One bounded baseline
    /// restart is allowed per folder per run. A second expiry leaves the
    /// folder fenced until a new run. Neither outcome implies a deletion.
    pub fn expire_sync_state(
        &mut self,
        folder: &str,
        from: &Watermark,
    ) -> Result<ResetStatus, MigrationError> {
        let folder = self.syncing_folder(folder)?;
        folder.check_cursor(from)?;
        if from.sync_state.is_none() {
            return Err(MigrationError::StaleWatermark);
        }
        folder.watermark.sync_state = None;
        folder.caught_up = false;
        folder.reset = match folder.reset {
            ResetStatus::Unused => ResetStatus::Restarted,
            ResetStatus::Restarted | ResetStatus::Exhausted => ResetStatus::Exhausted,
        };
        Ok(folder.reset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use MigrationError::*;

    const ROLLBACK: Transition = Transition::Rollback {
        within_window: true,
        journal_reversible: true,
        source_checkpoint_reconciled: true,
    };

    fn page(through: u64, token: &str) -> SyncPage {
        SyncPage {
            through,
            sync_state: token.into(),
            more_changes: false,
            tombstones: vec![],
        }
    }

    fn delete(sequence: u64, id: &str) -> Tombstone {
        Tombstone {
            sequence,
            source_id: id.into(),
            version: "v1".into(),
        }
    }

    fn cursor(run: &MigrationShadow) -> Watermark {
        run.watermark("inbox").unwrap().clone()
    }

    fn at(phase: Phase, epoch: u64) -> MigrationShadow {
        let mut run = MigrationShadow::new(epoch, ["inbox"]).unwrap();
        for action in [
            Transition::StartCopy,
            Transition::EnterShadow,
            Transition::Cutover,
            if phase == Phase::RolledBack {
                ROLLBACK
            } else {
                Transition::Complete
            },
        ] {
            if run.phase() == phase {
                break;
            }
            run.transition(run.authority_epoch(), action).unwrap();
            if run.phase() == Phase::InitialCopy {
                run.stage_page("inbox", &Watermark::default(), page(1, "z"))
                    .unwrap();
            }
        }
        assert_eq!(run.phase(), phase);
        run
    }

    #[test]
    fn only_five_edges_are_legal_and_only_authority_transfers_bump_epoch() {
        use Phase::*;
        let phases = [
            (Assessment, Authority::Exchange, 8),
            (InitialCopy, Authority::Exchange, 8),
            (Shadow, Authority::Exchange, 8),
            (Cutover, Authority::Setjoin, 9),
            (Completed, Authority::Setjoin, 9),
            (RolledBack, Authority::Exchange, 10),
        ];
        let edges = [
            (Assessment, Transition::StartCopy, InitialCopy),
            (InitialCopy, Transition::EnterShadow, Shadow),
            (Shadow, Transition::Cutover, Cutover),
            (Cutover, Transition::Complete, Completed),
            (Cutover, ROLLBACK, RolledBack),
        ];
        for (phase, authority, epoch) in phases {
            for (from, action, to) in edges {
                let mut run = at(phase, 8);
                assert_eq!((run.authority(), run.authority_epoch()), (authority, epoch));
                let result = run.transition(epoch, action);
                if phase == from {
                    assert_eq!(result, Ok(()));
                    assert_eq!(run.phase(), to);
                } else {
                    assert_eq!(result, Err(InvalidTransition));
                    assert_eq!((run.phase(), run.authority_epoch()), (phase, epoch));
                }
            }
        }
    }

    #[test]
    fn epoch_mismatch_and_overflow_leave_authority_unchanged() {
        let mut run = at(Phase::Shadow, u64::MAX);
        assert_eq!(
            run.transition(u64::MAX, Transition::Cutover),
            Err(EpochOverflow)
        );
        assert_eq!(run.phase(), Phase::Shadow);
        assert_eq!(run.authority_epoch(), u64::MAX);

        let mut run = at(Phase::Cutover, u64::MAX - 1);
        assert_eq!(run.transition(u64::MAX - 1, ROLLBACK), Err(StaleEpoch));
        assert_eq!(run.transition(u64::MAX, ROLLBACK), Err(EpochOverflow));
        assert_eq!(run.phase(), Phase::Cutover);
        assert_eq!(run.authority_epoch(), u64::MAX);
        run.transition(u64::MAX, Transition::Complete).unwrap();
    }

    #[test]
    fn rollback_requires_all_three_guards() {
        let mut run = at(Phase::Cutover, 4);
        for bits in 0..7 {
            let action = Transition::Rollback {
                within_window: bits & 1 != 0,
                journal_reversible: bits & 2 != 0,
                source_checkpoint_reconciled: bits & 4 != 0,
            };
            assert_eq!(run.transition(5, action), Err(RollbackBlocked));
            assert_eq!((run.phase(), run.authority_epoch()), (Phase::Cutover, 5));
        }
        run.transition(5, ROLLBACK).unwrap();
        assert_eq!(cursor(&run).sequence, 1);
    }

    #[test]
    fn source_sync_is_fenced_outside_copy_and_shadow() {
        for phase in [
            Phase::Assessment,
            Phase::Cutover,
            Phase::Completed,
            Phase::RolledBack,
        ] {
            let mut run = at(phase, 0);
            let from = cursor(&run);
            assert_eq!(
                run.stage_page("inbox", &from, page(2, "a")),
                Err(SyncDisabled)
            );
            assert_eq!(run.expire_sync_state("inbox", &from), Err(SyncDisabled));
            assert_eq!(run.acknowledge("inbox", &delete(2, "a")), Err(SyncDisabled));
            assert!(cursor(&run) == from);
        }
    }

    #[test]
    fn every_known_folder_must_finish_its_baseline() {
        for ids in [vec![], vec![" "], vec!["inbox", "inbox"]] {
            assert!(matches!(
                MigrationShadow::new(0, ids),
                Err(InvalidInventory)
            ));
        }
        let mut run = MigrationShadow::new(0, ["inbox", "sent"]).unwrap();
        run.transition(0, Transition::StartCopy).unwrap();
        let start = Watermark::default();
        assert_eq!(
            run.stage_page("other", &start, page(1, "a")),
            Err(UnknownFolder)
        );
        assert_eq!(run.expire_sync_state("sent", &start), Err(StaleWatermark));
        run.stage_page("sent", &start, page(4, "sent-token"))
            .unwrap();
        assert_eq!(
            run.transition(0, Transition::EnterShadow),
            Err(SyncIncomplete)
        );
        let mut first = page(1, "z");
        first.more_changes = true;
        run.stage_page("inbox", &start, first).unwrap();
        assert_eq!(
            run.transition(0, Transition::EnterShadow),
            Err(SyncIncomplete)
        );
        run.stage_page("inbox", &cursor(&run), page(2, "a"))
            .unwrap();
        run.transition(0, Transition::EnterShadow).unwrap();

        let sent = run.watermark("sent").unwrap().clone();
        let old = cursor(&run);
        assert_eq!(
            run.expire_sync_state("inbox", &old),
            Ok(ResetStatus::Restarted)
        );
        assert!(run.watermark("sent").unwrap() == &sent);
        assert_eq!(run.reset_status("sent"), Ok(ResetStatus::Unused));
        assert_eq!(run.next_tombstone("inbox"), Ok(None));
        assert_eq!(run.transition(0, Transition::Cutover), Err(SyncIncomplete));
        let baseline = cursor(&run);
        assert_eq!(baseline.sequence, 2);
        assert_eq!(baseline.sync_state, None);
        assert_eq!(
            run.stage_page("inbox", &old, page(3, "late")),
            Err(StaleWatermark)
        );
        run.stage_page("inbox", &baseline, page(3, "fresh"))
            .unwrap();
        assert_eq!(run.reset_status("inbox"), Ok(ResetStatus::Restarted));
        run.transition(0, Transition::Cutover).unwrap();
    }

    #[test]
    fn second_expiry_fences_the_run_instead_of_looping() {
        let mut run = at(Phase::Shadow, 2);
        let first = cursor(&run);
        run.expire_sync_state("inbox", &first).unwrap();
        run.stage_page("inbox", &cursor(&run), page(2, "new"))
            .unwrap();
        assert_eq!(run.expire_sync_state("inbox", &first), Err(StaleWatermark));
        assert_eq!(
            run.expire_sync_state("inbox", &cursor(&run)),
            Ok(ResetStatus::Exhausted)
        );
        assert_eq!(cursor(&run).sync_state, None);
        assert_eq!(
            run.stage_page("inbox", &cursor(&run), page(3, "x")),
            Err(ResetExhausted)
        );
        assert_eq!(run.transition(2, Transition::Cutover), Err(SyncIncomplete));
        assert_eq!((run.phase(), run.authority_epoch()), (Phase::Shadow, 2));
    }

    #[test]
    fn invalid_pages_never_publish_or_leave_partial_work() {
        let mut run = at(Phase::Shadow, 0);
        let from = cursor(&run);
        let mut conflicting = delete(2, "a");
        conflicting.version = "v2".into();
        let mut blank = delete(2, "a");
        blank.version.clear();
        for bad in [
            page(0, "x"),
            page(1, "x"),
            page(2, " "),
            SyncPage {
                tombstones: vec![delete(1, "a")],
                ..page(2, "x")
            },
            SyncPage {
                tombstones: vec![delete(3, "a")],
                ..page(2, "x")
            },
            SyncPage {
                tombstones: vec![delete(2, "")],
                ..page(2, "x")
            },
            SyncPage {
                tombstones: vec![blank],
                ..page(2, "x")
            },
            SyncPage {
                tombstones: vec![delete(2, "a"), conflicting],
                ..page(2, "x")
            },
        ] {
            assert_eq!(run.stage_page("inbox", &from, bad), Err(InvalidPage));
            assert!(cursor(&run) == from);
            assert_eq!(run.next_tombstone("inbox"), Ok(None));
        }
        run.stage_page("inbox", &from, page(2, "a")).unwrap();
        assert_eq!(
            run.stage_page("inbox", &from, page(3, "b")),
            Err(StaleWatermark)
        );
        assert_eq!(cursor(&run).sync_state.as_deref(), Some("a"));
    }

    #[test]
    fn replay_is_ordered_deduplicated_and_blocks_publication_until_last_ack() {
        let mut run = at(Phase::Shadow, 7);
        let from = cursor(&run);
        let a = delete(2, "a");
        let b = delete(2, "b");
        let c = delete(4, "a");
        let mut batch = page(5, "next");
        batch.tombstones = vec![c.clone(), b.clone(), a.clone(), b.clone()];
        run.stage_page("inbox", &from, batch).unwrap();
        assert_eq!(
            run.stage_page("inbox", &from, page(6, "later")),
            Err(PagePending)
        );
        assert_eq!(run.expire_sync_state("inbox", &from), Err(PagePending));
        assert_eq!(run.acknowledge("inbox", &b), Err(UnexpectedTombstone));
        let mut wrong_version = a.clone();
        wrong_version.version = "stale".into();
        assert_eq!(
            run.acknowledge("inbox", &wrong_version),
            Err(UnexpectedTombstone)
        );
        for expected in [&a, &b, &c] {
            assert_eq!(run.next_tombstone("inbox"), Ok(Some(expected)));
            assert!(cursor(&run) == from);
            assert_eq!(run.transition(7, Transition::Cutover), Err(SyncIncomplete));
            run.acknowledge("inbox", expected).unwrap();
            assert_eq!(run.acknowledge("inbox", expected), Err(UnexpectedTombstone));
        }
        assert_eq!(run.next_tombstone("inbox"), Ok(None));
        assert_eq!(cursor(&run).sequence, 5);
        assert_eq!(cursor(&run).sync_state.as_deref(), Some("next"));
        run.transition(7, Transition::Cutover).unwrap();
    }
}
