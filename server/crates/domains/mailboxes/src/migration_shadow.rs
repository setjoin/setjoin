//! In-memory V1B model for one Exchange mailbox and its fixed folder inventory.
//! The caller owns authorization, signed checkpoints, write fences and durable
//! reconciliation. This module performs no I/O and grants no write permissions.

use serde::Serialize;
use setjoin_contracts::go_time::parse_rfc3339_jiff;
use std::collections::{BTreeMap, BTreeSet};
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
    MeetingMismatch,
}

impl fmt::Display for MigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Exchange migration: {self:?}")
    }
}

impl std::error::Error for MigrationError {}

/// The original UID and the master's binary GlobalObjectId (CleanGlobalObjectId
/// for an instance). Resolve the parent before comparison. Never substitute a
/// target item ID, case-fold the UID or compare an instance-specific GOID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeriesIdentity<'a> {
    pub uid: &'a str,
    pub global_object_id: &'a [u8],
}

impl SeriesIdentity<'_> {
    fn valid_master(&self) -> bool {
        // MS-OXOCAL PidLidGlobalObjectId. A master has no instance date.
        // Keep CreationTime and Data opaque and compare all bytes verbatim.
        const BYTE_ARRAY_ID: [u8; 16] = [
            0x04, 0, 0, 0, 0x82, 0, 0xe0, 0, 0x74, 0xc5, 0xb7, 0x10, 0x1a, 0x82, 0xe0, 0x08,
        ];
        let Some((header, data)) = self.global_object_id.split_at_checked(40) else {
            return false;
        };
        !self.uid.is_empty()
            && self.uid.trim() == self.uid
            && !self.uid.chars().any(char::is_control)
            && header[..16] == BYTE_ARRAY_ID
            && header[16..20] == [0; 4]
            && header[28..36] == [0; 8]
            && u32::try_from(data.len()).is_ok_and(|size| header[36..] == size.to_le_bytes())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum OccurrenceKind {
    MasterStart,
    RecurrenceId,
    ExDate,
}

#[derive(Clone, Copy, Debug)]
pub struct MeetingException<'a> {
    pub master: SeriesIdentity<'a>,
    /// Original scheduled start, even for an occurrence moved to another day.
    pub original_start: &'a str,
}

/// Complete expansion for the same bounded reconciliation window on both
/// sides, before exclusions or overrides. Keep every input row, including
/// repeated EXDATE values from different properties.
pub struct RecurringMeeting<'a> {
    pub master: SeriesIdentity<'a>,
    pub original_starts: &'a [&'a str],
    pub recurrence_ids: &'a [MeetingException<'a>],
    pub exdates: &'a [MeetingException<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum MeetingSide {
    Source,
    Target,
}

/// Indices refer to the original input slice. Every bad row is reported,
/// even if the same defect is present on both sides.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum MeetingDiff {
    InvalidMaster(MeetingSide),
    UidChanged,
    GlobalObjectIdChanged,
    InvalidTime(MeetingSide, OccurrenceKind, usize),
    ForeignMaster(MeetingSide, OccurrenceKind, usize),
    Orphan(MeetingSide, OccurrenceKind, usize),
    Duplicate(MeetingSide, OccurrenceKind, usize),
    ExcludedOverride(MeetingSide, usize),
    Missing {
        side: MeetingSide,
        kind: OccurrenceKind,
        start_utc: String,
    },
}

// Accept iCalendar basic UTC and explicitly zoned EWS timestamps. Do not
// guess the timezone of a floating date or truncate fractional seconds.
fn occurrence_utc(raw: &str) -> Option<String> {
    let expanded;
    let value = if raw.len() == 16 && raw.is_ascii() && raw.ends_with('Z') {
        expanded = format!(
            "{}-{}-{}:{}:{}",
            &raw[..4],
            &raw[4..6],
            &raw[6..11],
            &raw[11..13],
            &raw[13..]
        );
        expanded.as_str()
    } else {
        raw
    };
    if value.ends_with("-00:00") {
        return None;
    }
    let (civil, _, instant) = parse_rfc3339_jiff(value)?;
    (civil.year() > 0).then(|| instant.to_string())
}

impl RecurringMeeting<'_> {
    fn occurrences(
        &self,
        side: MeetingSide,
        diffs: &mut Vec<MeetingDiff>,
    ) -> [BTreeSet<String>; 3] {
        use OccurrenceKind::*;
        if !self.master.valid_master() || self.original_starts.is_empty() {
            diffs.push(MeetingDiff::InvalidMaster(side));
        }
        let mut starts = BTreeSet::new();
        for (index, raw) in self.original_starts.iter().enumerate() {
            let Some(start) = occurrence_utc(raw) else {
                diffs.push(MeetingDiff::InvalidTime(side, MasterStart, index));
                continue;
            };
            if !starts.insert(start) {
                diffs.push(MeetingDiff::Duplicate(side, MasterStart, index));
            }
        }
        let mut overrides = BTreeSet::new();
        let mut exclusions = BTreeSet::new();
        for (kind, rows) in [(RecurrenceId, self.recurrence_ids), (ExDate, self.exdates)] {
            for (index, row) in rows.iter().enumerate() {
                if row.master != self.master {
                    diffs.push(MeetingDiff::ForeignMaster(side, kind, index));
                }
                let Some(start) = occurrence_utc(row.original_start) else {
                    diffs.push(MeetingDiff::InvalidTime(side, kind, index));
                    continue;
                };
                if !starts.contains(&start) {
                    diffs.push(MeetingDiff::Orphan(side, kind, index));
                }
                let inserted = if kind == ExDate {
                    if overrides.contains(&start) {
                        diffs.push(MeetingDiff::ExcludedOverride(side, index));
                    }
                    exclusions.insert(start)
                } else {
                    overrides.insert(start)
                };
                if !inserted {
                    diffs.push(MeetingDiff::Duplicate(side, kind, index));
                }
            }
        }
        [starts, overrides, exclusions]
    }

    #[must_use]
    pub fn compare(&self, target: &RecurringMeeting<'_>) -> Vec<MeetingDiff> {
        use MeetingSide::*;
        use OccurrenceKind::*;
        let mut diffs = Vec::new();
        if self.master.uid != target.master.uid {
            diffs.push(MeetingDiff::UidChanged);
        }
        if self.master.global_object_id != target.master.global_object_id {
            diffs.push(MeetingDiff::GlobalObjectIdChanged);
        }
        let source = self.occurrences(Source, &mut diffs);
        let target = target.occurrences(Target, &mut diffs);
        for (kind, (a, b)) in [MasterStart, RecurrenceId, ExDate]
            .into_iter()
            .zip(source.iter().zip(&target))
        {
            for (side, missing) in [(Target, a.difference(b)), (Source, b.difference(a))] {
                diffs.extend(missing.map(|start| MeetingDiff::Missing {
                    side,
                    kind,
                    start_utc: start.clone(),
                }));
            }
        }
        diffs
    }
}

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
    meeting_diffs: BTreeMap<String, Vec<MeetingDiff>>,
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
        if matches!(next, Phase::Shadow | Phase::Cutover) {
            if self.folders.values().any(|folder| !folder.caught_up) {
                return Err(MigrationError::SyncIncomplete);
            }
            if self
                .folders
                .values()
                .any(|folder| !folder.meeting_diffs.is_empty())
            {
                return Err(MigrationError::MeetingMismatch);
            }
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

    /// Reconcile before publishing the containing page. Only a clean retry
    /// of the same source item clears its blocker, including across rescans.
    pub fn reconcile_meeting(
        &mut self,
        folder: &str,
        source_id: &str,
        source: &RecurringMeeting<'_>,
        target: &RecurringMeeting<'_>,
    ) -> Result<(), MigrationError> {
        let folder = self.syncing_folder(folder)?;
        if source_id.trim().is_empty() {
            folder.caught_up = false;
            if let Some(page) = &mut folder.pending {
                // Draining an older page cannot establish readiness for this meeting.
                page.more_changes = true;
            }
            return Err(MigrationError::InvalidInventory);
        }
        let diffs = source.compare(target);
        if !diffs.is_empty() {
            folder.meeting_diffs.insert(source_id.to_owned(), diffs);
            return Err(MigrationError::MeetingMismatch);
        }
        folder.meeting_diffs.remove(source_id);
        Ok(())
    }

    pub fn meeting_diffs(
        &self,
        folder: &str,
    ) -> Result<&BTreeMap<String, Vec<MeetingDiff>>, MigrationError> {
        Ok(&self.folder(folder)?.meeting_diffs)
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
        // A rejected response at the current cursor needs a valid retry before cutover.
        folder.caught_up = false;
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

    const GOID: [u8; 44] = [
        4, 0, 0, 0, 130, 0, 224, 0, 116, 197, 183, 16, 26, 130, 224, 8, 0, 0, 0, 0, // master
        1, 2, 3, 4, 5, 6, 7, 1, // creation time
        0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 255, 16, 0,
    ];
    const MASTER: SeriesIdentity<'static> = SeriesIdentity {
        uid: "Team-42@Example.org",
        global_object_id: &GOID,
    };
    const MOVED: MeetingException<'static> = MeetingException {
        master: MASTER,
        original_start: "20240229T233000Z",
    };
    const DELETED: MeetingException<'static> = MeetingException {
        master: MASTER,
        original_start: "2024-03-07T23:30:00Z",
    };
    const SERIES: RecurringMeeting<'static> = RecurringMeeting {
        master: MASTER,
        original_starts: &[MOVED.original_start, DELETED.original_start],
        recurrence_ids: &[MOVED],
        exdates: &[DELETED],
    };

    #[test]
    fn malformed_master_or_instance_goid_cannot_pass_even_if_copied_verbatim() {
        for uid in ["", " ", " team@example.org", "team\n@example.org"] {
            assert!(!SeriesIdentity { uid, ..MASTER }.valid_master());
        }
        for index in [0, 16, 28, 36] {
            let mut bytes = GOID;
            bytes[index] ^= 1;
            let bad = RecurringMeeting {
                master: SeriesIdentity {
                    global_object_id: &bytes,
                    ..MASTER
                },
                ..SERIES
            };
            assert!(bad
                .compare(&bad)
                .contains(&MeetingDiff::InvalidMaster(MeetingSide::Source)));
        }
    }

    #[test]
    fn uid_and_global_object_id_are_exact_and_block_until_reconciled() {
        let mut run = at(Phase::InitialCopy, 4);
        let mut other = GOID;
        other[43] ^= 1;
        let changed = RecurringMeeting {
            master: SeriesIdentity {
                uid: "team-42@example.org",
                global_object_id: &other,
            },
            ..SERIES
        };
        let check = |run: &mut MigrationShadow, id, target: &RecurringMeeting<'_>| {
            run.reconcile_meeting("inbox", id, &SERIES, target)
        };
        assert_eq!(check(&mut run, "a", &changed), Err(MeetingMismatch));
        let diffs = &run.meeting_diffs("inbox").unwrap()["a"];
        assert!(diffs.contains(&MeetingDiff::UidChanged));
        assert!(diffs.contains(&MeetingDiff::GlobalObjectIdChanged));
        check(&mut run, "b", &SERIES).unwrap();
        assert_eq!(
            run.transition(4, Transition::EnterShadow),
            Err(MeetingMismatch)
        );
        check(&mut run, "a", &SERIES).unwrap();
        run.transition(4, Transition::EnterShadow).unwrap();
        assert_eq!(check(&mut run, "b", &changed), Err(MeetingMismatch));
        assert_eq!(run.transition(4, Transition::Cutover), Err(MeetingMismatch));
        assert_eq!(run.authority_epoch(), 4);
        check(&mut run, "b", &SERIES).unwrap();
        assert!(run.meeting_diffs("inbox").unwrap().is_empty());
        run.transition(4, Transition::Cutover).unwrap();
        assert_eq!(check(&mut run, "a", &SERIES), Err(SyncDisabled));
    }

    #[test]
    fn unidentified_meeting_requires_a_fresh_page_before_cutover() {
        let changed = RecurringMeeting {
            recurrence_ids: &[],
            ..SERIES
        };
        for pending in [false, true] {
            let mut run = at(Phase::Shadow, 7);
            let from = cursor(&run);
            let deletion = delete(2, "old");
            if pending {
                let mut prior = page(2, "prior");
                prior.tombstones.push(deletion.clone());
                assert_eq!(run.stage_page("inbox", &from, prior), Ok(()));
            }
            assert_eq!(
                run.reconcile_meeting("inbox", " ", &SERIES, &changed),
                Err(InvalidInventory)
            );
            assert!(cursor(&run) == from);
            if pending {
                assert_eq!(run.acknowledge("inbox", &deletion), Ok(()));
                assert_eq!(cursor(&run).sequence, 2);
            }
            assert_eq!(run.transition(7, Transition::Cutover), Err(SyncIncomplete));
            assert_eq!(run.authority_epoch(), 7);
            assert_eq!(
                run.reconcile_meeting("inbox", "a", &SERIES, &SERIES),
                Ok(())
            );
            let retry = cursor(&run);
            assert_eq!(run.stage_page("inbox", &retry, page(3, "next")), Ok(()));
            assert_eq!(run.transition(7, Transition::Cutover), Ok(()));
        }
    }

    #[test]
    fn matching_bad_snapshots_cannot_hide_orphans_or_foreign_masters() {
        use MeetingSide::*;
        use OccurrenceKind::*;
        let bad = RecurringMeeting {
            recurrence_ids: &[
                MeetingException {
                    original_start: "20240301T233000Z",
                    ..MOVED
                },
                MeetingException {
                    master: SeriesIdentity {
                        uid: "other",
                        ..MASTER
                    },
                    ..MOVED
                },
            ],
            exdates: &[MeetingException {
                master: SeriesIdentity {
                    global_object_id: b"other",
                    ..MASTER
                },
                original_start: "20240308T233000Z",
            }],
            ..SERIES
        };
        let diffs = bad.compare(&bad);
        for side in [Source, Target] {
            assert!(diffs.contains(&MeetingDiff::Orphan(side, RecurrenceId, 0)));
            assert!(diffs.contains(&MeetingDiff::ForeignMaster(side, RecurrenceId, 1)));
            assert!(diffs.contains(&MeetingDiff::ForeignMaster(side, ExDate, 0)));
            assert!(diffs.contains(&MeetingDiff::Orphan(side, ExDate, 0)));
        }
    }

    #[test]
    fn normalized_utc_sets_report_each_duplicate_and_conflict() {
        use MeetingSide::Target;
        use OccurrenceKind::*;
        let moved = MeetingException {
            original_start: "2024-03-01T05:00:00+05:30",
            ..MOVED
        };
        let deleted = MeetingException {
            original_start: "2024-03-07T18:30:00.000-05:00",
            ..DELETED
        };
        let equivalent = RecurringMeeting {
            original_starts: &[deleted.original_start, moved.original_start],
            recurrence_ids: &[moved],
            exdates: &[deleted],
            ..SERIES
        };
        assert!(SERIES.compare(&equivalent).is_empty());
        let repeated = RecurringMeeting {
            recurrence_ids: &[MOVED, moved],
            exdates: &[DELETED, deleted, DELETED, moved],
            ..SERIES
        };
        let diffs = SERIES.compare(&repeated);
        assert!(diffs.contains(&MeetingDiff::Duplicate(Target, RecurrenceId, 1)));
        assert!(diffs.contains(&MeetingDiff::Duplicate(Target, ExDate, 1)));
        assert!(diffs.contains(&MeetingDiff::Duplicate(Target, ExDate, 2)));
        assert!(diffs.contains(&MeetingDiff::ExcludedOverride(Target, 3)));
        assert!(diffs.contains(&MeetingDiff::Missing {
            side: MeetingSide::Source,
            kind: ExDate,
            start_utc: "2024-02-29T23:30:00Z".into(),
        }));
    }

    #[test]
    fn malformed_or_lost_exceptions_report_the_original_position_and_missing_instant() {
        use MeetingSide::Target;
        use OccurrenceKind::*;
        for raw in [
            "",
            "20240307",
            "20240307T233000",
            "20240332T233000Z",
            "2024-03-07T23:30:00-00:00",
            "2024-03-07T23:30:60Z",
        ] {
            let target = RecurringMeeting {
                recurrence_ids: &[],
                exdates: &[MeetingException {
                    original_start: raw,
                    ..DELETED
                }],
                ..SERIES
            };
            assert_eq!(
                SERIES.compare(&target),
                [
                    MeetingDiff::InvalidTime(Target, ExDate, 0),
                    MeetingDiff::Missing {
                        side: Target,
                        kind: RecurrenceId,
                        start_utc: "2024-02-29T23:30:00Z".into()
                    },
                    MeetingDiff::Missing {
                        side: Target,
                        kind: ExDate,
                        start_utc: DELETED.original_start.into()
                    },
                ]
            );
        }
    }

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
    fn rejected_final_page_blocks_cutover_until_retry_and_delete_ack() {
        let mut run = at(Phase::Shadow, 7);
        let from = cursor(&run);
        let deletion = delete(2, "a");
        let mut bad = page(2, " ");
        bad.tombstones.push(deletion.clone());
        assert_eq!(run.stage_page("inbox", &from, bad), Err(InvalidPage));
        assert!(cursor(&run) == from);
        assert_eq!(run.next_tombstone("inbox"), Ok(None));
        assert_eq!(run.transition(7, Transition::Cutover), Err(SyncIncomplete));

        let mut retry = page(2, "next");
        retry.tombstones.push(deletion.clone());
        run.stage_page("inbox", &from, retry).unwrap();
        assert_eq!(run.transition(7, Transition::Cutover), Err(SyncIncomplete));
        run.acknowledge("inbox", &deletion).unwrap();
        assert_eq!(cursor(&run).sequence, 2);
        assert_eq!(
            run.stage_page("inbox", &from, page(2, "next")),
            Err(StaleWatermark)
        );
        assert_eq!(run.transition(7, Transition::Cutover), Ok(()));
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
