//! In-memory Exchange SE CU1 lifecycle for one authorized mailbox batch.
//! Plan the PST snapshot during preflight, then report each successful phase
//! with `apply`. Poll each folder through its last committed page in every
//! sync phase. The caller owns authorization, durable receipts, write fences,
//! PST writing, DNS changes and rollback actions. Use a fresh batch for a
//! full resync. Only aggregate receipts and typed errors are loggable.
//! For a durable cutover hand the engine to [super::ews_cutover] at Freeze.
//! An in-memory StepReceipt alone never authorizes a target write.
#![forbid(unsafe_code)]

use super::cutover_orchestrator::{
    CutoverError, CutoverOrchestrator, Phase, Step, StepKey, StepReceipt,
};
use super::delta_checkpoint::{
    CheckpointError, Cursor, DeltaCheckpoint, Progress, Provider, ResumeDecision, Scope,
    MAX_ID_BYTES,
};
use super::ews_batch_plan::{BatchPlanner, InvalidLimit, QuarantinedItem};
use super::ews_throttle_budget::{Outcome, Scope as ThrottleScope, ThrottleBudget};
use super::pst_export_plan::{
    plan_export, ExportItem, ExportPlan, ExportRequest, PlanError, ProgressReceipt,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BatchLimits {
    pub items: usize,
    pub estimated_bytes: u64,
    pub attempts: u32,
}

/// Validated SyncFolderItems page. Include only pending non-delete IDs and
/// their estimated GetItem sizes. The adapter handles deletes at page commit.
pub struct SyncPage {
    pub items: Vec<(String, u64)>,
    pub progress: Progress,
    pub sync_state: String,
    pub last: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    Failed,
    InvalidResponse,
    ExpiredToken,
    ServerBusy {
        scope: ThrottleScope,
        back_off_milliseconds: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemOutcome {
    Applied,
    ItemFailure,
}

/// Trusted adapter for one mailbox. Keep raw identifiers and cursors private.
/// Use one monotonic clock and the same budget for all jobs in a tenant.
pub trait ExchangeIo {
    fn now_ms(&self) -> u64;
    /// Read the last committed SyncState from protected storage.
    fn cursor(&self, folder: &str) -> Cursor<'_>;
    fn sync_folder_items(
        &mut self,
        folder: &str,
        previous: Option<&str>,
    ) -> Result<SyncPage, RequestError>;
    /// Return one disposition per requested ID. Apply writes idempotently.
    /// Transport errors, cancellation and unknown commits fail the request.
    fn get_items(
        &mut self,
        folder: &str,
        ids: &[&str],
    ) -> Result<BTreeMap<String, ItemOutcome>, RequestError>;
    /// Acknowledge only after all changes, quarantine dispositions, protected
    /// SyncState and checkpoint are durable. A false result retries this commit.
    fn commit_page(
        &mut self,
        folder: &str,
        checkpoint: &DeltaCheckpoint,
        sync_state: &str,
        quarantined: &[QuarantinedItem<'_>],
    ) -> bool;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngineError {
    Cutover(CutoverError),
    Checkpoint(CheckpointError),
    Limits(InvalidLimit),
    Export(PlanError),
    InvalidFolders,
    FolderClosed,
    SyncIncomplete,
    MxUnconfirmed,
    Throttled { retry_after_ms: u64 },
    SlotMismatch,
    RequestFailed,
    InvalidResponse,
    CommitUnconfirmed,
    CounterOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncStatus {
    Pending,
    Committed { progress: Progress, last: bool },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SyncTotals {
    pub pages: u64,
    pub applied: u64,
    pub quarantined: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MigrationReceipt {
    pub cutover: StepReceipt,
    pub pst: ProgressReceipt,
    /// Cumulative counts of committed work at the time of this step.
    pub sync: SyncTotals,
}

struct PendingPage {
    page: SyncPage,
    candidate: DeltaCheckpoint,
    applied: u64,
    commit_unconfirmed: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum FolderState {
    Open,
    Closed,
    Expired,
}

struct Folder {
    planner: BatchPlanner,
    checkpoint: Option<DeltaCheckpoint>,
    seen_states: BTreeSet<[u8; 32]>,
    pending: Option<PendingPage>,
    state: FolderState,
}

pub struct ExchangeMigrationEngine<'a> {
    cutover: CutoverOrchestrator,
    tenant: &'a str,
    mailbox: &'a str,
    folders: BTreeMap<&'a str, Folder>,
    export: ExportPlan,
    totals: SyncTotals,
    receipts: BTreeMap<StepKey, MigrationReceipt>,
}

impl<'a> ExchangeMigrationEngine<'a> {
    /// Bind the folder inventory and the authorized PST snapshot before any I/O.
    pub fn new(
        batch_id: u64,
        tenant: &'a str,
        mailbox: &'a str,
        folders: &[&'a str],
        limits: BatchLimits,
        request: &ExportRequest,
        snapshot: &[ExportItem],
    ) -> Result<Self, EngineError> {
        if folders.is_empty() {
            return Err(EngineError::InvalidFolders);
        }
        for id in [tenant, mailbox].into_iter().chain(folders.iter().copied()) {
            if id.is_empty()
                || id.len() > MAX_ID_BYTES
                || id.trim() != id
                || id.chars().any(char::is_control)
            {
                return Err(EngineError::Checkpoint(CheckpointError::InvalidScope));
            }
        }
        let mut inventory = BTreeMap::new();
        for &id in folders {
            let folder = Folder {
                planner: BatchPlanner::new(limits.items, limits.estimated_bytes, limits.attempts)
                    .map_err(EngineError::Limits)?,
                checkpoint: None,
                seen_states: BTreeSet::new(),
                pending: None,
                state: FolderState::Open,
            };
            if inventory.insert(id, folder).is_some() {
                return Err(EngineError::InvalidFolders);
            }
        }
        Ok(Self {
            cutover: CutoverOrchestrator::new(batch_id),
            tenant,
            mailbox,
            folders: inventory,
            export: plan_export(request, snapshot).map_err(EngineError::Export)?,
            totals: SyncTotals::default(),
            receipts: BTreeMap::new(),
        })
    }

    pub fn current(&self) -> StepKey {
        self.cutover.current()
    }

    pub(super) fn matches_scope(&self, scope: setjoin_mailboxes::write_fence::FenceScope) -> bool {
        i64::try_from(self.current().batch_id) == Ok(scope.run_id)
            && self.tenant == scope.tenant_id.to_string()
            && self.mailbox == scope.mailbox_id.to_string()
    }

    /// Bind the exact final pages before either owner signs. Refuse a
    /// partially committed inventory even when its matching subset is equal.
    pub(super) fn final_digest(&self, verified: [u8; 32]) -> Result<[u8; 32], EngineError> {
        use sha2::{Digest, Sha256};
        if !matches!(self.current().phase, Phase::FinalSync | Phase::Cutover)
            || self.totals.quarantined != 0
        {
            return Err(EngineError::SyncIncomplete);
        }
        let mut hash = Sha256::new();
        hash.update(b"setjoin.exchange.final-pages/v2\0");
        hash.update(verified);
        for folder in self.folders.values() {
            if folder.state != FolderState::Closed || folder.pending.is_some() {
                return Err(EngineError::SyncIncomplete);
            }
            let checkpoint = folder
                .checkpoint
                .as_ref()
                .ok_or(EngineError::SyncIncomplete)?;
            hash.update(Sha256::digest(checkpoint.encode()));
        }
        Ok(hash.finalize().into())
    }

    pub fn export_plan(&self) -> &ExportPlan {
        &self.export
    }

    pub fn checkpoint(&self, folder: &str) -> Option<&DeltaCheckpoint> {
        self.folders.get(folder)?.checkpoint.as_ref()
    }

    pub fn receipt(&self, key: StepKey) -> Option<MigrationReceipt> {
        self.receipts.get(&key).copied()
    }

    fn check_key(&self, key: StepKey) -> Result<(), EngineError> {
        if key.batch_id != self.current().batch_id {
            return Err(EngineError::Cutover(CutoverError::WrongBatch));
        }
        if key != self.current() {
            return Err(EngineError::Cutover(CutoverError::StaleStep));
        }
        Ok(())
    }

    /// Report an observed MX change before completion or any rollback decision.
    pub fn confirm_mx_flip(&mut self, key: StepKey) -> Result<(), EngineError> {
        self.check_key(key)?;
        self.cutover
            .confirm_mx_flip(key.batch_id)
            .map_err(EngineError::Cutover)
    }

    /// Advancing PreFlight attests readiness. Advancing Freeze attests that
    /// source writes are fenced. Retry preserves pending pages and MX evidence.
    pub fn apply(&mut self, key: StepKey, step: Step) -> Result<MigrationReceipt, EngineError> {
        if let Some(receipt) = self.receipt(key) {
            self.cutover
                .apply(key, step)
                .map_err(EngineError::Cutover)?;
            return Ok(receipt);
        }
        self.check_key(key)?;
        if let Step::AdvanceTo(_) = step {
            if is_sync(key.phase)
                && self
                    .folders
                    .values()
                    .any(|f| f.state != FolderState::Closed)
            {
                return Err(EngineError::SyncIncomplete);
            }
            if key.phase == Phase::Cutover && !self.cutover.mx_flip_confirmed() {
                return Err(EngineError::MxUnconfirmed);
            }
        }
        let cutover = self
            .cutover
            .apply(key, step)
            .map_err(EngineError::Cutover)?;
        if matches!(step, Step::AdvanceTo(_)) && is_sync(cutover.resulting_phase) {
            for folder in self.folders.values_mut() {
                folder.state = FolderState::Open;
            }
        }
        let receipt = MigrationReceipt {
            cutover,
            pst: self.export.receipt,
            sync: self.totals,
        };
        self.receipts.insert(key, receipt);
        Ok(receipt)
    }

    /// Perform at most one EWS request or one local page commit. A throttled
    /// result with zero delay means capacity is busy. Poll again on release.
    pub fn sync_next(
        &mut self,
        key: StepKey,
        folder: &str,
        budget: &mut ThrottleBudget,
        io: &mut impl ExchangeIo,
    ) -> Result<SyncStatus, EngineError> {
        self.check_key(key)?;
        if !is_sync(key.phase) {
            return Err(EngineError::Cutover(CutoverError::InvalidTransition));
        }
        let state = self
            .folders
            .get_mut(folder)
            .ok_or(EngineError::InvalidFolders)?;
        match state.state {
            FolderState::Open => {}
            FolderState::Closed => return Err(EngineError::FolderClosed),
            FolderState::Expired => {
                return Err(EngineError::Checkpoint(CheckpointError::FullResyncRequired))
            }
        }
        let scope = Scope {
            provider: Provider::Ews,
            tenant: self.tenant,
            mailbox: self.mailbox,
            folder,
        };
        let result = state.poll(scope, budget, io, &mut self.totals);
        if let Err(EngineError::Checkpoint(CheckpointError::FullResyncRequired)) = result {
            // An expired generation can never publish a staged page, even
            // if the adapter reports expiry partway through fetching items.
            state.pending = None;
            state.state = FolderState::Expired;
            if let Some(saved) = state.checkpoint.as_mut() {
                saved
                    .validate_resume(scope, Cursor::ExpiredToken)
                    .map_err(EngineError::Checkpoint)?;
            }
        }
        result
    }
}

impl Folder {
    fn poll(
        &mut self,
        scope: Scope<'_>,
        budget: &mut ThrottleBudget,
        io: &mut impl ExchangeIo,
        totals: &mut SyncTotals,
    ) -> Result<SyncStatus, EngineError> {
        let Some(pending) = self.pending.as_mut() else {
            self.pending = Some(load_page(
                scope,
                self.checkpoint.as_mut(),
                &mut self.seen_states,
                budget,
                io,
            )?);
            return Ok(SyncStatus::Pending);
        };

        // The protected cursor can expire between polls. Only a lost commit
        // acknowledgement can legitimately leave it at the staged successor.
        if let Some(saved) = self.checkpoint.as_mut() {
            let cursor = io.cursor(scope.folder);
            let retry_published = pending.commit_unconfirmed
                && matches!(cursor, Cursor::Available(value) if value == pending.page.sync_state);
            if !retry_published {
                resume_cursor(saved, scope, cursor)?;
            }
        }

        let items: Vec<_> = pending
            .page
            .items
            .iter()
            .map(|(id, size)| (id.as_str(), *size))
            .collect();
        let plan = self.planner.plan(&items);
        if let Some(batch) = plan.batches.first() {
            let results = request(
                budget,
                scope.mailbox,
                io,
                |io| io.get_items(scope.folder, &batch.ids),
                |results| {
                    if results.len() != batch.ids.len()
                        || batch.ids.iter().any(|id| !results.contains_key(*id))
                    {
                        return Err(EngineError::InvalidResponse);
                    }
                    Ok(results)
                },
            )?;
            for (id, result) in &results {
                match result {
                    ItemOutcome::Applied => {
                        pending.applied = pending
                            .applied
                            .checked_add(1)
                            .ok_or(EngineError::CounterOverflow)?;
                        self.planner.record_success(id);
                    }
                    ItemOutcome::ItemFailure => {
                        self.planner.record_failure(id);
                    }
                }
            }
            // Replanning the bounded page retains failed IDs and classifies
            // exhausted attempts alongside oversize items on the next poll.
            pending
                .page
                .items
                .retain(|(id, _)| results.get(id) != Some(&ItemOutcome::Applied));
            return Ok(SyncStatus::Pending);
        }

        let next = SyncTotals {
            pages: totals
                .pages
                .checked_add(1)
                .ok_or(EngineError::CounterOverflow)?,
            applied: totals
                .applied
                .checked_add(pending.applied)
                .ok_or(EngineError::CounterOverflow)?,
            quarantined: totals
                .quarantined
                .checked_add(
                    u64::try_from(plan.quarantined.len())
                        .map_err(|_| EngineError::CounterOverflow)?,
                )
                .ok_or(EngineError::CounterOverflow)?,
        };
        if !io.commit_page(
            scope.folder,
            &pending.candidate,
            &pending.page.sync_state,
            &plan.quarantined,
        ) {
            pending.commit_unconfirmed = true;
            return Err(EngineError::CommitUnconfirmed);
        }
        let committed = self.pending.take().ok_or(EngineError::InvalidResponse)?;
        *totals = next;
        self.checkpoint = Some(committed.candidate);
        if committed.page.last {
            self.seen_states.clear();
            self.state = FolderState::Closed;
        }
        Ok(SyncStatus::Committed {
            progress: committed.page.progress,
            last: committed.page.last,
        })
    }
}

fn is_sync(phase: Phase) -> bool {
    matches!(
        phase,
        Phase::InitialSync | Phase::IncrementalDelta | Phase::FinalSync
    )
}

fn resume_cursor<'a>(
    saved: &mut DeltaCheckpoint,
    scope: Scope<'_>,
    cursor: Cursor<'a>,
) -> Result<&'a str, EngineError> {
    match (
        saved
            .validate_resume(scope, cursor)
            .map_err(EngineError::Checkpoint)?,
        cursor,
    ) {
        (ResumeDecision::Resume, Cursor::Available(value)) => Ok(value),
        _ => Err(EngineError::Checkpoint(CheckpointError::FullResyncRequired)),
    }
}

fn load_page(
    scope: Scope<'_>,
    mut checkpoint: Option<&mut DeltaCheckpoint>,
    seen_states: &mut BTreeSet<[u8; 32]>,
    budget: &mut ThrottleBudget,
    io: &mut impl ExchangeIo,
) -> Result<PendingPage, EngineError> {
    let previous = if let Some(saved) = checkpoint.as_deref_mut() {
        Some(resume_cursor(saved, scope, io.cursor(scope.folder))?.to_owned())
    } else {
        None
    };
    request(
        budget,
        scope.mailbox,
        io,
        |io| io.sync_folder_items(scope.folder, previous.as_deref()),
        |page| {
            if (!page.last && previous.as_deref() == Some(page.sync_state.as_str()))
                || page.items.iter().any(|(id, _)| id.trim().is_empty())
            {
                return Err(EngineError::InvalidResponse);
            }
            // Stage advancement on an independent copy. The exposed checkpoint
            // continues to describe the last durable page through every retry.
            let candidate = if let Some(saved) = checkpoint {
                let mut next = DeltaCheckpoint::decode(&saved.encode(), scope, saved.progress())
                    .map_err(EngineError::Checkpoint)?;
                next.advance(scope, page.progress, &page.sync_state)
                    .map_err(EngineError::Checkpoint)?;
                next
            } else {
                DeltaCheckpoint::new(scope, page.progress, &page.sync_state)
                    .map_err(EngineError::Checkpoint)?
            };
            super::ews::check_page_state(
                seen_states,
                previous.as_deref().unwrap_or_default(),
                &page.sync_state,
                page.last,
            )
            .map_err(|_| EngineError::InvalidResponse)?;
            Ok(PendingPage {
                page,
                candidate,
                applied: 0,
                commit_unconfirmed: false,
            })
        },
    )
}

fn request<I: ExchangeIo, T, U>(
    budget: &mut ThrottleBudget,
    mailbox: &str,
    io: &mut I,
    send: impl FnOnce(&mut I) -> Result<T, RequestError>,
    validate: impl FnOnce(T) -> Result<U, EngineError>,
) -> Result<U, EngineError> {
    let now = io.now_ms();
    let slot = budget
        .try_acquire(&[mailbox], now)
        .ok_or_else(|| EngineError::Throttled {
            retry_after_ms: budget.remaining_ms(mailbox, now),
        })?;
    // Only a usable response signals recovery. Finish the slot even when
    // validation fails, preserving the specific checkpoint error for retries.
    let result = send(io).map(validate);
    let outcome = match &result {
        Ok(Ok(_)) => Outcome::Success,
        Err(RequestError::ServerBusy {
            scope,
            back_off_milliseconds,
        }) => Outcome::ServerBusy {
            scope: *scope,
            back_off_milliseconds: *back_off_milliseconds,
        },
        Ok(Err(_)) | Err(_) => Outcome::Failed,
    };
    let finished = io.now_ms();
    budget
        .finish(slot, outcome, finished)
        .map_err(|_| EngineError::SlotMismatch)?;
    result.map_err(|error| match error {
        RequestError::Failed => EngineError::RequestFailed,
        RequestError::InvalidResponse => EngineError::InvalidResponse,
        RequestError::ExpiredToken => EngineError::Checkpoint(CheckpointError::FullResyncRequired),
        RequestError::ServerBusy { .. } => EngineError::Throttled {
            retry_after_ms: budget.remaining_ms(mailbox, finished),
        },
    })?
}

#[cfg(test)]
mod tests {
    use super::super::cutover_orchestrator::RollbackOverride;
    use super::super::ews_batch_plan::QuarantineReason;
    use super::super::ews_throttle_budget::Policy;
    use super::*;
    use Phase::*;
    use Step::AdvanceTo;

    const FOLDER: &str = "private-folder";
    const POISON: &str = "poison-private";
    const LIMITS: BatchLimits = BatchLimits {
        items: 2,
        estimated_bytes: 10,
        attempts: 2,
    };

    #[derive(Default)]
    struct Peer {
        now: u64,
        saved: BTreeMap<String, String>,
        page: Option<SyncPage>,
        fault: Option<RequestError>,
        calls: Vec<Vec<String>>,
        quarantine: Vec<(String, u32, QuarantineReason)>,
        reject_commit: bool,
        lose_commit_ack: bool,
        wrong_id: bool,
    }

    impl ExchangeIo for Peer {
        fn now_ms(&self) -> u64 {
            self.now
        }

        fn cursor(&self, folder: &str) -> Cursor<'_> {
            Cursor::Available(self.saved.get(folder).expect("missing saved cursor"))
        }

        fn sync_folder_items(
            &mut self,
            folder: &str,
            previous: Option<&str>,
        ) -> Result<SyncPage, RequestError> {
            assert_eq!(previous, self.saved.get(folder).map(String::as_str));
            if let Some(fault) = self.fault.take() {
                return Err(fault);
            }
            Ok(self.page.take().expect("unexpected page request"))
        }

        fn get_items(
            &mut self,
            folder: &str,
            ids: &[&str],
        ) -> Result<BTreeMap<String, ItemOutcome>, RequestError> {
            self.calls
                .push(ids.iter().map(|id| id.to_string()).collect());
            if let Some(fault) = self.fault.take() {
                return Err(fault);
            }
            if self.wrong_id {
                return Ok(BTreeMap::from([(
                    "unrequested".into(),
                    ItemOutcome::ItemFailure,
                )]));
            }
            Ok(ids
                .iter()
                .map(|&id| {
                    let result = if id == POISON && folder == FOLDER {
                        ItemOutcome::ItemFailure
                    } else {
                        ItemOutcome::Applied
                    };
                    (id.to_owned(), result)
                })
                .collect())
        }

        fn commit_page(
            &mut self,
            folder: &str,
            _: &DeltaCheckpoint,
            state: &str,
            quarantined: &[QuarantinedItem<'_>],
        ) -> bool {
            if self.reject_commit {
                return false;
            }
            self.saved.insert(folder.to_owned(), state.to_owned());
            self.quarantine.extend(
                quarantined
                    .iter()
                    .map(|q| (q.id.to_owned(), q.failed_attempts, q.reason)),
            );
            !std::mem::take(&mut self.lose_commit_ack)
        }
    }

    fn fixture(
        folders: &[&'static str],
    ) -> (ExchangeMigrationEngine<'static>, ThrottleBudget, Peer) {
        let snapshot = [8812345, 9812345].map(|id| ExportItem {
            id,
            folder_id: 1,
            received_at: jiff::Timestamp::UNIX_EPOCH,
            in_dumpster: false,
            planned_bytes: 8,
            content_sha256: [1; 32],
        });
        let request = ExportRequest {
            volume_cap_bytes: 10,
            ..Default::default()
        };
        let engine = ExchangeMigrationEngine::new(
            17,
            "tenant-private",
            "mailbox-private",
            folders,
            LIMITS,
            &request,
            &snapshot,
        )
        .unwrap();
        let budget = ThrottleBudget::new(Policy {
            per_mailbox: 1,
            per_tenant: 1,
            min_backoff_ms: 10,
            max_backoff_ms: 100,
        })
        .unwrap();
        (engine, budget, Peer::default())
    }

    fn page(sequence: u64, last: bool, ids: &[(&str, u64)]) -> SyncPage {
        SyncPage {
            progress: Progress {
                watermark: 4,
                sequence,
            },
            items: ids
                .iter()
                .map(|&(id, bytes)| (id.to_owned(), bytes))
                .collect(),
            sync_state: format!("secret-state-{sequence}"),
            last,
        }
    }

    fn advance(engine: &mut ExchangeMigrationEngine<'_>, target: Phase) -> MigrationReceipt {
        let receipt = engine.apply(engine.current(), AdvanceTo(target)).unwrap();
        assert_eq!(engine.current().phase, target);
        receipt
    }

    fn drain(
        engine: &mut ExchangeMigrationEngine<'_>,
        budget: &mut ThrottleBudget,
        peer: &mut Peer,
        folder: &str,
        page: SyncPage,
    ) {
        let expected = SyncStatus::Committed {
            progress: page.progress,
            last: page.last,
        };
        peer.page = Some(page);
        for _ in 0..10 {
            let status = engine
                .sync_next(engine.current(), folder, budget, peer)
                .unwrap();
            if status == expected {
                return;
            }
            assert_eq!(status, SyncStatus::Pending);
        }
        panic!("page failed to commit");
    }

    #[test]
    fn walks_all_phases_with_folder_isolation_pst_quarantine_and_safe_replays() {
        let (mut engine, mut budget, mut peer) = fixture(&[FOLDER, "second"]);
        let start = engine.current();
        assert_eq!(start.phase, PreFlight);
        assert_eq!(engine.export_plan().volumes.len(), 2);
        assert_eq!(
            engine.apply(start, AdvanceTo(Freeze)),
            Err(EngineError::Cutover(CutoverError::InvalidTransition))
        );
        let first = advance(&mut engine, InitialSync);
        assert_eq!(
            first.pst,
            ProgressReceipt {
                scanned_items: 2,
                planned_items: 2,
                planned_bytes: 16,
                volume_count: 2
            }
        );
        let key = engine.current();
        drain(
            &mut engine,
            &mut budget,
            &mut peer,
            FOLDER,
            page(
                1,
                false,
                &[
                    ("one", 4),
                    (POISON, 6),
                    ("two", 5),
                    ("one", 3),
                    ("large", 11),
                ],
            ),
        );
        assert_eq!(peer.calls, [vec!["one", POISON], vec![POISON], vec!["two"]]);
        assert_eq!(
            peer.quarantine,
            [
                (POISON.into(), 2, QuarantineReason::AttemptsExhausted),
                ("large".into(), 0, QuarantineReason::ExceedsByteBudget)
            ]
        );
        drain(
            &mut engine,
            &mut budget,
            &mut peer,
            "second",
            page(1, true, &[(POISON, 2)]),
        );
        assert_eq!(
            engine.apply(key, AdvanceTo(IncrementalDelta)),
            Err(EngineError::SyncIncomplete)
        );
        assert_eq!(
            engine.sync_next(key, "second", &mut budget, &mut peer),
            Err(EngineError::FolderClosed)
        );
        drain(
            &mut engine,
            &mut budget,
            &mut peer,
            FOLDER,
            page(2, true, &[]),
        );
        let initial = advance(&mut engine, IncrementalDelta);
        assert_eq!(
            initial.sync,
            SyncTotals {
                pages: 3,
                applied: 3,
                quarantined: 2
            }
        );
        for (next, sequence) in [(Freeze, 3), (Cutover, 4)] {
            drain(
                &mut engine,
                &mut budget,
                &mut peer,
                FOLDER,
                page(sequence, true, &[("changed", 2)]),
            );
            assert_eq!(
                engine.apply(engine.current(), AdvanceTo(next)),
                Err(EngineError::SyncIncomplete)
            );
            drain(
                &mut engine,
                &mut budget,
                &mut peer,
                "second",
                page(sequence, true, &[]),
            );
            advance(&mut engine, next);
            if next == Freeze {
                assert_eq!(
                    engine.sync_next(engine.current(), FOLDER, &mut budget, &mut peer),
                    Err(EngineError::Cutover(CutoverError::InvalidTransition))
                );
                advance(&mut engine, FinalSync);
            }
        }
        let cutover = engine.current();
        assert_eq!(
            engine.apply(cutover, AdvanceTo(Completed)),
            Err(EngineError::MxUnconfirmed)
        );
        engine.confirm_mx_flip(cutover).unwrap();
        let done = advance(&mut engine, Completed);
        assert_eq!(done.cutover.sequence, 6);
        assert!(done.cutover.mx_flip_confirmed);
        assert_eq!(
            done.sync,
            SyncTotals {
                pages: 7,
                applied: 5,
                quarantined: 2
            }
        );
        assert_eq!(engine.apply(start, AdvanceTo(InitialSync)), Ok(first));
        assert_eq!(engine.apply(key, AdvanceTo(IncrementalDelta)), Ok(initial));
        assert_eq!(
            engine.apply(key, Step::Retry),
            Err(EngineError::Cutover(CutoverError::ReceiptConflict))
        );
        assert_eq!(
            engine.apply(engine.current(), Step::Rollback(None)),
            Err(EngineError::Cutover(CutoverError::InvalidTransition))
        );
        let log = format!("{first:?} {initial:?} {done:?}");
        for private in [
            "tenant-private",
            "mailbox-private",
            FOLDER,
            POISON,
            "secret-state",
            "8812345",
            &engine
                .export_plan()
                .volumes
                .first()
                .unwrap()
                .manifest_sha256,
        ] {
            assert!(!log.contains(private));
        }
    }

    #[test]
    fn long_sync_counts_interleaved_folders_once_across_a_lost_commit_reply() {
        let (mut engine, mut budget, mut peer) = fixture(&["A", "a"]);
        let initial = advance(&mut engine, InitialSync);
        for sequence in 1..=256 {
            let id = format!("item-{sequence}");
            drain(
                &mut engine,
                &mut budget,
                &mut peer,
                "A",
                page(sequence, false, &[(&id, 2), (&id, 3)]),
            );
        }
        let key = engine.current();
        peer.page = Some(page(257, true, &[("shared", 1)]));
        for _ in 0..2 {
            assert_eq!(
                engine.sync_next(key, "A", &mut budget, &mut peer),
                Ok(SyncStatus::Pending)
            );
        }
        peer.lose_commit_ack = true;
        assert_eq!(
            engine.sync_next(key, "A", &mut budget, &mut peer),
            Err(EngineError::CommitUnconfirmed)
        );

        // The other folder has the same opaque item ID and a separate cursor.
        drain(
            &mut engine,
            &mut budget,
            &mut peer,
            "a",
            page(1, true, &[("shared", 1)]),
        );
        assert_eq!(engine.checkpoint("A").unwrap().progress().sequence, 256);
        assert_eq!(engine.checkpoint("a").unwrap().progress().sequence, 1);
        assert_eq!(
            engine.apply(key, AdvanceTo(IncrementalDelta)),
            Err(EngineError::SyncIncomplete)
        );
        let retry = engine.apply(key, Step::Retry).unwrap();
        assert_eq!(
            retry.sync,
            SyncTotals {
                pages: 257,
                applied: 257,
                quarantined: 0,
            }
        );
        assert!(matches!(
            engine.sync_next(engine.current(), "A", &mut budget, &mut peer),
            Ok(SyncStatus::Committed { last: true, .. })
        ));
        let completed = advance(&mut engine, IncrementalDelta);
        assert_eq!(completed.sync.pages, 258);
        assert_eq!(completed.sync.applied, 258);
        assert_eq!(completed.sync.quarantined, 0);
        assert_eq!(engine.checkpoint("A").unwrap().progress().sequence, 257);
        assert_eq!(engine.checkpoint("a").unwrap().progress().sequence, 1);
        assert_eq!(peer.calls.len(), 258);
        assert_eq!(peer.calls[256..], [vec!["shared"], vec!["shared"]]);
        assert_eq!(completed.pst, initial.pst);
        assert_eq!(engine.apply(key, Step::Retry), Ok(retry));
    }

    #[test]
    fn busy_and_transport_failures_preserve_attempts_and_commit_retries_do_not_refetch() {
        let (mut engine, mut budget, mut peer) = fixture(&[FOLDER]);
        advance(&mut engine, InitialSync);
        let key = engine.current();
        peer.page = Some(page(1, true, &[(POISON, 1)]));
        let poll = |engine: &mut ExchangeMigrationEngine<'_>,
                    budget: &mut ThrottleBudget,
                    peer: &mut Peer| {
            engine.sync_next(engine.current(), FOLDER, budget, peer)
        };
        assert_eq!(
            poll(&mut engine, &mut budget, &mut peer),
            Ok(SyncStatus::Pending)
        );
        peer.fault = Some(RequestError::ServerBusy {
            scope: ThrottleScope::Tenant,
            back_off_milliseconds: Some(35),
        });
        assert_eq!(
            poll(&mut engine, &mut budget, &mut peer),
            Err(EngineError::Throttled { retry_after_ms: 35 })
        );
        assert!(budget.try_acquire(&["another"], 34).is_none());
        peer.now = 34;
        assert_eq!(
            poll(&mut engine, &mut budget, &mut peer),
            Err(EngineError::Throttled { retry_after_ms: 1 })
        );
        assert_eq!(peer.calls.len(), 1);
        peer.now = 35;
        peer.fault = Some(RequestError::Failed);
        assert_eq!(
            poll(&mut engine, &mut budget, &mut peer),
            Err(EngineError::RequestFailed)
        );
        peer.wrong_id = true;
        assert_eq!(
            poll(&mut engine, &mut budget, &mut peer),
            Err(EngineError::InvalidResponse)
        );
        peer.wrong_id = false;
        // A malformed response must not reset the previous tenant backoff.
        peer.fault = Some(RequestError::ServerBusy {
            scope: ThrottleScope::Tenant,
            back_off_milliseconds: None,
        });
        assert_eq!(
            poll(&mut engine, &mut budget, &mut peer),
            Err(EngineError::Throttled { retry_after_ms: 70 })
        );
        peer.now = 105;
        assert_eq!(
            poll(&mut engine, &mut budget, &mut peer),
            Ok(SyncStatus::Pending)
        );
        engine.apply(key, Step::Retry).unwrap();
        assert_eq!(
            engine.sync_next(key, FOLDER, &mut budget, &mut peer),
            Err(EngineError::Cutover(CutoverError::StaleStep))
        );
        assert_eq!(
            poll(&mut engine, &mut budget, &mut peer),
            Ok(SyncStatus::Pending)
        );
        peer.reject_commit = true;
        assert_eq!(
            poll(&mut engine, &mut budget, &mut peer),
            Err(EngineError::CommitUnconfirmed)
        );
        assert!(engine.checkpoint(FOLDER).is_none());
        assert_eq!(
            engine.apply(engine.current(), AdvanceTo(IncrementalDelta)),
            Err(EngineError::SyncIncomplete)
        );
        peer.reject_commit = false;
        assert!(matches!(
            poll(&mut engine, &mut budget, &mut peer),
            Ok(SyncStatus::Committed { last: true, .. })
        ));
        assert_eq!(peer.calls.len(), 6);
        assert_eq!(
            peer.quarantine,
            [(POISON.into(), 2, QuarantineReason::AttemptsExhausted)]
        );
        assert_eq!(advance(&mut engine, IncrementalDelta).sync.pages, 1);
    }

    #[test]
    fn expiry_during_get_item_discards_the_staged_page_even_across_retry() {
        let (mut engine, mut budget, mut peer) = fixture(&[FOLDER]);
        advance(&mut engine, InitialSync);
        drain(
            &mut engine,
            &mut budget,
            &mut peer,
            FOLDER,
            page(1, false, &[]),
        );
        let key = engine.current();
        peer.page = Some(page(2, true, &[("pending", 2)]));
        assert_eq!(
            engine.sync_next(key, FOLDER, &mut budget, &mut peer),
            Ok(SyncStatus::Pending)
        );
        peer.fault = Some(RequestError::ExpiredToken);
        let expired = Err(EngineError::Checkpoint(CheckpointError::FullResyncRequired));
        assert_eq!(
            engine.sync_next(key, FOLDER, &mut budget, &mut peer),
            expired
        );
        engine.apply(key, Step::Retry).unwrap();
        assert_eq!(
            engine.sync_next(engine.current(), FOLDER, &mut budget, &mut peer),
            expired
        );
        assert_eq!(peer.calls.len(), 1);
        let checkpoint = engine.checkpoint(FOLDER).unwrap();
        assert_eq!(checkpoint.progress().sequence, 1);
        assert!(checkpoint.encode().ends_with(":-"));
        assert_eq!(
            engine.apply(engine.current(), AdvanceTo(IncrementalDelta)),
            Err(EngineError::SyncIncomplete)
        );
    }

    #[test]
    fn preflight_rejects_invalid_plans_and_ambiguous_folder_inventory() {
        let build = |folders: &[&'static str], limits, volume_cap_bytes| {
            ExchangeMigrationEngine::new(
                17,
                "tenant",
                "mailbox",
                folders,
                limits,
                &ExportRequest {
                    volume_cap_bytes,
                    ..Default::default()
                },
                &[],
            )
            .err()
        };
        assert_eq!(build(&[], LIMITS, 10), Some(EngineError::InvalidFolders));
        assert_eq!(
            build(&[FOLDER, FOLDER], LIMITS, 10),
            Some(EngineError::InvalidFolders)
        );
        assert_eq!(
            build(&[" "], LIMITS, 10),
            Some(EngineError::Checkpoint(CheckpointError::InvalidScope))
        );
        assert_eq!(
            build(
                &[FOLDER],
                BatchLimits {
                    attempts: 0,
                    ..LIMITS
                },
                10
            ),
            Some(EngineError::Limits(InvalidLimit::Attempts))
        );
        assert_eq!(
            build(&[FOLDER], LIMITS, 0),
            Some(EngineError::Export(PlanError::InvalidVolumeCap))
        );
    }

    #[test]
    fn rejected_checkpoints_release_the_slot_without_resetting_backoff() {
        let busy = RequestError::ServerBusy {
            scope: ThrottleScope::Mailbox,
            back_off_milliseconds: None,
        };
        for error in [
            CheckpointError::InvalidCursor,
            CheckpointError::StaleProgress,
        ] {
            let (mut engine, mut budget, mut peer) = fixture(&[FOLDER]);
            advance(&mut engine, InitialSync);
            let mut invalid = page(1, true, &[]);
            if error == CheckpointError::StaleProgress {
                drain(
                    &mut engine,
                    &mut budget,
                    &mut peer,
                    FOLDER,
                    page(1, false, &[]),
                );
            } else {
                invalid.sync_state.clear();
            }
            let key = engine.current();
            peer.fault = Some(busy);
            assert_eq!(
                engine.sync_next(key, FOLDER, &mut budget, &mut peer),
                Err(EngineError::Throttled { retry_after_ms: 10 })
            );
            peer.now = 10;
            peer.page = Some(invalid);
            assert_eq!(
                engine.sync_next(key, FOLDER, &mut budget, &mut peer),
                Err(EngineError::Checkpoint(error))
            );
            peer.fault = Some(busy);
            assert_eq!(
                engine.sync_next(key, FOLDER, &mut budget, &mut peer),
                Err(EngineError::Throttled { retry_after_ms: 20 })
            );
        }
    }

    #[test]
    fn stalled_and_cyclic_pages_preserve_the_last_committed_checkpoint() {
        let (mut engine, mut budget, mut peer) = fixture(&[FOLDER]);
        advance(&mut engine, InitialSync);
        for sequence in 1..=2 {
            drain(
                &mut engine,
                &mut budget,
                &mut peer,
                FOLDER,
                page(sequence, false, &[]),
            );
        }
        let key = engine.current();
        let saved = engine.checkpoint(FOLDER).unwrap().encode();
        let stale = EngineError::Checkpoint(CheckpointError::StaleProgress);
        for (state, sequence, last, error) in [
            (2, 2, false, EngineError::InvalidResponse),
            (1, 2, true, stale),
            (1, 3, false, EngineError::InvalidResponse),
            (1, 3, true, EngineError::InvalidResponse),
        ] {
            let mut replay = page(state, last, &[("never", 1)]);
            replay.progress.sequence = sequence;
            peer.page = Some(replay);
            assert_eq!(
                engine.sync_next(key, FOLDER, &mut budget, &mut peer),
                Err(error)
            );
            assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), saved);
            assert!(peer.calls.is_empty());
        }
        let mut echo = page(2, true, &[]);
        echo.progress.sequence = 3;
        drain(&mut engine, &mut budget, &mut peer, FOLDER, echo);
        assert_eq!(advance(&mut engine, IncrementalDelta).sync.pages, 3);
    }

    #[test]
    fn stale_pages_and_wrong_cursors_cannot_move_progress_and_expiry_requires_resync() {
        let (mut engine, mut budget, mut peer) = fixture(&[FOLDER]);
        advance(&mut engine, InitialSync);
        drain(
            &mut engine,
            &mut budget,
            &mut peer,
            FOLDER,
            page(1, true, &[]),
        );
        advance(&mut engine, IncrementalDelta);
        let key = engine.current();
        let checkpoint = engine.checkpoint(FOLDER).unwrap().encode();
        peer.saved.insert(FOLDER.into(), "wrong-state".into());
        assert_eq!(
            engine.sync_next(key, FOLDER, &mut budget, &mut peer),
            Err(EngineError::Checkpoint(CheckpointError::CursorMismatch))
        );
        peer.saved.insert(FOLDER.into(), "secret-state-1".into());
        peer.page = Some(page(1, true, &[("never", 1)]));
        assert_eq!(
            engine.sync_next(key, FOLDER, &mut budget, &mut peer),
            Err(EngineError::Checkpoint(CheckpointError::StaleProgress))
        );
        peer.page = Some(page(2, true, &[]));
        engine
            .sync_next(key, FOLDER, &mut budget, &mut peer)
            .unwrap();
        peer.reject_commit = true;
        assert_eq!(
            engine.sync_next(key, FOLDER, &mut budget, &mut peer),
            Err(EngineError::CommitUnconfirmed)
        );
        assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), checkpoint);
        peer.reject_commit = false;
        engine
            .sync_next(key, FOLDER, &mut budget, &mut peer)
            .unwrap();
        advance(&mut engine, Freeze);
        advance(&mut engine, FinalSync);
        let key = engine.current();
        peer.fault = Some(RequestError::ExpiredToken);
        for _ in 0..2 {
            assert_eq!(
                engine.sync_next(key, FOLDER, &mut budget, &mut peer),
                Err(EngineError::Checkpoint(CheckpointError::FullResyncRequired))
            );
        }
        assert!(engine.checkpoint(FOLDER).unwrap().encode().ends_with(":-"));
        assert_eq!(
            engine.apply(key, AdvanceTo(Cutover)),
            Err(EngineError::SyncIncomplete)
        );
        engine.apply(key, Step::Rollback(None)).unwrap();
        assert_eq!(engine.current().phase, Rollback);
    }

    #[test]
    fn lost_final_page_ack_and_post_mx_retry_preserve_every_message_once() {
        let (mut engine, mut budget, mut peer) = fixture(&[FOLDER]);
        for (sequence, phase, id) in [(1, InitialSync, "old"), (2, IncrementalDelta, "new")] {
            advance(&mut engine, phase);
            drain(
                &mut engine,
                &mut budget,
                &mut peer,
                FOLDER,
                page(sequence, true, &[(id, 1)]),
            );
        }
        advance(&mut engine, Freeze);
        advance(&mut engine, FinalSync);
        let final_sync = engine.current();
        // Two batches with a repeated source ID and a single-item tail.
        peer.page = Some(page(3, true, &[("a", 2), ("b", 2), ("a", 3), ("c", 1)]));
        peer.lose_commit_ack = true;
        for _ in 0..3 {
            assert_eq!(
                engine.sync_next(final_sync, FOLDER, &mut budget, &mut peer),
                Ok(SyncStatus::Pending)
            );
        }
        assert_eq!(
            engine.sync_next(final_sync, FOLDER, &mut budget, &mut peer),
            Err(EngineError::CommitUnconfirmed)
        );
        assert_eq!(peer.saved[FOLDER], "secret-state-3");
        assert_eq!(
            engine.final_digest([1; 32]),
            Err(EngineError::SyncIncomplete)
        );
        assert_eq!(engine.checkpoint(FOLDER).unwrap().progress().sequence, 2);
        assert_eq!(
            engine.apply(final_sync, AdvanceTo(Cutover)),
            Err(EngineError::SyncIncomplete)
        );
        let retry = engine.apply(final_sync, Step::Retry).unwrap();
        assert_eq!(retry.sync.applied, 2);
        assert!(matches!(
            engine.sync_next(engine.current(), FOLDER, &mut budget, &mut peer),
            Ok(SyncStatus::Committed { last: true, .. })
        ));
        let committed = advance(&mut engine, Cutover);
        assert!(engine.final_digest([1; 32]).is_ok());
        assert_ne!(engine.final_digest([1; 32]), engine.final_digest([2; 32]));
        let checkpoint = engine.checkpoint(FOLDER).unwrap().encode();
        assert_eq!(engine.checkpoint(FOLDER).unwrap().progress().sequence, 3);

        // MX changed, but the worker failed before reporting completion.
        let cutover = engine.current();
        engine.confirm_mx_flip(cutover).unwrap();
        let recovery = engine.apply(cutover, Step::Retry).unwrap();
        assert!(recovery.cutover.mx_flip_confirmed);
        let resumed = engine.current();
        assert_eq!(
            engine.sync_next(resumed, FOLDER, &mut budget, &mut peer),
            Err(EngineError::Cutover(CutoverError::InvalidTransition))
        );
        let done = advance(&mut engine, Completed);
        assert_eq!(engine.apply(cutover, Step::Retry), Ok(recovery));
        assert_eq!(engine.apply(resumed, AdvanceTo(Completed)), Ok(done));
        assert_eq!(engine.current().phase, Completed);
        assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), checkpoint);
        assert_eq!(
            done.sync,
            SyncTotals {
                pages: 3,
                applied: 5,
                quarantined: 0
            }
        );
        assert_eq!(committed.sync, done.sync);
        assert_eq!(recovery.sync, done.sync);
        // Every GetItem in this case succeeds. Compare IDs as well as totals
        // so a duplicate cannot mask a missing message.
        assert_eq!(
            peer.calls,
            [vec!["old"], vec!["new"], vec!["a", "b"], vec!["c"]]
        );
        assert!(peer.quarantine.is_empty());
    }

    #[test]
    fn rollback_after_mx_requires_proof_for_the_current_attempt() {
        let (mut engine, mut budget, mut peer) = fixture(&[FOLDER]);
        for (sequence, phase) in [(1, InitialSync), (2, IncrementalDelta), (3, FinalSync)] {
            if phase == FinalSync {
                advance(&mut engine, Freeze);
            }
            advance(&mut engine, phase);
            drain(
                &mut engine,
                &mut budget,
                &mut peer,
                FOLDER,
                page(sequence, true, &[]),
            );
        }
        advance(&mut engine, Cutover);
        let key = engine.current();
        engine.confirm_mx_flip(key).unwrap();
        let proof = |key| RollbackOverride::verify(key, "private-proof", |_, _| true).unwrap();
        engine.apply(key, Step::Retry).unwrap();
        let retry = engine.current();
        assert_eq!(
            engine.apply(retry, Step::Rollback(None)),
            Err(EngineError::Cutover(CutoverError::OverrideRequired))
        );
        assert_eq!(
            engine.apply(retry, Step::Rollback(Some(proof(key)))),
            Err(EngineError::Cutover(CutoverError::InvalidOverride))
        );
        let receipt = engine
            .apply(retry, Step::Rollback(Some(proof(retry))))
            .unwrap();
        assert_eq!(receipt.cutover.resulting_phase, Rollback);
        assert!(receipt.cutover.mx_flip_confirmed);
        assert!(!format!("{receipt:?}").contains("private-proof"));
        assert_eq!(
            engine.apply(engine.current(), Step::Retry),
            Err(EngineError::Cutover(CutoverError::InvalidTransition))
        );
    }
}
