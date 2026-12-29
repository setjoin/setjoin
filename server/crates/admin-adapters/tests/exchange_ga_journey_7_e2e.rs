//! ARCH-048 Journey 7 (#1531, refs #1526). Synthetic [MS-OXWSCORE] peer and MX,
//! real engine, fence and evidence gates. Only durable_worker needs PostgreSQL.
//! No DNS or live Exchange client.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use setjoin_admin_adapters::migration_cutover_verify::{
    verify_fidelity, verify_recovery, Attachment, Difference, Mapping, Message, RecoveryAction,
    RecoveryDrill, Snapshot,
};
use setjoin_admin_adapters::migration_runner::{
    cutover_checkpoint::{
        CheckpointError as JournalError, DeltaBatch, Event, MigrationMode, MigrationScope,
        ResumeGuard,
    },
    cutover_orchestrator::{CutoverError, Phase, Step, StepKey},
    delta_checkpoint::{
        CheckpointError, Cursor, DeltaCheckpoint, Progress, Provider, ResumeDecision, Scope,
    },
    ews_batch_plan::QuarantinedItem,
    ews_throttle_budget::{Policy, ThrottleBudget},
    exchange_migration_engine::{
        BatchLimits, EngineError, ExchangeIo, ExchangeMigrationEngine, ItemOutcome,
        MigrationReceipt, RequestError, SyncPage, SyncStatus, SyncTotals,
    },
    pst_export_plan::{ExportItem, ExportRequest},
};
use setjoin_contracts::ids::ActorId;
use setjoin_http_adapters::exchange_evidence_bundle::{
    evaluate_verified_release_readiness, verify_artifact_and_build_cell, verify_bundle,
    EvidenceError, EvidenceProvenance, EvidenceRecord, EvidenceTopology, ExpectedRelease,
    MigrationReconciliation, ReleaseGateError,
};
use setjoin_http_adapters::exchange_ga_scorecard::{
    CellOutcome, ExchangeClient, Journey, MigrationCounts,
};
use setjoin_mailboxes::write_fence::{
    Approver, CutoverCheckpoint, CutoverOwners, CutoverReceipt, FenceCheckpoint, FenceError,
    FenceScope, FenceVersion, JournalRecord, MailboxFence, Protocol, Sha256Digest, SignedCutover,
    TargetWrite, WriteFence, WriteKind,
};
use sha2::{Digest, Sha256};

#[path = "exchange_ga_journey_7_e2e/durable_worker.rs"]
mod durable_worker;

const FOLDER: &str = "Inbox";
const SCOPE: Scope<'static> = Scope {
    provider: Provider::Ews,
    tenant: "4",
    mailbox: "7",
    folder: FOLDER,
};
const MAILBOX: i64 = 7;
const BATCH: u64 = 1531;
const RETRIED: i64 = 4;
const POST_MX: i64 = 5;
const JOB: FenceScope = FenceScope {
    run_id: BATCH as i64,
    tenant_id: 4,
    mailbox_id: MAILBOX,
    holder_id: 9,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Mail {
    id: i64,
    owner: i64,
    folder: String,
    read: bool,
    flagged: bool,
    body: Vec<u8>,
    attachment: Vec<u8>,
}

impl Mail {
    fn new(id: i64) -> Self {
        Self {
            id,
            owner: MAILBOX,
            folder: FOLDER.into(),
            read: id == RETRIED,
            flagged: id == POST_MX,
            body: format!("Synthetic delivery {id}").into_bytes(),
            attachment: id.to_be_bytes().to_vec(),
        }
    }

    fn size(&self) -> u64 {
        (self.body.len() + self.attachment.len()) as u64
    }

    // Measure the bytes at each endpoint. Never transfer a source digest as
    // the destination's observation.
    fn measure(&self) -> Message {
        Message {
            id: self.id.to_string(),
            owner: self.owner.to_string(),
            content_sha256: Sha256::digest(&self.body).into(),
            attachments: vec![Attachment {
                sha256: Sha256::digest(&self.attachment).into(),
                size_bytes: self.attachment.len() as u64,
            }],
            folder: self.folder.clone(),
            tags: Default::default(),
            received_unix_ms: self.id,
            sent_unix_ms: None,
            read: self.read,
            flagged: self.flagged,
        }
    }
}

fn inventory(mail: &[Mail]) -> Snapshot {
    Snapshot {
        messages: mail.iter().map(Mail::measure).collect(),
        unsupported: vec![],
    }
}

#[derive(Clone)]
struct PageReceipt {
    key: StepKey,
    items: Vec<(String, u64)>,
    progress: Progress,
    cursor: String,
    checkpoint: String,
}

impl PageReceipt {
    fn event(&self) -> Event {
        Event::Delta(DeltaBatch {
            batch_id: self.progress.sequence,
            progress: self.progress,
            manifest_sha256: Sha256::digest(
                serde_json::to_vec(&(&self.checkpoint, &self.items)).unwrap(),
            )
            .into(),
        })
    }
}

#[derive(Clone, Default)]
struct Peer {
    source: Vec<Mail>,
    source_frozen: bool,
    staged: BTreeMap<i64, Mail>,
    target: Vec<Mail>,
    cursor: Option<String>,
    checkpoint: String,
    replay_initial: bool,
    interrupt_before_commit: bool,
    lose_ack: bool,
    key: Option<StepKey>,
    published: Vec<PageReceipt>,
    reads: usize,
    commits: Vec<(String, String)>,
    fetches: Vec<i64>,
}

impl Peer {
    fn deliver_to_source(&mut self, mail: Mail) -> bool {
        if self.source_frozen {
            return false;
        }
        self.source.push(mail);
        true
    }
}

impl ExchangeIo for Peer {
    fn now_ms(&self) -> u64 {
        self.fetches.len() as u64
    }

    fn cursor(&self, folder: &str) -> Cursor<'_> {
        assert_eq!(folder, FOLDER);
        self.cursor
            .as_deref()
            .map_or(Cursor::ExpiredToken, Cursor::Available)
    }

    fn sync_folder_items(
        &mut self,
        folder: &str,
        previous: Option<&str>,
    ) -> Result<SyncPage, RequestError> {
        assert_eq!(folder, FOLDER);
        self.reads += 1;
        assert_eq!(previous, self.cursor.as_deref());
        // Each phase reads the append-only tail since the last committed offset.
        let (offset, end) = if std::mem::take(&mut self.replay_initial) {
            // The protected local cursor is current but the peer repeats page one.
            (0, 1)
        } else {
            (
                previous.map_or(0, |value| value.parse::<usize>().unwrap()),
                self.source.len(),
            )
        };
        assert!(offset < end);
        Ok(SyncPage {
            items: self.source[offset..end]
                .iter()
                .map(|mail| (mail.id.to_string(), mail.size()))
                .collect(),
            progress: Progress {
                watermark: end as u64,
                sequence: end as u64,
            },
            sync_state: end.to_string(),
            last: true,
        })
    }

    fn get_items(
        &mut self,
        folder: &str,
        ids: &[&str],
    ) -> Result<BTreeMap<String, ItemOutcome>, RequestError> {
        assert_eq!(folder, FOLDER);
        let mut results = BTreeMap::new();
        for &id in ids {
            let key = id.parse::<i64>().unwrap();
            let mail = self.source.iter().find(|m| m.id == key).unwrap();
            self.fetches.push(mail.id);
            self.staged.insert(key, mail.clone());
            results.insert(id.to_owned(), ItemOutcome::Applied);
        }
        Ok(results)
    }

    fn commit_page(
        &mut self,
        folder: &str,
        checkpoint: &DeltaCheckpoint,
        sync_state: &str,
        quarantined: &[QuarantinedItem<'_>],
    ) -> bool {
        assert_eq!(folder, FOLDER);
        assert!(quarantined.is_empty());
        self.commits.push((sync_state.into(), checkpoint.encode()));
        if std::mem::take(&mut self.interrupt_before_commit) {
            return false;
        }
        if self.cursor.as_deref() == Some(sync_state) {
            assert!(self.staged.is_empty());
            assert_eq!(self.checkpoint, checkpoint.encode());
            return true;
        }
        // Only a publication records a receipt, even if its ACK never arrives.
        self.published.push(PageReceipt {
            key: self.key.unwrap(),
            items: self
                .staged
                .values()
                .map(|m| (m.id.to_string(), m.size()))
                .collect(),
            progress: checkpoint.progress(),
            cursor: sync_state.into(),
            checkpoint: checkpoint.encode(),
        });
        self.target
            .extend(std::mem::take(&mut self.staged).into_values());
        self.cursor = Some(sync_state.to_owned());
        self.checkpoint = checkpoint.encode();
        // Simulate interruption *after* publishing both items and cursor.
        !std::mem::take(&mut self.lose_ack)
    }
}

fn new_engine() -> ExchangeMigrationEngine<'static> {
    let seed = Mail::new(1);
    let snapshot = [ExportItem {
        id: seed.id,
        folder_id: 1,
        received_at: jiff::Timestamp::from_millisecond(seed.id).unwrap(),
        in_dumpster: false,
        planned_bytes: seed.size(),
        content_sha256: seed.measure().content_sha256,
    }];
    ExchangeMigrationEngine::new(
        BATCH,
        SCOPE.tenant,
        SCOPE.mailbox,
        &[FOLDER],
        BatchLimits {
            items: 2,
            estimated_bytes: 1024,
            attempts: 2,
        },
        &ExportRequest::default(),
        &snapshot,
    )
    .unwrap()
}

fn new_budget() -> ThrottleBudget {
    ThrottleBudget::new(Policy {
        per_mailbox: 1,
        per_tenant: 1,
        min_backoff_ms: 1,
        max_backoff_ms: 10,
    })
    .unwrap()
}

#[derive(Clone)]
struct Frozen {
    step: MigrationReceipt,
    checkpoint: String,
    cursor: Option<String>,
    fence: FenceCheckpoint,
    version: FenceVersion,
}

fn stage_final_page(peer: &mut Peer) -> (ExchangeMigrationEngine<'static>, ThrottleBudget, Frozen) {
    use Phase::{FinalSync, Freeze, IncrementalDelta, InitialSync};
    use Step::AdvanceTo;

    assert!(peer.deliver_to_source(Mail::new(1)));
    let mut engine = new_engine();
    let mut budget = new_budget();
    let mut poll = |engine: &mut ExchangeMigrationEngine<'_>, peer: &mut Peer| {
        peer.key = Some(engine.current());
        engine.sync_next(engine.current(), FOLDER, &mut budget, peer)
    };
    let mut initial_cursor = None;
    for phase in [InitialSync, IncrementalDelta] {
        engine.apply(engine.current(), AdvanceTo(phase)).unwrap();
        if phase == IncrementalDelta {
            assert!(peer.deliver_to_source(Mail::new(2)));
        }
        assert_eq!(poll(&mut engine, peer), Ok(SyncStatus::Pending));
        assert_eq!(poll(&mut engine, peer), Ok(SyncStatus::Pending));
        assert!(matches!(
            poll(&mut engine, peer),
            Ok(SyncStatus::Committed { last: true, .. })
        ));
        if phase == InitialSync {
            initial_cursor = peer.cursor.clone();
        }
    }

    for id in [3, RETRIED] {
        assert!(peer.deliver_to_source(Mail::new(id)));
    }
    engine.apply(engine.current(), AdvanceTo(Freeze)).unwrap();
    let mut fence = MailboxFence::new(JOB, 10, 1).unwrap();
    let prior = fence.version().unwrap();
    fence.check_source_commit(prior).unwrap();
    fence.freeze_source(prior, 90).unwrap();
    let version = fence.version().unwrap();
    assert_eq!(
        fence.check_source_commit(prior),
        Err(FenceError::EpochMismatch)
    );
    assert_eq!(fence.check_source_commit(version), Err(FenceError::Frozen));
    peer.source_frozen = true;
    assert!(!peer.deliver_to_source(Mail::new(POST_MX)));
    let frozen = Frozen {
        step: engine
            .apply(engine.current(), AdvanceTo(FinalSync))
            .unwrap(),
        checkpoint: peer.checkpoint.clone(),
        cursor: peer.cursor.clone(),
        fence: fence.checkpoint(),
        version,
    };
    let final_sync = engine.current();
    let delta = frozen.checkpoint.as_str();
    let current = std::mem::replace(&mut peer.cursor, initial_cursor);
    assert_eq!(
        poll(&mut engine, peer),
        Err(EngineError::Checkpoint(CheckpointError::CursorMismatch))
    );
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), delta);
    assert_eq!(peer.target.as_slice(), &peer.source[..2]);
    assert_eq!(engine.current(), final_sync);
    peer.cursor = current;

    peer.replay_initial = true;
    assert_eq!(
        poll(&mut engine, peer),
        Err(EngineError::Checkpoint(CheckpointError::StaleProgress))
    );
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), delta);
    assert_eq!(peer.checkpoint, delta);
    assert_eq!(peer.cursor.as_deref(), Some("2"));
    assert_eq!(peer.commits.len(), 2);
    assert_eq!(peer.fetches, [1, 2]);
    assert!(peer.staged.is_empty());
    assert_eq!(poll(&mut engine, peer), Ok(SyncStatus::Pending));
    (engine, budget, frozen)
}

fn sync_until_interrupted(
    peer: &mut Peer,
) -> (ExchangeMigrationEngine<'static>, ThrottleBudget, Frozen) {
    let (mut engine, mut budget, frozen) = stage_final_page(peer);
    let final_sync = engine.current();
    let delta = frozen.checkpoint.as_str();

    // Stop once before publication, then lose the acknowledgement after
    // publication. Neither interruption can advance the engine's receipt.
    peer.interrupt_before_commit = true;
    assert_eq!(
        engine.sync_next(final_sync, FOLDER, &mut budget, peer),
        Ok(SyncStatus::Pending)
    );
    assert_eq!(
        engine.sync_next(final_sync, FOLDER, &mut budget, peer),
        Err(EngineError::CommitUnconfirmed)
    );
    assert_eq!(peer.cursor.as_deref(), Some("2"));
    assert_eq!(peer.checkpoint, delta);
    assert_eq!(peer.target.as_slice(), &peer.source[..2]);
    assert_eq!(
        peer.staged.values().collect::<Vec<_>>(),
        peer.source[2..].iter().collect::<Vec<_>>()
    );
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), delta);
    assert_eq!(
        engine.apply(final_sync, Step::AdvanceTo(Phase::Cutover)),
        Err(EngineError::SyncIncomplete)
    );
    (engine, budget, frozen)
}

fn sync_until_lost_ack(
    peer: &mut Peer,
) -> (ExchangeMigrationEngine<'static>, ThrottleBudget, Frozen) {
    let (mut engine, mut budget, frozen) = sync_until_interrupted(peer);
    peer.lose_ack = true;
    assert_eq!(
        engine.sync_next(engine.current(), FOLDER, &mut budget, peer),
        Err(EngineError::CommitUnconfirmed)
    );
    (engine, budget, frozen)
}

fn sync_to_cutover(peer: &mut Peer) -> ExchangeMigrationEngine<'static> {
    use Phase::Cutover;
    use Step::AdvanceTo;

    let (mut engine, mut budget, frozen) = sync_until_lost_ack(peer);
    let final_sync = peer.published.last().unwrap().key;
    let delta = frozen.checkpoint;
    assert_eq!(peer.cursor.as_deref(), Some("4"));
    assert_eq!(peer.target, peer.source);
    assert!(peer.staged.is_empty());
    assert_ne!(peer.checkpoint, delta);
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), delta);
    assert_eq!(
        engine.apply(final_sync, AdvanceTo(Cutover)),
        Err(EngineError::SyncIncomplete)
    );
    let retry = engine.apply(final_sync, Step::Retry).unwrap();
    assert_eq!(
        retry.sync,
        SyncTotals {
            pages: 2,
            applied: 2,
            quarantined: 0
        }
    );
    assert_eq!(engine.apply(final_sync, Step::Retry), Ok(retry));
    assert_eq!(
        engine.sync_next(final_sync, FOLDER, &mut budget, peer),
        Err(EngineError::Cutover(CutoverError::StaleStep))
    );
    assert_eq!(
        engine.sync_next(engine.current(), FOLDER, &mut budget, peer),
        Ok(SyncStatus::Committed {
            last: true,
            progress: Progress {
                watermark: 4,
                sequence: 4
            }
        })
    );
    assert_eq!(
        engine.sync_next(engine.current(), FOLDER, &mut budget, peer),
        Err(EngineError::FolderClosed)
    );
    assert_eq!(
        peer.commits[2..],
        vec![("4".to_owned(), peer.checkpoint.clone()); 3]
    );
    assert_eq!(peer.target, peer.source);
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), peer.checkpoint);
    assert_eq!(peer.fetches, [1, 2, 3, RETRIED]);
    assert!(verify_fidelity(
        &inventory(&peer.source),
        &inventory(&peer.target),
        &Mapping::default()
    )
    .allows_cutover());
    let receipt = engine.apply(engine.current(), AdvanceTo(Cutover)).unwrap();
    assert_eq!(
        receipt.sync,
        SyncTotals {
            pages: 3,
            applied: 4,
            quarantined: 0
        }
    );
    engine
}

// Local replay has no source, staging area or target. Acknowledging a page
// only compares the reconstructed checkpoint with the publication receipt.
struct Replay<'a> {
    previous: Option<&'a str>,
    page: &'a PageReceipt,
}

impl ExchangeIo for Replay<'_> {
    fn now_ms(&self) -> u64 {
        self.page.progress.sequence
    }

    fn cursor(&self, folder: &str) -> Cursor<'_> {
        assert_eq!(folder, FOLDER);
        self.previous
            .map_or(Cursor::ExpiredToken, Cursor::Available)
    }

    fn sync_folder_items(
        &mut self,
        folder: &str,
        previous: Option<&str>,
    ) -> Result<SyncPage, RequestError> {
        assert_eq!(folder, FOLDER);
        assert_eq!(previous, self.previous);
        Ok(SyncPage {
            items: self.page.items.clone(),
            progress: self.page.progress,
            sync_state: self.page.cursor.clone(),
            last: true,
        })
    }

    fn get_items(
        &mut self,
        folder: &str,
        ids: &[&str],
    ) -> Result<BTreeMap<String, ItemOutcome>, RequestError> {
        assert_eq!(folder, FOLDER);
        let applied = self.page.items.iter().map(|(id, _)| id.as_str());
        assert!(applied.eq(ids.iter().copied()));
        Ok(self
            .page
            .items
            .iter()
            .map(|(id, _)| (id.clone(), ItemOutcome::Applied))
            .collect())
    }

    fn commit_page(
        &mut self,
        folder: &str,
        checkpoint: &DeltaCheckpoint,
        sync_state: &str,
        quarantined: &[QuarantinedItem<'_>],
    ) -> bool {
        assert_eq!(folder, FOLDER);
        assert!(quarantined.is_empty());
        sync_state == self.page.cursor && checkpoint.encode() == self.page.checkpoint
    }
}

fn protected_checkpoint(
    engine: &ExchangeMigrationEngine<'_>,
    encoded: &str,
) -> Result<DeltaCheckpoint, EngineError> {
    let replayed = engine
        .checkpoint(FOLDER)
        .ok_or(EngineError::SyncIncomplete)?;
    let saved = DeltaCheckpoint::decode(encoded, SCOPE, replayed.progress())
        .map_err(EngineError::Checkpoint)?;
    if &saved != replayed {
        return Err(EngineError::Cutover(CutoverError::ReceiptConflict));
    }
    Ok(saved)
}

fn replay_page(
    engine: &mut ExchangeMigrationEngine<'_>,
    budget: &mut ThrottleBudget,
    page: &PageReceipt,
    previous: Option<&str>,
) -> Result<(), EngineError> {
    let mut io = Replay { previous, page };
    let mut poll = || engine.sync_next(page.key, FOLDER, budget, &mut io);
    assert_eq!(poll()?, SyncStatus::Pending);
    assert_eq!(poll()?, SyncStatus::Pending);
    assert_eq!(
        poll()?,
        SyncStatus::Committed {
            progress: page.progress,
            last: true
        }
    );
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), page.checkpoint);
    Ok(())
}

fn replay_to_freeze(
    peer: &Peer,
    frozen: &Frozen,
    budget: &mut ThrottleBudget,
) -> Result<ExchangeMigrationEngine<'static>, EngineError> {
    use Phase::{Freeze, IncrementalDelta, InitialSync};
    use Step::AdvanceTo;

    let [initial, delta, ..] = peer.published.as_slice() else {
        return Err(EngineError::SyncIncomplete);
    };
    let mut engine = new_engine();
    for (phase, page, previous) in [
        (InitialSync, initial, None),
        (IncrementalDelta, delta, Some(initial.cursor.as_str())),
    ] {
        engine.apply(engine.current(), AdvanceTo(phase))?;
        replay_page(&mut engine, budget, page, previous)?;
    }
    engine.apply(engine.current(), AdvanceTo(Freeze))?;
    protected_checkpoint(&engine, &frozen.checkpoint)?;
    if !peer.source_frozen {
        return Err(EngineError::Cutover(CutoverError::ReceiptConflict));
    }
    Ok(engine)
}

fn replay_freeze(
    peer: &Peer,
    frozen: &Frozen,
    budget: &mut ThrottleBudget,
) -> Result<ExchangeMigrationEngine<'static>, EngineError> {
    let mut engine = replay_to_freeze(peer, frozen, budget)?;
    if engine.apply(frozen.step.cutover.key, Step::AdvanceTo(Phase::FinalSync))? != frozen.step {
        return Err(EngineError::Cutover(CutoverError::ReceiptConflict));
    }
    Ok(engine)
}

fn restart(peer: &Peer, frozen: &Frozen) -> Result<ExchangeMigrationEngine<'static>, EngineError> {
    let [_, _, last] = peer.published.as_slice() else {
        return Err(EngineError::SyncIncomplete);
    };
    let mut budget = new_budget();
    let mut engine = replay_freeze(peer, frozen, &mut budget)?;
    replay_page(&mut engine, &mut budget, last, frozen.cursor.as_deref())?;

    // A terminal page has no next poll to validate the protected head.
    let mut head = protected_checkpoint(&engine, &peer.checkpoint)?;
    if head
        .validate_resume(SCOPE, peer.cursor(FOLDER))
        .map_err(EngineError::Checkpoint)?
        != ResumeDecision::Resume
    {
        return Err(EngineError::Checkpoint(CheckpointError::FullResyncRequired));
    }
    Ok(engine)
}

fn switch_authority(fence: &mut WriteFence, peer: &Peer) {
    let digest = Sha256::digest(serde_json::to_vec(&(&peer.checkpoint, &peer.target)).unwrap());
    let checkpoint = transfer(fence.authority_epoch(), digest.into());
    let (owners, receipt) = sign(&checkpoint);
    fence.cutover(checkpoint, &owners, &receipt, 100).unwrap();
}

fn transfer(authority_epoch: u64, evidence_sha256: Sha256Digest) -> CutoverCheckpoint {
    CutoverCheckpoint {
        run_id: BATCH as i64,
        authority_epoch: authority_epoch + 1,
        evidence_sha256,
        cutover_at: 100,
        rollback_until: 200,
        reversible_writes: [(Protocol::Smtp, WriteKind::Create)].into(),
        max_writes: 2,
    }
}

// Both approvers use fresh, ephemeral keys.
fn sign(checkpoint: &CutoverCheckpoint) -> (CutoverOwners, CutoverReceipt) {
    let owner = |id| {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let approver = Approver {
            actor: ActorId::new(id).unwrap(),
            public_key: key.public_key().as_ref().try_into().unwrap(),
        };
        (approver, key)
    };
    let (customer_acceptance, customer) = owner(1);
    let (product_release, release) = owner(2);
    let owners = CutoverOwners {
        customer_acceptance,
        product_release,
    };
    let digest = checkpoint.signing_digest(&owners).unwrap();
    let receipt = CutoverReceipt {
        customer_signature: customer.sign(&digest).as_ref().try_into().unwrap(),
        release_signature: release.sign(&digest).as_ref().try_into().unwrap(),
    };
    (owners, receipt)
}

struct Recovery {
    expected: Snapshot,
    recovered: Snapshot,
    run_id: String,
    receipt_id: String,
    write_fencing_verified: bool,
}

type Images = BTreeMap<Sha256Digest, Vec<u8>>;

fn smtp_create(incoming: &Mail, authority_epoch: u64) -> (TargetWrite, Images) {
    let image = serde_json::to_vec(incoming).unwrap();
    let digest: Sha256Digest = Sha256::digest(&image).into();
    let write = TargetWrite {
        authority_epoch,
        protocol: Protocol::Smtp,
        operation_id: u128::from(BATCH).to_be_bytes(),
        mailbox_id: MAILBOX,
        object_id: i128::from(incoming.id).to_be_bytes(),
        before: None,
        after: Some(digest),
    };
    (write, BTreeMap::from([(digest, image)]))
}

fn restored_mail(record: &JournalRecord, objects: &Images) -> Mail {
    let after = record.write.after.unwrap();
    let image = &objects[&after];
    assert_eq!(<[u8; 32]>::from(Sha256::digest(image)), after);
    let restored: Mail = serde_json::from_slice(image).unwrap();
    assert_eq!(record.write.mailbox_id, restored.owner);
    assert_eq!(
        record.write.object_id,
        i128::from(restored.id).to_be_bytes()
    );
    restored
}

fn verified_replay(
    peer: &Peer,
    mut expected: Snapshot,
    baseline: &Snapshot,
    accepted: Message,
) -> (Snapshot, Snapshot) {
    let recovered = inventory(&peer.target);
    let drill = RecoveryDrill {
        cutover_succeeded_at: 1,
        target_accepted_at: 2,
        new_mail: &accepted,
        failed_at: 3,
        recovery_completed_at: 4,
        action: RecoveryAction::Replay,
        recovered: &recovered,
        source_pending: 0,
        target_pending: peer.staged.len(),
    };
    verify_recovery(&expected, baseline, &Mapping::default(), &drill).unwrap();
    expected.messages.push(accepted);
    (expected, recovered)
}

fn recover_after_mx(peer: &mut Peer, engine: &mut ExchangeMigrationEngine<'_>) -> Recovery {
    let expected = inventory(&peer.source);
    let baseline = inventory(&peer.target);
    let cutover = engine.current();
    let complete = Step::AdvanceTo(Phase::Completed);
    assert_eq!(
        engine.apply(cutover, complete),
        Err(EngineError::MxUnconfirmed)
    );

    let mut fence = WriteFence::new(cutover.batch_id as i64, 1).unwrap();
    let old_epoch = fence.authority_epoch();
    assert_eq!(
        fence.check_write(old_epoch, Protocol::Smtp, WriteKind::Create),
        Err(FenceError::SourceAuthoritative)
    );
    switch_authority(&mut fence, peer);
    engine.confirm_mx_flip(cutover).unwrap();

    // The MX now routes SMTP to the target. Retain the object image separately
    // so recovery must use the journal even if the mailbox loses the delivery.
    let incoming = Mail::new(POST_MX);
    let accepted = incoming.measure();
    let (write, objects) = smtp_create(&incoming, fence.authority_epoch());
    assert!(!peer.deliver_to_source(incoming.clone()));
    let stale = fence.append(TargetWrite {
        authority_epoch: old_epoch,
        ..write
    });
    assert_eq!(stale, Err(FenceError::EpochMismatch));
    let head = fence.append(write).unwrap();
    peer.target.push(incoming);
    assert_eq!(fence.append(write), Err(FenceError::DuplicateOperation));

    // Lose the mailbox write after acceptance, then restart the cutover attempt.
    assert_eq!(peer.target.pop().unwrap().id, POST_MX);
    let retry = engine.apply(cutover, Step::Retry).unwrap();
    assert!(retry.cutover.mx_flip_confirmed);
    let resumed = engine.current();
    assert_eq!(
        engine.apply(resumed, Step::Rollback(None)),
        Err(EngineError::Cutover(CutoverError::OverrideRequired))
    );
    let denied = fence.check_write(write.authority_epoch, Protocol::Smtp, WriteKind::Delete);
    assert_eq!(denied, Err(FenceError::WriteNotAllowed));
    assert_eq!(
        fence.rollback_plan(head, 101, true, 1),
        Err(FenceError::NotFrozen)
    );

    let [record] = fence.records() else {
        panic!("expected exactly one accepted SMTP delivery");
    };
    assert_eq!(record.head, head);
    peer.target.push(restored_mail(record, &objects));
    let (expected, recovered) = verified_replay(peer, expected, &baseline, accepted);

    let done = engine.apply(resumed, complete).unwrap();
    assert!(done.cutover.mx_flip_confirmed);
    assert_eq!(engine.current().phase, Phase::Completed);
    fence
        .check_write(write.authority_epoch, Protocol::Smtp, WriteKind::Create)
        .unwrap();
    assert_eq!(engine.receipt(resumed), Some(done));
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), peer.checkpoint);
    let run_id = done.cutover.key.batch_id.to_string();
    let receipt_id = format!(
        "{}-{}-{:x}",
        run_id,
        done.cutover.sequence,
        Sha256::digest(head.sha256)
    );
    Recovery {
        expected,
        recovered,
        run_id,
        receipt_id,
        write_fencing_verified: peer.source_frozen && stale.is_err() && denied.is_err(),
    }
}

// Synthetic pins for the lab fixture only. No client or server discovery.
const LAB: ExpectedRelease<'static> = ExpectedRelease {
    candidate_sha: "0123456789abcdef0123456789abcdef01234567",
    server_build: "synthetic-server",
    topology: EvidenceTopology::Ex2019Lab,
    fixture_id: "journey-7-synthetic",
};

fn evidence_id(id: &str) -> String {
    format!("{:x}", Sha256::digest(format!("journey-7/{id}")))
}

fn item_ids(snapshot: &Snapshot) -> Vec<String> {
    snapshot
        .messages
        .iter()
        .map(|m| evidence_id(&m.id))
        .collect()
}

fn journey() -> (EvidenceRecord, Value) {
    let mut peer = Peer::default();
    let mut engine = sync_to_cutover(&mut peer);
    evidence(recover_after_mx(&mut peer, &mut engine))
}

fn evidence(result: Recovery) -> (EvidenceRecord, Value) {
    // Compare full inventories before reducing them to opaque delivery IDs.
    // Keep multiplicity on both sides so the bundle independently checks counts.
    let ledger = verify_fidelity(&result.expected, &result.recovered, &Mapping::default());
    assert!(ledger.allows_cutover(), "{ledger:?}");
    let source = item_ids(&result.expected);
    let destination = item_ids(&result.recovered);
    assert_eq!(source.len(), 5);
    let expected: BTreeSet<_> = source.iter().collect();
    let actual: BTreeSet<_> = destination.iter().collect();
    assert_eq!(expected.len(), source.len());
    let lost = expected.difference(&actual).count();
    let duplicated = destination.len() - actual.len();
    let unexpected = actual.difference(&expected).count();
    assert_eq!((lost, duplicated, unexpected), (0, 0, 0));
    let provenance = EvidenceProvenance {
        client_build: "synthetic-outlook-ltsc".into(),
        server_build: LAB.server_build.into(),
        candidate_sha: LAB.candidate_sha.into(),
        topology: LAB.topology,
        fixture_id: LAB.fixture_id.into(),
        operator: "integration-test".into(),
        executed_at_utc: jiff::Timestamp::now().to_string(),
        artifact_sha256: String::new(),
    };
    let artifact = json!({
        "client": "Outlook2024Ltsc",
        "journey": "MigrationCutoverZeroLossZeroDup",
        "outcome": "pass",
        "candidate_sha": provenance.candidate_sha,
        "server_build": provenance.server_build,
        "client_build": provenance.client_build,
        "topology": "Ex2019Lab",
        "fixture_id": provenance.fixture_id,
        "operator": provenance.operator,
        "executed_at_utc": provenance.executed_at_utc,
        "migration_run_id": result.run_id,
        "source_item_ids": source,
        "destination_item_ids": destination,
        "recovery_receipt": {
            "migration_run_id": result.run_id,
            "receipt_id": result.receipt_id,
            "write_fencing_verified": result.write_fencing_verified,
        },
    });
    let record = EvidenceRecord {
        client: ExchangeClient::Outlook2024Ltsc,
        journey: Journey::MigrationCutoverZeroLossZeroDup,
        provenance,
        revocation: None,
        migration: Some(MigrationReconciliation {
            total_items: source.len() as u64,
            matched_items: expected.intersection(&actual).count() as u64,
            messages_lost: lost as u64,
            messages_duplicated: duplicated as u64,
            durable_receipt_id: result.receipt_id,
            write_fencing_verified: result.write_fencing_verified,
        }),
    };
    (record, artifact)
}

fn bind(mut record: EvidenceRecord, artifact: &Value) -> (EvidenceRecord, Vec<u8>) {
    let bytes = serde_json::to_vec(artifact).unwrap();
    record.provenance.artifact_sha256 = format!("{:x}", Sha256::digest(&bytes));
    (record, bytes)
}

fn assert_passing_lab_cell(record: &EvidenceRecord, bytes: &[u8]) {
    let cell = verify_artifact_and_build_cell(record, bytes).unwrap();
    assert!(matches!(cell.outcome, CellOutcome::Pass { .. }));
    assert_eq!(
        cell.migration,
        Some(MigrationCounts {
            messages_lost: 0,
            messages_duplicated: 0
        })
    );
    let card = verify_bundle(&[(record, bytes)], &LAB).unwrap();
    assert_eq!(card.cells, [cell]);
}

#[test]
fn cutover_recovers_every_delivery_once_and_verifies_lab_evidence() {
    let (record, artifact) = journey();
    let (record, bytes) = bind(record, &artifact);
    assert_passing_lab_cell(&record, &bytes);
    println!("{}", std::str::from_utf8(&bytes).unwrap());
}

#[test]
fn expired_final_cursor_blocks_fetch_publication_and_lost_ack_retry() {
    for (fetched, published) in [(false, false), (true, false), (true, true)] {
        let mut peer = Peer::default();
        let (mut engine, mut budget, frozen) = stage_final_page(&mut peer);
        let key = engine.current();
        if fetched {
            assert_eq!(
                engine.sync_next(key, FOLDER, &mut budget, &mut peer),
                Ok(SyncStatus::Pending)
            );
        }
        if published {
            peer.lose_ack = true;
            assert_eq!(
                engine.sync_next(key, FOLDER, &mut budget, &mut peer),
                Err(EngineError::CommitUnconfirmed)
            );
        }

        let head = peer.checkpoint.clone();
        let reads = peer.reads;
        // The staged successor is invalid before commit. After a lost
        // acknowledgement, an unrelated cursor still cannot authorize replay.
        let wrong = if published { "1" } else { "4" };
        let cursor = peer.cursor.replace(wrong.into()).unwrap();
        assert_eq!(
            engine.sync_next(key, FOLDER, &mut budget, &mut peer),
            Err(EngineError::Checkpoint(CheckpointError::CursorMismatch))
        );
        peer.cursor = None;
        let expired = Err(EngineError::Checkpoint(CheckpointError::FullResyncRequired));
        assert_eq!(
            engine.sync_next(key, FOLDER, &mut budget, &mut peer),
            expired
        );
        let saved = engine.checkpoint(FOLDER).unwrap();
        assert_eq!(saved.progress(), peer.published[1].progress);
        let mut restored =
            DeltaCheckpoint::decode(&saved.encode(), SCOPE, saved.progress()).unwrap();
        assert_eq!(
            restored.validate_resume(SCOPE, Cursor::Available(frozen.cursor.as_deref().unwrap())),
            Ok(ResumeDecision::FullResyncRequired)
        );

        // Restoring the bytes cannot revive the rejected generation.
        peer.cursor = Some(cursor);
        let retry = engine.apply(key, Step::Retry).unwrap();
        assert_eq!(retry.sync, frozen.step.sync);
        let key = engine.current();
        assert_eq!(
            engine.sync_next(key, FOLDER, &mut budget, &mut peer),
            expired
        );
        assert_eq!(
            engine.apply(key, Step::AdvanceTo(Phase::Cutover)),
            Err(EngineError::SyncIncomplete)
        );
        assert_eq!(engine.receipt(key), None);
        let rollback = engine.apply(key, Step::Rollback(None)).unwrap();
        assert_eq!(rollback.sync, frozen.step.sync);
        assert!(!rollback.cutover.mx_flip_confirmed);
        assert_eq!(peer.reads, reads);
        assert_eq!(peer.checkpoint, head);
        assert_eq!(peer.commits.len(), if published { 3 } else { 2 });
        assert_eq!(peer.published.len(), peer.commits.len());
        let fetched_count = if fetched { 4 } else { 2 };
        let published_count = if published { 4 } else { 2 };
        assert_eq!(peer.fetches, [1, 2, 3, RETRIED][..fetched_count]);
        assert_eq!(peer.target, peer.source[..published_count]);
    }
}

#[test]
fn stale_cursor_and_final_retry_preserve_pre_mx_rollback() {
    let mut peer = Peer::default();
    let mut engine = sync_to_cutover(&mut peer);
    let rollback = engine
        .apply(engine.current(), Step::Rollback(None))
        .unwrap();
    assert_eq!(rollback.cutover.resulting_phase, Phase::Rollback);
    assert!(!rollback.cutover.mx_flip_confirmed);
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), peer.checkpoint);
    assert_eq!(peer.target, peer.source);
}

fn crash_after_publication() -> (Peer, Frozen) {
    let mut peer = Peer::default();
    let (engine, _, frozen) = sync_until_lost_ack(&mut peer);
    drop(engine);
    peer.key = None;
    assert!(peer.source_frozen && peer.staged.is_empty());
    assert_eq!(peer.cursor.as_deref(), Some("4"));
    assert_ne!(peer.checkpoint, frozen.checkpoint);
    assert_eq!(
        peer.target,
        (1..=RETRIED).map(Mail::new).collect::<Vec<_>>()
    );
    assert_eq!(peer.target, peer.source);
    assert_eq!(peer.published.len(), 3);
    (peer, frozen)
}

#[test]
fn repeated_crashes_before_publication_refetch_only_the_uncommitted_tail() {
    let mut peer = Peer::default();
    let (interrupted, _, frozen) = sync_until_interrupted(&mut peer);
    let key = interrupted.current();
    drop(interrupted);
    let attempted = peer.commits[2].clone();
    // Crash again after GetItem, before even attempting the commit. Each
    // restart loses volatile staging but keeps the independently saved Freeze.
    for publish in [false, true] {
        peer.key = None;
        peer.staged.clear();
        assert_eq!(peer.published.len(), 2);
        assert_eq!(peer.target, peer.source[..2]);
        assert_eq!(peer.checkpoint, frozen.checkpoint);
        assert_eq!(peer.cursor, frozen.cursor);
        let mut budget = new_budget();
        let mut engine = replay_freeze(&peer, &frozen, &mut budget).unwrap();
        assert_eq!(engine.current(), key);
        assert_eq!(engine.receipt(key), None);
        assert_eq!(
            engine.apply(key, Step::AdvanceTo(Phase::Cutover)),
            Err(EngineError::SyncIncomplete)
        );
        peer.key = Some(key);
        let mut poll = || engine.sync_next(key, FOLDER, &mut budget, &mut peer);
        assert_eq!(poll(), Ok(SyncStatus::Pending));
        assert_eq!(poll(), Ok(SyncStatus::Pending));
        if publish {
            assert_eq!(
                poll(),
                Ok(SyncStatus::Committed {
                    last: true,
                    progress: Progress {
                        watermark: 4,
                        sequence: 4
                    }
                })
            );
        } else {
            assert_eq!(
                peer.staged.keys().copied().collect::<Vec<_>>(),
                [3, RETRIED]
            );
            assert_eq!(peer.commits.len(), 3);
        }
    }
    assert_eq!(peer.commits[2..], [attempted.clone(), attempted]);
    assert_eq!(peer.fetches, [1, 2, 3, RETRIED, 3, RETRIED, 3, RETRIED]);
    assert_eq!(peer.reads, 6);
    assert_eq!(peer.published.len(), 3);
    assert_eq!(peer.target, peer.source);
    assert!(peer.staged.is_empty());
    let mut engine = restart(&peer, &frozen).unwrap();
    let done = engine.apply(key, Step::AdvanceTo(Phase::Cutover)).unwrap();
    assert_eq!(
        done.sync,
        SyncTotals {
            pages: 3,
            applied: 4,
            quarantined: 0
        }
    );
    assert_eq!(engine.apply(key, Step::AdvanceTo(Phase::Cutover)), Ok(done));
}

#[test]
fn repeated_conflicting_reports_preserve_the_replayed_freeze_receipt() {
    let (peer, frozen) = crash_after_publication();
    let mut engine = restart(&peer, &frozen).unwrap();
    let freeze = frozen.step.cutover.key;
    let final_sync = peer.published[2].key;

    // A delayed retry disagrees with the recorded advance. Neither report
    // may consume the next attempt or replace the earlier page totals.
    for _ in 0..2 {
        assert_eq!(
            engine.apply(freeze, Step::Retry),
            Err(EngineError::Cutover(CutoverError::ReceiptConflict))
        );
        assert_eq!(engine.receipt(freeze), Some(frozen.step));
        assert_eq!(engine.current(), final_sync);
        assert_eq!(engine.receipt(final_sync), None);
    }
    assert_eq!(
        engine.apply(freeze, Step::AdvanceTo(Phase::FinalSync)),
        Ok(frozen.step)
    );
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), peer.checkpoint);
    let next = engine
        .apply(final_sync, Step::AdvanceTo(Phase::Cutover))
        .unwrap();
    assert_eq!(next.cutover.sequence, frozen.step.cutover.sequence + 1);
    assert_eq!(
        next.sync,
        SyncTotals {
            pages: 3,
            applied: 4,
            quarantined: 0
        }
    );
}

#[test]
fn restart_after_lost_ack_replays_only_local_receipts_and_recovers_post_mx_mail() {
    let (mut peer, frozen) = crash_after_publication();
    let head = peer.checkpoint.clone();
    let mut engine = restart(&peer, &frozen).unwrap();
    assert_eq!(engine.receipt(frozen.step.cutover.key), Some(frozen.step));
    assert_eq!(engine.current(), peer.published[2].key);
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), head);
    assert_eq!(
        engine.sync_next(engine.current(), FOLDER, &mut new_budget(), &mut peer),
        Err(EngineError::FolderClosed)
    );
    let cutover = engine
        .apply(engine.current(), Step::AdvanceTo(Phase::Cutover))
        .unwrap();
    assert_eq!(
        cutover.sync,
        SyncTotals {
            pages: 3,
            applied: 4,
            quarantined: 0
        }
    );
    assert_eq!(peer.target, peer.source);

    let result = recover_after_mx(&mut peer, &mut engine);
    assert!(result.write_fencing_verified);
    assert!(
        verify_fidelity(&result.expected, &result.recovered, &Mapping::default()).allows_cutover()
    );
    let expected = (1..=POST_MX).map(Mail::new).collect::<Vec<_>>();
    assert_eq!(peer.source, expected[..4]);
    assert_eq!(peer.target, expected);
    assert_eq!(peer.reads, 4); // initial, delta, stale page, final
    assert_eq!(peer.fetches, [1, 2, 3, RETRIED]);
    assert_eq!(peer.commits.len(), 4); // includes the pre-publication interruption
    assert_eq!(peer.published.len(), 3);
    assert!(peer.staged.is_empty());
    assert_eq!(peer.cursor.as_deref(), Some("4"));
    assert_eq!(peer.checkpoint, head);
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), head);
}

fn replay_cutover(
    peer: &Peer,
    frozen: &Frozen,
) -> (ExchangeMigrationEngine<'static>, MigrationReceipt) {
    let mut engine = restart(peer, frozen).unwrap();
    let receipt = engine
        .apply(engine.current(), Step::AdvanceTo(Phase::Cutover))
        .unwrap();
    assert_eq!(
        receipt.sync,
        SyncTotals {
            pages: 3,
            applied: 4,
            quarantined: 0
        }
    );
    assert_eq!(
        engine.apply(engine.current(), Step::AdvanceTo(Phase::Completed)),
        Err(EngineError::MxUnconfirmed)
    );
    (engine, receipt)
}

fn check_mx_restart(guard: &mut ResumeGuard, peer: &Peer, final_head: Sha256Digest) {
    let mx_head = guard.head();
    assert_eq!(
        guard.verify_rollback(final_head, false),
        Err(JournalError::MxOverrideRequired)
    );
    for event in peer
        .published
        .iter()
        .map(PageReceipt::event)
        .chain([Event::MxCommit])
    {
        let replay = guard.record_committed(event).unwrap();
        assert!(replay.replayed && replay.mx_committed);
        assert_eq!(replay.batches, 3);
        assert_eq!(guard.head(), mx_head);
    }
    let mut changed = peer.published[2].clone();
    changed.items[1].0 = "replacement".into();
    assert_eq!(
        guard.record_committed(changed.event()),
        Err(JournalError::BatchConflict)
    );
    assert_eq!(guard.head(), mx_head);
}

#[test]
fn restart_after_sign_off_and_smtp_uses_original_final_pages_and_latest_journal() {
    // Exchange replacement contract §6. The final inventories stay fixed
    // across both crashes. MX and target writes advance independent journals.
    let (mut peer, frozen) = crash_after_publication();
    let (engine, original) = replay_cutover(&peer, &frozen);
    let source = inventory(&peer.source);
    let baseline = inventory(&peer.target);
    assert!(verify_fidelity(&source, &baseline, &Mapping::default()).allows_cutover());
    let scope = MigrationScope {
        tenant_id: JOB.tenant_id as u64,
        run_id: BATCH,
        mode: MigrationMode::Cutover,
    };
    let mut guard = ResumeGuard::new(scope).unwrap();
    for page in &peer.published {
        assert!(!guard.record_committed(page.event()).unwrap().replayed);
    }
    let final_head = guard.head();
    let manifest = |source: &Snapshot, target: &Snapshot| -> Sha256Digest {
        Sha256::digest(serde_json::to_vec(&(final_head, source, target)).unwrap()).into()
    };
    let mut fence = MailboxFence::restore(frozen.fence, frozen.version, None, &[]).unwrap();
    let evidence_sha256 = manifest(&source, &baseline);
    let checkpoint = transfer(
        frozen.fence.authority_epoch,
        fence.bind_evidence(evidence_sha256).unwrap(),
    );
    let (owners, receipt) = sign(&checkpoint);
    let signed = SignedCutover {
        checkpoint: &checkpoint,
        owners: &owners,
        receipt: &receipt,
        evidence_sha256,
    };
    let anchor = fence.cutover(frozen.version, signed, 100).unwrap();
    let published = fence.version().unwrap();
    let saved = fence.checkpoint();
    let pages = guard.journal().to_vec();
    drop((engine, guard, fence));

    // Sign-off committed, but no MX observation yet. Matching replacement
    // inventories at the very same cursor cannot replace the approved images.
    let (engine, replayed) = replay_cutover(&peer, &frozen);
    assert_eq!(replayed, original);
    let mut changed = baseline.clone();
    changed.messages[3].attachments[0].sha256[0] ^= 1;
    let replacement = SignedCutover {
        evidence_sha256: manifest(&changed, &changed),
        ..signed
    };
    assert_eq!(
        MailboxFence::restore(saved, published, Some(replacement), &[]).err(),
        Some(FenceError::InvalidCheckpoint)
    );
    let mut fence = MailboxFence::restore(saved, published, Some(signed), &[]).unwrap();
    assert_eq!(fence.checkpoint().head, Some(anchor));
    assert_eq!(
        fence.check_source_commit(published),
        Err(FenceError::Frozen)
    );
    let mut guard = ResumeGuard::restore(scope, &pages, final_head).unwrap();
    assert!(
        !guard
            .verify_rollback(final_head, false)
            .unwrap()
            .mx_override_used
    );

    // The switch was observed and SMTP committed, but the process died
    // before confirming MX in the engine. Retain only durable observations.
    let mx = guard.record_committed(Event::MxCommit).unwrap();
    assert!(mx.mx_committed && !mx.replayed);
    let mx_head = guard.head();
    let journal = guard.journal().to_vec();
    let incoming = Mail::new(POST_MX);
    let acceptance = incoming.measure();
    let (write, objects) = smtp_create(&incoming, checkpoint.authority_epoch);
    assert!(!peer.deliver_to_source(incoming.clone()));
    let delivered = fence.append(published, write).unwrap();
    peer.target.push(incoming);
    let latest = fence.version().unwrap();
    let accepted = fence.checkpoint();
    let records = fence.records().to_vec();
    assert_eq!(latest.fence_epoch, published.fence_epoch);
    assert_ne!(latest.sha256, published.sha256);
    drop((engine, guard, fence));
    assert_eq!(peer.target.pop().unwrap().id, POST_MX);

    // Even a valid prefix cannot hide MX or the accepted delivery.
    assert_eq!(
        ResumeGuard::restore(scope, &pages, mx_head).err(),
        Some(JournalError::IntegrityMismatch)
    );
    assert_eq!(
        MailboxFence::restore(accepted, published, Some(signed), &records).err(),
        Some(FenceError::InvalidCheckpoint)
    );
    assert_eq!(
        MailboxFence::restore(accepted, latest, Some(signed), &[]).err(),
        Some(FenceError::JournalMismatch)
    );
    let mut guard = ResumeGuard::restore(scope, &journal, mx_head).unwrap();
    check_mx_restart(&mut guard, &peer, final_head);

    let (mut engine, replayed) = replay_cutover(&peer, &frozen);
    assert_eq!(replayed, original);
    let mut fence = MailboxFence::restore(accepted, latest, Some(signed), &records).unwrap();
    let key = engine.current();
    engine.confirm_mx_flip(key).unwrap();
    assert_eq!(
        engine.apply(key, Step::Rollback(None)),
        Err(EngineError::Cutover(CutoverError::OverrideRequired))
    );
    assert_eq!(
        fence.append(latest, write),
        Err(FenceError::DuplicateOperation)
    );
    assert_eq!(fence.version().unwrap(), latest);
    assert_eq!(
        fence.records(),
        [JournalRecord {
            head: delivered,
            write
        }]
    );
    peer.target
        .push(restored_mail(&fence.records()[0], &objects));
    let (expected, recovered) = verified_replay(&peer, source, &baseline, acceptance);
    assert_eq!(
        peer.target,
        (1..=POST_MX).map(Mail::new).collect::<Vec<_>>()
    );
    assert_eq!(peer.fetches, [1, 2, 3, RETRIED]);
    assert_eq!(
        (peer.reads, peer.commits.len(), peer.published.len()),
        (4, 4, 3)
    );
    let complete = Step::AdvanceTo(Phase::Completed);
    let done = engine.apply(key, complete).unwrap();
    assert!(done.cutover.mx_flip_confirmed);
    assert_eq!(engine.apply(key, complete), Ok(done));
    assert_eq!(engine.receipt(key), Some(done));
    assert_eq!(done.sync, original.sync);
    let (record, artifact) = evidence(Recovery {
        expected,
        recovered,
        run_id: done.cutover.key.batch_id.to_string(),
        receipt_id: format!("{:x}", Sha256::digest(latest.sha256)),
        write_fencing_verified: fence.check_source_commit(latest) == Err(FenceError::Frozen),
    });
    let (record, bytes) = bind(record, &artifact);
    assert_passing_lab_cell(&record, &bytes);
}

#[test]
fn restart_rejects_missing_or_foreign_receipts_and_invalid_protected_state_before_io() {
    use EngineError::{Checkpoint, Cutover};
    let (peer, frozen) = crash_after_publication();
    let reject = |saved: &Peer, freeze: &Frozen, error| {
        assert_eq!(restart(saved, freeze).err(), Some(error));
        assert_eq!(saved.reads, 4);
        assert_eq!(saved.fetches, [1, 2, 3, RETRIED]);
        assert_eq!(saved.commits.len(), 4);
        assert_eq!(saved.target, peer.source);
        assert!(saved.staged.is_empty());
    };

    let mut bad = peer.clone();
    bad.published.pop();
    reject(&bad, &frozen, EngineError::SyncIncomplete);
    bad.published.push(peer.published[1].clone());
    reject(&bad, &frozen, Cutover(CutoverError::StaleStep));
    bad.published[2] = peer.published[2].clone();
    bad.published[2].key.batch_id += 1;
    reject(&bad, &frozen, Cutover(CutoverError::WrongBatch));

    let mut wrong = frozen.clone();
    wrong.step.sync.applied += 1;
    reject(&peer, &wrong, Cutover(CutoverError::ReceiptConflict));
    // Even a later checkpoint from this same run cannot stand in for Freeze.
    let mut advanced = frozen.clone();
    advanced.checkpoint = peer.checkpoint.clone();
    reject(&peer, &advanced, Cutover(CutoverError::ReceiptConflict));
    let delta = &peer.published[1];
    for scope in [
        Scope {
            tenant: "another-tenant",
            ..SCOPE
        },
        Scope {
            mailbox: "another-mailbox",
            ..SCOPE
        },
        Scope {
            folder: "another-folder",
            ..SCOPE
        },
    ] {
        let mut foreign = frozen.clone();
        foreign.checkpoint = DeltaCheckpoint::new(scope, delta.progress, &delta.cursor)
            .unwrap()
            .encode();
        reject(&peer, &foreign, Checkpoint(CheckpointError::ScopeMismatch));
        let mut swapped = peer.clone();
        swapped.published[1].checkpoint = foreign.checkpoint;
        reject(&swapped, &frozen, EngineError::CommitUnconfirmed);
    }

    let mut stale = peer.clone();
    stale.checkpoint = frozen.checkpoint.clone();
    reject(&stale, &frozen, Checkpoint(CheckpointError::StaleProgress));
    for (cursor, error) in [
        (Some("1"), CheckpointError::CursorMismatch),
        (None, CheckpointError::FullResyncRequired),
    ] {
        let mut prior = frozen.clone();
        prior.cursor = cursor.map(str::to_owned);
        reject(&peer, &prior, Checkpoint(error));
        let mut head = peer.clone();
        head.cursor = cursor.map(str::to_owned);
        reject(&head, &frozen, Checkpoint(error));
    }
}

#[test]
fn unreconciled_post_mx_rollback_keeps_writes_frozen() {
    let mut peer = Peer::default();
    let mut engine = sync_to_cutover(&mut peer);
    let mut fence = WriteFence::new(BATCH as i64, 1).unwrap();
    switch_authority(&mut fence, &peer);
    engine.confirm_mx_flip(engine.current()).unwrap();
    // Freezing is irreversible for this run. Keep this branch separate from
    // forward recovery, which must leave the target able to receive mail.
    let epoch = fence.authority_epoch();
    let head = fence.freeze(epoch).unwrap();
    assert_eq!(
        fence.rollback_plan(head, 101, false, 1),
        Err(FenceError::SourceUnreconciled)
    );
    assert_eq!(
        fence.check_write(epoch, Protocol::Smtp, WriteKind::Create),
        Err(FenceError::Frozen)
    );
    assert_eq!(
        engine.apply(engine.current(), Step::Rollback(None)),
        Err(EngineError::Cutover(CutoverError::OverrideRequired))
    );
}

#[test]
fn matching_ids_cannot_hide_corrupted_message_or_attachment_bytes() {
    let original = [Mail::new(RETRIED), Mail::new(POST_MX)];
    let mut changed = original.clone();
    changed[0].body[0] ^= 1;
    changed[1].attachment[0] ^= 1;
    let ledger = verify_fidelity(
        &inventory(&original),
        &inventory(&changed),
        &Mapping::default(),
    );
    assert_eq!(
        ledger.by_id[&RETRIED.to_string()],
        [Difference::ContentSha256]
    );
    assert_eq!(
        ledger.by_id[&POST_MX.to_string()],
        [Difference::Attachments]
    );
}

#[test]
fn matching_payloads_cannot_hide_changed_recipient_folder_or_flags() {
    let original = [Mail::new(RETRIED), Mail::new(POST_MX)];
    let mut changed = original.clone();
    changed[0].folder = "Archive".into();
    changed[0].read = false;
    changed[1].owner = JOB.holder_id;
    changed[1].flagged = false;
    let ledger = verify_fidelity(
        &inventory(&original),
        &inventory(&changed),
        &Mapping::default(),
    );
    assert_eq!(
        ledger.by_id[&RETRIED.to_string()],
        [Difference::Folder, Difference::Read]
    );
    assert_eq!(
        ledger.by_id[&POST_MX.to_string()],
        [Difference::Owner, Difference::Flagged]
    );
}

// Rehash each mutation so rejection must come from the evidence itself.
fn rejects(errors: Vec<EvidenceError>, mutate: impl FnOnce(&mut Value)) {
    let (record, mut artifact) = journey();
    mutate(&mut artifact);
    let (record, bytes) = bind(record, &artifact);
    assert_eq!(
        verify_artifact_and_build_cell(&record, &bytes),
        Err(errors.clone())
    );
    assert_eq!(
        verify_bundle(&[(&record, &bytes)], &LAB),
        Err(vec![EvidenceError::AtRecord { index: 0, errors }])
    );
}

#[test]
fn missing_post_mx_delivery_fails() {
    rejects(
        vec![
            EvidenceError::ItemCountMismatch,
            EvidenceError::MessagesLost,
        ],
        |artifact| {
            let ids = artifact["destination_item_ids"].as_array_mut().unwrap();
            let post = json!(evidence_id(&POST_MX.to_string()));
            let index = ids.iter().position(|id| id == &post).unwrap();
            ids.remove(index);
        },
    );
}

#[test]
fn duplicated_final_page_delivery_fails() {
    rejects(vec![EvidenceError::MessagesDuplicated], |artifact| {
        let ids = artifact["destination_item_ids"].as_array_mut().unwrap();
        let retried = json!(evidence_id(&RETRIED.to_string()));
        assert!(ids.contains(&retried));
        ids.push(retried);
    });
}

#[test]
fn duplicate_retry_cannot_mask_a_missing_post_mx_delivery_at_equal_counts() {
    rejects(
        vec![
            EvidenceError::ItemCountMismatch,
            EvidenceError::MessagesLost,
            EvidenceError::MessagesDuplicated,
        ],
        |artifact| {
            let ids = artifact["destination_item_ids"].as_array_mut().unwrap();
            let post = json!(evidence_id(&POST_MX.to_string()));
            let index = ids.iter().position(|id| id == &post).unwrap();
            ids[index] = json!(evidence_id(&RETRIED.to_string()));
        },
    );
}

#[test]
fn unexpected_delivery_fails() {
    rejects(vec![EvidenceError::UnexpectedDestinationItem], |artifact| {
        artifact["destination_item_ids"]
            .as_array_mut()
            .unwrap()
            .push(json!(evidence_id("unexpected")));
    });
}

#[test]
fn unverified_fence_fails() {
    rejects(vec![EvidenceError::UnverifiedWriteFencing], |artifact| {
        artifact["recovery_receipt"]["write_fencing_verified"] = json!(false);
    });
}

#[test]
fn receipt_from_another_run_fails() {
    rejects(vec![EvidenceError::RecoveryRunMismatch], |artifact| {
        artifact["recovery_receipt"]["migration_run_id"] = json!((BATCH + 1).to_string());
    });
}

#[test]
fn lab_evidence_cannot_qualify_se_cu1() {
    let (record, artifact) = journey();
    let (record, bytes) = bind(record, &artifact);
    let se = ExpectedRelease {
        topology: EvidenceTopology::ExSeCu1,
        ..LAB
    };
    assert_eq!(
        verify_bundle(&[(&record, &bytes)], &se),
        Err(vec![EvidenceError::AtRecord {
            index: 0,
            errors: vec![EvidenceError::TopologyMismatch],
        }])
    );
}

#[test]
fn journey_seven_alone_is_not_ga_ready() {
    let (record, artifact) = journey();
    let (record, bytes) = bind(record, &artifact);
    assert!(matches!(
        evaluate_verified_release_readiness(&[(&record, &bytes)], &LAB),
        Err(ReleaseGateError::Readiness(_))
    ));
}
