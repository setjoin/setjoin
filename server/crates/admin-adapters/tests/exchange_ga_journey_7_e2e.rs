//! ARCH-048 Journey 7 (#1531, refs #1526). Synthetic [MS-OXWSCORE] peer and MX,
//! real in-memory engine, fence and evidence gates. No DB, DNS or live client.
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
    cutover_orchestrator::{CutoverError, Phase, Step},
    delta_checkpoint::{CheckpointError, Cursor, DeltaCheckpoint, Progress},
    ews_batch_plan::QuarantinedItem,
    ews_throttle_budget::{Policy, ThrottleBudget},
    exchange_migration_engine::{
        BatchLimits, EngineError, ExchangeIo, ExchangeMigrationEngine, ItemOutcome, RequestError,
        SyncPage, SyncStatus, SyncTotals,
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
    Approver, CutoverCheckpoint, CutoverOwners, CutoverReceipt, FenceError, Protocol, TargetWrite,
    WriteFence, WriteKind,
};
use sha2::{Digest, Sha256};

const FOLDER: &str = "Inbox";
const MAILBOX: i64 = 7;
const BATCH: u64 = 1531;
const RETRIED: i64 = 4;
const POST_MX: i64 = 5;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Mail {
    id: i64,
    body: Vec<u8>,
    attachment: Vec<u8>,
}

impl Mail {
    fn new(id: i64) -> Self {
        Self {
            id,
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
            owner: MAILBOX.to_string(),
            content_sha256: Sha256::digest(&self.body).into(),
            attachments: vec![Attachment {
                sha256: Sha256::digest(&self.attachment).into(),
                size_bytes: self.attachment.len() as u64,
            }],
            folder: FOLDER.into(),
            tags: Default::default(),
            received_unix_ms: self.id,
            sent_unix_ms: None,
            read: false,
            flagged: false,
        }
    }
}

fn inventory(mail: &[Mail]) -> Snapshot {
    Snapshot {
        messages: mail.iter().map(Mail::measure).collect(),
        unsupported: vec![],
    }
}

#[derive(Default)]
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
        Cursor::Available(self.cursor.as_deref().unwrap())
    }

    fn sync_folder_items(
        &mut self,
        folder: &str,
        previous: Option<&str>,
    ) -> Result<SyncPage, RequestError> {
        assert_eq!(folder, FOLDER);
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
        self.target
            .extend(std::mem::take(&mut self.staged).into_values());
        self.cursor = Some(sync_state.to_owned());
        self.checkpoint = checkpoint.encode();
        // Simulate interruption *after* publishing both items and cursor.
        !std::mem::take(&mut self.lose_ack)
    }
}

fn sync_to_cutover(peer: &mut Peer) -> ExchangeMigrationEngine<'static> {
    use Phase::{Cutover, FinalSync, Freeze, IncrementalDelta, InitialSync};
    use Step::AdvanceTo;

    let seed = Mail::new(1);
    let snapshot = [ExportItem {
        id: seed.id,
        folder_id: 1,
        received_at: jiff::Timestamp::from_millisecond(seed.id).unwrap(),
        in_dumpster: false,
        planned_bytes: seed.size(),
        content_sha256: seed.measure().content_sha256,
    }];
    assert!(peer.deliver_to_source(seed));
    let mut engine = ExchangeMigrationEngine::new(
        BATCH,
        "synthetic-tenant",
        "synthetic-mailbox",
        &[FOLDER],
        BatchLimits {
            items: 2,
            estimated_bytes: 1024,
            attempts: 2,
        },
        &ExportRequest::default(),
        &snapshot,
    )
    .unwrap();
    let mut budget = ThrottleBudget::new(Policy {
        per_mailbox: 1,
        per_tenant: 1,
        min_backoff_ms: 1,
        max_backoff_ms: 10,
    })
    .unwrap();

    let mut poll = |engine: &mut ExchangeMigrationEngine<'_>, peer: &mut Peer| {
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
    peer.source_frozen = true;
    assert!(!peer.deliver_to_source(Mail::new(POST_MX)));
    engine
        .apply(engine.current(), AdvanceTo(FinalSync))
        .unwrap();
    let final_sync = engine.current();
    let delta = peer.checkpoint.clone();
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

    // Stop once before publication, then lose the acknowledgement after
    // publication. Neither interruption can advance the engine's receipt.
    peer.interrupt_before_commit = true;
    assert_eq!(poll(&mut engine, peer), Ok(SyncStatus::Pending));
    assert_eq!(poll(&mut engine, peer), Ok(SyncStatus::Pending));
    assert_eq!(poll(&mut engine, peer), Err(EngineError::CommitUnconfirmed));
    assert_eq!(peer.cursor.as_deref(), Some("2"));
    assert_eq!(peer.checkpoint, delta);
    assert_eq!(peer.target.as_slice(), &peer.source[..2]);
    assert_eq!(
        peer.staged.values().collect::<Vec<_>>(),
        peer.source[2..].iter().collect::<Vec<_>>()
    );
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), delta);
    assert_eq!(
        engine.apply(final_sync, AdvanceTo(Cutover)),
        Err(EngineError::SyncIncomplete)
    );
    peer.lose_ack = true;
    assert_eq!(poll(&mut engine, peer), Err(EngineError::CommitUnconfirmed));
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

// Both approvers use fresh, ephemeral keys.
fn switch_authority(fence: &mut WriteFence, peer: &Peer) {
    let checkpoint = CutoverCheckpoint {
        run_id: BATCH as i64,
        authority_epoch: fence.authority_epoch() + 1,
        evidence_sha256: Sha256::digest(
            serde_json::to_vec(&(&peer.checkpoint, &peer.target)).unwrap(),
        )
        .into(),
        cutover_at: 100,
        rollback_until: 200,
        reversible_writes: [(Protocol::Smtp, WriteKind::Create)].into(),
        max_writes: 2,
    };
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
    fence.cutover(checkpoint, &owners, &receipt, 100).unwrap();
}

struct Recovery {
    expected: Snapshot,
    recovered: Snapshot,
    run_id: String,
    receipt_id: String,
    write_fencing_verified: bool,
}

fn recover_after_mx(peer: &mut Peer, engine: &mut ExchangeMigrationEngine<'_>) -> Recovery {
    let mut expected = inventory(&peer.source);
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
    let image = serde_json::to_vec(&incoming).unwrap();
    let digest: [u8; 32] = Sha256::digest(&image).into();
    let objects = BTreeMap::from([(digest, image)]);
    let write = TargetWrite {
        authority_epoch: fence.authority_epoch(),
        protocol: Protocol::Smtp,
        operation_id: u128::from(BATCH).to_be_bytes(),
        mailbox_id: MAILBOX,
        object_id: i128::from(incoming.id).to_be_bytes(),
        before: None,
        after: Some(digest),
    };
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
    let after = record.write.after.unwrap();
    let image = &objects[&after];
    assert_eq!(<[u8; 32]>::from(Sha256::digest(image)), after);
    let restored: Mail = serde_json::from_slice(image).unwrap();
    assert_eq!(
        record.write.object_id,
        i128::from(restored.id).to_be_bytes()
    );
    peer.target.push(restored);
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
    verify_recovery(&expected, &baseline, &Mapping::default(), &drill).unwrap();
    expected.messages.push(accepted);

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
    let result = recover_after_mx(&mut peer, &mut engine);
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

#[test]
fn cutover_recovers_every_delivery_once_and_verifies_lab_evidence() {
    let (record, artifact) = journey();
    let (record, bytes) = bind(record, &artifact);
    let cell = verify_artifact_and_build_cell(&record, &bytes).unwrap();
    assert!(matches!(cell.outcome, CellOutcome::Pass { .. }));
    assert_eq!(
        cell.migration,
        Some(MigrationCounts {
            messages_lost: 0,
            messages_duplicated: 0
        })
    );
    let card = verify_bundle(&[(&record, &bytes)], &LAB).unwrap();
    assert_eq!(card.cells, [cell]);
    println!("{}", std::str::from_utf8(&bytes).unwrap());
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
