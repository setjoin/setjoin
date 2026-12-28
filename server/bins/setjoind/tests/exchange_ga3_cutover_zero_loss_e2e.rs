//! Exchange-GA-3 (#1531). In-memory EWS, SMTP and recovery observations only.
//! Synthetic signatures and a single Journey 7 cell cannot qualify a release.

use std::collections::BTreeMap;

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use setjoin_admin_adapters::migration_runner::{
    cutover_orchestrator::{CutoverError, Phase, Step},
    delta_checkpoint::{CheckpointError, Cursor, DeltaCheckpoint, Progress},
    ews_batch_plan::QuarantinedItem,
    ews_throttle_budget::{Policy, ThrottleBudget},
    exchange_migration_engine::{
        BatchLimits, EngineError, ExchangeIo, ExchangeMigrationEngine, ItemOutcome, RequestError,
        SyncPage, SyncStatus, SyncTotals,
    },
    pst_export_plan::ExportRequest,
};
use setjoin_contracts::ids::ActorId;
use setjoin_http_adapters::exchange_evidence_bundle::{
    evaluate_verified_release_readiness, verify_artifact_and_build_cell, EvidenceError,
    EvidenceProvenance, EvidenceRecord, EvidenceTopology, ExpectedRelease, MigrationReconciliation,
    ReleaseGateError,
};
use setjoin_http_adapters::exchange_ga_scorecard::{
    CellBlocker, ExchangeClient, GaBlocker, Journey, MigrationCounts,
};
use setjoin_mailboxes::cutover_reconcile::{
    source_checkpoint, verify, Attempt, Error, Evidence, Message, Page, Report, Rollback,
};
use setjoin_mailboxes::write_fence::{
    Approver, CutoverCheckpoint, CutoverOwners, CutoverReceipt, FenceError, FenceScope,
    MailboxFence, Protocol, Sha256Digest, SignedCutover, TargetWrite, WriteKind,
};
use sha2::{Digest, Sha256};

const SCOPE: FenceScope = FenceScope {
    run_id: 1531,
    tenant_id: 4,
    mailbox_id: 7,
    holder_id: 9,
};
const FOLDER: &str = "inbox-5";

#[derive(Clone, Copy)]
struct Mail {
    id: [u8; 16],
    header: &'static str,
    body: &'static [u8],
}

impl Mail {
    fn measure(self) -> Message<'static> {
        Message {
            scope: SCOPE,
            delivery_id: self.id,
            message_id: self.header,
            sender: "sender",
            recipient: "recipient",
            folder_id: 5,
            flags: 1,
            content_sha256: Sha256::digest(self.body).into(),
            attachments: &[[11; 32], [11; 32], [12; 32]],
        }
    }
}

// Distinct deliveries can have identical bytes. Preserve multiplicity throughout.
static SOURCE: [Mail; 2] = [
    Mail {
        id: [1; 16],
        header: "first",
        body: b"notice",
    },
    Mail {
        id: [2; 16],
        header: "second",
        body: b"notice",
    },
];
const SMTP: Mail = Mail {
    id: [3; 16],
    header: "post-mx",
    body: b"accepted",
};

// Two deliveries arrive between the last incremental poll and the freeze.
// The first two empty pages establish real provider cursors. The two frozen
// pages have local ordinals 1 and 2, independent of provider progress.
const STATES: [&str; 4] = ["initial", "incremental", "frozen-a", "frozen-b"];

#[derive(Default)]
struct Peer {
    page: usize,
    cursor: Option<String>,
    checkpoint: String,
    reads: usize,
    fetches: Vec<String>,
    staged: Option<Mail>,
    target: Vec<Mail>,
    frozen_epoch: u64,
    attempts: Vec<Attempt<'static>>,
    interrupt: bool,
    lose_ack: bool,
}

impl ExchangeIo for Peer {
    fn now_ms(&self) -> u64 {
        self.reads as u64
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
        self.reads += 1;
        let items = if self.page < 2 {
            vec![]
        } else {
            let mail = SOURCE[self.page - 2];
            vec![(mail.header.to_owned(), mail.body.len() as u64)]
        };
        Ok(SyncPage {
            items,
            progress: Progress {
                watermark: 10,
                sequence: self.page as u64 + 1,
            },
            sync_state: STATES[self.page].into(),
            last: self.page != 2,
        })
    }

    fn get_items(
        &mut self,
        folder: &str,
        ids: &[&str],
    ) -> Result<BTreeMap<String, ItemOutcome>, RequestError> {
        assert_eq!(folder, FOLDER);
        let mail = SOURCE[self.page - 2];
        assert_eq!(ids, [mail.header]);
        self.fetches.push(mail.header.into());
        assert!(self.staged.replace(mail).is_none());
        Ok(BTreeMap::from([(mail.header.into(), ItemOutcome::Applied)]))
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
        assert_eq!(sync_state, STATES[self.page]);
        assert_eq!(checkpoint.progress().sequence, self.page as u64 + 1);
        let before = self.target.len();
        let interrupted = std::mem::take(&mut self.interrupt);
        if !interrupted {
            self.target.extend(self.staged.take());
            self.cursor = Some(sync_state.to_owned());
            self.checkpoint = checkpoint.encode();
        }
        let acknowledged = !interrupted && !std::mem::take(&mut self.lose_ack);
        if self.page >= 2 {
            self.attempts.push(Attempt {
                page: Page {
                    scope: SCOPE,
                    fence_epoch: self.frozen_epoch,
                    sequence: checkpoint.progress().sequence - 2,
                    cursor_sha256: Sha256::digest(sync_state).into(),
                    deliveries: std::slice::from_ref(&SOURCE[self.page - 2].id),
                    last: self.page == 3,
                },
                checkpoint: match self.cursor.as_deref() {
                    Some("incremental") => 0,
                    Some("frozen-a") => 1,
                    Some("frozen-b") => 2,
                    _ => panic!("unknown protected cursor"),
                },
                inserted: self.target.len() - before,
                acknowledged,
            });
        }
        acknowledged
    }
}

fn migrate(fence: &mut MailboxFence) -> (Peer, ExchangeMigrationEngine<'static>) {
    use Step::AdvanceTo;
    let mut engine = ExchangeMigrationEngine::new(
        SCOPE.run_id as u64,
        "4",
        "7",
        &[FOLDER],
        BatchLimits {
            items: 1,
            estimated_bytes: 1024,
            attempts: 2,
        },
        &ExportRequest::default(),
        &[],
    )
    .unwrap();
    let mut budget = ThrottleBudget::new(Policy {
        per_mailbox: 1,
        per_tenant: 1,
        min_backoff_ms: 1,
        max_backoff_ms: 10,
    })
    .unwrap();
    let mut peer = Peer::default();
    let mut poll = |engine: &mut ExchangeMigrationEngine<'_>, peer: &mut Peer| {
        engine.sync_next(engine.current(), FOLDER, &mut budget, peer)
    };
    for (page, phase) in [Phase::InitialSync, Phase::IncrementalDelta]
        .into_iter()
        .enumerate()
    {
        peer.page = page;
        engine.apply(engine.current(), AdvanceTo(phase)).unwrap();
        assert_eq!(poll(&mut engine, &mut peer), Ok(SyncStatus::Pending));
        assert!(matches!(
            poll(&mut engine, &mut peer),
            Ok(SyncStatus::Committed { last: true, .. })
        ));
    }
    engine
        .apply(engine.current(), AdvanceTo(Phase::Freeze))
        .unwrap();
    let live = fence.version().unwrap();
    fence.check_source_commit(live).unwrap();
    fence.freeze_source(live, 90).unwrap();
    let frozen = fence.version().unwrap();
    assert_eq!(
        fence.check_source_commit(live),
        Err(FenceError::EpochMismatch)
    );
    assert_eq!(fence.check_source_commit(frozen), Err(FenceError::Frozen));
    peer.frozen_epoch = frozen.fence_epoch;
    engine
        .apply(engine.current(), AdvanceTo(Phase::FinalSync))
        .unwrap();
    let key = engine.current();
    peer.page = 2;
    assert_eq!(poll(&mut engine, &mut peer), Ok(SyncStatus::Pending));
    assert_eq!(poll(&mut engine, &mut peer), Ok(SyncStatus::Pending));
    assert!(matches!(
        poll(&mut engine, &mut peer),
        Ok(SyncStatus::Committed { last: false, .. })
    ));
    let saved = engine.checkpoint(FOLDER).unwrap().encode();
    assert_eq!(saved, peer.checkpoint);

    // A stale local cursor must stop before EWS. A replay from EWS with the
    // correct local cursor must stop before GetItem or another commit.
    let current = peer.cursor.replace(STATES[1].into());
    assert_eq!(
        poll(&mut engine, &mut peer),
        Err(EngineError::Checkpoint(CheckpointError::CursorMismatch))
    );
    assert_eq!(peer.reads, 3);
    peer.cursor = current;
    // The identical nonterminal cursor is a stalled page. Returning the
    // earlier, terminal incremental page instead regresses the sequence.
    assert_eq!(
        poll(&mut engine, &mut peer),
        Err(EngineError::InvalidResponse)
    );
    peer.page = 1;
    assert_eq!(
        poll(&mut engine, &mut peer),
        Err(EngineError::Checkpoint(CheckpointError::StaleProgress))
    );
    assert_eq!(peer.reads, 5);
    assert_eq!(peer.fetches, ["first"]);
    assert_eq!(peer.attempts.len(), 1);
    assert_eq!(peer.checkpoint, saved);
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), saved);

    peer.page = 3;
    assert_eq!(poll(&mut engine, &mut peer), Ok(SyncStatus::Pending));
    assert_eq!(poll(&mut engine, &mut peer), Ok(SyncStatus::Pending));
    peer.interrupt = true;
    peer.lose_ack = true;
    for (count, cursor) in [(1, STATES[2]), (2, STATES[3])] {
        assert_eq!(
            poll(&mut engine, &mut peer),
            Err(EngineError::CommitUnconfirmed)
        );
        assert_eq!(peer.target.len(), count);
        assert_eq!(peer.cursor.as_deref(), Some(cursor));
        assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), saved);
        assert_eq!(
            engine.apply(key, AdvanceTo(Phase::Cutover)),
            Err(EngineError::SyncIncomplete)
        );
    }
    let published = peer.checkpoint.clone();
    assert_ne!(published, saved);
    let retry = engine.apply(key, Step::Retry).unwrap();
    assert_eq!(retry.sync.applied, 1);
    assert_eq!(
        engine.sync_next(key, FOLDER, &mut budget, &mut peer),
        Err(EngineError::Cutover(CutoverError::StaleStep))
    );
    assert_eq!(
        engine.sync_next(engine.current(), FOLDER, &mut budget, &mut peer),
        Ok(SyncStatus::Committed {
            progress: Progress {
                watermark: 10,
                sequence: 4
            },
            last: true
        })
    );
    assert_eq!(peer.fetches, ["first", "second"]);
    assert_eq!(peer.attempts.len(), 4);
    assert_eq!(peer.checkpoint, published);
    assert_eq!(engine.checkpoint(FOLDER).unwrap().encode(), published);
    let receipt = engine
        .apply(engine.current(), AdvanceTo(Phase::Cutover))
        .unwrap();
    assert_eq!(
        receipt.sync,
        SyncTotals {
            pages: 4,
            applied: 2,
            quarantined: 0
        }
    );
    (peer, engine)
}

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

const RECONCILED: Report = Report {
    pre_cutover: 2,
    post_cutover: 1,
    rollback_permitted: false,
};

struct Run {
    fence: MailboxFence,
    checkpoint: CutoverCheckpoint,
    owners: CutoverOwners,
    receipt: CutoverReceipt,
    evidence_sha256: Sha256Digest,
    source: [Message<'static>; 2],
    attempts: Vec<Attempt<'static>>,
    delta: [Message<'static>; 1],
    destination: Vec<Message<'static>>,
}

impl Run {
    fn recover() -> Self {
        let mut fence = MailboxFence::new(SCOPE, 5, 1).unwrap();
        let (peer, mut engine) = migrate(&mut fence);
        let source = SOURCE.map(Mail::measure);
        let mut attempts = peer.attempts;
        // The durable trace can contain an old commit replay. It must leave
        // the second page at the head even though the first cursor was used.
        attempts.push(Attempt {
            checkpoint: 2,
            inserted: 0,
            ..attempts[0]
        });
        let frozen = fence.version().unwrap();
        let evidence_sha256 =
            source_checkpoint(SCOPE, frozen.fence_epoch, &source, &attempts).unwrap();
        let checkpoint = CutoverCheckpoint {
            run_id: SCOPE.run_id,
            authority_epoch: fence.checkpoint().authority_epoch + 1,
            evidence_sha256: fence.bind_evidence(evidence_sha256).unwrap(),
            cutover_at: 100,
            rollback_until: 200,
            reversible_writes: [(Protocol::Smtp, WriteKind::Create)].into(),
            max_writes: 2,
        };
        let (owners, receipt) = sign(&checkpoint);
        let signed = SignedCutover {
            checkpoint: &checkpoint,
            owners: &owners,
            receipt: &receipt,
            evidence_sha256,
        };
        let key = engine.current();
        let complete = Step::AdvanceTo(Phase::Completed);
        assert_eq!(engine.apply(key, complete), Err(EngineError::MxUnconfirmed));
        fence.cutover(frozen, signed, 100).unwrap();
        engine.confirm_mx_flip(key).unwrap();
        assert_eq!(
            engine.apply(key, Step::Rollback(None)),
            Err(EngineError::Cutover(CutoverError::OverrideRequired))
        );

        let accepted = SMTP.measure();
        let image = accepted.image_sha256().unwrap();
        let objects = BTreeMap::from([(image, SMTP)]);
        let write = TargetWrite {
            authority_epoch: checkpoint.authority_epoch,
            protocol: Protocol::Smtp,
            operation_id: [4; 16],
            mailbox_id: SCOPE.mailbox_id,
            object_id: accepted.delivery_id,
            before: None,
            after: Some(image),
        };
        let active = fence.version().unwrap();
        assert_eq!(fence.append(frozen, write), Err(FenceError::EpochMismatch));
        let head = fence.append(active, write).unwrap();
        let committed = fence.version().unwrap();
        // A competing writer can hold the same epoch but an obsolete head.
        assert_eq!(active.fence_epoch, committed.fence_epoch);
        assert_eq!(
            fence.append(active, write),
            Err(FenceError::InvalidCheckpoint)
        );
        assert_eq!(
            fence.append(committed, write),
            Err(FenceError::DuplicateOperation)
        );
        assert_eq!(fence.checkpoint().head, Some(head));

        let mut run = Self {
            fence,
            checkpoint,
            owners,
            receipt,
            evidence_sha256,
            source,
            attempts,
            delta: [accepted],
            destination: peer.target.into_iter().map(Mail::measure).collect(),
        };
        // Restart with the journal intact but the accepted SMTP delivery absent.
        assert_eq!(
            verify(committed, &run.evidence(), None),
            Err(Error::Missing)
        );
        let [record] = run.fence.records() else {
            panic!("expected one SMTP create")
        };
        let digest = record.write.after.unwrap();
        let recovered = objects[&digest].measure();
        assert_eq!(recovered.image_sha256(), Ok(digest));
        run.destination.push(recovered);
        assert_eq!(verify(committed, &run.evidence(), None), Ok(RECONCILED));
        assert!(
            engine
                .apply(key, complete)
                .unwrap()
                .cutover
                .mx_flip_confirmed
        );
        run
    }

    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            source: &self.source,
            attempts: &self.attempts,
            saved: self.fence.checkpoint(),
            signed: SignedCutover {
                checkpoint: &self.checkpoint,
                owners: &self.owners,
                receipt: &self.receipt,
                evidence_sha256: self.evidence_sha256,
            },
            ledger: self.fence.records(),
            delta: &self.delta,
            destination: &self.destination,
        }
    }
}

#[test]
fn stale_cursor_replay_must_be_identical_and_preserve_the_signed_head() {
    let run = Run::recover();
    let version = run.fence.version().unwrap();
    let check = |attempts: &[Attempt<'_>]| {
        verify(
            version,
            &Evidence {
                attempts,
                ..run.evidence()
            },
            None,
        )
    };
    let mut trace = run.attempts.clone();
    let replay = trace[4];
    // Omitting a valid no-op changes the signed history, even at equal counts.
    assert_eq!(check(&trace[..4]), Err(Error::CheckpointMismatch));
    assert_eq!(check(&trace[..3]), Err(Error::IncompleteTrace));
    // While page two is pending, even an otherwise valid page-one replay
    // cannot stand in for the missing acknowledgement.
    assert_eq!(
        check(&[trace[0], trace[1], trace[2], replay]),
        Err(Error::InvalidReplay)
    );
    for changed in [
        Attempt {
            inserted: 1,
            ..replay
        },
        Attempt {
            checkpoint: 1,
            ..replay
        },
        Attempt {
            checkpoint: 3,
            ..replay
        },
        Attempt {
            page: Page {
                deliveries: trace[1].page.deliveries,
                ..replay.page
            },
            ..replay
        },
    ] {
        trace[4] = changed;
        assert_eq!(check(&trace), Err(Error::InvalidReplay));
    }
    trace[4] = replay;
    trace[4].page.fence_epoch -= 1;
    assert_eq!(check(&trace), Err(Error::Epoch));
    trace[4] = replay;
    trace[4].page.scope.holder_id += 1;
    assert_eq!(check(&trace), Err(Error::Scope));
}

#[test]
fn equal_counts_cannot_hide_loss_or_substitute_an_unjournaled_image() {
    let run = Run::recover();
    let version = run.fence.version().unwrap();
    let mut destination = run.destination.clone();
    destination[2] = destination[1];
    let check = |destination: &[Message<'_>]| {
        verify(
            version,
            &Evidence {
                destination,
                ..run.evidence()
            },
            None,
        )
    };
    assert_eq!(check(&destination), Err(Error::DuplicateDelivery));
    destination[2] = run.delta[0];
    destination[2].message_id = destination[1].message_id;
    assert_eq!(check(&destination), Err(Error::DuplicateMessageId));
    destination[2] = run.delta[0];
    destination[2].attachments = &[[11; 32], [12; 32]];
    assert_eq!(check(&destination), Err(Error::MessageMismatch));
    destination[2] = Mail {
        body: b"altered",
        ..SMTP
    }
    .measure();
    assert_eq!(check(&destination), Err(Error::MessageMismatch));
    let substituted = Evidence {
        destination: &destination,
        delta: &destination[2..],
        ..run.evidence()
    };
    assert_eq!(
        verify(version, &substituted, None),
        Err(Error::LedgerMismatch)
    );
}

#[test]
fn matching_inventories_do_not_replace_a_signed_checkpoint_or_the_pinned_journal() {
    let mut run = Run::recover();
    let version = run.fence.version().unwrap();
    let mut records = run.fence.records().to_vec();
    records[0].head.sha256[0] ^= 1;
    let altered = Evidence {
        ledger: &records,
        ..run.evidence()
    };
    assert_eq!(
        verify(version, &altered, None),
        Err(Error::Fence(FenceError::JournalMismatch))
    );
    run.receipt.release_signature[0] ^= 1;
    assert_eq!(
        verify(version, &run.evidence(), None),
        Err(Error::Fence(FenceError::InvalidSignature))
    );
}

#[test]
fn rollback_needs_the_current_freeze_and_a_complete_source_inside_the_window() {
    let mut run = Run::recover();
    let active = run.fence.version().unwrap();
    let restored = [SMTP.measure(), SOURCE[1].measure(), SOURCE[0].measure()];
    let proof = |version, now_unix| Rollback {
        version,
        source: &restored,
        now_unix,
    };
    assert_eq!(
        verify(active, &run.evidence(), Some(proof(active, 120))),
        Err(Error::Fence(FenceError::NotFrozen))
    );
    run.fence.freeze_target(active, 120).unwrap();
    let frozen = run.fence.version().unwrap();
    let write = run.fence.records()[0].write;
    assert_eq!(run.fence.append(frozen, write), Err(FenceError::Frozen));
    let check = |rollback| verify(frozen, &run.evidence(), Some(rollback));
    assert_eq!(check(proof(active, 120)), Err(Error::CheckpointMismatch));
    assert_eq!(
        check(Rollback {
            source: &run.source,
            ..proof(frozen, 120)
        }),
        Err(Error::Missing)
    );
    for now in [119, 200] {
        assert_eq!(
            check(proof(frozen, now)),
            Err(Error::Fence(FenceError::OutsideRollbackWindow))
        );
    }
    for now in [120, 199] {
        assert_eq!(
            check(proof(frozen, now)),
            Ok(Report {
                rollback_permitted: true,
                ..RECONCILED
            })
        );
    }
    assert_eq!(
        run.fence.check_source_commit(frozen),
        Err(FenceError::Frozen)
    );
}

#[test]
fn journey_seven_recounts_deliveries_and_cannot_grant_release_readiness() {
    let run = Run::recover();
    let version = run.fence.version().unwrap();
    let report = verify(version, &run.evidence(), None).unwrap();
    let total = (report.pre_cutover + report.post_cutover) as u64;
    let fenced = run.fence.check_source_commit(version) == Err(FenceError::Frozen);
    let id = |mail: &Message<'_>| format!("{:x}", Sha256::digest(mail.delivery_id));
    let expected: Vec<_> = run.source.iter().chain(&run.delta).map(id).collect();
    let observed: Vec<_> = run.destination.iter().map(id).collect();
    let receipt = format!("{:x}", Sha256::digest(version.sha256));
    let pins = ExpectedRelease {
        candidate_sha: "0123456789abcdef0123456789abcdef01234567",
        server_build: "synthetic-server",
        topology: EvidenceTopology::Ex2019Lab,
        fixture_id: "synthetic-cutover",
    };
    let provenance = EvidenceProvenance {
        client_build: "synthetic-client".into(),
        server_build: pins.server_build.into(),
        candidate_sha: pins.candidate_sha.into(),
        topology: pins.topology,
        fixture_id: pins.fixture_id.into(),
        operator: "automated-preflight".into(),
        executed_at_utc: "2026-01-01T00:00:00Z".into(),
        artifact_sha256: String::new(),
    };
    let mut artifact = json!({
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
        "migration_run_id": SCOPE.run_id.to_string(),
        "source_item_ids": expected,
        "destination_item_ids": observed,
        "recovery_receipt": {
            "migration_run_id": SCOPE.run_id.to_string(),
            "receipt_id": receipt,
            "write_fencing_verified": fenced,
        }
    });
    let mut record = EvidenceRecord {
        client: ExchangeClient::Outlook2024Ltsc,
        journey: Journey::MigrationCutoverZeroLossZeroDup,
        provenance,
        revocation: None,
        migration: Some(MigrationReconciliation {
            total_items: total,
            matched_items: total,
            messages_lost: 0,
            messages_duplicated: 0,
            durable_receipt_id: receipt,
            write_fencing_verified: fenced,
        }),
    };
    // Rehash each mutation so a digest discrepancy cannot mask a semantic error.
    let bind = |record: &mut EvidenceRecord, value: &serde_json::Value| {
        let bytes = serde_json::to_vec(value).unwrap();
        record.provenance.artifact_sha256 = format!("{:x}", Sha256::digest(&bytes));
        bytes
    };
    let bytes = bind(&mut record, &artifact);
    let cell = verify_artifact_and_build_cell(&record, &bytes).unwrap();
    assert_eq!(
        cell.migration,
        Some(MigrationCounts {
            messages_lost: 0,
            messages_duplicated: 0
        })
    );
    let Err(ReleaseGateError::Readiness(blockers)) =
        evaluate_verified_release_readiness(&[(&record, &bytes)], &pins)
    else {
        panic!("a single cell must leave the matrix incomplete")
    };
    assert!(blockers.contains(&GaBlocker::Cell {
        client: ExchangeClient::AndroidOutlook,
        journey: record.journey,
        reason: CellBlocker::Missing,
    }));

    artifact["recovery_receipt"]["write_fencing_verified"] = json!(false);
    let bytes = bind(&mut record, &artifact);
    assert_eq!(
        verify_artifact_and_build_cell(&record, &bytes),
        Err(vec![EvidenceError::UnverifiedWriteFencing])
    );
    artifact["recovery_receipt"]["write_fencing_verified"] = json!(fenced);
    artifact["recovery_receipt"]["migration_run_id"] = json!((SCOPE.run_id + 1).to_string());
    let bytes = bind(&mut record, &artifact);
    assert_eq!(
        verify_artifact_and_build_cell(&record, &bytes),
        Err(vec![EvidenceError::RecoveryRunMismatch])
    );
    artifact["recovery_receipt"]["migration_run_id"] = json!(SCOPE.run_id.to_string());
    artifact["destination_item_ids"][2] = json!(observed[1]);
    let bytes = bind(&mut record, &artifact);
    assert_eq!(
        verify_artifact_and_build_cell(&record, &bytes),
        Err(vec![
            EvidenceError::ItemCountMismatch,
            EvidenceError::MessagesLost,
            EvidenceError::MessagesDuplicated,
        ])
    );
}
