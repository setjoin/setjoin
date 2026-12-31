//! Exchange-first T09 (#20), offline recovery of a single mailbox.
//! Ephemeral signers and synthetic inventories exercise the evidence checks only.

use ring::signature::{Ed25519KeyPair, KeyPair};
use setjoin_contracts::ids::ActorId;
use setjoin_mailboxes::{
    cutover_preflight::{evaluate, Blocker, Preflight},
    cutover_reconcile::{
        source_checkpoint, verify, Attempt, Error, Evidence, Message, Page, Report, Rollback,
    },
    migration_shadow::{MigrationShadow, SyncPage, Transition, Watermark},
    three_way_reconcile::{reconcile, EntityKey, Entry, ItemKind},
    write_fence::{
        Approver, CutoverCheckpoint, CutoverOwners, CutoverReceipt, FenceError, FenceScope,
        FenceVersion, MailboxFence, Protocol, Sha256Digest, SignedCutover, TargetWrite, WriteFence,
        WriteKind,
    },
};
use std::collections::BTreeSet;

const SCOPE: FenceScope = FenceScope {
    tenant_id: 11,
    mailbox_id: 22,
    run_id: 33,
    holder_id: 44,
};
const CUTOVER: u64 = 100;
const FREEZE: u64 = 120;
const DEADLINE: u64 = 200;
const ORIGINAL: Message<'static> = Message {
    scope: SCOPE,
    delivery_id: [1; 16],
    message_id: "<old@example.test>",
    sender: "sender@example.test",
    recipient: "inbox@example.test",
    folder_id: 5,
    flags: 1,
    content_sha256: [11; 32],
    attachments: &[],
};
const FIRST: Message<'static> = Message {
    delivery_id: [2; 16],
    message_id: "<first@example.test>",
    flags: 0,
    content_sha256: [12; 32],
    attachments: &[[13; 32], [14; 32], [13; 32]],
    ..ORIGINAL
};
// Identical bodies and parts can belong to two distinct SMTP acceptances.
const LAST: Message<'static> = Message {
    delivery_id: [3; 16],
    message_id: "<last@example.test>",
    ..FIRST
};
const DESTINATION: &[Message<'static>] = &[FIRST, ORIGINAL, LAST];
const RESTORED: &[Message<'static>] = &[LAST, FIRST, ORIGINAL];
const LOST_ACK: Attempt<'static> = Attempt {
    page: Page {
        scope: SCOPE,
        fence_epoch: 8,
        sequence: 1,
        cursor_sha256: [15; 32],
        deliveries: &[ORIGINAL.delivery_id],
        last: true,
    },
    checkpoint: 1,
    inserted: 1,
    acknowledged: false,
};
const RETRY: Attempt<'static> = Attempt {
    inserted: 0,
    acknowledged: true,
    ..LOST_ACK
};
const TRACE: &[Attempt<'static>] = &[LOST_ACK, RETRY];
const RECONCILED: Report = Report {
    pre_cutover: 1,
    post_cutover: 2,
    rollback_permitted: false,
};

struct Approval {
    checkpoint: CutoverCheckpoint,
    owners: CutoverOwners,
    receipt: CutoverReceipt,
    source_digest: Sha256Digest,
}

impl Approval {
    fn signed(&self) -> SignedCutover<'_> {
        SignedCutover {
            checkpoint: &self.checkpoint,
            owners: &self.owners,
            receipt: &self.receipt,
            evidence_sha256: self.source_digest,
        }
    }

    fn evidence<'a>(&'a self, fence: &'a MailboxFence) -> Evidence<'a> {
        Evidence {
            source: &[ORIGINAL],
            attempts: TRACE,
            saved: fence.checkpoint(),
            signed: self.signed(),
            ledger: fence.records(),
            delta: &[FIRST, LAST],
            destination: DESTINATION,
        }
    }
}

fn prepare() -> (MailboxFence, Approval) {
    let mut fence = MailboxFence::new(SCOPE, 7, 1).unwrap();
    fence
        .freeze_source(fence.version().unwrap(), CUTOVER - 1)
        .unwrap();
    let epoch = fence.version().unwrap().fence_epoch;
    let source_digest = source_checkpoint(SCOPE, epoch, &[ORIGINAL], TRACE).unwrap();
    let checkpoint = CutoverCheckpoint {
        run_id: SCOPE.run_id,
        authority_epoch: 2,
        evidence_sha256: fence.bind_evidence(source_digest).unwrap(),
        cutover_at: CUTOVER,
        rollback_until: DEADLINE,
        reversible_writes: [(Protocol::Smtp, WriteKind::Create)].into(),
        max_writes: 2,
    };
    let signer = |id| {
        let doc = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let owner =
            Approver::ed25519(ActorId::new(id).unwrap(), key.public_key().as_ref()).unwrap();
        (owner, key)
    };
    let (customer_acceptance, customer) = signer(51);
    let (product_release, release) = signer(52);
    let owners = CutoverOwners {
        customer_acceptance,
        product_release,
    };
    let digest = checkpoint.signing_digest(&owners, None).unwrap();
    let receipt = CutoverReceipt {
        signing_algorithm: None,
        customer_signature: customer.sign(&digest).as_ref().to_vec(),
        release_signature: release.sign(&digest).as_ref().to_vec(),
    };
    (
        fence,
        Approval {
            checkpoint,
            owners,
            receipt,
            source_digest,
        },
    )
}

fn smtp(message: Message<'_>, operation: u8) -> TargetWrite {
    TargetWrite {
        authority_epoch: 2,
        protocol: Protocol::Smtp,
        operation_id: [operation; 16],
        mailbox_id: SCOPE.mailbox_id,
        object_id: message.delivery_id,
        before: None,
        after: Some(message.image_sha256().unwrap()),
    }
}

fn accepted() -> (MailboxFence, Approval) {
    let (mut fence, approval) = prepare();
    fence
        .cutover(fence.version().unwrap(), approval.signed(), CUTOVER)
        .unwrap();
    fence
        .append(fence.version().unwrap(), smtp(FIRST, 21))
        .unwrap();
    fence
        .append(fence.version().unwrap(), smtp(LAST, 22))
        .unwrap();
    (fence, approval)
}

fn frozen() -> (MailboxFence, Approval) {
    let (mut fence, approval) = accepted();
    fence
        .freeze_target(fence.version().unwrap(), FREEZE)
        .unwrap();
    (fence, approval)
}

fn proof(version: FenceVersion, now_unix: u64) -> Rollback<'static> {
    Rollback {
        version,
        source: RESTORED,
        now_unix,
    }
}

#[test]
fn preflight_requires_a_receipt_and_no_unexplained_loss() {
    let (fence, approval) = prepare();
    let items = [Entry {
        key: EntityKey::Item {
            kind: ItemKind::Mail,
            id: ORIGINAL.message_id.into(),
        },
        sha256: ORIGINAL.image_sha256().unwrap(),
    }];
    let check = |client: &[Entry], receipt: Option<&CutoverReceipt>| {
        let mut shadow = MigrationShadow::new(1, ["inbox"]).unwrap();
        shadow.transition(1, Transition::StartCopy).unwrap();
        shadow
            .stage_page(
                "inbox",
                &Watermark::default(),
                SyncPage {
                    through: 1,
                    sync_state: "page-1".into(),
                    more_changes: false,
                    tombstones: vec![],
                },
            )
            .unwrap();
        shadow.transition(1, Transition::EnterShadow).unwrap();
        evaluate(Preflight {
            shadow,
            fence: WriteFence::new(SCOPE.run_id, 1).unwrap(),
            checkpoint: &approval.checkpoint,
            owners: &approval.owners,
            receipt,
            now: CUTOVER,
            reconciliation: &reconcile(&items, &items, client),
            permissions: &[],
        })
    };
    assert!(check(&items, Some(&approval.receipt)).is_ready());
    for (report, blocker) in [
        (check(&items, None), Blocker::MissingReceipt),
        (
            check(&[], Some(&approval.receipt)),
            Blocker::UnexplainedLoss,
        ),
    ] {
        assert!(!report.is_ready());
        assert_eq!(report.blockers(), &BTreeSet::from([blocker]));
    }
    assert_eq!(
        fence.check_source_commit(fence.version().unwrap()),
        Err(FenceError::Frozen)
    );
}

#[test]
fn restart_after_lost_smtp_reply_cannot_journal_a_second_copy() {
    let (mut fence, approval) = prepare();
    let start = fence
        .cutover(fence.version().unwrap(), approval.signed(), CUTOVER)
        .unwrap();
    let before = fence.version().unwrap();
    let first = smtp(FIRST, 21);
    let head = fence.append(before, first).unwrap();
    assert_eq!(head.sequence, start.sequence + 1);
    let pinned = fence.version().unwrap();
    let mut resumed = MailboxFence::restore(
        fence.checkpoint(),
        pinned,
        Some(approval.signed()),
        fence.records(),
    )
    .unwrap();
    assert_eq!(
        resumed.append(before, first),
        Err(FenceError::InvalidCheckpoint)
    );
    assert_eq!(
        resumed.append(pinned, first),
        Err(FenceError::DuplicateOperation)
    );
    assert_eq!(
        resumed.append(pinned, smtp(FIRST, 22)),
        Err(FenceError::StateMismatch)
    );
    assert_eq!(resumed.version().unwrap(), pinned);
    assert_eq!(resumed.records(), fence.records());

    let last = resumed.append(pinned, smtp(LAST, 22)).unwrap();
    assert_eq!(last.sequence, 2);
    let active = resumed.version().unwrap();
    let evidence = approval.evidence(&resumed);
    assert_eq!(verify(active, &evidence, None), Ok(RECONCILED));
    assert_eq!(
        verify(active, &evidence, Some(proof(active, FREEZE))),
        Err(Error::Fence(FenceError::NotFrozen))
    );
}

#[test]
fn destination_and_restored_source_must_each_contain_every_delivery_exactly_once() {
    let (fence, approval) = frozen();
    let version = fence.version().unwrap();
    let reject = |inventory: &[Message<'_>], error| {
        let destination = Evidence {
            destination: inventory,
            ..approval.evidence(&fence)
        };
        assert_eq!(
            verify(version, &destination, Some(proof(version, FREEZE))),
            Err(error),
            "destination"
        );
        let rollback = Rollback {
            version,
            source: inventory,
            now_unix: FREEZE,
        };
        assert_eq!(
            verify(version, &approval.evidence(&fence), Some(rollback)),
            Err(error),
            "restored source"
        );
    };
    for missing in [[FIRST, LAST], [ORIGINAL, LAST], [ORIGINAL, FIRST]] {
        reject(&missing, Error::Missing);
    }
    let extra = Message {
        delivery_id: [4; 16],
        message_id: "<extra@example.test>",
        ..LAST
    };
    reject(&[ORIGINAL, FIRST, LAST, extra], Error::Unexpected);
    // Equal row counts can conceal loss, duplicate identities or changed MIME parts.
    reject(&[ORIGINAL, FIRST, extra], Error::Missing);
    let repeated_delivery = Message {
        delivery_id: FIRST.delivery_id,
        ..LAST
    };
    let repeated_header = Message {
        message_id: ORIGINAL.message_id,
        ..LAST
    };
    reject(
        &[ORIGINAL, FIRST, repeated_delivery],
        Error::DuplicateDelivery,
    );
    reject(
        &[ORIGINAL, FIRST, repeated_header],
        Error::DuplicateMessageId,
    );
    let foreign = FenceScope {
        mailbox_id: 23,
        ..SCOPE
    };
    let misplaced = Message {
        scope: foreign,
        ..LAST
    };
    reject(&[ORIGINAL, FIRST, misplaced], Error::Scope);
    for changed in [
        Message {
            content_sha256: [99; 32],
            ..LAST
        },
        Message {
            attachments: &[[13; 32], [14; 32]],
            ..LAST
        },
        Message {
            attachments: &[[13; 32], [13; 32], [14; 32]],
            ..LAST
        },
        Message { flags: 1, ..LAST },
        Message {
            folder_id: 6,
            ..LAST
        },
        Message {
            recipient: "other@example.test",
            ..LAST
        },
    ] {
        reject(&[ORIGINAL, FIRST, changed], Error::MessageMismatch);
    }
}

#[test]
fn matching_inventories_cannot_substitute_for_the_signed_trace_or_pinned_journal() {
    let (fence, approval) = frozen();
    let version = fence.version().unwrap();
    let check = |evidence: &Evidence<'_>| verify(version, evidence, Some(proof(version, FREEZE)));
    const CLEAN: Attempt<'static> = Attempt {
        acknowledged: true,
        ..LOST_ACK
    };
    let mut evidence = approval.evidence(&fence);
    evidence.attempts = &[LOST_ACK];
    assert_eq!(check(&evidence), Err(Error::IncompleteTrace));
    evidence.attempts = &[LOST_ACK, CLEAN];
    assert_eq!(check(&evidence), Err(Error::InvalidReplay));
    evidence.attempts = &[CLEAN];
    assert_eq!(check(&evidence), Err(Error::CheckpointMismatch));
    evidence.attempts = TRACE;

    let invalid = CutoverReceipt {
        signing_algorithm: None,
        customer_signature: approval.receipt.customer_signature.clone(),
        release_signature: vec![0; 64],
    };
    evidence.signed.receipt = &invalid;
    assert_eq!(
        check(&evidence),
        Err(Error::Fence(FenceError::InvalidSignature))
    );
    evidence.signed = approval.signed();
    evidence.delta = &[LAST, FIRST];
    assert_eq!(check(&evidence), Err(Error::LedgerMismatch));
    evidence.delta = &[FIRST];
    assert_eq!(check(&evidence), Err(Error::LedgerMismatch));

    // Even three agreeing views must match the image recorded at SMTP acceptance.
    let altered = Message {
        sender: "other@example.test",
        ..LAST
    };
    let delta = [FIRST, altered];
    let inventory = [ORIGINAL, FIRST, altered];
    let mut changed = approval.evidence(&fence);
    changed.delta = &delta;
    changed.destination = &inventory;
    let rollback = Rollback {
        version,
        source: &inventory,
        now_unix: FREEZE,
    };
    assert_eq!(
        verify(version, &changed, Some(rollback)),
        Err(Error::LedgerMismatch)
    );

    // Removing the tail from every inventory and the log still conflicts with the pinned head.
    let partial = &[ORIGINAL, FIRST];
    let truncated = Evidence {
        ledger: &fence.records()[..1],
        delta: &[FIRST],
        destination: partial,
        ..approval.evidence(&fence)
    };
    let rollback = Rollback {
        source: partial,
        ..proof(version, FREEZE)
    };
    assert_eq!(
        verify(version, &truncated, Some(rollback)),
        Err(Error::Fence(FenceError::JournalMismatch))
    );
}

#[test]
fn recovery_pins_journal_order_even_when_both_histories_restore_the_same_mail() {
    // Journey 7 (#1531) pins the journal independently of the mailbox inventories.
    // Restart twice from the same empty journal, changing only acceptance order.
    let (mut start, approval) = prepare();
    start
        .cutover(start.version().unwrap(), approval.signed(), CUTOVER)
        .unwrap();
    let restart = |writes: [TargetWrite; 2]| {
        let mut fence = MailboxFence::restore(
            start.checkpoint(),
            start.version().unwrap(),
            Some(approval.signed()),
            start.records(),
        )
        .unwrap();
        for write in writes {
            fence.append(fence.version().unwrap(), write).unwrap();
        }
        fence
            .freeze_target(fence.version().unwrap(), FREEZE)
            .unwrap();
        fence
    };
    let first = smtp(FIRST, 21);
    let last = smtp(LAST, 22);
    let forward = restart([first, last]);
    let reverse = restart([last, first]);
    let pinned = forward.version().unwrap();
    let other = reverse.version().unwrap();
    assert_eq!(pinned.fence_epoch, other.fence_epoch);
    assert_ne!(pinned, other);

    let original = approval.evidence(&forward);
    let reversed = Evidence {
        delta: &[LAST, FIRST],
        ..approval.evidence(&reverse)
    };
    let check = |pin, evidence: &Evidence<'_>| verify(pin, evidence, Some(proof(pin, FREEZE)));
    let recovered = Report {
        rollback_permitted: true,
        ..RECONCILED
    };
    assert_eq!(verify(pinned, &original, None), Ok(RECONCILED));
    assert_eq!(check(other, &reversed), Ok(recovered));
    assert_eq!(
        check(pinned, &reversed),
        Err(Error::Fence(FenceError::InvalidCheckpoint))
    );

    // Even the matching delta cannot make the other journal fit the saved head.
    let mixed = Evidence {
        saved: original.saved,
        ..reversed
    };
    assert_eq!(
        check(pinned, &mixed),
        Err(Error::Fence(FenceError::JournalMismatch))
    );
    assert_eq!(
        verify(pinned, &original, Some(proof(other, FREEZE))),
        Err(Error::CheckpointMismatch)
    );
    assert_eq!(check(pinned, &original), Ok(recovered));
}

#[test]
fn rollback_requires_the_current_freeze_and_excludes_the_deadline() {
    let (mut fence, approval) = accepted();
    let active = fence.version().unwrap();
    let head = fence.freeze_target(active, FREEZE).unwrap();
    let version = fence.version().unwrap();
    assert_eq!(
        fence.append(active, smtp(LAST, 23)),
        Err(FenceError::EpochMismatch)
    );
    assert_eq!(
        fence.append(version, smtp(LAST, 23)),
        Err(FenceError::Frozen)
    );
    let evidence = approval.evidence(&fence);
    assert_eq!(
        verify(version, &evidence, Some(proof(active, FREEZE))),
        Err(Error::CheckpointMismatch)
    );
    for now in [FREEZE - 1, DEADLINE] {
        assert_eq!(
            verify(version, &evidence, Some(proof(version, now))),
            Err(Error::Fence(FenceError::OutsideRollbackWindow))
        );
    }
    assert_eq!(verify(version, &evidence, None), Ok(RECONCILED));
    for now in [FREEZE, DEADLINE - 1] {
        assert_eq!(
            verify(version, &evidence, Some(proof(version, now))),
            Ok(Report {
                rollback_permitted: true,
                ..RECONCILED
            })
        );
    }
    assert_eq!(
        fence.rollback_plan(version, head, FREEZE, true, 1),
        Err(FenceError::PlanTooLarge)
    );
    assert_eq!(
        fence.finish_rollback(version, head, FREEZE, false),
        Err(FenceError::SourceUnreconciled)
    );
    let stale = fence.records()[0].head;
    assert_eq!(
        fence.finish_rollback(version, stale, FREEZE, true),
        Err(FenceError::JournalMismatch)
    );
    assert_eq!(fence.version().unwrap(), version);
    assert_eq!(fence.check_source_commit(version), Err(FenceError::Frozen));
}

#[test]
fn recovered_mail_survives_target_undo_and_only_the_new_source_epoch_can_commit() {
    let (mut fence, approval) = accepted();
    let head = fence
        .freeze_target(fence.version().unwrap(), FREEZE)
        .unwrap();
    let version = fence.version().unwrap();
    let evidence = approval.evidence(&fence);
    let restored = proof(version, FREEZE);
    let report = verify(version, &evidence, Some(restored)).unwrap();
    assert!(report.rollback_permitted);
    let plan = fence
        .rollback_plan(version, head, FREEZE, report.rollback_permitted, 2)
        .unwrap();
    assert_eq!(fence.check_source_commit(version), Err(FenceError::Frozen));

    // Undo each target create against its measured image, newest first.
    let mut target = DESTINATION.to_vec();
    assert_eq!(plan.len(), 2);
    for (step, (sequence, message)) in plan.iter().zip([(2, LAST), (1, FIRST)]) {
        assert_eq!(step.run_id, SCOPE.run_id);
        assert_eq!(step.authority_epoch, approval.checkpoint.authority_epoch);
        assert_eq!(step.mailbox_id, SCOPE.mailbox_id);
        assert_eq!(step.sequence, sequence);
        assert_eq!(step.object_id, message.delivery_id);
        let index = target
            .iter()
            .position(|m| m.delivery_id == step.object_id)
            .unwrap();
        assert_eq!(step.expected, Some(target[index].image_sha256().unwrap()));
        assert_eq!(step.restore, None);
        target.remove(index);
    }
    assert!(target == [ORIGINAL]);
    fence
        .finish_rollback(version, head, FREEZE, report.rollback_permitted)
        .unwrap();
    let terminal = fence.version().unwrap();
    let mut restarted = MailboxFence::restore(
        fence.checkpoint(),
        terminal,
        Some(approval.signed()),
        fence.records(),
    )
    .unwrap();
    assert_eq!(
        restarted.check_source_commit(version),
        Err(FenceError::EpochMismatch)
    );
    assert_eq!(restarted.check_source_commit(terminal), Ok(()));
    assert_eq!(restarted.checkpoint().authority_epoch, 3);
    let late = TargetWrite {
        authority_epoch: 3,
        ..smtp(LAST, 23)
    };
    assert_eq!(
        restarted.append(terminal, late),
        Err(FenceError::SourceAuthoritative)
    );
    assert_eq!(
        restarted.finish_rollback(terminal, head, FREEZE, true),
        Err(FenceError::InvalidTransition)
    );
    assert_eq!(
        verify(terminal, &approval.evidence(&restarted), None),
        Err(Error::Epoch)
    );
}
