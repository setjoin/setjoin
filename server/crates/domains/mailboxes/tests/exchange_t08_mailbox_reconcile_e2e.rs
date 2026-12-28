//! Exchange-first T08 (#19). Synthetic mailbox evidence only, with ephemeral
//! signers for the in-memory fence. No live migration or operator approval.

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use setjoin_contracts::ids::ActorId;
use setjoin_mailboxes::{
    cutover_reconcile::{
        source_checkpoint, verify, Attempt, Error, Evidence, Message, Page, Report, MAX_ATTACHMENTS,
    },
    three_way_reconcile::{
        reconcile, Discrepancy, EntityKey, Entry, ItemKind,
        Observation::{Missing, Present},
    },
    write_fence::{
        Approver, CutoverCheckpoint, CutoverOwners, CutoverReceipt, FenceScope, MailboxFence,
        Sha256Digest, SignedCutover,
    },
};

const SCOPE: FenceScope = FenceScope {
    tenant_id: 1,
    mailbox_id: 2,
    run_id: 3,
    holder_id: 4,
};
const FIRST: Message<'static> = Message {
    scope: SCOPE,
    delivery_id: [1; 16],
    message_id: "mail-a",
    sender: "sender",
    recipient: "recipient",
    folder_id: 10,
    flags: 1,
    content_sha256: [11; 32],
    attachments: &[[21; 32], [22; 32], [21; 32]],
};
const SECOND: Message<'static> = Message {
    delivery_id: [2; 16],
    message_id: "mail-b",
    folder_id: 20,
    flags: 2,
    content_sha256: [12; 32],
    attachments: &[[23; 32]],
    ..FIRST
};
const SOURCE: &[Message<'static>] = &[FIRST, SECOND];
const COPY: Attempt<'static> = Attempt {
    page: Page {
        scope: SCOPE,
        fence_epoch: 2,
        sequence: 1,
        cursor_sha256: [31; 32],
        deliveries: &[FIRST.delivery_id, SECOND.delivery_id],
        last: true,
    },
    checkpoint: 1,
    inserted: 2,
    acknowledged: true,
};

fn signer(id: i64) -> (Approver, Ed25519KeyPair) {
    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
    let owner = Approver {
        actor: ActorId::new(id).unwrap(),
        public_key: key.public_key().as_ref().try_into().unwrap(),
    };
    (owner, key)
}

struct Cutover {
    fence: MailboxFence,
    evidence_sha256: Sha256Digest,
    checkpoint: CutoverCheckpoint,
    owners: CutoverOwners,
    receipt: CutoverReceipt,
}

impl Cutover {
    fn new() -> Self {
        let mut fence = MailboxFence::new(SCOPE, 1, 1).unwrap();
        fence.freeze_source(fence.version().unwrap(), 90).unwrap();
        let frozen = fence.version().unwrap();
        let evidence_sha256 =
            source_checkpoint(SCOPE, frozen.fence_epoch, SOURCE, &[COPY]).unwrap();
        let checkpoint = CutoverCheckpoint {
            run_id: SCOPE.run_id,
            authority_epoch: 2,
            evidence_sha256: fence.bind_evidence(evidence_sha256).unwrap(),
            cutover_at: 100,
            rollback_until: 200,
            reversible_writes: Default::default(),
            max_writes: 0,
        };
        let (customer_acceptance, customer) = signer(5);
        let (product_release, release) = signer(6);
        let owners = CutoverOwners {
            customer_acceptance,
            product_release,
        };
        let digest = checkpoint.signing_digest(&owners).unwrap();
        let receipt = CutoverReceipt {
            customer_signature: customer.sign(&digest).as_ref().try_into().unwrap(),
            release_signature: release.sign(&digest).as_ref().try_into().unwrap(),
        };
        let signed = SignedCutover {
            checkpoint: &checkpoint,
            owners: &owners,
            receipt: &receipt,
            evidence_sha256,
        };
        fence
            .cutover(frozen, signed, checkpoint.cutover_at)
            .unwrap();
        Self {
            fence,
            evidence_sha256,
            checkpoint,
            owners,
            receipt,
        }
    }

    fn check(&self, source: &[Message<'_>], destination: &[Message<'_>]) -> Result<Report, Error> {
        let evidence = Evidence {
            source,
            attempts: &[COPY],
            saved: self.fence.checkpoint(),
            signed: SignedCutover {
                checkpoint: &self.checkpoint,
                owners: &self.owners,
                receipt: &self.receipt,
                evidence_sha256: self.evidence_sha256,
            },
            ledger: self.fence.records(),
            delta: &[],
            destination,
        };
        verify(self.fence.version().unwrap(), &evidence, None)
    }
}

#[test]
fn equal_mailbox_totals_cannot_hide_fields_swapped_between_deliveries() {
    let cutover = Cutover::new();
    let reversed = [SECOND, FIRST];
    let clean = Ok(Report {
        pre_cutover: 2,
        post_cutover: 0,
        rollback_permitted: false,
    });
    assert_eq!(cutover.check(SOURCE, &reversed), clean);
    assert_eq!(cutover.check(&reversed, SOURCE), clean);

    let check_swap = |field: &str, changed: [Message<'_>; 2]| {
        assert_ne!(
            changed[0].image_sha256().unwrap(),
            FIRST.image_sha256().unwrap(),
            "{field}"
        );
        assert_eq!(
            cutover.check(SOURCE, &changed),
            Err(Error::MessageMismatch),
            "{field}"
        );
        assert_eq!(
            cutover.check(SOURCE, &[FIRST, changed[1]]),
            Err(Error::MessageMismatch),
            "{field} on the last delivery"
        );
        // Agreement after a source rewrite cannot supersede the frozen evidence.
        assert_eq!(
            cutover.check(&changed, &changed),
            Err(Error::CheckpointMismatch),
            "{field}"
        );
    };

    let [mut a, mut b] = [FIRST, SECOND];
    std::mem::swap(&mut a.content_sha256, &mut b.content_sha256);
    check_swap("content", [a, b]);

    let [mut a, mut b] = [FIRST, SECOND];
    std::mem::swap(&mut a.attachments, &mut b.attachments);
    check_swap("attachments", [a, b]);

    let [mut a, mut b] = [FIRST, SECOND];
    std::mem::swap(&mut a.folder_id, &mut b.folder_id);
    check_swap("folder", [a, b]);

    let [mut a, mut b] = [FIRST, SECOND];
    std::mem::swap(&mut a.flags, &mut b.flags);
    check_swap("flags", [a, b]);
}

#[test]
fn each_mime_occurrence_is_bound_by_digest_position_and_count() {
    let cutover = Cutover::new();
    let variants: [&[Sha256Digest]; 4] = [
        &[[21; 32], [22; 32], [24; 32]],
        &[[21; 32], [21; 32], [22; 32]],
        &[[21; 32], [22; 32]],
        &[[21; 32], [22; 32], [21; 32], [21; 32]],
    ];
    for parts in variants {
        let altered = Message {
            attachments: parts,
            ..FIRST
        };
        let destination = [SECOND, altered];
        assert_eq!(
            cutover.check(SOURCE, &destination),
            Err(Error::MessageMismatch)
        );
        assert_ne!(
            altered.image_sha256().unwrap(),
            FIRST.image_sha256().unwrap()
        );
    }
}

#[test]
fn source_checkpoint_requires_bounded_parts_and_a_complete_copy_trace() {
    let mut altered = FIRST;
    altered.attachments = &[[21; 32]; MAX_ATTACHMENTS];
    let epoch = COPY.page.fence_epoch;
    let baseline = source_checkpoint(SCOPE, epoch, SOURCE, &[COPY]).unwrap();
    let checkpoint = source_checkpoint(SCOPE, epoch, &[altered, SECOND], &[COPY]).unwrap();
    assert_ne!(checkpoint, baseline);
    altered.attachments = &[[21; 32]; MAX_ATTACHMENTS + 1];
    assert_eq!(
        source_checkpoint(SCOPE, epoch, &[altered, SECOND], &[COPY]),
        Err(Error::Limit)
    );
    let pending = Attempt {
        acknowledged: false,
        ..COPY
    };
    assert_eq!(
        source_checkpoint(SCOPE, epoch, SOURCE, &[pending]),
        Err(Error::IncompleteTrace)
    );
    assert_eq!(
        source_checkpoint(SCOPE, epoch, SOURCE, &[pending, COPY]),
        Err(Error::InvalidReplay)
    );
    let retry = Attempt {
        inserted: 0,
        ..COPY
    };
    let replayed = source_checkpoint(SCOPE, epoch, SOURCE, &[pending, retry]).unwrap();
    assert_ne!(replayed, baseline);
}

#[test]
fn missing_extra_ambiguous_or_invalid_deliveries_fail_closed() {
    let cutover = Cutover::new();
    let check = |message| cutover.check(SOURCE, &[SECOND, message]);
    let foreign = FenceScope {
        mailbox_id: 9,
        ..SCOPE
    };
    assert_eq!(
        check(Message {
            scope: foreign,
            ..FIRST
        }),
        Err(Error::Scope)
    );
    assert_eq!(
        check(Message {
            folder_id: 0,
            ..FIRST
        }),
        Err(Error::InvalidMessage)
    );
    assert_eq!(
        check(Message {
            content_sha256: [0; 32],
            ..FIRST
        }),
        Err(Error::ZeroDigest)
    );
    assert_eq!(
        check(Message {
            attachments: &[[21; 32], [0; 32]],
            ..FIRST
        }),
        Err(Error::ZeroDigest)
    );
    assert_eq!(
        check(Message {
            delivery_id: SECOND.delivery_id,
            ..FIRST
        }),
        Err(Error::DuplicateDelivery)
    );
    assert_eq!(
        check(Message {
            message_id: SECOND.message_id,
            ..FIRST
        }),
        Err(Error::DuplicateMessageId)
    );
    assert_eq!(cutover.check(SOURCE, &[SECOND]), Err(Error::Missing));
    let extra = Message {
        delivery_id: [3; 16],
        message_id: "mail-c",
        ..FIRST
    };
    assert_eq!(
        cutover.check(SOURCE, &[FIRST, SECOND, extra]),
        Err(Error::Unexpected)
    );
}

fn item(mut message: Message<'_>) -> Entry {
    // Compare part evidence separately so a missing part has its own row.
    message.attachments = &[];
    Entry {
        key: EntityKey::Item {
            kind: ItemKind::Mail,
            id: message.message_id.into(),
        },
        sha256: message.image_sha256().unwrap(),
    }
}

#[test]
fn three_views_report_one_row_per_affected_identity_and_clear_only_after_repair() {
    let original = item(FIRST);
    let moved = item(Message {
        folder_id: SECOND.folder_id,
        ..FIRST
    });
    let flagged = item(Message {
        flags: FIRST.flags ^ 1,
        ..FIRST
    });
    let part = Entry {
        key: EntityKey::Attachment {
            kind: ItemKind::Mail,
            item_id: SECOND.message_id.into(),
            attachment_id: "part-1".into(),
        },
        sha256: SECOND.attachments[0],
    };
    let source = [part.clone(), item(SECOND), original.clone()];
    let canonical = [moved.clone(), item(SECOND)];
    let client = [item(SECOND), flagged.clone()];
    let diff = reconcile(&source, &canonical, &client);
    assert!(!diff.cutover_allowed());
    assert_eq!(diff.unexplained_loss(), 2);
    assert_eq!(
        diff.discrepancies(),
        &[
            Discrepancy {
                key: original.key,
                source: Present(original.sha256),
                canonical: Present(moved.sha256),
                client: Present(flagged.sha256),
            },
            Discrepancy {
                key: part.key.clone(),
                source: Present(part.sha256),
                canonical: Missing,
                client: Missing,
            },
        ]
    );
    let repaired = [item(FIRST), item(SECOND), part];
    assert!(!reconcile(&source, &repaired, &client).cutover_allowed());
    let clean = reconcile(&source, &repaired, &repaired);
    assert!(clean.cutover_allowed());
    assert_eq!(clean.unexplained_loss(), 0);
    assert!(clean.discrepancies().is_empty());
}
