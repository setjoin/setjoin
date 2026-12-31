//! Exchange-first T08 (#19). Synthetic mailbox evidence only, with ephemeral
//! signers for the in-memory fence. No live migration or operator approval.

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use setjoin_contracts::ids::ActorId;
use setjoin_mailboxes::{
    cutover_reconcile::{
        compare_delivery_fields, source_checkpoint, verify, Attempt, DeliveryComparison,
        DeliveryFields, Error, Evidence, FieldComparison, FrozenSample, Message, Page, Report,
        MAX_ATTACHMENTS, MAX_CATEGORIES, MAX_ID_BYTES, MAX_MESSAGES, MAX_PAGE_ITEMS,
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
    let owner = Approver::ed25519(ActorId::new(id).unwrap(), key.public_key().as_ref()).unwrap();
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
        let digest = checkpoint.signing_digest(&owners, None).unwrap();
        let receipt = CutoverReceipt {
            signing_algorithm: None,
            customer_signature: customer.sign(&digest).as_ref().to_vec(),
            release_signature: release.sign(&digest).as_ref().to_vec(),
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
fn ml_dsa_cutover_requires_both_pinned_roles_and_original_proof_on_restart() {
    use aws_lc_rs::signature::{PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING};
    use setjoin_config_secret::artifact_signing::{SigningAlgorithm, SigningKey};
    use setjoin_mailboxes::write_fence::FenceError;
    use sha2::{Digest as _, Sha256};

    let algorithm = SigningAlgorithm::MlDsa65;
    let key = |id| {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[id; 32]).unwrap();
        SigningKey::from_pkcs8(algorithm, pair.to_pkcs8v1().unwrap().as_ref()).unwrap()
    };
    let customer = key(1);
    let release = key(2);
    let mut migration = Cutover::new();
    let mut fence = MailboxFence::new(SCOPE, 1, 1).unwrap();
    fence.freeze_source(fence.version().unwrap(), 90).unwrap();
    let frozen = fence.version().unwrap();
    let cp = &migration.checkpoint;
    let legacy_owners = migration.owners.clone();
    let mut owners = legacy_owners.clone();
    owners.customer_acceptance.public_key = customer.public_key();
    assert_eq!(
        cp.sign_approval(&owners, &customer),
        Err(FenceError::InvalidSignature)
    );
    owners.product_release.public_key = release.public_key();
    assert_eq!(
        cp.signing_digest(&owners, None),
        Err(FenceError::InvalidSignature)
    );
    let receipt = CutoverReceipt {
        signing_algorithm: Some(algorithm),
        customer_signature: cp.sign_approval(&owners, &customer).unwrap(),
        release_signature: cp.sign_approval(&owners, &release).unwrap(),
    };
    // Independent v2 wire oracle. Both roles sign the literal tag, checkpoint
    // and ordered actor/key pairs. The journal pins the original signatures.
    let fingerprint = |key: &SigningKey| {
        serde_json::to_string(&Sha256::digest(key.public_key().as_bytes()).to_vec()).unwrap()
    };
    let bytes = format!(
        r#"{{"signing_algorithm":"ml-dsa-65","checkpoint":{},"customer":[5,{}],"release":[6,{}]}}"#,
        serde_json::to_string(cp).unwrap(),
        fingerprint(&customer),
        fingerprint(&release),
    );
    let subject: Sha256Digest = Sha256::new()
        .chain_update(b"setjoin.exchange.cutover/v2\0")
        .chain_update(bytes)
        .finalize()
        .into();
    UnparsedPublicKey::new(&ML_DSA_65, customer.public_key().as_bytes())
        .verify(&subject, &receipt.customer_signature)
        .unwrap();
    let signed = SignedCutover {
        checkpoint: cp,
        owners: &owners,
        receipt: &receipt,
        evidence_sha256: migration.evidence_sha256,
    };
    let mut wrong_key = owners.clone();
    wrong_key.customer_acceptance.public_key = key(3).public_key();
    let mut truncated = receipt.clone();
    truncated.release_signature.pop();
    let mut damaged = receipt.clone();
    damaged.customer_signature[0] ^= 1;
    let mut mismatched = receipt.clone();
    mismatched.signing_algorithm = Some(SigningAlgorithm::Ed25519);
    let mut changed = cp.clone();
    changed.rollback_until += 1;
    for bad in [
        SignedCutover {
            owners: &wrong_key,
            ..signed
        },
        SignedCutover {
            owners: &legacy_owners,
            ..signed
        },
        SignedCutover {
            receipt: &truncated,
            ..signed
        },
        SignedCutover {
            receipt: &damaged,
            ..signed
        },
        SignedCutover {
            receipt: &mismatched,
            ..signed
        },
        SignedCutover {
            checkpoint: &changed,
            ..signed
        },
    ] {
        assert_eq!(
            fence.cutover(frozen, bad, 100),
            Err(FenceError::InvalidSignature)
        );
        assert_eq!(fence.version().unwrap(), frozen);
        assert_eq!(fence.checkpoint().head, None);
    }
    let anchor: Sha256Digest = Sha256::new()
        .chain_update(b"setjoin.exchange.cutover-receipt/v2\0")
        .chain_update(
            serde_json::to_vec(&serde_json::json!([
                subject,
                receipt.customer_signature,
                receipt.release_signature
            ]))
            .unwrap(),
        )
        .finalize()
        .into();
    assert_eq!(fence.cutover(frozen, signed, 100).unwrap().sha256, anchor);
    let current = fence.version().unwrap();
    let saved = fence.checkpoint();
    assert!(matches!(
        MailboxFence::restore(
            saved,
            current,
            Some(SignedCutover {
                receipt: &damaged,
                ..signed
            }),
            &[]
        ),
        Err(FenceError::InvalidSignature)
    ));
    migration.fence = MailboxFence::restore(saved, current, Some(signed), &[]).unwrap();
    migration.owners = owners;
    migration.receipt = receipt;
    assert_eq!(migration.check(SOURCE, SOURCE).unwrap().pre_cutover, 2);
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

fn observations() -> [DeliveryFields<'static>; 2] {
    let sample = FrozenSample {
        scope: SCOPE,
        frozen_epoch: COPY.page.fence_epoch,
        source_checkpoint: source_checkpoint(SCOPE, COPY.page.fence_epoch, SOURCE, &[COPY])
            .unwrap(),
    };
    [
        DeliveryFields {
            sample,
            delivery_id: FIRST.delivery_id,
            sent_at: Some("1969-12-31T23:59:59.999999999Z"),
            received_at: Some("1970-01-01T00:00:00.100Z"),
            categories: Some(&["Work", "North East"]),
        },
        DeliveryFields {
            sample,
            delivery_id: SECOND.delivery_id,
            sent_at: Some("2024-02-29T21:00:00Z"),
            received_at: Some("2024-02-29T21:00:01Z"),
            categories: Some(&["Work", "Café"]),
        },
    ]
}

#[test]
fn every_delivery_reports_time_and_secondary_category_differences_until_repaired() {
    use FieldComparison::{Different, Equal};
    let [a, b] = observations();
    let source = [b, a];
    let check = |destination: &[DeliveryFields<'_>]| {
        compare_delivery_fields(a.sample, &[SECOND, FIRST], &[COPY], &source, destination).unwrap()
    };
    let clean = [FIRST, SECOND].map(|message| DeliveryComparison {
        delivery_id: message.delivery_id,
        sent_at: Equal,
        received_at: Equal,
        categories: Equal,
    });
    let exact = DeliveryFields {
        sent_at: Some("1970-01-01T00:59:59.999999999+01:00"),
        received_at: Some("1969-12-31T19:00:00.1-05:00"),
        categories: Some(&["North East", "Work"]),
        ..a
    };
    assert_eq!(check(&[exact, b]), clean);

    let time_only = DeliveryFields {
        sent_at: Some("1969-12-31T23:59:59.999999998Z"),
        ..exact
    };
    let changed = DeliveryFields {
        received_at: Some("2024-02-29T21:00:01.000000001Z"),
        categories: Some(&["Work"]),
        ..b
    };
    let mut expected = clean;
    expected[0].sent_at = Different;
    expected[1].received_at = Different;
    expected[1].categories = Different;
    assert_eq!(check(&[time_only, changed]), expected);
    assert_eq!(check(&[changed, time_only]), expected);
    expected[0].sent_at = Equal;
    expected[1].received_at = Equal;
    for labels in [
        &["Work"][..],
        &["Work", "café"],
        &["Work", "Café "],
        &["Work", "Cafe\u{301}"],
        &["Work", "Café", "Extra"],
    ] {
        let partial = DeliveryFields {
            categories: Some(labels),
            ..b
        };
        assert_eq!(check(&[partial, a]), expected);
    }
    assert_eq!(check(&[b, a]), clean);
}

#[test]
fn replayed_copy_distinguishes_swapped_categories_and_repeated_wall_times() {
    use FieldComparison::{Different, Equal};

    let lost_ack = Attempt {
        acknowledged: false,
        ..COPY
    };
    let retry = Attempt {
        inserted: 0,
        ..COPY
    };
    let trace = [lost_ack, retry, retry];
    let epoch = COPY.page.fence_epoch;
    let sample = FrozenSample {
        scope: SCOPE,
        frozen_epoch: epoch,
        source_checkpoint: source_checkpoint(SCOPE, epoch, SOURCE, &trace).unwrap(),
    };
    // The two 01:30 sends are an hour apart. Both arrivals land in the same
    // second, one nanosecond apart. Swapping the rows preserves every total.
    let early = DeliveryFields {
        sample,
        delivery_id: FIRST.delivery_id,
        sent_at: Some("2024-11-03T01:30:00-04:00"),
        received_at: Some("2024-11-03T01:45:00-05:00"),
        categories: Some(&[]),
    };
    let late = DeliveryFields {
        sample,
        delivery_id: SECOND.delivery_id,
        sent_at: Some("2024-11-03T01:30:00-05:00"),
        received_at: Some("2024-11-03T06:45:00.000000001Z"),
        categories: Some(&["Work", "Café"]),
    };
    let check = |rows: &[DeliveryFields<'_>]| {
        compare_delivery_fields(sample, SOURCE, &trace, &[early, late], rows)
    };
    let expected = |state| {
        [FIRST, SECOND].map(|message| DeliveryComparison {
            delivery_id: message.delivery_id,
            sent_at: state,
            received_at: state,
            categories: state,
        })
    };
    let first = DeliveryFields {
        delivery_id: early.delivery_id,
        ..late
    };
    let second = DeliveryFields {
        delivery_id: late.delivery_id,
        ..early
    };
    assert_eq!(check(&[second, first]).unwrap(), expected(Different));

    // A valid page replay permits no extra observation. A correction must
    // replace the conflicting capture regardless of which arrived first.
    for rows in [[first, second, early], [early, second, first]] {
        assert_eq!(check(&rows), Err(Error::DuplicateDelivery));
    }
    let repaired = DeliveryFields {
        sent_at: Some("2024-11-03T06:30:00Z"),
        received_at: Some("2024-11-03T01:45:00.000000001-05:00"),
        categories: Some(&["Café", "Work"]),
        ..late
    };
    assert_eq!(check(&[repaired, early]).unwrap(), expected(Equal));
}

#[test]
fn missing_rows_and_unmeasured_fields_are_distinct_from_empty_categories() {
    use FieldComparison::{
        Different, Equal, UnverifiedBoth, UnverifiedDestination, UnverifiedSource,
    };
    let [a, b] = observations();
    let check = |left: &[DeliveryFields<'_>], right: &[DeliveryFields<'_>]| {
        compare_delivery_fields(a.sample, SOURCE, &[COPY], left, right).unwrap()
    };
    let missing = |message: Message<'_>, state| DeliveryComparison {
        delivery_id: message.delivery_id,
        sent_at: state,
        received_at: state,
        categories: state,
    };
    assert_eq!(
        check(&[], &[]),
        [
            missing(FIRST, UnverifiedBoth),
            missing(SECOND, UnverifiedBoth)
        ]
    );
    assert_eq!(
        check(&[a], &[b]),
        [
            missing(FIRST, UnverifiedDestination),
            missing(SECOND, UnverifiedSource)
        ]
    );
    let empty = DeliveryFields {
        categories: Some(&[]),
        ..a
    };
    let partial = DeliveryFields {
        sent_at: None,
        categories: None,
        ..a
    };
    assert_eq!(
        check(&[partial], &[empty])[0],
        DeliveryComparison {
            delivery_id: FIRST.delivery_id,
            sent_at: UnverifiedSource,
            received_at: Equal,
            categories: UnverifiedSource,
        }
    );
    assert_eq!(
        check(&[empty], &[partial])[0].categories,
        UnverifiedDestination
    );
    assert_eq!(check(&[partial], &[partial])[0].categories, UnverifiedBoth);
    assert_eq!(check(&[empty], &[empty])[0].categories, Equal);
    assert_eq!(check(&[a], &[empty])[0].categories, Different);
}

#[test]
fn observations_must_belong_to_one_frozen_sample_and_unique_deliveries() {
    let [a, b] = observations();
    let check = |bad, error| {
        let rows = [a, bad];
        for (left, right) in [(&rows, &[a, b]), (&[a, b], &rows)] {
            assert_eq!(
                compare_delivery_fields(a.sample, SOURCE, &[COPY], left, right),
                Err(error)
            );
        }
    };
    check(a, Error::DuplicateDelivery);
    check(
        DeliveryFields {
            delivery_id: [3; 16],
            ..b
        },
        Error::Unexpected,
    );
    for scope in [
        FenceScope {
            tenant_id: 9,
            ..SCOPE
        },
        FenceScope {
            mailbox_id: 9,
            ..SCOPE
        },
        FenceScope { run_id: 9, ..SCOPE },
        FenceScope {
            holder_id: 9,
            ..SCOPE
        },
    ] {
        let mut foreign = b;
        foreign.sample.scope = scope;
        check(foreign, Error::Scope);
    }
    let mut stale = b;
    stale.sample.frozen_epoch -= 1;
    check(stale, Error::Epoch);
    stale = b;
    stale.sample.source_checkpoint[0] ^= 1;
    check(stale, Error::CheckpointMismatch);

    // Even agreement between both views cannot replace the independent pin.
    let rewritten = [FIRST, Message { flags: 3, ..SECOND }];
    let both = [a, b];
    assert_eq!(
        compare_delivery_fields(a.sample, &rewritten, &[COPY], &both, &both),
        Err(Error::CheckpointMismatch)
    );
    let replay = Attempt {
        inserted: 0,
        ..COPY
    };
    assert_eq!(
        compare_delivery_fields(a.sample, SOURCE, &[COPY, replay], &both, &both),
        Err(Error::CheckpointMismatch)
    );
    assert_eq!(
        compare_delivery_fields(a.sample, SOURCE, &[], &both, &both),
        Err(Error::IncompleteTrace)
    );
    let ambiguous = Message {
        message_id: FIRST.message_id,
        ..SECOND
    };
    assert_eq!(
        compare_delivery_fields(a.sample, &[FIRST, ambiguous], &[COPY], &both, &both),
        Err(Error::DuplicateMessageId)
    );
}

#[test]
fn malformed_or_oversized_observations_reject_the_whole_diagnostic() {
    let [a, b] = observations();
    let check = |rows: &[DeliveryFields<'_>], error| {
        // Missing peer evidence cannot mask an invalid final observation.
        for (left, right) in [(rows, &[a][..]), (&[a][..], rows)] {
            assert_eq!(
                compare_delivery_fields(a.sample, SOURCE, &[COPY], left, right),
                Err(error)
            );
        }
    };
    for time in [
        "2024-02-29T21:00:01",
        "2024-02-29T21:00:01-00:00",
        "2023-02-29T21:00:01Z",
        "2024-02-29T21:00:01.1234567890Z",
    ] {
        check(
            &[
                a,
                DeliveryFields {
                    received_at: Some(time),
                    ..b
                },
            ],
            Error::InvalidMessage,
        );
    }
    check(
        &[
            a,
            DeliveryFields {
                sent_at: Some("2024-02-29T21:00:01.1234567890+00:00"),
                ..b
            },
        ],
        Error::Limit,
    );
    for labels in [&["Work", "Work"][..], &[""], &["  "], &["x\ny"]] {
        check(
            &[
                a,
                DeliveryFields {
                    categories: Some(labels),
                    ..b
                },
            ],
            Error::InvalidMessage,
        );
    }
    let longest = "é".repeat(MAX_ID_BYTES / 2);
    let names: Vec<_> = (1..=MAX_CATEGORIES).map(|n| n.to_string()).collect();
    let mut labels: Vec<_> = names.iter().map(String::as_str).collect();
    labels[0] = &longest;
    let full = [
        a,
        DeliveryFields {
            categories: Some(&labels),
            ..b
        },
    ];
    let compared = compare_delivery_fields(a.sample, SOURCE, &[COPY], &full, &full).unwrap();
    assert_eq!(compared[1].categories, FieldComparison::Equal);
    labels.push("extra");
    check(
        &[
            a,
            DeliveryFields {
                categories: Some(&labels),
                ..b
            },
        ],
        Error::Limit,
    );
    let too_long = format!("{longest}x");
    check(
        &[
            a,
            DeliveryFields {
                categories: Some(&[&too_long]),
                ..b
            },
        ],
        Error::Limit,
    );
    check(&vec![b; MAX_MESSAGES + 1], Error::Limit);
}

#[test]
fn maximum_sample_keeps_distinct_deliveries_with_identical_content() {
    let ids: Vec<_> = (1..=MAX_MESSAGES)
        .map(|n| (n as u128).to_be_bytes())
        .collect();
    let names: Vec<_> = (1..=MAX_MESSAGES).map(|n| format!("mail-{n}")).collect();
    let messages: Vec<_> = ids
        .iter()
        .zip(&names)
        .map(|(&delivery_id, name)| Message {
            delivery_id,
            message_id: name,
            attachments: &[],
            ..FIRST
        })
        .collect();
    let attempts: Vec<_> = ids
        .chunks(MAX_PAGE_ITEMS)
        .enumerate()
        .map(|(index, deliveries)| {
            let sequence = (index + 1) as u64;
            Attempt {
                page: Page {
                    sequence,
                    cursor_sha256: [u8::try_from(sequence).unwrap(); 32],
                    deliveries,
                    last: index + 1 == MAX_MESSAGES.div_ceil(MAX_PAGE_ITEMS),
                    ..COPY.page
                },
                checkpoint: sequence,
                inserted: deliveries.len(),
                acknowledged: true,
            }
        })
        .collect();
    let sample = FrozenSample {
        scope: SCOPE,
        frozen_epoch: COPY.page.fence_epoch,
        source_checkpoint: source_checkpoint(SCOPE, COPY.page.fence_epoch, &messages, &attempts)
            .unwrap(),
    };
    let [a, b] = observations();
    let source: Vec<_> = ids
        .iter()
        .map(|&delivery_id| DeliveryFields {
            sample,
            delivery_id,
            ..a
        })
        .collect();
    let mut destination = source.clone();
    destination.reverse();
    destination[0].categories = b.categories;
    let rows =
        compare_delivery_fields(sample, &messages, &attempts, &source, &destination).unwrap();
    assert_eq!(rows.len(), MAX_MESSAGES);
    for (index, row) in rows.iter().enumerate() {
        assert_eq!(row.delivery_id, ids[index]);
        assert_eq!(row.sent_at, FieldComparison::Equal);
        assert_eq!(row.received_at, FieldComparison::Equal);
        assert_eq!(
            row.categories,
            if index + 1 == MAX_MESSAGES {
                FieldComparison::Different
            } else {
                FieldComparison::Equal
            }
        );
    }
}
