use super::*;
use crate::write_fence::{
    Approver, CutoverCheckpoint, CutoverOwners, CutoverReceipt, TargetWrite, WriteKind,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use setjoin_contracts::ids::ActorId;

const SCOPE: FenceScope = FenceScope {
    run_id: 1531,
    tenant_id: 4,
    mailbox_id: 7,
    holder_id: 9,
};
const FIRST: Message<'static> = Message {
    scope: SCOPE,
    delivery_id: [1; 16],
    message_id: "mid-1",
    sender: "sender-1",
    recipient: "recipient-7",
    folder_id: 5,
    flags: 3,
    content_sha256: [10; 32],
    attachments: &[[11; 32], [11; 32], [12; 32]],
};
const SECOND: Message<'static> = Message {
    delivery_id: [2; 16],
    message_id: "mid-2",
    folder_id: 8,
    flags: 0,
    attachments: &[],
    ..FIRST
};
const NEW: Message<'static> = Message {
    delivery_id: [3; 16],
    message_id: "mid-3",
    content_sha256: [30; 32],
    ..FIRST
};
const EXTRA: Message<'static> = Message {
    delivery_id: [4; 16],
    message_id: "mid-4",
    ..NEW
};
const SOURCE: &[Message<'static>] = &[FIRST, SECOND];
const RECOVERED: &[Message<'static>] = &[NEW, SECOND, FIRST];
const INITIAL: Attempt<'static> = Attempt {
    page: Page {
        scope: SCOPE,
        fence_epoch: 6,
        sequence: 1,
        cursor_sha256: [40; 32],
        deliveries: &[FIRST.delivery_id],
        last: false,
    },
    inserted: 1,
    checkpoint: 1,
    acknowledged: true,
};
const FINAL: Attempt<'static> = Attempt {
    page: Page {
        sequence: 2,
        cursor_sha256: [41; 32],
        deliveries: &[SECOND.delivery_id],
        last: true,
        ..INITIAL.page
    },
    checkpoint: 2,
    ..INITIAL
};
const CLEAN: &[Attempt<'static>] = &[INITIAL, FINAL];

fn checkpoint(attempts: &[Attempt<'_>]) -> Result<Sha256Digest, Error> {
    source_checkpoint(SCOPE, 6, SOURCE, attempts)
}

struct Fixture {
    fence: MailboxFence,
    approval: CutoverCheckpoint,
    owners: CutoverOwners,
    receipt: CutoverReceipt,
    attempts: &'static [Attempt<'static>],
    delta: &'static [Message<'static>],
}

impl Fixture {
    fn new(attempts: &'static [Attempt<'static>], delta: &'static [Message<'static>]) -> Self {
        let mut fence = MailboxFence::new(SCOPE, 5, 1).unwrap();
        fence.freeze_source(fence.version().unwrap(), 90).unwrap();
        let evidence_sha256 = checkpoint(attempts).unwrap();
        let approval = CutoverCheckpoint {
            run_id: SCOPE.run_id,
            authority_epoch: 2,
            evidence_sha256: fence.bind_evidence(evidence_sha256).unwrap(),
            cutover_at: 100,
            rollback_until: 200,
            reversible_writes: [(Protocol::Smtp, WriteKind::Create)].into(),
            max_writes: 10,
        };
        let owner = |id| {
            let doc = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
            let key = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
            let approver =
                Approver::ed25519(ActorId::new(id).unwrap(), key.public_key().as_ref()).unwrap();
            (approver, key)
        };
        let (customer_acceptance, customer) = owner(1);
        let (product_release, release) = owner(2);
        let owners = CutoverOwners {
            customer_acceptance,
            product_release,
        };
        let subject = approval.signing_digest(&owners, None).unwrap();
        let receipt = CutoverReceipt {
            signing_algorithm: None,
            customer_signature: customer.sign(&subject).as_ref().to_vec(),
            release_signature: release.sign(&subject).as_ref().to_vec(),
        };
        let signed = SignedCutover {
            checkpoint: &approval,
            owners: &owners,
            receipt: &receipt,
            evidence_sha256,
        };
        fence
            .cutover(fence.version().unwrap(), signed, 100)
            .unwrap();
        for message in delta {
            let write = TargetWrite {
                authority_epoch: 2,
                protocol: Protocol::Smtp,
                operation_id: message.delivery_id,
                mailbox_id: SCOPE.mailbox_id,
                object_id: message.delivery_id,
                before: None,
                after: Some(message.image_sha256().unwrap()),
            };
            fence.append(fence.version().unwrap(), write).unwrap();
        }
        Self {
            fence,
            approval,
            owners,
            receipt,
            attempts,
            delta,
        }
    }

    fn version(&self) -> FenceVersion {
        self.fence.version().unwrap()
    }

    fn evidence<'a>(&'a self, destination: &'a [Message<'a>]) -> Evidence<'a> {
        Evidence {
            source: SOURCE,
            attempts: self.attempts,
            saved: self.fence.checkpoint(),
            signed: SignedCutover {
                checkpoint: &self.approval,
                owners: &self.owners,
                receipt: &self.receipt,
                evidence_sha256: checkpoint(self.attempts).unwrap(),
            },
            ledger: self.fence.records(),
            delta: self.delta,
            destination,
        }
    }

    fn check(&self, destination: &[Message<'_>]) -> Result<Report, Error> {
        verify(self.version(), &self.evidence(destination), None)
    }
}

#[test]
fn clean_cutover_accepts_reordered_mail_and_preserves_identical_bodies() {
    let fixture = Fixture::new(CLEAN, &[]);
    assert_eq!(
        fixture.check(&[SECOND, FIRST]),
        Ok(Report {
            pre_cutover: 2,
            post_cutover: 0,
            rollback_permitted: false,
        })
    );
    assert_eq!(
        source_checkpoint(SCOPE, 6, &[SECOND, FIRST], CLEAN),
        checkpoint(CLEAN)
    );
}

#[test]
fn every_post_mx_acceptance_must_be_recovered_once() {
    let fixture = Fixture::new(CLEAN, &[NEW, EXTRA]);
    assert_eq!(
        fixture.check(&[EXTRA, FIRST, NEW, SECOND]),
        Ok(Report {
            pre_cutover: 2,
            post_cutover: 2,
            rollback_permitted: false,
        })
    );
    assert_eq!(fixture.check(RECOVERED), Err(Error::Missing));
    assert_eq!(fixture.check(&[NEW, SECOND, EXTRA]), Err(Error::Missing));
    assert_eq!(
        fixture.check(&[NEW, SECOND, FIRST, NEW]),
        Err(Error::DuplicateDelivery)
    );
    let mut evidence = fixture.evidence(RECOVERED);
    evidence.delta = &[NEW];
    assert_eq!(
        verify(fixture.version(), &evidence, None),
        Err(Error::LedgerMismatch)
    );
    evidence.ledger = fixture.fence.records().get(..1).unwrap();
    assert_eq!(
        verify(fixture.version(), &evidence, None),
        Err(Error::Fence(FenceError::JournalMismatch))
    );
}

#[test]
fn smtp_create_image_missing_or_malformed_second_write_rejects_the_batch() {
    use CreateImageMismatch::{MissingAfter, ZeroAfter, ZeroObjectId};

    let fixture = Fixture::new(CLEAN, &[NEW, EXTRA]);
    let destination = [FIRST, SECOND, NEW, EXTRA];
    let image = EXTRA.image_sha256().unwrap();
    for (object_id, after, detail) in [
        (EXTRA.delivery_id, None, MissingAfter),
        (EXTRA.delivery_id, Some([0; 32]), ZeroAfter),
        ([0; 16], Some(image), ZeroObjectId),
    ] {
        let mut ledger = fixture.fence.records().to_vec();
        ledger[1].write.object_id = object_id;
        ledger[1].write.after = after;
        assert_eq!(
            check_create_image(&ledger[1].write, EXTRA.delivery_id, image),
            Err(detail)
        );
        let evidence = Evidence {
            ledger: &ledger,
            ..fixture.evidence(&destination)
        };
        assert_eq!(
            verify(fixture.version(), &evidence, None),
            Err(Error::Fence(FenceError::InvalidWrite)),
            "{detail:?}"
        );
    }
}

#[test]
fn smtp_create_image_physical_locator_and_digest_cannot_replace_logical_fields() {
    use sha2::Digest as _;
    use CreateImageMismatch::{After, ObjectId, ObjectIdAndAfter};

    // SMTP v1 framing with synthetic PostgreSQL record digests, one tag and
    // three attachment rows. The locator includes the partition timestamp.
    let locator = Sha256::new()
        .chain_update(b"setjoin.smtp.locator/v1\0")
        .chain_update(SCOPE.mailbox_id.to_be_bytes())
        .chain_update(42_i64.to_be_bytes())
        .chain_update(123_456_i64.to_be_bytes())
        .finalize();
    let physical_id: DeliveryId = locator[..16].try_into().unwrap();
    let physical_image: Sha256Digest = Sha256::new()
        .chain_update(b"setjoin.smtp.message/v1\0")
        .chain_update([51; 32])
        .chain_update(1_u64.to_be_bytes())
        .chain_update([52; 32])
        .chain_update(3_u64.to_be_bytes())
        .chain_update([53; 32])
        .chain_update([54; 32])
        .chain_update([55; 32])
        .finalize()
        .into();
    let logical_id = EXTRA.delivery_id;
    let logical_image = EXTRA.image_sha256().unwrap();
    for (object_id, after, expected) in [
        (logical_id, logical_image, Ok(())),
        (physical_id, logical_image, Err(ObjectId)),
        (logical_id, physical_image, Err(After)),
        (physical_id, physical_image, Err(ObjectIdAndAfter)),
    ] {
        // Append through the fence so a broken link cannot mask the mismatch.
        let mut fixture = Fixture::new(CLEAN, &[NEW]);
        let write = TargetWrite {
            operation_id: [77; 16],
            object_id,
            after: Some(after),
            ..fixture.fence.records()[0].write
        };
        let detail = check_create_image(&write, logical_id, logical_image);
        assert_eq!(detail, expected);
        fixture.fence.append(fixture.version(), write).unwrap();
        let evidence = Evidence {
            delta: &[NEW, EXTRA],
            ..fixture.evidence(&[FIRST, SECOND, NEW, EXTRA])
        };
        assert_eq!(
            verify(fixture.version(), &evidence, None),
            expected
                .map(|()| Report {
                    pre_cutover: 2,
                    post_cutover: 2,
                    rollback_permitted: false,
                })
                .map_err(|_| Error::LedgerMismatch),
            "{expected:?}"
        );
    }
}

#[test]
fn loss_extra_and_both_duplicate_keys_fail_independently() {
    let fixture = Fixture::new(CLEAN, &[NEW]);
    assert_eq!(fixture.check(&[EXTRA, SECOND, NEW]), Err(Error::Missing));
    assert_eq!(
        fixture.check(&[FIRST, SECOND, NEW, EXTRA]),
        Err(Error::Unexpected)
    );
    assert_eq!(
        fixture.check(&[
            FIRST,
            SECOND,
            NEW,
            Message {
                message_id: "other",
                ..FIRST
            }
        ]),
        Err(Error::DuplicateDelivery)
    );
    assert_eq!(
        fixture.check(&[
            FIRST,
            SECOND,
            NEW,
            Message {
                message_id: FIRST.message_id,
                ..EXTRA
            }
        ]),
        Err(Error::DuplicateMessageId)
    );
    assert_eq!(
        source_checkpoint(SCOPE, 6, &[FIRST, FIRST], CLEAN),
        Err(Error::DuplicateDelivery)
    );
    let mut evidence = fixture.evidence(RECOVERED);
    evidence.delta = &[FIRST];
    assert_eq!(
        verify(fixture.version(), &evidence, None),
        Err(Error::DuplicateDelivery)
    );
    evidence.delta = &[Message {
        message_id: SECOND.message_id,
        ..NEW
    }];
    assert_eq!(
        verify(fixture.version(), &evidence, None),
        Err(Error::DuplicateMessageId)
    );
}

#[test]
fn exact_delivery_binding_includes_attachment_multiplicity_and_flags() {
    let fixture = Fixture::new(CLEAN, &[NEW]);
    for altered in [
        Message {
            content_sha256: [77; 32],
            ..NEW
        },
        Message {
            attachments: &[[11; 32], [11; 32], [13; 32]],
            ..NEW
        },
        Message {
            attachments: &[[11; 32], [12; 32]],
            ..NEW
        },
        Message {
            attachments: &[[12; 32], [11; 32], [11; 32]],
            ..NEW
        },
        Message {
            folder_id: 9,
            ..NEW
        },
        Message { flags: 2, ..NEW },
        Message {
            message_id: "another",
            ..NEW
        },
        Message {
            sender: "other",
            ..NEW
        },
        Message {
            recipient: "other",
            ..NEW
        },
    ] {
        let destination = [FIRST, SECOND, altered];
        assert_eq!(fixture.check(&destination), Err(Error::MessageMismatch));
        let mut evidence = fixture.evidence(&destination);
        evidence.delta = std::slice::from_ref(&altered);
        assert_eq!(
            verify(fixture.version(), &evidence, None),
            Err(Error::LedgerMismatch)
        );
    }
}

#[test]
fn matching_mutated_source_and_destination_cannot_replace_signed_checkpoint() {
    let fixture = Fixture::new(CLEAN, &[]);
    let changed = [Message { flags: 0, ..FIRST }, SECOND];
    let mut evidence = fixture.evidence(&changed);
    evidence.source = &changed;
    assert_eq!(
        verify(fixture.version(), &evidence, None),
        Err(Error::CheckpointMismatch)
    );
    evidence.signed.evidence_sha256 = source_checkpoint(SCOPE, 6, &changed, CLEAN).unwrap();
    assert_eq!(
        verify(fixture.version(), &evidence, None),
        Err(Error::Fence(FenceError::InvalidCheckpoint))
    );
}

#[test]
fn final_page_retry_distinguishes_interruption_from_lost_ack() {
    const BEFORE: Attempt<'static> = Attempt {
        checkpoint: 1,
        inserted: 0,
        acknowledged: false,
        ..FINAL
    };
    const AFTER: Attempt<'static> = Attempt {
        acknowledged: false,
        ..FINAL
    };
    const ACK: Attempt<'static> = Attempt {
        inserted: 0,
        ..FINAL
    };
    let fixture = Fixture::new(&[INITIAL, BEFORE, AFTER, ACK], &[NEW]);
    assert_eq!(
        fixture.check(RECOVERED),
        Ok(Report {
            pre_cutover: 2,
            post_cutover: 1,
            rollback_permitted: false,
        })
    );
    assert_eq!(checkpoint(&[INITIAL, AFTER]), Err(Error::IncompleteTrace));
    assert_eq!(
        checkpoint(&[INITIAL, AFTER, FINAL]),
        Err(Error::InvalidReplay)
    );
    assert_eq!(checkpoint(&[INITIAL, BEFORE, ACK]), Err(Error::InvalidPage));
    assert_eq!(
        checkpoint(&[INITIAL, BEFORE, INITIAL, FINAL]),
        Err(Error::InvalidReplay)
    );
    assert_eq!(
        checkpoint(&[
            INITIAL,
            Attempt {
                inserted: 1,
                ..BEFORE
            },
            FINAL
        ]),
        Err(Error::InvalidPage)
    );
}

#[test]
fn rollback_binds_retry_history_and_every_post_mx_digest() {
    const LOST_ACK: Attempt<'static> = Attempt {
        acknowledged: false,
        ..FINAL
    };
    const RETRY: Attempt<'static> = Attempt {
        inserted: 0,
        ..FINAL
    };
    const STALE: Attempt<'static> = Attempt {
        inserted: 0,
        checkpoint: 2,
        ..INITIAL
    };
    const TRACE: &[Attempt<'static>] = &[INITIAL, LOST_ACK, RETRY, STALE];
    const LATE: Message<'static> = Message {
        content_sha256: [42; 32],
        attachments: &[[43; 32]],
        ..EXTRA
    };
    let mut fixture = Fixture::new(TRACE, &[NEW, LATE]);
    fixture.fence.freeze_target(fixture.version(), 120).unwrap();
    let frozen = fixture.version();
    let evidence = fixture.evidence(&[FIRST, SECOND, NEW, LATE]);
    let restored = [LATE, SECOND, FIRST, NEW];
    let rollback = |source: &[Message<'_>]| {
        verify(
            frozen,
            &evidence,
            Some(Rollback {
                version: frozen,
                source,
                now_unix: 150,
            }),
        )
    };
    let report = Report {
        pre_cutover: 2,
        post_cutover: 2,
        rollback_permitted: false,
    };
    assert_eq!(verify(frozen, &evidence, None), Ok(report));
    assert_eq!(
        rollback(&restored),
        Ok(Report {
            rollback_permitted: true,
            ..report
        })
    );
    assert_eq!(rollback(RECOVERED), Err(Error::Missing));
    assert_eq!(
        rollback(&[FIRST, SECOND, NEW, NEW]),
        Err(Error::DuplicateDelivery)
    );

    // Neither equal counts nor a correct destination prove the restored source.
    for index in 0..restored.len() {
        let mut changed = restored;
        changed[index].content_sha256[0] ^= 1;
        assert_eq!(rollback(&changed), Err(Error::MessageMismatch));
        changed = restored;
        changed[index].attachments = &[[99; 32]];
        assert_eq!(rollback(&changed), Err(Error::MessageMismatch));
    }
    let mut altered = evidence;
    altered.attempts = CLEAN;
    assert_eq!(
        verify(frozen, &altered, None),
        Err(Error::CheckpointMismatch)
    );
    altered.attempts = TRACE;
    altered.delta = &[LATE, NEW];
    assert_eq!(verify(frozen, &altered, None), Err(Error::LedgerMismatch));
}

#[test]
fn stale_cursor_only_replays_the_original_page_at_the_current_head() {
    let replay = Attempt {
        inserted: 0,
        checkpoint: 2,
        ..INITIAL
    };
    assert!(checkpoint(&[INITIAL, FINAL, replay]).is_ok());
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
                deliveries: &[SECOND.delivery_id],
                ..INITIAL.page
            },
            ..replay
        },
        Attempt {
            page: Page {
                last: true,
                ..INITIAL.page
            },
            ..replay
        },
    ] {
        assert_eq!(
            checkpoint(&[INITIAL, FINAL, changed]),
            Err(Error::InvalidReplay)
        );
    }
    for epoch in [0, 5, 7] {
        let stale = Attempt {
            page: Page {
                fence_epoch: epoch,
                ..INITIAL.page
            },
            ..replay
        };
        assert_eq!(checkpoint(&[INITIAL, FINAL, stale]), Err(Error::Epoch));
    }
}

#[test]
fn trace_requires_contiguous_complete_coverage_and_a_final_page() {
    assert_eq!(checkpoint(&[]), Err(Error::IncompleteTrace));
    assert_eq!(checkpoint(&[INITIAL]), Err(Error::IncompleteTrace));
    assert_eq!(checkpoint(&[FINAL]), Err(Error::InvalidPage));
    assert_eq!(
        checkpoint(&[
            INITIAL,
            Attempt {
                checkpoint: 1,
                ..FINAL
            }
        ]),
        Err(Error::InvalidPage)
    );
    for deliveries in [&[FIRST.delivery_id], &[EXTRA.delivery_id]] {
        let invalid = Attempt {
            page: Page {
                deliveries,
                ..FINAL.page
            },
            ..FINAL
        };
        assert_eq!(checkpoint(&[INITIAL, invalid]), Err(Error::InvalidPage));
    }
    let early = Attempt {
        page: Page {
            last: true,
            ..INITIAL.page
        },
        ..INITIAL
    };
    assert_eq!(checkpoint(&[early]), Err(Error::IncompleteTrace));
    assert_eq!(checkpoint(&[early, FINAL]), Err(Error::InvalidPage));
}

#[test]
fn scope_is_pinned_across_snapshots_pages_and_ledger() {
    let fixture = Fixture::new(CLEAN, &[NEW]);
    for scope in [
        FenceScope {
            tenant_id: 1,
            ..SCOPE
        },
        FenceScope {
            mailbox_id: 2,
            ..SCOPE
        },
        FenceScope { run_id: 3, ..SCOPE },
        FenceScope {
            holder_id: 4,
            ..SCOPE
        },
    ] {
        let other = Message { scope, ..NEW };
        assert_eq!(fixture.check(&[FIRST, SECOND, other]), Err(Error::Scope));
        let mut evidence = fixture.evidence(RECOVERED);
        let pin = FenceVersion {
            scope,
            ..fixture.version()
        };
        assert_eq!(verify(pin, &evidence, None), Err(Error::Scope));
        evidence.delta = std::slice::from_ref(&other);
        assert_eq!(
            verify(fixture.version(), &evidence, None),
            Err(Error::Scope)
        );
        let page = Page {
            scope,
            ..FINAL.page
        };
        assert_eq!(
            checkpoint(&[INITIAL, Attempt { page, ..FINAL }]),
            Err(Error::Scope)
        );
    }
}

#[test]
fn stale_fence_tampered_journal_and_competing_head_fail_closed() {
    let fixture = Fixture::new(CLEAN, &[NEW]);
    let mut evidence = fixture.evidence(RECOVERED);
    for epoch in [6, 8] {
        let version = FenceVersion {
            fence_epoch: epoch,
            ..fixture.version()
        };
        assert_eq!(verify(version, &evidence, None), Err(Error::Epoch));
    }
    let wrong = FenceVersion {
        sha256: [1; 32],
        ..fixture.version()
    };
    assert_eq!(
        verify(wrong, &evidence, None),
        Err(Error::Fence(FenceError::InvalidCheckpoint))
    );
    let record = *fixture.fence.records().first().unwrap();
    let stale = JournalRecord {
        write: TargetWrite {
            authority_epoch: 1,
            ..record.write
        },
        ..record
    };
    evidence.ledger = std::slice::from_ref(&stale);
    assert_eq!(
        verify(fixture.version(), &evidence, None),
        Err(Error::Fence(FenceError::EpochMismatch))
    );
    let mut corrupt = record;
    corrupt.head.sha256 = [1; 32];
    evidence.ledger = std::slice::from_ref(&corrupt);
    assert_eq!(
        verify(fixture.version(), &evidence, None),
        Err(Error::Fence(FenceError::JournalMismatch))
    );
}

#[test]
fn rollback_cannot_bypass_the_signed_source_or_terminal_checkpoint() {
    let mut fixture = Fixture::new(CLEAN, &[NEW]);
    fixture.fence.freeze_target(fixture.version(), 120).unwrap();
    let frozen = fixture.version();
    let check = |evidence: &Evidence<'_>| {
        verify(
            frozen,
            evidence,
            Some(Rollback {
                version: frozen,
                source: RECOVERED,
                now_unix: 150,
            }),
        )
    };
    let mut evidence = fixture.evidence(RECOVERED);
    evidence.attempts = &[INITIAL];
    assert_eq!(check(&evidence), Err(Error::IncompleteTrace));
    evidence.attempts = CLEAN;
    let invalid = CutoverReceipt {
        signing_algorithm: None,
        customer_signature: vec![0; 64],
        release_signature: fixture.receipt.release_signature.clone(),
    };
    evidence.signed.receipt = &invalid;
    assert_eq!(
        check(&evidence),
        Err(Error::Fence(FenceError::InvalidSignature))
    );
}

#[test]
fn rollback_needs_a_frozen_fence_in_window_and_a_lossless_restored_source() {
    let mut fixture = Fixture::new(CLEAN, &[NEW]);
    let active = fixture.version();
    let proof = |version| Rollback {
        version,
        source: RECOVERED,
        now_unix: 150,
    };
    assert_eq!(
        verify(active, &fixture.evidence(RECOVERED), Some(proof(active))),
        Err(Error::Fence(FenceError::NotFrozen))
    );
    fixture.fence.freeze_target(active, 120).unwrap();
    let frozen = fixture.version();
    let evidence = fixture.evidence(RECOVERED);
    let check = |rollback| verify(frozen, &evidence, Some(rollback));
    assert_eq!(
        check(proof(frozen)),
        Ok(Report {
            pre_cutover: 2,
            post_cutover: 1,
            rollback_permitted: true
        })
    );
    assert_eq!(check(proof(active)), Err(Error::CheckpointMismatch));
    assert_eq!(
        check(Rollback {
            source: SOURCE,
            ..proof(frozen)
        }),
        Err(Error::Missing)
    );
    assert_eq!(
        check(Rollback {
            source: &[FIRST, SECOND, NEW, NEW],
            ..proof(frozen)
        }),
        Err(Error::DuplicateDelivery)
    );
    for now_unix in [119, 200] {
        assert_eq!(
            check(Rollback {
                now_unix,
                ..proof(frozen)
            }),
            Err(Error::Fence(FenceError::OutsideRollbackWindow))
        );
    }
    let incomplete = Evidence {
        ledger: &[],
        ..evidence
    };
    assert_eq!(
        verify(frozen, &incomplete, Some(proof(frozen))),
        Err(Error::LedgerMismatch)
    );
}

#[test]
fn exact_limits_accept_an_identical_replay_and_full_attachment_list() {
    let longest = "x".repeat(MAX_ID_BYTES);
    let full = Message {
        sender: &longest,
        attachments: &[[1; 32]; MAX_ATTACHMENTS],
        ..FIRST
    };
    let replay = Attempt {
        inserted: 0,
        ..FINAL
    };
    let mut attempts = CLEAN.to_vec();
    attempts.resize(MAX_ATTEMPTS, replay);
    assert!(source_checkpoint(SCOPE, 6, &[full, SECOND], &attempts).is_ok());
}

#[test]
fn malformed_identity_empty_hashes_and_collection_limits_are_rejected() {
    for bad in [
        Message {
            delivery_id: [0; 16],
            ..FIRST
        },
        Message {
            folder_id: 0,
            ..FIRST
        },
        Message {
            message_id: "",
            ..FIRST
        },
        Message {
            sender: " ",
            ..FIRST
        },
        Message {
            recipient: "bad\ninput",
            ..FIRST
        },
    ] {
        assert_eq!(bad.image_sha256(), Err(Error::InvalidMessage));
    }
    for bad in [
        Message {
            content_sha256: [0; 32],
            ..FIRST
        },
        Message {
            attachments: &[[0; 32]],
            ..FIRST
        },
    ] {
        assert_eq!(bad.image_sha256(), Err(Error::ZeroDigest));
    }
    let page = Page {
        cursor_sha256: [0; 32],
        ..INITIAL.page
    };
    assert_eq!(
        checkpoint(&[Attempt { page, ..INITIAL }]),
        Err(Error::ZeroDigest)
    );
    let oversized = Message {
        attachments: &[[1; 32]; MAX_ATTACHMENTS + 1],
        ..FIRST
    };
    assert_eq!(oversized.image_sha256(), Err(Error::Limit));
    let long = "x".repeat(MAX_ID_BYTES + 1);
    assert_eq!(
        Message {
            sender: &long,
            ..FIRST
        }
        .image_sha256(),
        Err(Error::Limit)
    );
    let page = Page {
        deliveries: &[[1; 16]; MAX_PAGE_ITEMS + 1],
        ..INITIAL.page
    };
    assert_eq!(
        checkpoint(&[Attempt { page, ..INITIAL }]),
        Err(Error::Limit)
    );
    assert_eq!(
        checkpoint(&vec![INITIAL; MAX_ATTEMPTS + 1]),
        Err(Error::Limit)
    );
    let fixture = Fixture::new(CLEAN, &[NEW]);
    assert_eq!(
        fixture.check(&vec![FIRST; MAX_MESSAGES + 1]),
        Err(Error::Limit)
    );
    let many = vec![NEW; MAX_MESSAGES];
    let evidence = Evidence {
        delta: &many,
        ..fixture.evidence(RECOVERED)
    };
    assert_eq!(
        verify(fixture.version(), &evidence, None),
        Err(Error::Limit)
    );
}
