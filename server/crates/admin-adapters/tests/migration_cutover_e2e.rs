//! Offline cutover evidence across successive complete mailbox inventories.
#![forbid(unsafe_code)]

use setjoin_admin_adapters::migration_cutover_verify::{
    verify_fidelity, verify_recovery, Attachment, Difference, Ledger, Mapping, Message,
    RecoveryAction, RecoveryDrill, RecoveryFailure, Side, Snapshot,
};

const ALPHA: &str = "inbox@alpha.example.org";
const BETA: &str = "inbox@beta.example.org";

fn delivery(id: &str, owner: &str) -> Message {
    Message {
        id: id.into(),
        owner: owner.into(),
        content_sha256: [0x41; 32],
        attachments: vec![Attachment {
            sha256: [0x42; 32],
            size_bytes: 512,
        }],
        folder: "Inbox".into(),
        tags: ["Work".into()].into(),
        received_unix_ms: 2_000,
        sent_unix_ms: Some(1_000),
        read: false,
        flagged: true,
    }
}

fn batch(owner: &str, ids: &[&str]) -> Snapshot {
    Snapshot {
        messages: ids.iter().map(|id| delivery(id, owner)).collect(),
        unsupported: vec![],
    }
}

fn replay<'a>(new_mail: &'a Message, recovered: &'a Snapshot) -> RecoveryDrill<'a> {
    RecoveryDrill {
        cutover_succeeded_at: 1,
        target_accepted_at: 2,
        new_mail,
        failed_at: 3,
        recovery_completed_at: 4,
        action: RecoveryAction::Replay,
        recovered,
        source_pending: 0,
        target_pending: 0,
    }
}

fn discrepancy(id: &str, differences: Vec<Difference>) -> Ledger {
    Ledger {
        by_id: [(id.into(), differences)].into(),
    }
}

#[test]
fn preflight_blocks_recovery_until_source_renames_match() {
    let source = batch(ALPHA, &["original"]);
    let mut target = batch(ALPHA, &["original"]);
    target.messages[0].folder = "Received".into();
    target.messages[0].tags = ["Projects".into()].into();
    let accepted = delivery("new", ALPHA);
    let mut recovered = target.clone();
    recovered.messages.push(accepted.clone());
    let drill = replay(&accepted, &recovered);

    let unmapped = Mapping::default();
    let ledger = verify_fidelity(&source, &target, &unmapped);
    assert!(!ledger.allows_cutover());
    assert_eq!(
        ledger,
        discrepancy("original", vec![Difference::Folder, Difference::Tags])
    );
    assert_eq!(
        verify_recovery(&source, &target, &unmapped, &drill),
        Err(RecoveryFailure::CutoverBlocked(ledger))
    );

    let mapping = Mapping {
        folders: [("Inbox".into(), "Received".into())].into(),
        tags: [("Work".into(), "Projects".into())].into(),
    };
    assert_eq!(verify_recovery(&source, &target, &mapping, &drill), Ok(()));
}

#[test]
fn delta_requires_complete_delivery_ids_and_matching_body_and_attachment_digests() {
    let mapping = Mapping::default();
    let mut source = batch(ALPHA, &["original"]);
    let mut target = batch(ALPHA, &["original"]);
    assert!(verify_fidelity(&source, &target, &mapping).allows_cutover());

    source.messages.push(delivery("delta", ALPHA));
    let missing = verify_fidelity(&source, &target, &mapping);
    assert!(!missing.allows_cutover());
    assert_eq!(missing, discrepancy("delta", vec![Difference::Missing]));

    target.messages.push(delivery("unrelated", ALPHA));
    let substituted = verify_fidelity(&source, &target, &mapping);
    assert!(!substituted.allows_cutover());
    assert_eq!(substituted.by_id["delta"], [Difference::Missing]);
    assert_eq!(substituted.by_id["unrelated"], [Difference::Unexpected]);

    target.messages[1] = delivery("delta", ALPHA);
    target.messages[1].content_sha256[31] ^= 1;
    target.messages[1].attachments[0].sha256[0] ^= 1;
    let corrupt = verify_fidelity(&source, &target, &mapping);
    assert!(!corrupt.allows_cutover());
    assert_eq!(
        corrupt,
        discrepancy(
            "delta",
            vec![Difference::ContentSha256, Difference::Attachments]
        )
    );

    target.messages[1] = delivery("delta", ALPHA);
    assert!(verify_fidelity(&source, &target, &mapping).allows_cutover());
}

#[test]
fn interrupted_replay_requires_exactly_one_copy_of_accepted_mail() {
    let baseline = batch(ALPHA, &["original"]);
    let accepted = delivery("new", ALPHA);
    let check = |inventory: &Snapshot| {
        verify_recovery(
            &baseline,
            &baseline,
            &Mapping::default(),
            &replay(&accepted, inventory),
        )
    };
    let mut recovered = batch(ALPHA, &["original"]);
    assert_eq!(
        check(&recovered),
        Err(RecoveryFailure::Reconciliation(discrepancy(
            "new",
            vec![Difference::Missing]
        )))
    );
    recovered.messages.push(delivery("new", ALPHA));
    assert_eq!(check(&recovered), Ok(()));
    recovered.messages.push(delivery("new", ALPHA));
    assert_eq!(
        check(&recovered),
        Err(RecoveryFailure::Reconciliation(discrepancy(
            "new",
            vec![Difference::Duplicate {
                side: Side::Recovered,
                copies: 2
            }]
        )))
    );
}

#[test]
fn rollback_requires_drained_queues_and_reconciled_originals() {
    let baseline = batch(ALPHA, &["original"]);
    let accepted = delivery("new", ALPHA);
    let recovered = batch(ALPHA, &["new", "original"]);
    let mut drill = replay(&accepted, &recovered);
    let check =
        |run: &RecoveryDrill<'_>| verify_recovery(&baseline, &baseline, &Mapping::default(), run);
    drill.action = RecoveryAction::DnsFlipOnly;
    assert_eq!(check(&drill), Err(RecoveryFailure::DnsFlipOnly));
    drill.action = RecoveryAction::RestoreAndReconcile;
    for (source, target) in [(2, 0), (0, 3)] {
        drill.source_pending = source;
        drill.target_pending = target;
        assert_eq!(
            check(&drill),
            Err(RecoveryFailure::QueuesNotDrained { source, target })
        );
    }
    drill.source_pending = 0;
    drill.target_pending = 0;
    let partial = batch(ALPHA, &["new"]);
    drill.recovered = &partial;
    assert_eq!(
        check(&drill),
        Err(RecoveryFailure::Reconciliation(discrepancy(
            "original",
            vec![Difference::Missing]
        )))
    );
    drill.recovered = &recovered;
    assert_eq!(check(&drill), Ok(()));
}

#[test]
fn batches_with_identical_delivery_ids_and_bytes_cannot_exchange_owners() {
    let mapping = Mapping::default();
    let alpha = batch(ALPHA, &["original"]);
    let beta = batch(BETA, &["original"]);
    for (local, foreign, owner, other) in
        [(&alpha, &beta, ALPHA, BETA), (&beta, &alpha, BETA, ALPHA)]
    {
        let swapped = verify_fidelity(local, foreign, &mapping);
        assert!(!swapped.allows_cutover());
        assert_eq!(swapped, discrepancy("original", vec![Difference::Owner]));

        let accepted = delivery("new", owner);
        let mut recovered = batch(owner, &["original", "new"]);
        recovered.messages[1].owner = other.into();
        assert_eq!(
            verify_recovery(local, local, &mapping, &replay(&accepted, &recovered)),
            Err(RecoveryFailure::Reconciliation(discrepancy(
                "new",
                vec![Difference::Owner]
            )))
        );
        recovered.messages[1].owner = owner.into();
        assert_eq!(
            verify_recovery(local, local, &mapping, &replay(&accepted, &recovered)),
            Ok(())
        );
    }
}

#[test]
fn recovery_checks_the_accepted_owner_even_when_both_new_records_agree() {
    // Exchange-first T09 (#20) uses the same mailbox as the original migration.
    // Both independent samples intentionally reuse delivery IDs and MIME bytes.
    for action in [RecoveryAction::Replay, RecoveryAction::RestoreAndReconcile] {
        for (owner, foreign) in [(ALPHA, BETA), (BETA, ALPHA)] {
            let baseline = batch(owner, &["old", "other"]);
            let check = |accepted: &Message, recovered: &Snapshot| {
                verify_recovery(
                    &baseline,
                    &baseline,
                    &Mapping::default(),
                    &RecoveryDrill {
                        action,
                        ..replay(accepted, recovered)
                    },
                )
            };
            let local = delivery("new", owner);
            let mut recovered = batch(owner, &["new", "other", "old"]);
            assert_eq!(check(&local, &recovered), Ok(()));
            for other in [
                foreign,
                "inbox+alias@alpha.example.org",
                "INBOX@alpha.example.org",
            ] {
                let accepted = delivery("new", other);
                recovered.messages[0].owner = other.into();
                assert_eq!(
                    check(&accepted, &recovered),
                    Err(RecoveryFailure::Reconciliation(discrepancy(
                        "new",
                        vec![Difference::Owner]
                    )))
                );
            }

            // Preserve the loss and changed bytes even if the owner is also wrong.
            let accepted = delivery("new", foreign);
            assert_eq!(
                check(&accepted, &baseline),
                Err(RecoveryFailure::Reconciliation(discrepancy(
                    "new",
                    vec![Difference::Missing, Difference::Owner]
                )))
            );
            recovered.messages[0].content_sha256[0] ^= 1;
            for restored_owner in [foreign, owner] {
                recovered.messages[0].owner = restored_owner.into();
                assert_eq!(
                    check(&accepted, &recovered),
                    Err(RecoveryFailure::Reconciliation(discrepancy(
                        "new",
                        vec![Difference::Owner, Difference::ContentSha256]
                    )))
                );
            }
            assert_eq!(
                check(&delivery("old", foreign), &recovered),
                Err(RecoveryFailure::NotNewMail)
            );
            recovered.messages[0] = delivery("new", owner);
            assert_eq!(check(&local, &recovered), Ok(()));
        }
    }
}

#[test]
fn single_mailbox_recovery_needs_one_distinct_owner_even_when_batch_fidelity_passes() {
    let mut mixed = batch(ALPHA, &["first", "second"]);
    mixed.messages[1].owner = BETA.into();
    let mut reversed = mixed.clone();
    reversed.messages.reverse();
    let mapping = Mapping::default();
    for baseline in [Snapshot::default(), mixed, reversed] {
        assert!(verify_fidelity(&baseline, &baseline, &mapping).allows_cutover());
        let accepted = delivery("new", ALPHA);
        let mut recovered = baseline.clone();
        recovered.messages.push(delivery("new", ALPHA));
        for action in [RecoveryAction::Replay, RecoveryAction::RestoreAndReconcile] {
            let drill = RecoveryDrill {
                action,
                ..replay(&accepted, &recovered)
            };
            assert_eq!(
                verify_recovery(&baseline, &baseline, &mapping, &drill),
                Err(RecoveryFailure::Reconciliation(discrepancy(
                    "new",
                    vec![Difference::Owner]
                )))
            );
        }
    }
}

#[test]
fn blank_owners_keep_their_evidence_side_and_block_at_the_first_invalid_stage() {
    let mapping = Mapping::default();
    let invalid = batch(" ", &["old"]);
    let accepted = delivery("new", " ");
    let mut recovered = batch(ALPHA, &["old"]);
    recovered.messages.push(delivery("new", " "));
    let drill = replay(&accepted, &recovered);
    assert_eq!(
        verify_recovery(&invalid, &invalid, &mapping, &drill),
        Err(RecoveryFailure::CutoverBlocked(discrepancy(
            "old",
            vec![
                Difference::InvalidIdentity(Side::Source),
                Difference::InvalidIdentity(Side::Target),
            ]
        )))
    );
    let valid = batch(ALPHA, &["old"]);
    assert_eq!(
        verify_recovery(&valid, &valid, &mapping, &drill),
        Err(RecoveryFailure::Reconciliation(discrepancy(
            "new",
            vec![
                Difference::InvalidIdentity(Side::Accepted),
                Difference::InvalidIdentity(Side::Recovered),
                Difference::Owner,
            ]
        )))
    );
}

#[test]
fn t09_mapped_recovery_preserves_owner_and_attachment_differences() {
    // #20 checks new mail against the same mailbox after source names change.
    let source = batch(ALPHA, &["old"]);
    let mut target = batch(ALPHA, &["old"]);
    target.messages[0].folder = "Received".into();
    target.messages[0].tags = ["Projects".into()].into();
    let mapping = Mapping {
        folders: [("Inbox".into(), "Received".into())].into(),
        tags: [("Work".into(), "Projects".into())].into(),
    };
    // The new message already uses target names. Do not apply the map twice.
    let accepted = delivery("new", BETA);
    for action in [RecoveryAction::Replay, RecoveryAction::RestoreAndReconcile] {
        let check = |new: Message| {
            let mut recovered = target.clone();
            recovered.messages.push(new);
            let drill = RecoveryDrill {
                action,
                ..replay(&accepted, &recovered)
            };
            verify_recovery(&source, &target, &mapping, &drill)
        };
        assert_eq!(
            check(delivery("new", BETA)),
            Err(RecoveryFailure::Reconciliation(discrepancy(
                "new",
                vec![Difference::Owner]
            )))
        );
        // Change bytes and size independently. Both a repeated wrong owner and
        // an owner corrected during recovery must yield exactly one Owner.
        for owner in [BETA, ALPHA] {
            for (digest, size_bytes) in [([0x43; 32], 512), ([0x42; 32], 513)] {
                let mut new = delivery("new", owner);
                new.attachments[0] = Attachment {
                    sha256: digest,
                    size_bytes,
                };
                assert_eq!(
                    check(new),
                    Err(RecoveryFailure::Reconciliation(discrepancy(
                        "new",
                        vec![Difference::Owner, Difference::Attachments]
                    )))
                );
            }
        }
    }
}

#[test]
fn t09_baseline_and_queue_failures_precede_new_owner_reconciliation() {
    let source = batch(ALPHA, &["old"]);
    let wrong_target = batch(BETA, &["old"]);
    let accepted = delivery("new", BETA);
    let mut recovered = batch(ALPHA, &["old"]);
    recovered.messages.push(delivery("new", BETA));
    let mapping = Mapping::default();
    for action in [RecoveryAction::Replay, RecoveryAction::RestoreAndReconcile] {
        let mut drill = RecoveryDrill {
            action,
            ..replay(&accepted, &recovered)
        };
        assert_eq!(
            verify_recovery(&source, &wrong_target, &mapping, &drill),
            Err(RecoveryFailure::CutoverBlocked(discrepancy(
                "old",
                vec![Difference::Owner]
            )))
        );
        for (source_pending, target_pending) in [(1, 0), (0, 2), (1, 2)] {
            drill.source_pending = source_pending;
            drill.target_pending = target_pending;
            assert_eq!(
                verify_recovery(&source, &source, &mapping, &drill),
                Err(RecoveryFailure::QueuesNotDrained {
                    source: source_pending,
                    target: target_pending,
                })
            );
        }
        drill.source_pending = 0;
        drill.target_pending = 0;
        assert_eq!(
            verify_recovery(&source, &source, &mapping, &drill),
            Err(RecoveryFailure::Reconciliation(discrepancy(
                "new",
                vec![Difference::Owner]
            )))
        );
    }
}

#[test]
fn t09_wrong_owner_stays_on_the_exact_accepted_delivery_id() {
    let baseline = batch(ALPHA, &["old"]);
    let mapping = Mapping::default();
    for action in [RecoveryAction::Replay, RecoveryAction::RestoreAndReconcile] {
        let check = |accepted_id, restored_id| {
            let accepted = delivery(accepted_id, BETA);
            let mut recovered = baseline.clone();
            let mut new = delivery(restored_id, BETA);
            new.attachments[0].size_bytes += 1;
            recovered.messages.push(new);
            let drill = RecoveryDrill {
                action,
                ..replay(&accepted, &recovered)
            };
            verify_recovery(&baseline, &baseline, &mapping, &drill)
        };
        for id in ["", " \t"] {
            assert_eq!(
                check(id, id),
                Err(RecoveryFailure::Reconciliation(discrepancy(
                    id,
                    vec![
                        Difference::InvalidIdentity(Side::Accepted),
                        Difference::InvalidIdentity(Side::Recovered),
                        Difference::Owner,
                        Difference::Attachments,
                    ]
                )))
            );
        }
        // Whitespace determines blankness only. Nonblank keys match exactly.
        assert_eq!(
            check(" new ", " new "),
            Err(RecoveryFailure::Reconciliation(discrepancy(
                " new ",
                vec![Difference::Owner, Difference::Attachments]
            )))
        );
        assert_eq!(
            check(" new ", "new"),
            Err(RecoveryFailure::Reconciliation(Ledger {
                by_id: [
                    (" new ".into(), vec![Difference::Missing, Difference::Owner]),
                    ("new".into(), vec![Difference::Unexpected]),
                ]
                .into(),
            }))
        );
    }
}

#[test]
fn restore_reconciles_new_delivery_owner_and_attachment_after_folder_mapping() {
    use setjoin_admin_adapters::migration_cutover_verify::{
        verify_recovery, Attachment, Difference, Ledger, Mapping, Message, RecoveryAction,
        RecoveryDrill, RecoveryFailure, Snapshot,
    };

    let delivery = |id: &str, folder: &str, owner: &str, digest| Message {
        id: id.into(),
        owner: owner.into(),
        content_sha256: [1; 32],
        attachments: vec![Attachment {
            sha256: [digest; 32],
            size_bytes: 42,
        }],
        folder: folder.into(),
        tags: Default::default(),
        received_unix_ms: 1234,
        sent_unix_ms: None,
        read: false,
        flagged: false,
    };
    let owner = "team@example.org";
    let inventory = |messages| Snapshot {
        messages,
        unsupported: vec![],
    };
    let source = inventory(vec![delivery("old", "Legacy", owner, 2)]);
    let target = inventory(vec![delivery("old", "Team", owner, 2)]);
    let mapping = Mapping {
        folders: [("Legacy".into(), "Team".into())].into(),
        ..Mapping::default()
    };
    let accepted = delivery("new", "Team", owner, 3);
    let check = |new| {
        let recovered = inventory(vec![new, delivery("old", "Team", owner, 2)]);
        verify_recovery(
            &source,
            &target,
            &mapping,
            &RecoveryDrill {
                cutover_succeeded_at: 1,
                target_accepted_at: 2,
                new_mail: &accepted,
                failed_at: 3,
                recovery_completed_at: 4,
                action: RecoveryAction::RestoreAndReconcile,
                recovered: &recovered,
                source_pending: 0,
                target_pending: 0,
            },
        )
    };
    assert_eq!(
        check(delivery("new", "Team", "team@example.net", 2)),
        Err(RecoveryFailure::Reconciliation(Ledger {
            by_id: [(
                "new".into(),
                vec![Difference::Owner, Difference::Attachments]
            )]
            .into(),
        }))
    );
    assert_eq!(check(delivery("new", "Team", owner, 3)), Ok(()));
}

#[test]
fn t09_recovered_unknown_keeps_reason_and_missing_delivery() {
    // #20 requires the reason for an unverified item to survive reconciliation.
    let source = batch(ALPHA, &["old"]);
    let target = batch(ALPHA, &["old"]);
    let accepted = delivery("new", ALPHA);
    let unsupported = || Difference::Unsupported {
        side: Side::Recovered,
        reason: "body unavailable".into(),
    };
    for action in [RecoveryAction::Replay, RecoveryAction::RestoreAndReconcile] {
        let check = |recovered: &Snapshot| {
            let drill = RecoveryDrill {
                action,
                ..replay(&accepted, recovered)
            };
            verify_recovery(&source, &target, &Mapping::default(), &drill)
        };

        let mut recovered = batch(ALPHA, &["old"]);
        recovered
            .unsupported
            .push(("new".into(), "body unavailable".into()));
        assert_eq!(
            check(&recovered),
            Err(RecoveryFailure::Reconciliation(discrepancy(
                "new",
                vec![unsupported(), Difference::Missing]
            )))
        );

        // A complete delivery count cannot resolve a retained observation.
        recovered.messages.push(delivery("new", ALPHA));
        assert_eq!(
            check(&recovered),
            Err(RecoveryFailure::Reconciliation(discrepancy(
                "new",
                vec![unsupported()]
            )))
        );

        let fresh = batch(ALPHA, &["old", "new"]);
        assert_eq!(check(&fresh), Ok(()));
    }
}
