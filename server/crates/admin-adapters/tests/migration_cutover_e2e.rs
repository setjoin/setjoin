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
