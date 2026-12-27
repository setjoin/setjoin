#![forbid(unsafe_code)]

use setjoin_authz::es256::VerifyingKey;
use setjoin_compliance::{
    audit_export_hmac_guard::AuditEntry,
    audit_hash_chain::{AuditChain, Error as ChainError},
    audit_hash_chain_guard as chain, audit_log_tamper_fence_guard as fence,
    audit_seal_guard as seal, compliance_audit_export_sign_guard as sign,
    compliance_disposition_quorum_guard as quorum, disposition_review_flow as review,
    mailbox_audit_log::{Action, AuditEvent, LogonType},
    retention_label_cascade::{Holds, PolicyTags, RetentionAction, RetentionPolicyTag},
};
use setjoin_contracts::ids::{ActorId, Digest, Generation};

#[test]
fn retained_range_rejects_a_rehashed_fork_and_preserves_the_time_watermark() {
    let event = AuditEvent {
        tenant_id: 7,
        mailbox_id: 8,
        actor_user_id: 9,
        logon_type: LogonType::Admin,
        action: Action::Update,
        message_id: Some(10),
        occurred_at_us: 100,
    };
    let mut writer = AuditChain::new(7, 5).unwrap();
    writer.append(event).unwrap();
    let before = writer.checkpoint();
    let late = writer
        .append(AuditEvent {
            occurred_at_us: 95,
            ..event
        })
        .unwrap();
    let mut resumed = AuditChain::resume(7, writer.checkpoint(), 5).unwrap();
    assert!(matches!(
        resumed.append(AuditEvent {
            occurred_at_us: 94,
            ..event
        }),
        Err(ChainError::TimestampRegression)
    ));
    assert!(resumed.checkpoint() == writer.checkpoint());
    let last = resumed
        .append(AuditEvent {
            action: Action::HardDelete,
            ..event
        })
        .unwrap();
    assert_eq!(last.sequence, 3);
    assert!(last.parent_digest == late.digest);

    let verifier = AuditChain::resume(7, before, 5).unwrap();
    let head = resumed.checkpoint();
    assert_eq!(verifier.verify(&[late, last], head).unwrap().checked, 2);
    let alternate = writer
        .append(AuditEvent {
            action: Action::SoftDelete,
            ..event
        })
        .unwrap();
    assert_eq!(
        verifier.verify(&[late, alternate], head),
        Err(ChainError::Fork)
    );
    assert!(verifier.checkpoint() == before);
}

// Canonical v1 link vectors shared with the export signing contract.
const FIRST: &str = "b6476a91f7bcf9de136ce8c92c37877365a60d17e460d2be94d06fe0a837f2ac";
const LAST: &str = "869d308611395ef3502947d49acbd3e47ec48a14c4ab1e0f618e086855bfb8f5";

fn head() -> chain::Checkpoint {
    chain::Checkpoint {
        tenant_id: 7,
        sequence: 2,
        occurred_at_us: 15,
        digest: Digest::from_hex(LAST).unwrap(),
    }
}

#[test]
fn export_replay_requires_the_exact_bytes_links_and_complete_range() {
    use chain::Error;
    let start = chain::Checkpoint {
        tenant_id: 7,
        sequence: 0,
        occurred_at_us: 0,
        digest: Digest([0; 32]),
    };
    let first = chain::Link {
        entry: AuditEntry {
            tenant_id: 7,
            sequence: 1,
            occurred_at_us: 0,
            action: "audit.read",
            payload: "first",
        },
        parent_digest: start.digest,
        digest: Digest::from_hex(FIRST).unwrap(),
    };
    let mut last = chain::Link {
        entry: AuditEntry {
            tenant_id: 7,
            sequence: 2,
            occurred_at_us: 15,
            action: "audit.export",
            payload: "A\tB\r\né",
        },
        parent_digest: first.digest,
        digest: head().digest,
    };
    let verify = |links: &[chain::Link<'_>]| chain::verify(7, start, head(), links);
    assert_eq!(verify(&[first, last]).unwrap().checked, 2);
    assert_eq!(verify(&[last]), Err(Error::Gap));
    assert_eq!(verify(&[first]), Err(Error::Truncated));
    assert_eq!(verify(&[first, first]), Err(Error::SequenceRollback));
    last.parent_digest = start.digest;
    assert_eq!(verify(&[first, last]), Err(Error::ParentMismatch));
    last.parent_digest = first.digest;
    last.entry.payload = "A\tB\né";
    assert_eq!(verify(&[first, last]), Err(Error::DigestMismatch));
}

#[test]
fn signed_export_seal_authenticates_the_manifest_and_its_key_binding() {
    // Independent .NET ECDsaCng signature over the raw v1 seal. Only the
    // public point and fixed-width r || s signature are needed for replay.
    let expected = "30fe199182c6b6a916662830d299f43b6e7771aaf97bc63ed5fa5843b591bde2";
    let bytes = |hex: &str| Digest::from_hex(hex).unwrap().0;
    let key = VerifyingKey::from_affine(
        &bytes("d2aaf42de0032d6a0f26263d6c6d0c2eaadf0c4e8065c6241f91581678a560a8"),
        &bytes("12bb10801d429dc0820eee0e0f1d279ab9d5634bae33f4267071730923c2170c"),
    )
    .unwrap();
    let mut signature = [
        bytes("45f2581d8e2ca4e7ea4bbf7d27beb7d1ce42b73f84fb1d88651b5d14247c2791"),
        bytes("a1fcbed91db5f024ed8f67706fc888f688a0358468825a9dbf41add167f65f86"),
    ]
    .concat();
    assert!(key.verify(&bytes(expected), &signature));
    signature[63] ^= 1;
    assert!(!key.verify(&bytes(expected), &signature));

    let binding = seal::KeyBinding {
        tenant_id: 7,
        key_id: "Key-01",
    };
    let policy = seal::SealPolicy {
        binding,
        first_sequence: 1,
        start_us: 0,
        end_us: 16,
        max_entries: 2,
        expected_sha256: expected,
    };
    let first = seal::ManifestEntry {
        binding,
        sequence: 1,
        start_us: 0,
        end_us: 10,
        content_sha256: FIRST,
    };
    let mut last = seal::ManifestEntry {
        binding,
        sequence: 2,
        start_us: 10,
        end_us: 16,
        content_sha256: LAST,
    };
    assert_eq!(seal::verify(policy, &[first, last]).unwrap().checked, 2);
    last.binding.key_id = "key-01";
    assert_eq!(
        seal::verify(policy, &[first, last]),
        Err(seal::Error::BindingMismatch)
    );
    last.binding = binding;
    last.content_sha256 = FIRST;
    assert_eq!(
        seal::verify(policy, &[first, last]),
        Err(seal::Error::SealMismatch)
    );
}

#[test]
fn signing_requires_a_key_and_separate_approver_and_latches_replay() {
    use sign::{AuditExportSignGuard, Denial, State};
    let binding = sign::Binding {
        tenant_id: 7,
        export_id: 9,
        actor_id: ActorId::new(11).unwrap(),
        generation: Generation(3),
    };
    let snapshot = sign::Snapshot {
        binding,
        approver_id: ActorId::new(12).unwrap(),
        approver_generation: Generation(4),
        start_us: 0,
        end_us: 15,
        before: None,
        head: head(),
        bytes: 34,
    };
    let policy = sign::Policy {
        tenant_id: 7,
        max_span_us: 15,
        max_rows: 2,
        max_bytes: 34,
    };
    assert!(matches!(
        AuditExportSignGuard::new(snapshot, policy, &[0; 32]),
        Err(Denial::InvalidDigest)
    ));
    let self_signed = sign::Snapshot {
        approver_id: binding.actor_id,
        ..snapshot
    };
    assert!(matches!(
        AuditExportSignGuard::new(self_signed, policy, &[7; 32]),
        Err(Denial::BindingMismatch)
    ));
    let mut guard = AuditExportSignGuard::new(snapshot, policy, &[7; 32]).unwrap();
    let live = sign::Live {
        binding,
        legal_hold: false,
        immutable: false,
        locked: false,
        state: State::Active,
        policy: Some(policy),
    };
    assert_eq!(guard.observe(live), Ok(()));
    assert_eq!(
        guard.observe(sign::Live {
            state: State::Replayed,
            ..live
        }),
        Err(Denial::Revoked)
    );
    assert_eq!(guard.observe(live), Err(Denial::Revoked));
}

#[test]
fn tamper_fence_binds_retention_and_preserves_a_hold_across_restart() {
    use fence::{AuditLogTamperFenceGuard as Guard, Denial};
    let binding = fence::Binding {
        tenant_id: 7,
        stream_id: 2,
        actor_id: ActorId::new(11).unwrap(),
        generation: Generation(3),
    };
    let mut guard = Guard::new(binding).unwrap();
    let genesis = guard.checkpoint();
    let entry = fence::Entry {
        sequence: 1,
        payload: b"audit.read",
    };
    let hash = entry.hash(binding, genesis.hash, 100).unwrap();
    assert!(hash != entry.hash(binding, genesis.hash, 99).unwrap());
    assert!(matches!(
        Guard::resume(binding, fence::Checkpoint { hash, ..genesis }),
        Err(Denial::InvalidCheckpoint)
    ));
    let clear = fence::Live {
        binding,
        fences: fence::Fences::default(),
        policy: fence::Policy {
            tenant_id: 7,
            max_entry_bytes: 128,
            max_batch_count: 2,
            retention_until: 100,
        },
    };
    let mut held = clear;
    held.fences.legal_hold = true;
    held.binding.stream_id += 1;
    assert_eq!(guard.observe(held), Err(Denial::Forbidden));
    assert_eq!(guard.observe(clear), Ok(()));
    held.binding = binding;
    assert_eq!(guard.observe(held), Err(Denial::LegalHold));
    let mut restored = Guard::resume(binding, guard.checkpoint()).unwrap();
    assert_eq!(restored.observe(clear), Err(Denial::LegalHold));
}

#[test]
fn disposition_policy_requires_two_approvers_even_for_a_single_item() {
    use quorum::{ComplianceDispositionQuorumGuard as Guard, Denial};
    let binding = quorum::Binding {
        tenant_id: 7,
        batch_id: 8,
        generation: Generation(1),
    };
    let policy = quorum::Policy {
        max_batch: 1,
        min_approvers: 2,
        max_approvers: 2,
        approval_ttl_seconds: 60,
        allow_archive: false,
        allow_permanent_delete: true,
        require_archive_quorum: true,
    };
    assert!(Guard::new(binding, policy, 0).is_ok());
    for minimum in [1, 3] {
        let invalid = quorum::Policy {
            min_approvers: minimum,
            ..policy
        };
        assert!(matches!(
            Guard::new(binding, invalid, 0),
            Err(Denial::InvalidPolicy)
        ));
    }
}

#[test]
fn disposition_counts_distinct_reviewers_and_rechecks_grants_before_deletion() {
    use review::{DispositionReview, Error, State, Step};
    let actor = |user_id| review::Actor {
        tenant_id: 7,
        user_id,
        can_manage_disposition: true,
    };
    let mut controls = review::Controls {
        key: review::ReviewKey {
            tenant_id: 7,
            mailbox_id: 8,
            owner_user_id: 9,
            message_id: 10,
        },
        policy: review::Policy {
            quorum: 2,
            tags: PolicyTags {
                personal: Some(RetentionPolicyTag {
                    id: 1,
                    action: RetentionAction::PermanentlyDelete,
                    retention_days: Some(1),
                }),
                ..PolicyTags::default()
            },
            archive: None,
            start_unix_seconds: 0,
        },
        reviewers: &[9, 11, 12, 13],
        item_holds: Some(Holds {
            litigation: false,
            in_place: false,
            retention_lock: false,
        }),
        legal_holds: &Default::default(),
        audit: &Default::default(),
        bypass: &Default::default(),
        occurred_at_us: 86_400_000_000,
    };
    let (mut review, _) = DispositionReview::open(actor(11), &controls).unwrap();
    for id in [9, 11] {
        assert_eq!(
            review.apply(actor(id), Step::Approve, &controls),
            Err(Error::SelfApproval)
        );
    }
    let first = review.apply(actor(12), Step::Approve, &controls).unwrap();
    assert_eq!((first.to, first.approvals), (State::Pending, 1));
    assert_eq!(
        review.apply(actor(12), Step::Approve, &controls),
        Err(Error::DuplicateVote)
    );
    assert_eq!(
        review.apply(actor(13), Step::Finalize, &controls),
        Err(Error::InvalidTransition)
    );
    let second = review.apply(actor(13), Step::Approve, &controls).unwrap();
    assert_eq!((second.to, second.approvals), (State::Approved, 2));

    // The replacement keeps the roster large enough but has never voted.
    controls.reviewers = &[13, 14];
    assert_eq!(
        review.apply(actor(13), Step::Finalize, &controls),
        Err(Error::IneligibleReviewer)
    );
    controls.reviewers = &[12, 13];
    let clear = controls.item_holds.take();
    assert_eq!(
        review.apply(actor(13), Step::Finalize, &controls),
        Err(Error::HoldVeto)
    );
    controls.item_holds = clear;
    let receipt = review.apply(actor(13), Step::Finalize, &controls).unwrap();
    assert_eq!(receipt.from, Some(State::Approved));
    assert_eq!(
        (receipt.to, receipt.audit_action),
        (State::Finalized, Action::HardDelete)
    );
    assert_eq!(
        review.apply(actor(13), Step::Finalize, &controls),
        Err(Error::InvalidTransition)
    );
}
