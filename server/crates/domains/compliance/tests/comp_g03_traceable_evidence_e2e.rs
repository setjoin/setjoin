//! G03 (#1122), collaboration permission and isolation acceptance §7.2.
//! Keep the restricted receipt separate from the tenant audit of its lifecycle.

use setjoin_compliance::audit_hash_chain_guard::{
    verify, AuditEntry, Checkpoint, Error, Link, VerificationSummary,
};
use setjoin_contracts::ids::{ActorId, Digest};
use sha2::{Digest as _, Sha256};

// Exercise the standalone Stage 0 ledger without linking the two domain crates.
#[path = "../../conditional-access/src/collab_evidence_ledger.rs"]
mod collab_evidence_ledger;
use collab_evidence_ledger::{
    Closure, Decision, EvidenceLedger, LedgerError, Outcome, PilotTarget, Requirement, Review,
    Submission,
};

const TENANT: i64 = 7;

fn submission(receipt: Digest) -> Submission {
    Submission {
        receipt,
        target: PilotTarget {
            tenant_id: TENANT,
            build_version: "build-42".into(),
            feature_flag: "feature.chat=on".into(),
        },
        requirement: Requirement {
            scenario: "C-03".into(),
            role: "member".into(),
        },
        outcome: Outcome::Pass,
        submitter: ActorId::new(11).unwrap(),
        expires_at: 100,
    }
}

fn ready(ledger: &mut EvidenceLedger, item: &Submission, now: i64) -> bool {
    ledger
        .pilot_readiness(&item.target, std::slice::from_ref(&item.requirement), now)
        .unwrap()
        .can_promote()
}

fn submit_and_approve(ledger: &mut EvidenceLedger, item: &Submission, now: i64) {
    ledger.submit(item.clone(), now).unwrap();
    ledger
        .review(
            item.target.tenant_id,
            item.receipt,
            ActorId::new(22).unwrap(),
            Decision::Approve,
            now,
        )
        .unwrap();
}

#[test]
fn withdrawal_stops_promotion_but_preserves_a_verifiable_independent_review() {
    let mut ledger = EvidenceLedger::default();
    let mut item = submission(Digest([0; 32]));
    let context = format!(
        "{}|{}|{}|{}|{}|pass|{}|{}",
        item.target.tenant_id,
        item.requirement.scenario,
        item.requirement.role,
        item.target.build_version,
        item.target.feature_flag,
        item.submitter.get(),
        item.expires_at,
    );
    assert_eq!(item.outcome, Outcome::Pass);
    let receipt = format!("{:x}", Sha256::digest(context.as_bytes()));
    item.receipt = Digest::from_hex(&receipt).unwrap();
    let reviewer = ActorId::new(22).unwrap();
    ledger.submit(item.clone(), 10).unwrap();
    assert_eq!(
        ledger.review(TENANT, item.receipt, item.submitter, Decision::Approve, 11),
        Err(LedgerError::SelfReview)
    );
    assert!(!ready(&mut ledger, &item, 11));
    ledger
        .review(TENANT, item.receipt, reviewer, Decision::Approve, 12)
        .unwrap();
    assert!(ready(&mut ledger, &item, 12));
    ledger
        .withdraw(TENANT, item.receipt, item.submitter, 13)
        .unwrap();
    assert!(!ready(&mut ledger, &item, 13));

    let record = ledger.record(TENANT, item.receipt).unwrap();
    assert_eq!(record.submission, item);
    let review = record.review.unwrap();
    assert_eq!(review.decision, Decision::Approve);
    let Some(Closure::Withdrawn { actor, at }) = record.closure else {
        panic!("withdrawal history missing");
    };

    // Independent v1 audit vectors for the three accepted transitions. Only
    // the receipt reference and actor belong in these synthetic audit bodies.
    let submitted = format!(
        "receipt={receipt} actor={}",
        record.submission.submitter.get()
    );
    let approved = format!("receipt={receipt} actor={}", review.reviewer.get());
    let withdrawn = format!("receipt={receipt} actor={}", actor.get());
    let start = Checkpoint {
        tenant_id: TENANT,
        sequence: 0,
        occurred_at_us: 0,
        digest: Digest([0; 32]),
    };
    let first =
        Digest::from_hex("a7fa76a19ff9671d2ce1364915477d52267e1ed80f050027f9ea31710ca71b00")
            .unwrap();
    let second =
        Digest::from_hex("c0617233b60b18ba246bde0953d7523f485219e9eca89bb4459e02223d2dc15b")
            .unwrap();
    let end = Checkpoint {
        tenant_id: TENANT,
        sequence: 3,
        occurred_at_us: 13_000_000,
        digest: Digest::from_hex(
            "5d7185e45761985c6b2df53deb73b1a9755b6d02f5fe93e2599a0d04f7521ef2",
        )
        .unwrap(),
    };
    let mut links = [
        Link {
            entry: AuditEntry {
                tenant_id: record.submission.target.tenant_id,
                sequence: 1,
                occurred_at_us: record.submitted_at * 1_000_000,
                action: "evidence.submit",
                payload: &submitted,
            },
            parent_digest: start.digest,
            digest: first,
        },
        Link {
            entry: AuditEntry {
                tenant_id: TENANT,
                sequence: 2,
                occurred_at_us: review.reviewed_at * 1_000_000,
                action: "evidence.approve",
                payload: &approved,
            },
            parent_digest: first,
            digest: second,
        },
        Link {
            entry: AuditEntry {
                tenant_id: TENANT,
                sequence: 3,
                occurred_at_us: at * 1_000_000,
                action: "evidence.withdraw",
                payload: &withdrawn,
            },
            parent_digest: second,
            digest: end.digest,
        },
    ];
    assert_eq!(
        verify(TENANT, start, end, &links),
        Ok(VerificationSummary { checked: 3 })
    );
    assert_eq!(
        verify(TENANT, start, end, &links[..2]),
        Err(Error::Truncated)
    );
    links[1].entry.payload = &submitted;
    assert_eq!(
        verify(TENANT, start, end, &links),
        Err(Error::DigestMismatch)
    );
}

#[test]
fn a_reviewed_exception_cannot_replace_a_pass_or_borrow_one_from_another_scenario() {
    let mut ledger = EvidenceLedger::default();
    let join = submission(Digest([1; 32]));
    let mut history = submission(Digest([2; 32]));
    history.requirement.scenario = "C-06".into();
    let required = [join.requirement.clone(), history.requirement.clone()];
    submit_and_approve(&mut ledger, &join, 10);
    submit_and_approve(&mut ledger, &history, 10);
    assert!(ledger
        .pilot_readiness(&join.target, &required, 11)
        .unwrap()
        .can_promote());

    let exception = Submission {
        receipt: Digest([3; 32]),
        outcome: Outcome::Exception,
        ..history.clone()
    };
    submit_and_approve(&mut ledger, &exception, 12);
    let report = ledger.pilot_readiness(&join.target, &required, 14).unwrap();
    assert!(!report.can_promote());
    assert!(report.checks()[0].passed());
    assert!(!report.checks()[1].passed());
    assert_eq!(report.checks()[1].record.unwrap().submission, exception);
    assert_eq!(
        ledger.record(TENANT, history.receipt).unwrap().submission,
        history
    );
}

#[test]
fn expiry_of_the_latest_pass_blocks_the_checklist_without_falling_back() {
    let mut ledger = EvidenceLedger::default();
    let member = submission(Digest([1; 32]));
    let mut guest = submission(Digest([2; 32]));
    guest.requirement.role = "guest".into();
    let replacement = Submission {
        receipt: Digest([3; 32]),
        expires_at: 30,
        ..member.clone()
    };
    let required = [member.requirement.clone(), guest.requirement.clone()];
    // The two member submissions tie on time. Insertion order must decide.
    for item in [&member, &guest, &replacement] {
        submit_and_approve(&mut ledger, item, 11);
    }
    let before = ledger
        .pilot_readiness(&member.target, &required, 29)
        .unwrap();
    assert!(before.can_promote());
    let due = ledger
        .pilot_readiness(&member.target, &required, 30)
        .unwrap();
    assert!(!due.can_promote());
    assert_eq!(due.checks().len(), 2);
    assert!(!due.checks()[0].passed());
    assert!(due.checks()[1].passed());
    let expired = due.checks()[0].record.unwrap();
    assert_eq!(expired.submission, replacement);
    assert_eq!(expired.closure, Some(Closure::Expired));
    assert_eq!(
        expired.review,
        Some(Review {
            reviewer: ActorId::new(22).unwrap(),
            decision: Decision::Approve,
            reviewed_at: 11,
        })
    );
    assert_eq!(ledger.record(TENANT, member.receipt).unwrap().closure, None);
}

#[test]
fn flag_rollback_does_not_restore_approval_or_invalidate_another_tenant() {
    let mut ledger = EvidenceLedger::default();
    let original = submission(Digest([1; 32]));
    let mut other = submission(Digest([2; 32]));
    other.target.tenant_id = 8;
    let reviewer = ActorId::new(22).unwrap();
    submit_and_approve(&mut ledger, &original, 10);
    submit_and_approve(&mut ledger, &other, 10);
    assert!(ready(&mut ledger, &original, 11));
    assert_eq!(ledger.record(8, original.receipt), None);
    assert_eq!(
        ledger.withdraw(8, original.receipt, other.submitter, 12),
        Err(LedgerError::NotFound)
    );

    let mut changed = original.clone();
    changed.target.feature_flag = "feature.chat=off".into();
    assert!(!ready(&mut ledger, &changed, 13));
    assert!(ready(&mut ledger, &other, 14));
    assert!(!ready(&mut ledger, &original, 15));
    assert_eq!(
        ledger.record(TENANT, original.receipt).unwrap().closure,
        Some(Closure::NeedsReverification { since: 13 })
    );
    assert_eq!(
        ledger.submit(changed, 16),
        Err(LedgerError::DuplicateReceipt)
    );
    let fresh = submission(Digest([3; 32]));
    ledger.submit(fresh.clone(), 17).unwrap();
    assert!(!ready(&mut ledger, &fresh, 17));
    ledger
        .review(TENANT, fresh.receipt, reviewer, Decision::Approve, 18)
        .unwrap();
    assert!(ready(&mut ledger, &fresh, 18));
}
