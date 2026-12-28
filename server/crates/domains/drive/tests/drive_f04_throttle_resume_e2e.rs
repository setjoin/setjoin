//! F04 (#1040) exercises the public Drive journal with a monotonic test clock.

use setjoin_contracts::ids::{ActorId, Digest, NodeId, OperationId, SpaceId, VersionId};
use setjoin_drive::{
    sync_fault_diagnosis::RootBinding,
    sync_resume::{
        Attempt, Block, Outcome, Pending, Readback, Recovery, ResumeError, ResumeQueue, Status,
        Write,
    },
};

fn root() -> RootBinding {
    RootBinding {
        tenant_id: 11,
        domain_id: 12,
        owner: ActorId::new(13).unwrap(),
        space: SpaceId::new(14).unwrap(),
        device_id: 15,
        root_id: 16,
    }
}

fn write(key: u8) -> Write {
    Write {
        root: root(),
        node: NodeId::new(i64::from(key)).unwrap(),
        id: OperationId([key; 16]),
        payload: Digest([key; 32]),
        base: Some(VersionId::new(23).unwrap()),
    }
}

fn dispatch(queue: &mut ResumeQueue, key: u8) -> Attempt {
    let handle = queue.enqueue(write(key)).unwrap();
    let attempt = queue.begin(handle, 0).unwrap();
    assert!(attempt.write == write(key));
    assert_eq!(attempt.sequence, 1);
    attempt
}

fn retry_at(queue: &mut ResumeQueue, previous: Attempt, due_ms: u64) -> Attempt {
    assert!(matches!(
        queue.begin(previous, due_ms - 1),
        Err(ResumeError::NotDue)
    ));
    let retry = queue.begin(previous, due_ms).unwrap();
    assert!(retry.write == previous.write);
    assert_eq!(retry.sequence, previous.sequence + 1);
    retry
}

#[test]
fn rescan_preserves_independent_offline_and_throttle_deadlines_and_confirmed_writes() {
    let mut queue = ResumeQueue::new(root(), 41).unwrap();
    let limited = dispatch(&mut queue, 1);
    let confirmed = dispatch(&mut queue, 2);
    let offline = dispatch(&mut queue, 3);
    let throttle = Outcome::Throttled {
        retry_after_ms: 5_000,
    };
    assert_eq!(
        queue.record(limited, throttle, 20),
        Ok(Status::Retryable { retry_at_ms: 5_020 })
    );
    assert_eq!(
        queue.record(confirmed, Outcome::Committed(confirmed), 30),
        Ok(Status::Synced)
    );
    assert_eq!(
        queue.record(offline, Outcome::Offline, 40),
        Ok(Status::Retryable { retry_at_ms: 1_040 })
    );

    assert!(matches!(
        queue.begin(offline, 1_039),
        Err(ResumeError::NotDue)
    ));
    let stale = queue.invalidate(root()).unwrap();
    let current = queue.invalidate(root()).unwrap();
    assert_eq!(
        queue.complete_rescan(stale, 42),
        Err(ResumeError::StaleRescan)
    );
    assert_eq!(queue.change_seq(), None);
    assert!(matches!(
        queue.begin(offline, 1_040),
        Err(ResumeError::RescanRequired)
    ));
    queue.complete_rescan(current, 43).unwrap();
    assert_eq!(queue.change_seq(), Some(43));
    assert!(queue
        .resume_entries()
        .map(|e| e.attempt)
        .eq([limited, offline]));
    assert!(matches!(
        queue.begin(confirmed, 1_040),
        Err(ResumeError::InvalidTransition)
    ));
    let sent = queue.begin(offline, 1_040).unwrap();
    assert!(sent.write == offline.write);
    assert_eq!(sent.sequence, 2);
    assert_eq!(
        queue.record(sent, Outcome::Committed(sent), 1_050),
        Ok(Status::Synced)
    );
    assert!(queue.resume_entries().map(|e| e.attempt).eq([limited]));

    let retry = retry_at(&mut queue, limited, 5_020);
    assert_eq!(
        queue.record(retry, Outcome::Committed(limited), 5_021),
        Err(ResumeError::EvidenceMismatch)
    );
    assert_eq!(
        queue.record(retry, Outcome::Committed(retry), 5_022),
        Ok(Status::Synced)
    );
    assert_eq!(queue.resume_entries().count(), 0);
    assert!(queue
        .entries()
        .iter()
        .map(|e| e.attempt)
        .eq([retry, confirmed, sent]));
}

#[test]
fn lost_receipt_requires_matching_readback_even_after_access_returns() {
    let mut queue = ResumeQueue::new(root(), 41).unwrap();
    let sent = dispatch(&mut queue, 1);
    let pending = Status::PendingVerification(Pending::LostReceipt);
    assert_eq!(queue.record(sent, Outcome::LostReceipt, 10), Ok(pending));
    assert_eq!(
        queue.reconcile(sent, Readback::AuthRequired, 20),
        Ok(Status::AuthRequired {
            verification: Some(Pending::LostReceipt)
        })
    );
    let restored = queue.recover(sent, Recovery::AccessRestored, 30).unwrap();
    assert!(restored == sent);
    assert_eq!(
        queue.reconcile(restored, Readback::Unknown, 40),
        Ok(pending)
    );

    // The same operation ID observed on another device cannot settle either way.
    let mut foreign = sent;
    foreign.write.root.device_id += 1;
    for evidence in [Readback::Present(foreign), Readback::Absent(foreign)] {
        assert_eq!(
            queue.reconcile(restored, evidence, 50),
            Err(ResumeError::EvidenceMismatch)
        );
    }
    assert!(matches!(
        queue.begin(restored, 60_000),
        Err(ResumeError::InvalidTransition)
    ));
    assert_eq!(
        queue.reconcile(restored, Readback::Present(sent), 60_001),
        Ok(Status::Synced)
    );
    assert!(matches!(
        queue.enqueue(sent.write),
        Err(ResumeError::DuplicateOperation)
    ));
    assert_eq!(queue.resume_entries().count(), 0);
    assert_eq!(queue.entries().len(), 1);
    assert_eq!(queue.entries()[0].attempt.sequence, 1);
}

#[test]
fn backoff_starts_at_authoritative_absence_and_outlasts_a_short_retry_after() {
    let mut queue = ResumeQueue::new(root(), 41).unwrap();
    let first = dispatch(&mut queue, 1);
    assert_eq!(
        queue.record(first, Outcome::Timeout, 10),
        Ok(Status::PendingVerification(Pending::Timeout))
    );
    assert!(matches!(
        queue.begin(first, 3_000),
        Err(ResumeError::InvalidTransition)
    ));
    assert_eq!(
        queue.reconcile(first, Readback::Absent(first), 3_100),
        Ok(Status::Retryable { retry_at_ms: 4_100 })
    );
    let second = retry_at(&mut queue, first, 4_100);
    let throttle = Outcome::Throttled { retry_after_ms: 50 };
    assert_eq!(
        queue.record(second, throttle, 4_120),
        Ok(Status::Retryable { retry_at_ms: 6_120 })
    );
    let third = retry_at(&mut queue, second, 6_120);
    assert_eq!(
        queue.record(first, Outcome::Committed(first), 6_121),
        Err(ResumeError::StaleAttempt)
    );
    assert_eq!(
        queue.record(third, Outcome::LostReceipt, 6_122),
        Ok(Status::PendingVerification(Pending::LostReceipt))
    );
    assert_eq!(
        queue.reconcile(third, Readback::Absent(first), 6_123),
        Err(ResumeError::EvidenceMismatch)
    );
    assert_eq!(
        queue.reconcile(third, Readback::Present(third), 6_124),
        Ok(Status::Synced)
    );
    assert_eq!(queue.resume_entries().count(), 0);
}

#[test]
fn renewing_an_exhausted_budget_keeps_the_server_deadline_and_operation_identity() {
    let mut queue = ResumeQueue::new(root(), 41).unwrap();
    let mut attempt = dispatch(&mut queue, 1);
    for (now, due) in [(0, 1_000), (1_000, 3_000), (3_000, 7_000), (7_000, 15_000)] {
        assert_eq!(
            queue.record(attempt, Outcome::Offline, now),
            Ok(Status::Retryable { retry_at_ms: due })
        );
        attempt = retry_at(&mut queue, attempt, due);
    }
    let throttle = Outcome::Throttled {
        retry_after_ms: 60_000,
    };
    assert_eq!(
        queue.record(attempt, throttle, 15_010),
        Ok(Status::Blocked(Block::AttemptsExhausted {
            retry_at_ms: 75_010
        }))
    );
    assert!(matches!(
        queue.begin(attempt, 15_011),
        Err(ResumeError::InvalidTransition)
    ));
    let renewed = queue
        .recover(attempt, Recovery::RenewBudget, 15_012)
        .unwrap();
    assert!(renewed == attempt);
    let retry = retry_at(&mut queue, renewed, 75_010);
    assert_eq!(retry.sequence, 6);
    assert_eq!(
        queue.record(retry, Outcome::Committed(retry), 75_020),
        Ok(Status::Synced)
    );
    assert_eq!(queue.resume_entries().count(), 0);
}
