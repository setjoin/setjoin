use super::*;

const SCOPE: Scope = Scope {
    tenant_id: 11,
    owner_id: 22,
    generation: 33,
};
const GRANT: Access = Access::Granted(SCOPE);
const BASE: Snapshot = Snapshot {
    scope: SCOPE,
    object_id: 44,
    sha256: [1; 32],
};
const REMOTE: Snapshot = Snapshot {
    sha256: [2; 32],
    ..BASE
};
const LOCAL: &[u8] = b"offline revision";

fn applied() -> Snapshot {
    Snapshot {
        sha256: Sha256::digest(LOCAL).into(),
        ..BASE
    }
}

fn pending() -> EditQueue {
    let mut queue = EditQueue::new(GRANT).unwrap();
    queue.enqueue(GRANT, 1, BASE, LOCAL).unwrap();
    queue
}

#[test]
fn only_an_exact_base_allows_conditional_dispatch_and_only_convergence_settles() {
    let mut queue = pending();
    for _ in 0..2 {
        let Decision::WriteIfBaseMatches(edit) = queue.reconcile(GRANT, 1, BASE).unwrap() else {
            panic!("unchanged base must allow a conditional write");
        };
        assert_eq!(edit.edit_id, 1);
        assert_eq!(edit.base, BASE);
        assert_eq!(edit.payload(), LOCAL);
        assert_eq!(edit.local_sha256, applied().sha256);
        assert_eq!(edit.conflicting_sha256, None);
    }
    assert_eq!(
        queue.acknowledge_preserved(GRANT, 1, BASE),
        Err(QueueError::NotReviewed)
    );
    assert!(matches!(
        queue.reconcile(GRANT, 1, applied()),
        Ok(Decision::AlreadyApplied)
    ));
    assert!(queue.entries(GRANT).unwrap().is_empty());
    assert_eq!(
        queue.enqueue(GRANT, 1, BASE, LOCAL),
        Err(QueueError::StaleEdit)
    );
    assert_eq!(
        queue.reconcile(GRANT, 1, applied()).unwrap_err(),
        QueueError::WrongEdit
    );
}

#[test]
fn divergence_after_dispatch_pins_both_versions_until_exact_acknowledgement() {
    let mut queue = pending();
    assert!(matches!(
        queue.reconcile(GRANT, 1, BASE),
        Ok(Decision::WriteIfBaseMatches(_))
    ));
    let mut changed = BASE;
    changed.sha256[31] ^= 1;
    for head in [changed, REMOTE, BASE, applied(), changed] {
        assert!(matches!(
            queue.reconcile(GRANT, 1, head),
            Ok(Decision::Conflict)
        ));
        queue.enqueue(GRANT, 1, BASE, LOCAL).unwrap();
        let entries = queue.entries(GRANT).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].base, BASE);
        assert_eq!(entries[0].local_sha256, applied().sha256);
        assert_eq!(entries[0].payload(), LOCAL);
        assert_eq!(entries[0].conflicting_sha256, Some(changed.sha256));
    }
    assert_eq!(
        queue.acknowledge_preserved(GRANT, 1, REMOTE),
        Err(QueueError::NotReviewed)
    );
    assert_eq!(
        queue.acknowledge_preserved(GRANT, 2, changed),
        Err(QueueError::WrongEdit)
    );
    queue.acknowledge_preserved(GRANT, 1, changed).unwrap();
    assert!(queue.entries(GRANT).unwrap().is_empty());
}

#[test]
fn fifo_is_per_object_and_late_callbacks_cannot_retire_a_successor() {
    let mut queue = pending();
    let other = Snapshot {
        object_id: 45,
        ..BASE
    };
    queue.enqueue(GRANT, 2, BASE, b"second").unwrap();
    queue.enqueue(GRANT, 3, other, LOCAL).unwrap();
    assert!(matches!(
        queue.reconcile(GRANT, 1, REMOTE),
        Ok(Decision::Conflict)
    ));
    for (id, head) in [(2, BASE), (1, other), (3, BASE)] {
        assert_eq!(
            queue.reconcile(GRANT, id, head).unwrap_err(),
            QueueError::WrongEdit
        );
    }
    let other_applied = Snapshot {
        sha256: applied().sha256,
        ..other
    };
    assert!(matches!(
        queue.reconcile(GRANT, 3, other_applied),
        Ok(Decision::AlreadyApplied)
    ));
    queue.acknowledge_preserved(GRANT, 1, REMOTE).unwrap();
    assert_eq!(
        queue.acknowledge_preserved(GRANT, 1, REMOTE),
        Err(QueueError::WrongEdit)
    );
    assert_eq!(
        queue.reconcile(GRANT, 1, applied()).unwrap_err(),
        QueueError::WrongEdit
    );
    assert_eq!(queue.entries(GRANT).unwrap()[0].payload(), b"second");
}

#[test]
fn sibling_offline_edits_do_not_silently_overwrite_each_other() {
    let mut queue = pending();
    queue.enqueue(GRANT, 2, BASE, b"independent edit").unwrap();
    assert!(matches!(
        queue.reconcile(GRANT, 1, applied()),
        Ok(Decision::AlreadyApplied)
    ));
    assert!(matches!(
        queue.reconcile(GRANT, 2, applied()),
        Ok(Decision::Conflict)
    ));
    let remaining = queue.entries(GRANT).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].base, BASE);
    assert_eq!(remaining[0].payload(), b"independent edit");
    assert_eq!(remaining[0].conflicting_sha256, Some(applied().sha256));
}

#[test]
fn positive_identities_and_nonzero_digests_are_required() {
    let mut queue = pending();
    for bad in [i64::MIN, -1, 0] {
        for scope in [
            Scope {
                tenant_id: bad,
                ..SCOPE
            },
            Scope {
                owner_id: bad,
                ..SCOPE
            },
            Scope {
                generation: bad,
                ..SCOPE
            },
        ] {
            assert_eq!(
                EditQueue::new(Access::Granted(scope)).unwrap_err(),
                QueueError::InvalidScope
            );
        }
        assert_eq!(
            queue.enqueue(GRANT, bad, BASE, LOCAL),
            Err(QueueError::InvalidEdit)
        );
        assert_eq!(
            queue.reconcile(GRANT, bad, BASE).unwrap_err(),
            QueueError::InvalidEdit
        );
        let invalid = Snapshot {
            object_id: bad,
            ..BASE
        };
        assert_eq!(
            queue.enqueue(GRANT, 2, invalid, LOCAL),
            Err(QueueError::InvalidSnapshot)
        );
        assert_eq!(
            queue.reconcile(GRANT, 1, invalid).unwrap_err(),
            QueueError::InvalidSnapshot
        );
    }
    let missing = Snapshot {
        sha256: [0; 32],
        ..BASE
    };
    assert_eq!(
        queue.enqueue(GRANT, 2, missing, LOCAL),
        Err(QueueError::InvalidSnapshot)
    );
    assert_eq!(
        queue.reconcile(GRANT, 1, missing).unwrap_err(),
        QueueError::InvalidSnapshot
    );
    assert_eq!(
        queue.enqueue(GRANT, 2, applied(), LOCAL),
        Err(QueueError::InvalidEdit)
    );
    assert_eq!(queue.entries(GRANT).unwrap().len(), 1);
    assert_eq!(queue.entries(GRANT).unwrap()[0].conflicting_sha256, None);
}

#[test]
fn borrowed_payload_is_copied_only_within_size_limit() {
    let mut queue = EditQueue::new(GRANT).unwrap();
    let mut bytes = vec![7; MAX_EDIT_BYTES + 1];
    for invalid in [&bytes[..0], &bytes[..]] {
        assert_eq!(
            queue.enqueue(GRANT, 1, BASE, invalid),
            Err(QueueError::InvalidEdit)
        );
    }
    queue
        .enqueue(GRANT, 1, BASE, &bytes[..MAX_EDIT_BYTES])
        .unwrap();
    bytes.fill(0);
    let stored = queue.entries(GRANT).unwrap()[0].payload();
    assert_eq!(stored.len(), MAX_EDIT_BYTES);
    assert!(stored.iter().all(|&byte| byte == 7));
    queue.enqueue(GRANT, i64::MAX, BASE, &[1]).unwrap();
    assert_eq!(
        queue.enqueue(GRANT, 2, BASE, &[1]),
        Err(QueueError::StaleEdit)
    );
}

#[test]
fn full_queue_rejects_overflow_without_evicting_or_replacing_any_edit() {
    let mut queue = pending();
    let cap = i64::try_from(MAX_EDITS).unwrap();
    for id in 2..=cap {
        queue.enqueue(GRANT, id, BASE, &id.to_be_bytes()).unwrap();
    }
    assert!(matches!(
        queue.reconcile(GRANT, 1, REMOTE),
        Ok(Decision::Conflict)
    ));
    queue.enqueue(GRANT, 1, BASE, LOCAL).unwrap();
    for (base, payload) in [(REMOTE, LOCAL), (BASE, b"replacement".as_slice())] {
        assert_eq!(
            queue.enqueue(GRANT, 1, base, payload),
            Err(QueueError::StaleEdit)
        );
    }
    assert_eq!(
        queue.enqueue(GRANT, cap + 1, BASE, LOCAL),
        Err(QueueError::Full)
    );
    let entries = queue.entries(GRANT).unwrap();
    assert_eq!(entries.len(), MAX_EDITS);
    assert_eq!(entries[0].payload(), LOCAL);
    assert_eq!(entries[0].conflicting_sha256, Some(REMOTE.sha256));
    for (edit, id) in entries.iter().skip(1).zip(2..=cap) {
        assert_eq!(edit.edit_id, id);
        assert_eq!(edit.payload(), &id.to_be_bytes());
    }
    queue.acknowledge_preserved(GRANT, 1, REMOTE).unwrap();
    queue.enqueue(GRANT, cap + 1, BASE, LOCAL).unwrap();
    assert_eq!(queue.entries(GRANT).unwrap().len(), MAX_EDITS);
}

#[test]
fn stale_or_foreign_access_and_snapshots_never_disclose_change_or_wipe() {
    let mut queue = pending();
    assert!(matches!(
        queue.reconcile(GRANT, 1, REMOTE),
        Ok(Decision::Conflict)
    ));
    for scope in [
        Scope {
            tenant_id: 12,
            ..SCOPE
        },
        Scope {
            owner_id: 23,
            ..SCOPE
        },
        Scope {
            generation: 32,
            ..SCOPE
        },
        Scope {
            generation: 34,
            ..SCOPE
        },
    ] {
        let access = Access::Granted(scope);
        let foreign = Snapshot { scope, ..REMOTE };
        assert_eq!(queue.entries(access).unwrap_err(), QueueError::WrongScope);
        assert_eq!(
            queue.enqueue(access, 2, foreign, LOCAL),
            Err(QueueError::WrongScope)
        );
        assert_eq!(
            queue.enqueue(GRANT, 2, foreign, LOCAL),
            Err(QueueError::WrongScope)
        );
        for (auth, head) in [(access, REMOTE), (GRANT, foreign)] {
            assert_eq!(
                queue.reconcile(auth, 1, head).unwrap_err(),
                QueueError::WrongScope
            );
            assert_eq!(
                queue.acknowledge_preserved(auth, 1, head),
                Err(QueueError::WrongScope)
            );
        }
        assert_eq!(
            queue.revalidate(Access::Revoked(scope)),
            Err(QueueError::WrongScope)
        );
    }
    let entries = queue.entries(GRANT).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].payload(), LOCAL);
    assert_eq!(entries[0].conflicting_sha256, Some(REMOTE.sha256));
}

#[test]
fn denied_access_blocks_every_operation_without_discarding_edits() {
    let denied = Access::Denied(SCOPE);
    assert_eq!(EditQueue::new(denied).unwrap_err(), QueueError::Denied);
    let mut queue = pending();
    assert_eq!(queue.entries(denied).unwrap_err(), QueueError::Denied);
    assert_eq!(
        queue.enqueue(denied, 2, BASE, LOCAL),
        Err(QueueError::Denied)
    );
    assert_eq!(
        queue.reconcile(denied, 1, applied()).unwrap_err(),
        QueueError::Denied
    );
    assert!(matches!(
        queue.reconcile(GRANT, 1, REMOTE),
        Ok(Decision::Conflict)
    ));
    assert_eq!(
        queue.acknowledge_preserved(denied, 1, REMOTE),
        Err(QueueError::Denied)
    );
    assert_eq!(queue.entries(GRANT).unwrap()[0].payload(), LOCAL);
}

#[test]
fn revocation_is_terminal_and_wipes_pending_and_conflicting_edits_before_validation() {
    let revoked = Access::Revoked(SCOPE);
    assert_eq!(EditQueue::new(revoked).unwrap_err(), QueueError::Revoked);
    type Operation = fn(&mut EditQueue, Access) -> Result<(), QueueError>;
    let operations: [Operation; 5] = [
        EditQueue::revalidate,
        |q, a| q.entries(a).map(|_| ()),
        |q, a| q.enqueue(a, 0, BASE, &[]),
        |q, a| q.reconcile(a, 0, BASE).map(|_| ()),
        |q, a| q.acknowledge_preserved(a, 1, REMOTE),
    ];
    for revoke in operations {
        let mut queue = pending();
        queue.enqueue(GRANT, 2, BASE, b"pending").unwrap();
        assert!(matches!(
            queue.reconcile(GRANT, 1, REMOTE),
            Ok(Decision::Conflict)
        ));
        assert_eq!(revoke(&mut queue, revoked), Err(QueueError::Revoked));
        assert!(queue.active.is_none());
        assert_eq!(queue.revalidate(revoked), Err(QueueError::Revoked));
        assert_eq!(queue.entries(GRANT).unwrap_err(), QueueError::Revoked);
        assert_eq!(
            queue.enqueue(GRANT, 3, BASE, LOCAL),
            Err(QueueError::Revoked)
        );
        assert_eq!(
            queue.reconcile(GRANT, 1, BASE).unwrap_err(),
            QueueError::Revoked
        );
        assert_eq!(
            queue.acknowledge_preserved(GRANT, 1, REMOTE),
            Err(QueueError::Revoked)
        );
    }
}

#[test]
fn debug_redacts_identities_payloads_and_digests() {
    let mut queue = pending();
    assert_eq!(format!("{GRANT:?}"), "Granted(Scope([redacted]))");
    assert_eq!(format!("{BASE:?}"), "Snapshot([redacted])");
    assert_eq!(format!("{queue:?}"), "EditQueue([redacted])");
    let decision = queue.reconcile(GRANT, 1, BASE).unwrap();
    assert_eq!(
        format!("{decision:?}"),
        "WriteIfBaseMatches(QueuedEdit([redacted]))"
    );
}
