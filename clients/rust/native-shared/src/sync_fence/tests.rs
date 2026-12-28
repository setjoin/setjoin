use super::*;
use Access::{ReadOnly, ReadWrite};
use Decision::{Dispatch, Verify};
use Evidence::{Absent, Committed, Present, Unknown};
use Refusal::{Denied, EvidenceMismatch, InvalidWrite, OperationConflict, StaleSession};
use Resolution::{AlreadyConfirmed, Confirmed, PendingVerification, Retryable};

const ACCOUNT: Account = Account {
    origin_id: 11,
    tenant_id: 12,
    domain_id: 13,
    account_id: 14,
    owner_id: 15,
    space_id: 16,
    device_id: 17,
    root_id: 18,
};
const A: Scope = Scope {
    account: ACCOUNT,
    generation: 3,
    acl_epoch: 2,
};
const B: Scope = Scope {
    account: Account {
        account_id: 19,
        ..ACCOUNT
    },
    ..A
};
const WRITE: Write = Write {
    scope: A,
    node_id: 23,
    operation_id: [42; 16],
    payload: [57; 32],
    base_version: Some(1),
};

fn root(scope: Scope) -> Grant {
    Grant {
        scope,
        node_id: None,
        access: ReadWrite,
    }
}

fn file(scope: Scope) -> Grant {
    Grant {
        node_id: Some(WRITE.node_id),
        ..root(scope)
    }
}

fn attach(fence: &mut SyncFence, scope: Scope) -> Session {
    let session = fence.start_attach(scope).unwrap();
    fence.admit(session, Some(root(scope))).unwrap();
    session
}

fn key(fence: &mut SyncFence, session: Session) -> CachePartitionKey {
    let scope = fence.current(session).unwrap().scope;
    fence
        .cache_key(session, WRITE.node_id, Some(file(scope)))
        .unwrap()
}

fn dispatch(fence: &mut SyncFence, session: Session) -> Attempt {
    let scope = fence.current(session).unwrap().scope;
    let result = fence.prepare(session, Write { scope, ..WRITE }, Some(file(scope)));
    let Ok(Dispatch(attempt)) = result else {
        panic!("expected dispatch, got {result:?}");
    };
    attempt
}

#[test]
fn switching_back_never_reopens_cached_bytes_or_accepts_old_callbacks() {
    let mut fence = SyncFence::default();
    let first = attach(&mut fence, A);
    let first_key = key(&mut fence, first);
    let mut cache = HashMap::from([(first_key, "first")]);
    assert_eq!(key(&mut fence, first), first_key);
    let original = dispatch(&mut fence, first);

    let other = attach(&mut fence, B);
    let other_key = key(&mut fence, other);
    assert_eq!(cache.insert(other_key, "other"), None);
    assert_eq!(fence.prepare(other, WRITE, Some(file(B))), Err(Denied));
    let foreign = dispatch(&mut fence, other);
    assert_eq!(
        fence.resolve(foreign, Some(file(B)), Committed(original)),
        Err(EvidenceMismatch)
    );
    assert_eq!(
        fence.resolve(foreign, Some(file(B)), Committed(foreign)),
        Ok(Confirmed)
    );

    let current = attach(&mut fence, A);
    for stale in [original, foreign] {
        assert_eq!(
            fence.resolve(stale, None, Committed(stale)),
            Err(StaleSession)
        );
        assert_eq!(
            fence.cache_key(stale.session, WRITE.node_id, Some(file(A))),
            Err(StaleSession)
        );
    }
    let current_key = key(&mut fence, current);
    assert!(!cache.contains_key(&current_key));
    let lookup = Attempt {
        session: current,
        ..original
    };
    let live = Some(file(A));
    assert_eq!(fence.prepare(current, WRITE, live), Ok(Verify(lookup)));
    assert_eq!(
        fence.resolve(lookup, live, Present(original)),
        Err(EvidenceMismatch)
    );
    assert_eq!(fence.resolve(lookup, live, Present(lookup)), Ok(Confirmed));
    assert!(!cache.contains_key(&key(&mut fence, current)));
}

#[test]
fn identical_reconnects_and_independent_slots_get_distinct_keys() {
    let mut fence = SyncFence::default();
    let old = attach(&mut fence, A);
    let old_key = key(&mut fence, old);
    let new = attach(&mut fence, A);
    let new_key = key(&mut fence, new);
    assert_ne!(old_key, new_key);
    let mut other = SyncFence::default();
    let parallel = attach(&mut other, A);
    assert_ne!(key(&mut other, parallel), new_key);
    assert_eq!(fence.admit(old, None), Err(StaleSession));
    assert_eq!(
        fence.prepare(parallel, WRITE, Some(file(A))),
        Err(StaleSession)
    );
    let alternate = Grant {
        node_id: Some(i64::MAX),
        ..file(A)
    };
    assert_ne!(
        fence.cache_key(new, i64::MAX, Some(alternate)).unwrap(),
        new_key
    );
    fence.stop();
    assert_eq!(
        fence.cache_key(new, WRITE.node_id, Some(file(A))),
        Err(StaleSession)
    );
}

#[test]
fn malformed_attach_retires_the_previous_session() {
    let mut fence = SyncFence::default();
    for bad in [i64::MIN, -1, 0] {
        for account in [
            Account {
                tenant_id: bad,
                ..ACCOUNT
            },
            Account {
                domain_id: bad,
                ..ACCOUNT
            },
            Account {
                account_id: bad,
                ..ACCOUNT
            },
            Account {
                owner_id: bad,
                ..ACCOUNT
            },
            Account {
                space_id: bad,
                ..ACCOUNT
            },
        ] {
            let old = attach(&mut fence, A);
            assert_eq!(fence.start_attach(Scope { account, ..A }), Err(Denied));
            assert_eq!(fence.prepare(old, WRITE, Some(file(A))), Err(StaleSession));
        }
    }
    for account in [
        Account {
            origin_id: 0,
            ..ACCOUNT
        },
        Account {
            device_id: 0,
            ..ACCOUNT
        },
        Account {
            root_id: 0,
            ..ACCOUNT
        },
    ] {
        assert_eq!(fence.start_attach(Scope { account, ..A }), Err(Denied));
    }
    assert_eq!(
        fence.start_attach(Scope { generation: 0, ..A }),
        Err(Denied)
    );
    assert_eq!(
        fence.start_attach(Scope { acl_epoch: -1, ..A }),
        Err(Denied)
    );
}

#[test]
fn every_identity_component_is_checked_at_admission_and_file_access() {
    let mut fence = SyncFence::default();
    let accounts = [
        Account {
            origin_id: u128::MAX,
            ..ACCOUNT
        },
        Account {
            tenant_id: i64::MAX,
            ..ACCOUNT
        },
        Account {
            domain_id: 1,
            ..ACCOUNT
        },
        B.account,
        Account {
            owner_id: 1,
            ..ACCOUNT
        },
        Account {
            space_id: 1,
            ..ACCOUNT
        },
        Account {
            device_id: 1,
            ..ACCOUNT
        },
        Account {
            root_id: 1,
            ..ACCOUNT
        },
    ];
    for scope in accounts
        .map(|account| Scope { account, ..A })
        .into_iter()
        .chain([
            Scope {
                generation: u64::MAX,
                ..A
            },
            Scope {
                acl_epoch: i64::MAX,
                ..A
            },
        ])
    {
        let session = fence.start_attach(A).unwrap();
        assert_eq!(fence.admit(session, Some(root(scope))), Err(Denied));
        assert_eq!(fence.admit(session, Some(root(A))), Err(StaleSession));
        let session = attach(&mut fence, A);
        assert_eq!(
            fence.cache_key(session, WRITE.node_id, Some(file(scope))),
            Err(Denied)
        );
        assert_eq!(
            fence.prepare(session, WRITE, Some(file(A))),
            Err(StaleSession)
        );
    }
}

#[test]
fn generation_and_acl_floors_survive_switches_without_crossing_accounts() {
    let mut fence = SyncFence::default();
    let first = attach(&mut fence, A);
    let old = dispatch(&mut fence, first);
    let latest = Scope {
        generation: u64::MAX,
        acl_epoch: i64::MAX,
        ..A
    };
    let new = attach(&mut fence, latest);
    assert_eq!(fence.prepare(new, WRITE, Some(file(latest))), Err(Denied));
    assert_eq!(
        fence.prepare(
            new,
            Write {
                scope: latest,
                ..WRITE
            },
            Some(file(latest))
        ),
        Err(OperationConflict)
    );
    assert_eq!(
        fence.resolve(old, Some(file(latest)), Committed(old)),
        Err(StaleSession)
    );
    let initial = Scope {
        generation: 1,
        acl_epoch: 0,
        ..B
    };
    let other = attach(&mut fence, initial);
    assert_eq!(dispatch(&mut fence, other).sequence, 1);
    for stale in [
        Scope {
            generation: A.generation,
            ..latest
        },
        Scope {
            acl_epoch: A.acl_epoch,
            ..latest
        },
    ] {
        let session = fence.start_attach(stale).unwrap();
        assert_eq!(fence.admit(session, Some(root(stale))), Err(Denied));
    }
}

#[test]
fn missing_or_wrong_grants_fail_closed_and_never_widen_access() {
    let mut fence = SyncFence::default();
    for grant in [None, Some(file(A))] {
        let session = fence.start_attach(A).unwrap();
        assert_eq!(fence.admit(session, grant), Err(Denied));
    }
    let pending = fence.start_attach(A).unwrap();
    assert_eq!(fence.prepare(pending, WRITE, Some(file(A))), Err(Denied));
    assert_eq!(fence.admit(pending, Some(root(A))), Err(StaleSession));
    for grant in [
        None,
        Some(root(A)),
        Some(Grant {
            node_id: Some(1),
            ..file(A)
        }),
    ] {
        let session = attach(&mut fence, A);
        assert_eq!(fence.cache_key(session, WRITE.node_id, grant), Err(Denied));
        assert_eq!(
            fence.prepare(session, WRITE, Some(file(A))),
            Err(StaleSession)
        );
    }
    for (cap, access) in [(ReadOnly, ReadWrite), (ReadWrite, ReadOnly)] {
        let session = fence.start_attach(A).unwrap();
        fence
            .admit(
                session,
                Some(Grant {
                    access: cap,
                    ..root(A)
                }),
            )
            .unwrap();
        let live = Some(Grant { access, ..file(A) });
        assert!(fence.cache_key(session, WRITE.node_id, live).is_ok());
        assert_eq!(fence.prepare(session, WRITE, live), Err(Denied));
    }
}

#[test]
fn losing_authority_during_dispatch_cannot_confirm_or_unlock_a_resend() {
    for live in [
        None,
        Some(file(B)),
        Some(Grant {
            access: ReadOnly,
            ..file(A)
        }),
    ] {
        let mut fence = SyncFence::default();
        let session = attach(&mut fence, A);
        let a = dispatch(&mut fence, session);
        assert_eq!(fence.resolve(a, live, Committed(a)), Err(Denied));
        assert_eq!(
            fence.resolve(a, Some(file(A)), Committed(a)),
            Err(StaleSession)
        );
        let next = attach(&mut fence, A);
        assert!(matches!(
            fence.prepare(next, WRITE, Some(file(A))),
            Ok(Verify(_))
        ));
    }
}

#[test]
fn invalid_write_ids_and_empty_digests_never_reserve_an_operation() {
    let mut fence = SyncFence::default();
    for node_id in [i64::MIN, -1, 0] {
        let session = attach(&mut fence, A);
        let live = Some(Grant {
            node_id: Some(node_id),
            ..file(A)
        });
        assert_eq!(
            fence.prepare(session, Write { node_id, ..WRITE }, live),
            Err(Denied)
        );
    }
    let session = attach(&mut fence, A);
    for write in [
        Write {
            operation_id: [0; 16],
            ..WRITE
        },
        Write {
            payload: [0; 32],
            ..WRITE
        },
        Write {
            base_version: Some(0),
            ..WRITE
        },
        Write {
            base_version: Some(-1),
            ..WRITE
        },
    ] {
        assert_eq!(
            fence.prepare(session, write, Some(file(A))),
            Err(InvalidWrite)
        );
    }
    assert_eq!(dispatch(&mut fence, session).sequence, 1);
}

#[test]
fn dropped_receipt_requires_verification_and_confirmation_is_idempotent() {
    let mut fence = SyncFence::default();
    let session = attach(&mut fence, A);
    let a = dispatch(&mut fence, session);
    let live = Some(file(A));
    assert_eq!(fence.resolve(a, live, Absent(a)), Err(EvidenceMismatch));
    for _ in 0..2 {
        assert_eq!(fence.resolve(a, live, Unknown), Ok(PendingVerification));
        assert_eq!(fence.prepare(session, WRITE, live), Ok(Verify(a)));
        assert_eq!(fence.resolve(a, live, Committed(a)), Err(EvidenceMismatch));
    }
    assert_eq!(fence.resolve(a, live, Present(a)), Ok(Confirmed));
    assert_eq!(fence.resolve(a, live, Present(a)), Ok(AlreadyConfirmed));
    assert_eq!(fence.resolve(a, live, Absent(a)), Err(EvidenceMismatch));
    assert_eq!(fence.resolve(a, live, Unknown), Err(EvidenceMismatch));
    assert_eq!(
        fence.prepare(session, WRITE, live),
        Ok(Decision::AlreadyConfirmed)
    );
}

#[test]
fn absent_lookup_reuses_the_operation_but_fences_the_old_attempt() {
    let mut fence = SyncFence::default();
    let session = attach(&mut fence, A);
    let first = dispatch(&mut fence, session);
    let live = Some(file(A));
    // No transport callback at all.
    assert_eq!(fence.prepare(session, WRITE, live), Ok(Verify(first)));
    assert_eq!(fence.resolve(first, live, Absent(first)), Ok(Retryable));
    let next = dispatch(&mut fence, session);
    assert_eq!(
        next,
        Attempt {
            sequence: 2,
            ..first
        }
    );
    assert_eq!(
        fence.resolve(first, live, Committed(first)),
        Err(EvidenceMismatch)
    );
    assert_eq!(
        fence.resolve(next, live, Committed(first)),
        Err(EvidenceMismatch)
    );
    assert_eq!(fence.resolve(next, live, Committed(next)), Ok(Confirmed));
    assert_eq!(
        fence.resolve(next, live, Committed(next)),
        Ok(AlreadyConfirmed)
    );
}

#[test]
fn a_prior_sessions_absence_cannot_authorize_a_retry() {
    let mut fence = SyncFence::default();
    let session = attach(&mut fence, A);
    let original = dispatch(&mut fence, session);
    let live = Some(file(A));
    assert_eq!(
        fence.resolve(original, live, Unknown),
        Ok(PendingVerification)
    );
    assert_eq!(
        fence.resolve(original, live, Absent(original)),
        Ok(Retryable)
    );
    attach(&mut fence, B);
    let session = attach(&mut fence, A);
    let current = Attempt {
        session,
        ..original
    };
    assert_eq!(fence.prepare(session, WRITE, live), Ok(Verify(current)));
    assert_eq!(
        fence.resolve(current, live, Absent(original)),
        Err(EvidenceMismatch)
    );
    assert_eq!(fence.resolve(current, live, Absent(current)), Ok(Retryable));
    assert_eq!(dispatch(&mut fence, session).sequence, 2);
}

#[test]
fn changed_intent_or_mismatched_evidence_cannot_settle_or_retry() {
    let mut fence = SyncFence::default();
    let session = attach(&mut fence, A);
    let a = dispatch(&mut fence, session);
    let live = Some(file(A));
    assert_eq!(fence.resolve(a, live, Unknown), Ok(PendingVerification));
    for write in [
        Write {
            node_id: 1,
            ..WRITE
        },
        Write {
            payload: [1; 32],
            ..WRITE
        },
        Write {
            base_version: None,
            ..WRITE
        },
        Write {
            base_version: Some(i64::MAX),
            ..WRITE
        },
        Write {
            operation_id: [1; 16],
            ..WRITE
        },
    ] {
        let wrong = Attempt { write, ..a };
        if write.operation_id == WRITE.operation_id {
            let grant = Some(Grant {
                node_id: Some(write.node_id),
                ..file(A)
            });
            assert_eq!(fence.prepare(session, write, grant), Err(OperationConflict));
        }
        for evidence in [Present(wrong), Absent(wrong)] {
            assert_eq!(fence.resolve(a, live, evidence), Err(EvidenceMismatch));
        }
    }
    assert_eq!(fence.prepare(session, WRITE, live), Ok(Verify(a)));
}

#[test]
fn journal_capacity_and_sequence_exhaustion_never_evict_or_wrap() {
    let mut fence = SyncFence::default();
    let session = attach(&mut fence, A);
    let live = Some(file(A));
    let original = dispatch(&mut fence, session);
    for id in 1..MAX_OPERATIONS {
        let write = Write {
            operation_id: (id as u128).to_be_bytes(),
            ..WRITE
        };
        assert!(matches!(
            fence.prepare(session, write, live),
            Ok(Dispatch(_))
        ));
    }
    let extra = Write {
        operation_id: [255; 16],
        ..WRITE
    };
    assert_eq!(
        fence.prepare(session, extra, live),
        Err(Refusal::JournalFull)
    );
    assert_eq!(fence.prepare(session, WRITE, live), Ok(Verify(original)));
    assert_eq!(
        fence.resolve(original, live, Absent(original)),
        Ok(Retryable)
    );
    let journal = fence.journals.get_mut(&ACCOUNT).unwrap();
    journal
        .entries
        .get_mut(&WRITE.operation_id)
        .unwrap()
        .attempt
        .sequence = u64::MAX;
    assert_eq!(fence.prepare(session, WRITE, live), Err(Refusal::Exhausted));
    let other = attach(&mut fence, B);
    assert_eq!(dispatch(&mut fence, other).sequence, 1);
}

#[test]
fn debug_outputs_only_type_names_and_decisions() {
    let mut fence = SyncFence::default();
    let session = attach(&mut fence, A);
    let attempt = dispatch(&mut fence, session);
    assert_eq!(
        format!("{ACCOUNT:?} {A:?} {session:?}"),
        "Account(redacted) Scope(redacted) Session(redacted)"
    );
    assert_eq!(
        format!("{:?}", key(&mut fence, session)),
        "CachePartitionKey(redacted)"
    );
    assert_eq!(format!("{:?}", file(A)), "Grant(redacted)");
    assert_eq!(format!("{WRITE:?}"), "Write(redacted)");
    assert_eq!(
        format!("{:?}", Verify(attempt)),
        "Verify(Attempt(redacted))"
    );
}
