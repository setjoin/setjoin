use super::*;
use serde_json::json;

const SCOPE: Scope = Scope {
    tenant_id: 101,
    owner_id: 202,
    originator_id: 303,
    originator_generation: 404,
};
const RECEIPT: EnqueueReceipt = EnqueueReceipt {
    id: 505,
    coalesced: false,
};
const CLAIM: Lease = Lease {
    scope: SCOPE,
    item_id: RECEIPT.id,
    worker_id: 606,
    generation: 1,
};
const NEXT: Lease = Lease {
    generation: 2,
    ..CLAIM
};

fn request(limit: i32) -> WorkRequest {
    WorkRequest::new(
        "report.ready",
        json!({"details": {"value": "sensitive"}, "version": 1}),
    )
    .with_idempotency_key("unique-key")
    .with_max_attempts(limit)
}

fn guard(limit: i32) -> Result<OutboxGuard, GuardError> {
    OutboxGuard::from_commit(SCOPE, Some(RECEIPT), &request(limit))
}

fn allow(lease: Lease, checked_at: i64) -> Authorization {
    Authorization {
        lease,
        checked_at,
        allowed: true,
    }
}

fn other_scopes(value: i64) -> [Scope; 4] {
    [
        Scope {
            tenant_id: value,
            ..SCOPE
        },
        Scope {
            owner_id: value,
            ..SCOPE
        },
        Scope {
            originator_id: value,
            ..SCOPE
        },
        Scope {
            originator_generation: value,
            ..SCOPE
        },
    ]
}

fn other_leases() -> impl Iterator<Item = Lease> {
    other_scopes(999)
        .into_iter()
        .map(|scope| Lease { scope, ..CLAIM })
        .chain([
            Lease {
                item_id: 999,
                ..CLAIM
            },
            Lease {
                worker_id: 999,
                ..CLAIM
            },
            NEXT,
        ])
}

fn handoff(result: Settlement) -> Result<DeadLetterHandoff, GuardError> {
    match result {
        Settlement::DeadLettered(letter) => Ok(letter),
        _ => Err(GuardError::InvalidState),
    }
}

#[test]
fn requires_confirmed_original_and_positive_identity() {
    let req = request(1);
    for receipt in [
        None,
        Some(EnqueueReceipt {
            coalesced: true,
            ..RECEIPT
        }),
    ] {
        assert!(matches!(
            OutboxGuard::from_commit(SCOPE, receipt, &req),
            Err(GuardError::UnconfirmedCommit)
        ));
    }
    for value in [i64::MIN, -1, 0] {
        let receipt = EnqueueReceipt {
            id: value,
            ..RECEIPT
        };
        assert!(matches!(
            OutboxGuard::from_commit(SCOPE, Some(receipt), &req),
            Err(GuardError::InvalidScope)
        ));
        for scope in other_scopes(value) {
            assert!(matches!(
                OutboxGuard::from_commit(scope, Some(RECEIPT), &req),
                Err(GuardError::InvalidScope)
            ));
        }
    }
}

#[test]
fn enforces_queue_and_key_bounds() {
    let invalid = |req: WorkRequest| {
        assert!(matches!(
            OutboxGuard::from_commit(SCOPE, Some(RECEIPT), &req),
            Err(GuardError::InvalidEvent)
        ));
    };
    for limit in [-1, 0, MAX_ATTEMPTS + 1, i32::MAX] {
        invalid(request(limit));
    }
    invalid(WorkRequest {
        idempotency_key: None,
        ..request(1)
    });
    for key in [
        "",
        " ",
        " leading",
        "trailing ",
        "a\nb",
        "a\0b",
        &"x".repeat(257),
    ] {
        invalid(request(1).with_idempotency_key(key));
    }
    for kind in ["", "9bad", "Bad", "a/b", &"a".repeat(129)] {
        invalid(WorkRequest {
            kind: kind.into(),
            ..request(1)
        });
    }
    for payload in [Value::Null, json!([]), json!({"x": "a".repeat(65_529)})] {
        invalid(WorkRequest {
            payload,
            ..request(1)
        });
    }
    let boundary = WorkRequest {
        kind: "a".repeat(128),
        payload: json!({"x": "a".repeat(65_528)}),
        ..request(MAX_ATTEMPTS).with_idempotency_key("x".repeat(256))
    };
    assert!(OutboxGuard::from_commit(SCOPE, Some(RECEIPT), &boundary).is_ok());
}

#[test]
fn replay_binds_scope_kind_key_and_json_without_resetting_budget() -> Result<(), GuardError> {
    let mut row = guard(1)?;
    row.claim(CLAIM, 10, 10)?;
    let mut req = request(MAX_ATTEMPTS);
    req.payload = json!({"version": 1, "details": {"value": "sensitive"}});
    let replay = EnqueueReceipt {
        coalesced: true,
        ..RECEIPT
    };
    assert_eq!(row.deduplicate(SCOPE, &req), Ok(replay));
    for scope in other_scopes(999) {
        assert_eq!(row.deduplicate(scope, &req), Err(GuardError::InvalidScope));
    }
    for mismatch in [
        request(1).with_idempotency_key("Unique-key"),
        WorkRequest {
            kind: "report.sent".into(),
            ..request(1)
        },
    ] {
        assert_eq!(
            row.deduplicate(SCOPE, &mismatch),
            Err(GuardError::KeyMismatch)
        );
    }
    req.payload["details"]["value"] = json!("other");
    assert_eq!(
        row.deduplicate(SCOPE, &req),
        Err(GuardError::PayloadConflict)
    );
    let letter = handoff(row.settle(CLAIM, 11, Outcome::TransientFailure)?)?;
    assert_eq!(letter.max_attempts(), 1);
    assert_eq!(letter.event().payload(), &request(1).payload);
    assert_eq!(row.deduplicate(SCOPE, &request(1)), Ok(replay));
    assert_eq!(row.claim(NEXT, 12, 1), Err(GuardError::InvalidState));
    Ok(())
}

#[test]
fn malformed_claims_cannot_consume_an_attempt() -> Result<(), GuardError> {
    let mut row = guard(1)?;
    for lease in other_leases()
        .filter(|lease| lease.worker_id != 999)
        .chain([
            Lease {
                generation: i32::MAX,
                ..CLAIM
            },
            Lease {
                worker_id: 0,
                ..CLAIM
            },
            Lease {
                worker_id: -1,
                ..CLAIM
            },
            Lease {
                generation: 0,
                ..CLAIM
            },
            Lease {
                generation: -1,
                ..CLAIM
            },
        ])
    {
        assert_eq!(row.claim(lease, 1, 1), Err(GuardError::InvalidLease));
    }
    for (now, ttl) in [
        (-1, 1),
        (1, -1),
        (1, 0),
        (1, MAX_LEASE_SECS + 1),
        (i64::MAX, 1),
    ] {
        assert_eq!(row.claim(CLAIM, now, ttl), Err(GuardError::InvalidLease));
    }
    row.claim(CLAIM, i64::MAX - MAX_LEASE_SECS, MAX_LEASE_SECS)?;
    let letter = handoff(row.reclaim_expired(CLAIM, i64::MAX)?)?;
    assert_eq!(letter.attempts(), 1);
    Ok(())
}

#[test]
fn every_transition_fences_the_exact_lease() -> Result<(), GuardError> {
    let mut row = guard(2)?;
    row.claim(CLAIM, 10, 5)?;
    assert_eq!(row.claim(NEXT, 10, 1), Err(GuardError::InvalidState));
    let mut checks = 0;
    for other in other_leases() {
        let result = row.dispatch(
            other,
            10,
            || {
                checks += 1;
                Some(allow(other, 10))
            },
            |_| (),
        );
        assert_eq!(result, Err(GuardError::LeaseLost));
        for outcome in [
            Outcome::Delivered,
            Outcome::Poison,
            Outcome::TransientFailure,
        ] {
            assert_eq!(row.settle(other, 10, outcome), Err(GuardError::LeaseLost));
        }
        assert_eq!(row.reclaim_expired(other, 15), Err(GuardError::LeaseLost));
    }
    assert_eq!(checks, 0);
    assert_eq!(
        row.settle(CLAIM, 9, Outcome::Poison),
        Err(GuardError::LeaseLost)
    );
    assert_eq!(
        row.settle(CLAIM, 10, Outcome::Delivered),
        Err(GuardError::InvalidState)
    );
    assert_eq!(row.reclaim_expired(CLAIM, 14), Err(GuardError::LeaseLost));
    assert_eq!(row.reclaim_expired(CLAIM, 15)?, Settlement::Retry);
    assert_eq!(row.claim(CLAIM, 15, 1), Err(GuardError::InvalidLease));
    assert_eq!(row.claim(NEXT, 14, 1), Err(GuardError::InvalidLease));
    row.claim(NEXT, 15, 1)?;
    assert_eq!(
        row.settle(CLAIM, 15, Outcome::Poison),
        Err(GuardError::LeaseLost)
    );
    assert_eq!(row.reclaim_expired(CLAIM, 16), Err(GuardError::LeaseLost));
    let letter = handoff(row.reclaim_expired(NEXT, 16)?)?;
    assert_eq!(letter.reason(), DeadLetterReason::LeaseExpired);
    assert_eq!(letter.attempts(), 2);
    assert_eq!(letter.lease(), NEXT);
    assert_eq!(row.reclaim_expired(NEXT, 16), Err(GuardError::InvalidState));
    Ok(())
}

#[test]
fn expiry_is_exclusive_and_clock_rollback_cannot_restore_a_lease() -> Result<(), GuardError> {
    let mut row = guard(1)?;
    row.claim(CLAIM, 10, 1)?;
    for now in [11, 10] {
        assert_eq!(
            row.dispatch(CLAIM, now, || Some(allow(CLAIM, now)), |_| ()),
            Err(GuardError::LeaseLost)
        );
        assert_eq!(
            row.settle(CLAIM, now, Outcome::Poison),
            Err(GuardError::LeaseLost)
        );
    }
    handoff(row.reclaim_expired(CLAIM, 11)?)?;
    Ok(())
}

#[test]
fn missing_revoked_stale_future_or_wrong_authority_pauses() -> Result<(), GuardError> {
    let mut sends = 0;
    for evidence in other_leases().map(|lease| Some(allow(lease, 11))).chain([
        None,
        Some(Authorization {
            allowed: false,
            ..allow(CLAIM, 11)
        }),
        Some(allow(CLAIM, 10)),
        Some(allow(CLAIM, 12)),
    ]) {
        let mut row = guard(3)?;
        row.claim(CLAIM, 10, 5)?;
        let result = row.dispatch(CLAIM, 11, || evidence, |_| sends += 1);
        assert_eq!(result, Err(GuardError::Paused));
        assert_eq!(
            row.dispatch(CLAIM, 11, || Some(allow(CLAIM, 11)), |_| sends += 1),
            Err(GuardError::InvalidState)
        );
        assert_eq!(
            row.settle(CLAIM, 11, Outcome::Poison),
            Err(GuardError::InvalidState)
        );
        assert_eq!(
            row.reclaim_expired(CLAIM, 15),
            Err(GuardError::InvalidState)
        );
        assert_eq!(row.claim(NEXT, 15, 1), Err(GuardError::InvalidState));
    }
    assert_eq!(sends, 0);
    Ok(())
}

#[test]
fn retry_requires_new_authority_even_for_same_worker() -> Result<(), GuardError> {
    let mut row = guard(2)?;
    let mut sends = 0;
    row.claim(CLAIM, 10, 5)?;
    row.dispatch(CLAIM, 10, || Some(allow(CLAIM, 10)), |_| sends += 1)?;
    assert_eq!(
        row.settle(CLAIM, 10, Outcome::TransientFailure)?,
        Settlement::Retry
    );
    row.claim(NEXT, 10, 5)?;
    assert_eq!(
        row.dispatch(NEXT, 10, || Some(allow(CLAIM, 10)), |_| sends += 1),
        Err(GuardError::Paused)
    );
    assert_eq!(sends, 1);
    Ok(())
}

#[test]
fn late_completion_cannot_settle_a_retry_by_another_worker() -> Result<(), GuardError> {
    let mut row = guard(2)?;
    row.claim(CLAIM, 10, 1)?;
    let key = row.dispatch(
        CLAIM,
        10,
        || Some(allow(CLAIM, 10)),
        |event| event.key().to_owned(),
    )?;
    assert_eq!(
        row.settle(CLAIM, 11, Outcome::Delivered),
        Err(GuardError::LeaseLost)
    );
    assert_eq!(row.reclaim_expired(CLAIM, 11)?, Settlement::Retry);
    let peer = Lease {
        worker_id: 707,
        ..NEXT
    };
    row.claim(peer, 11, 2)?;
    row.dispatch(
        peer,
        11,
        || Some(allow(peer, 11)),
        |event| assert_eq!(event.key(), key),
    )?;
    assert_eq!(
        row.settle(CLAIM, 12, Outcome::Delivered),
        Err(GuardError::LeaseLost)
    );
    assert_eq!(
        row.settle(peer, 12, Outcome::Delivered)?,
        Settlement::Delivered
    );
    Ok(())
}

#[test]
fn sends_once_then_settles_once() -> Result<(), GuardError> {
    let mut row = guard(1)?;
    row.claim(CLAIM, 10, 5)?;
    let mut sends = 0;
    row.dispatch(
        CLAIM,
        14,
        || Some(allow(CLAIM, 14)),
        |event| {
            assert_eq!(event.kind(), "report.ready");
            assert_eq!(event.key(), "unique-key");
            assert_eq!(event.payload(), &request(1).payload);
            sends += 1;
        },
    )?;
    assert_eq!(
        row.dispatch(CLAIM, 14, || Some(allow(CLAIM, 14)), |_| sends += 1),
        Err(GuardError::InvalidState)
    );
    assert_eq!(sends, 1);
    assert_eq!(
        row.settle(CLAIM, 14, Outcome::Delivered)?,
        Settlement::Delivered
    );
    assert_eq!(
        row.settle(CLAIM, 14, Outcome::Delivered),
        Err(GuardError::InvalidState)
    );
    assert_eq!(row.claim(NEXT, 15, 1), Err(GuardError::InvalidState));
    Ok(())
}

#[test]
fn retry_budget_is_inclusive_and_never_reopens() -> Result<(), GuardError> {
    let mut row = guard(MAX_ATTEMPTS)?;
    for generation in 1..=MAX_ATTEMPTS {
        let lease = Lease {
            generation,
            ..CLAIM
        };
        let now = i64::from(generation);
        row.claim(lease, now, 1)?;
        let result = row.settle(lease, now, Outcome::TransientFailure)?;
        if generation < MAX_ATTEMPTS {
            assert_eq!(result, Settlement::Retry);
        } else {
            let letter = handoff(result)?;
            assert_eq!(letter.reason(), DeadLetterReason::RetriesExhausted);
            assert_eq!(letter.attempts(), MAX_ATTEMPTS);
            assert_eq!(letter.max_attempts(), MAX_ATTEMPTS);
        }
    }
    let extra = Lease {
        generation: MAX_ATTEMPTS + 1,
        ..CLAIM
    };
    assert_eq!(row.claim(extra, 101, 1), Err(GuardError::InvalidState));
    Ok(())
}

#[test]
fn poison_freezes_original_handoff_and_redacts_debug() -> Result<(), GuardError> {
    let mut req = request(3);
    let mut row = OutboxGuard::from_commit(SCOPE, Some(RECEIPT), &req)?;
    req.payload = json!({});
    req.idempotency_key = None;
    row.claim(CLAIM, 10, 5)?;
    let letter = handoff(row.settle(CLAIM, 11, Outcome::Poison)?)?;
    assert_eq!(letter.reason(), DeadLetterReason::Poison);
    assert_eq!(letter.failed_at(), 11);
    assert_eq!(letter.lease(), CLAIM);
    assert_eq!((letter.attempts(), letter.max_attempts()), (1, 3));
    assert_eq!(letter.event().payload(), &request(3).payload);
    assert_eq!(letter.event().key(), "unique-key");
    assert_ne!(letter.event().payload(), &req.payload);
    assert_ne!(Some(letter.event().key()), req.idempotency_key.as_deref());
    assert_eq!(
        row.settle(CLAIM, 11, Outcome::Poison),
        Err(GuardError::InvalidState)
    );
    assert_eq!(row.claim(NEXT, 11, 1), Err(GuardError::InvalidState));
    let debug = format!(
        "{row:?} {letter:?} {:?} {SCOPE:?} {CLAIM:?} {:?}",
        letter.event(),
        allow(CLAIM, 11)
    );
    for sensitive in [
        "report.ready",
        "unique-key",
        "sensitive",
        "101",
        "202",
        "303",
        "404",
        "505",
        "606",
    ] {
        assert!(!debug.contains(sensitive));
    }
    Ok(())
}
