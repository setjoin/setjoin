use super::*;
use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
use std::time::Duration;

fn scope() -> Scope {
    Scope {
        binding: Binding {
            tenant_id: 11,
            enrollment: Enrollment::new(ActorId::new(22).unwrap(), 33, 44).unwrap(),
        },
        mailbox: MailboxId::new(55).unwrap(),
        generation: Generation(66),
        epoch: 77,
    }
}

fn allowed(scope: Scope) -> Option<Access> {
    Access::checked(
        scope,
        scope.binding.tenant_id,
        scope.binding.enrollment.owner,
        Some(State::Allowed),
        RemoteWipe::None,
    )
}

fn live() -> Option<Access> {
    allowed(scope())
}

fn changes() -> [Scope; 7] {
    let mut cases = [scope(); 7];
    let owner = scope().binding.enrollment.owner;
    cases[0].binding.tenant_id += 1;
    cases[1].binding.enrollment = Enrollment::new(ActorId::new(23).unwrap(), 33, 44).unwrap();
    cases[2].binding.enrollment = Enrollment::new(owner, 34, 44).unwrap();
    cases[3].binding.enrollment = Enrollment::new(owner, 33, 45).unwrap();
    cases[4].mailbox = MailboxId::new(56).unwrap();
    cases[5].generation = Generation(67);
    cases[6].epoch = 78;
    cases
}

fn delta(base: Cursor, operation_id: u64) -> Delta {
    Delta {
        base,
        operation_id,
        digest: Digest([17; 32]),
    }
}

fn pending(guard: &mut SyncGuard, item: Delta) -> Cursor {
    match guard.enqueue(live(), item).unwrap() {
        Admission::Pending(cursor) => cursor,
        other => panic!("unexpected admission {other:?}"),
    }
}

fn send(guard: &mut SyncGuard, now: Instant) -> Attempt {
    match guard.resume(live(), now).unwrap() {
        Dispatch::Send(attempt) => attempt,
        other => panic!("unexpected dispatch {other:?}"),
    }
}

fn queued() -> (SyncGuard, Delta, Cursor) {
    let mut guard = SyncGuard::start(live(), 0).unwrap();
    let first = delta(guard.checkpoint(live()).unwrap(), 1);
    let next = pending(&mut guard, first);
    (guard, first, next)
}

#[test]
fn authority_requires_positive_identity_exact_owner_and_both_generations() {
    let s = scope();
    let owner = s.binding.enrollment.owner;
    let check = |s, tenant, actor| {
        Access::checked(s, tenant, actor, Some(State::Allowed), RemoteWipe::None)
    };
    assert!(matches!(SyncGuard::start(None, 0), Err(Denial::Stopped)));
    for invalid in [i64::MIN, -1, 0] {
        let mut bad = s;
        bad.binding.tenant_id = invalid;
        assert!(check(bad, invalid, owner).is_none());
        assert!(ActorId::new(invalid).is_err());
        assert!(MailboxId::new(invalid).is_err());
        assert!(Enrollment::new(owner, invalid, 1).is_none());
    }
    assert!(check(s, 12, owner).is_none());
    assert!(check(s, 11, ActorId::new(23).unwrap()).is_none());
    assert!(Enrollment::new(owner, 33, 0).is_none());
    assert!(allowed(Scope { epoch: 0, ..s }).is_none());
    assert!(allowed(Scope {
        generation: Generation(0),
        ..s
    })
    .is_none());
}

#[test]
fn denied_posture_or_any_wipe_stops_even_an_outstanding_receipt() {
    let s = scope();
    let check = |state, wipe| Access::checked(s, 11, s.binding.enrollment.owner, state, wipe);
    for state in [
        None,
        Some(State::Quarantined),
        Some(State::Blocked),
        Some(State::Revoked),
        Some(State::WipeRequested(None)),
        Some(State::WipeAcknowledged(WipeLevel::Account)),
        Some(State::WipeExecuted(WipeLevel::Device)),
    ] {
        let (mut guard, item, _) = queued();
        let attempt = send(&mut guard, Instant::now());
        let denied = check(state, RemoteWipe::None);
        assert_eq!(guard.confirm(denied, attempt, item), Err(Denial::Stopped));
        assert!(guard.0.is_none());
        assert_eq!(guard.confirm(live(), attempt, item), Err(Denial::Stopped));
    }
    for wipe in [RemoteWipe::Pending, RemoteWipe::Acked, RemoteWipe::Wiped] {
        let (mut guard, _, _) = queued();
        let denied = check(Some(State::Allowed), wipe);
        assert_eq!(guard.resume(denied, Instant::now()), Err(Denial::Stopped));
        assert!(guard.0.is_none());
    }
}

#[test]
fn offline_fifo_resumes_only_at_confirmed_cursor_and_deduplicates_lost_receipts() {
    let now = Instant::now();
    let (mut guard, first, next) = queued();
    let second = delta(next, 9);
    let end = pending(&mut guard, second);
    assert_eq!(pending(&mut guard, first), next);
    assert_eq!(guard.checkpoint(live()), Ok(first.base));
    let a = send(&mut guard, now);
    assert_eq!(a.delta(), first);
    for _ in 0..2 {
        assert_eq!(guard.resume(live(), now), Ok(Dispatch::Lookup(a)));
        assert_eq!(guard.checkpoint(live()), Ok(first.base));
    }
    assert_eq!(guard.confirm(live(), a, first), Ok(next));
    let b = send(&mut guard, now);
    assert_eq!(b.delta(), second);
    assert_eq!(guard.enqueue(live(), first), Ok(Admission::Committed(next)));
    assert_eq!(guard.confirm(live(), a, first), Ok(next));
    assert_eq!(guard.resume(live(), now), Ok(Dispatch::Lookup(b)));
    assert_eq!(guard.confirm(live(), b, second), Ok(end));
    assert_eq!(end.position(), 2);
    assert_eq!(guard.confirm(live(), a, first), Err(Denial::WrongAttempt));
    assert_eq!(guard.enqueue(live(), first), Err(Denial::Conflict));
    assert_eq!(guard.checkpoint(live()), Ok(end));
    assert_eq!(guard.resume(live(), now), Ok(Dispatch::Idle));
}

#[test]
fn throttle_blocks_until_deadline_and_late_replies_cannot_replace_retry() {
    let now = Instant::now();
    let deadline = now.checked_add(Duration::from_secs(5)).unwrap();
    let (mut guard, first, next) = queued();
    let original = send(&mut guard, now);
    guard.retry_after(live(), original, deadline).unwrap();
    assert_eq!(
        guard.retry_after(live(), original, now),
        Err(Denial::WrongAttempt)
    );
    assert_eq!(pending(&mut guard, first), next);
    assert_eq!(guard.resume(live(), now), Ok(Dispatch::Throttled(deadline)));
    assert_eq!(guard.checkpoint(live()), Ok(first.base));
    let retry = send(&mut guard, deadline);
    assert_ne!(original, retry);
    assert_eq!(retry.delta(), first);
    assert_eq!(
        guard.confirm(live(), original, first),
        Err(Denial::WrongAttempt)
    );
    assert_eq!(
        guard.retry_after(live(), original, now),
        Err(Denial::WrongAttempt)
    );
    assert_eq!(guard.confirm(live(), retry, first), Ok(next));
    assert_eq!(
        guard.confirm(live(), original, first),
        Err(Denial::WrongAttempt)
    );
}

#[test]
fn live_scope_change_is_terminal_even_during_backoff_or_replay() {
    let now = Instant::now();
    for changed in changes() {
        let (mut guard, _, next) = queued();
        pending(&mut guard, delta(next, 2));
        let attempt = send(&mut guard, now);
        let deadline = now.checked_add(Duration::from_secs(1)).unwrap();
        guard.retry_after(live(), attempt, deadline).unwrap();
        assert_eq!(guard.resume(allowed(changed), now), Err(Denial::Stopped));
        assert!(guard.0.is_none());
        assert_eq!(guard.resume(live(), deadline), Err(Denial::Stopped));

        let (mut guard, first, _) = queued();
        let attempt = send(&mut guard, now);
        guard.confirm(live(), attempt, first).unwrap();
        assert_eq!(guard.enqueue(allowed(changed), first), Err(Denial::Stopped));
        assert_eq!(guard.checkpoint(live()), Err(Denial::Stopped));
    }
}

#[test]
fn foreign_or_stale_cursor_and_attempt_cannot_disturb_current_queue() {
    let now = Instant::now();
    let (mut guard, first, next) = queued();
    let attempt = send(&mut guard, now);
    for other in changes() {
        let mut foreign = SyncGuard::start(allowed(other), 0).unwrap();
        let replay = delta(foreign.checkpoint(allowed(other)).unwrap(), 1);
        assert_eq!(guard.enqueue(live(), replay), Err(Denial::WrongCursor));
        foreign.enqueue(allowed(other), replay).unwrap();
        let Dispatch::Send(wrong) = foreign.resume(allowed(other), now).unwrap() else {
            panic!("expected send");
        };
        assert_eq!(
            guard.confirm(live(), wrong, replay),
            Err(Denial::WrongAttempt)
        );
        assert_eq!(
            guard.confirm(live(), attempt, replay),
            Err(Denial::Conflict)
        );
        assert_eq!(
            guard.retry_after(live(), wrong, now),
            Err(Denial::WrongAttempt)
        );
    }
    assert_eq!(guard.confirm(live(), attempt, first), Ok(next));
}

#[test]
fn switching_back_requires_a_fresh_queue_and_rejects_pre_switch_work() {
    let (mut old, first, _) = queued();
    let now = Instant::now();
    let outstanding = send(&mut old, now);
    let switched = Scope {
        mailbox: MailboxId::new(56).unwrap(),
        ..scope()
    };
    assert_eq!(old.checkpoint(allowed(switched)), Err(Denial::Stopped));
    assert_eq!(old.checkpoint(live()), Err(Denial::Stopped));

    let returned = Scope {
        epoch: 79,
        ..scope()
    };
    let mut fresh = SyncGuard::start(allowed(returned), 0).unwrap();
    assert_eq!(
        fresh.enqueue(allowed(returned), first),
        Err(Denial::WrongCursor)
    );
    let current = delta(fresh.checkpoint(allowed(returned)).unwrap(), 1);
    fresh.enqueue(allowed(returned), current).unwrap();
    let Dispatch::Send(attempt) = fresh.resume(allowed(returned), now).unwrap() else {
        panic!("expected send");
    };
    assert_eq!(
        fresh.confirm(allowed(returned), outstanding, first),
        Err(Denial::WrongAttempt)
    );
    assert_eq!(
        fresh
            .confirm(allowed(returned), attempt, current)
            .unwrap()
            .position(),
        1
    );
}

#[test]
fn invalid_conflicting_and_noncontiguous_deltas_leave_progress_unchanged() {
    let (mut guard, first, next) = queued();
    let changed = Delta {
        digest: Digest([18; 32]),
        ..first
    };
    let empty = Delta {
        digest: Digest([0; 32]),
        ..first
    };
    let gap = Cursor {
        position: 2,
        ..next
    };
    for (item, error) in [
        (empty, Denial::InvalidDelta),
        (delta(next, 0), Denial::InvalidDelta),
        (changed, Denial::Conflict),
        (delta(next, 1), Denial::Conflict),
        (delta(first.base, 2), Denial::WrongCursor),
        (delta(gap, 2), Denial::WrongCursor),
    ] {
        assert_eq!(guard.enqueue(live(), item), Err(error));
    }
    let attempt = send(&mut guard, Instant::now());
    for receipt in [changed, delta(first.base, 2), delta(next, 1)] {
        assert_eq!(
            guard.confirm(live(), attempt, receipt),
            Err(Denial::Conflict)
        );
    }
    assert_eq!(guard.checkpoint(live()), Ok(first.base));
    assert_eq!(guard.confirm(live(), attempt, first), Ok(next));
    assert_eq!(guard.enqueue(live(), changed), Err(Denial::Conflict));
    assert_eq!(guard.enqueue(live(), delta(next, 1)), Err(Denial::Conflict));
}

#[test]
fn queue_bound_includes_in_flight_and_never_evicts_the_head() {
    let (mut guard, first, mut tail) = queued();
    let attempt = send(&mut guard, Instant::now());
    for id in 2..=MAX_PENDING as u64 {
        tail = pending(&mut guard, delta(tail, id));
    }
    let extra = delta(tail, u64::MAX);
    assert_eq!(guard.enqueue(live(), extra), Err(Denial::Full));
    assert_eq!(pending(&mut guard, first).position(), 1);
    guard.confirm(live(), attempt, first).unwrap();
    assert_eq!(
        pending(&mut guard, extra).position(),
        MAX_PENDING as u64 + 1
    );
}

#[test]
fn positions_and_attempt_numbers_never_wrap() {
    let mut guard = SyncGuard::start(live(), u64::MAX - 1).unwrap();
    let first = delta(guard.checkpoint(live()).unwrap(), 1);
    let end = pending(&mut guard, first);
    assert_eq!(end.position(), u64::MAX);
    assert_eq!(guard.enqueue(live(), delta(end, 2)), Err(Denial::Exhausted));
    guard.0.as_mut().unwrap().attempts = u64::MAX;
    assert_eq!(guard.resume(live(), Instant::now()), Err(Denial::Exhausted));
    assert_eq!(guard.checkpoint(live()), Ok(first.base));
}

#[test]
fn stop_clears_pending_work_and_precedes_attempt_validation() {
    let (mut guard, first, _) = queued();
    let now = Instant::now();
    let attempt = send(&mut guard, now);
    assert_eq!(guard.retry_after(None, attempt, now), Err(Denial::Stopped));
    guard.stop();
    assert!(guard.0.is_none());
    assert_eq!(guard.enqueue(live(), first), Err(Denial::Stopped));
    assert_eq!(guard.confirm(live(), attempt, first), Err(Denial::Stopped));
    assert_eq!(guard.resume(live(), now), Err(Denial::Stopped));
}

#[test]
fn diagnostics_hide_identity_cursor_operation_and_digest() {
    let (mut guard, first, _) = queued();
    let attempt = send(&mut guard, Instant::now());
    assert_eq!(format!("{guard:?}"), "SyncGuard([redacted])");
    assert_eq!(format!("{:?}", live().unwrap()), "Access([redacted])");
    assert_eq!(format!("{:?}", first.base), "Cursor([redacted])");
    assert_eq!(format!("{first:?}"), "Delta([redacted])");
    assert_eq!(
        format!("{:?}", Dispatch::Lookup(attempt)),
        "Lookup(Attempt([redacted]))"
    );
}
