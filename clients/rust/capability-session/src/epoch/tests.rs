use super::*;
use guard_core::securestore::fake::FakeSecureStore;
use std::sync::Weak;

const FIRST: SessionScope = SessionScope {
    tenant_id: 11,
    owner_id: 22,
    token_id: 33,
    generation: 1,
};
const NEXT: SessionScope = SessionScope {
    generation: 2,
    ..FIRST
};

fn open(session: &mut CapabilitySession, scope: SessionScope) -> Result<(), SessionError> {
    session.open_scoped_keystore(
        scope,
        i64::MAX,
        ":memory:".into(),
        &FakeSecureStore::new(),
        "open",
    )
}

fn cached(session: &mut CapabilitySession) -> (Weak<GuardCore>, Weak<OfflineCore>) {
    open(session, FIRST).unwrap();
    assert!(session.offline.is_none());
    session.scoped_offline(FIRST).unwrap();
    handles(session)
}

fn unlock() -> Result<Arc<GuardCore>, SessionError> {
    CapabilitySession::unlock(":memory:".into(), &FakeSecureStore::new(), "open")
}

fn cached_at(session: &mut CapabilitySession, now: i64) -> (Weak<GuardCore>, Weak<OfflineCore>) {
    session.install(FIRST, 100, || Some(now), unlock).unwrap();
    session.cached_offline().unwrap();
    handles(session)
}

fn handles(session: &CapabilitySession) -> (Weak<GuardCore>, Weak<OfflineCore>) {
    (
        Arc::downgrade(session.guard.as_ref().unwrap()),
        Arc::downgrade(session.offline.as_ref().unwrap()),
    )
}

fn assert_retired((guard, offline): (Weak<GuardCore>, Weak<OfflineCore>)) {
    assert!(offline.upgrade().is_none());
    assert!(guard.upgrade().is_none());
}

fn assert_denied(session: &mut CapabilitySession, scope: SessionScope) {
    assert!(matches!(
        session.scoped_guard(scope),
        Err(SessionError::Locked)
    ));
    assert!(matches!(
        session.scoped_offline(scope),
        Err(SessionError::Locked)
    ));
    assert!(matches!(session.revoke(scope), Err(SessionError::Locked)));
}

#[test]
fn scope_is_redacted_and_every_identifier_must_be_positive() {
    assert_eq!(format!("{FIRST:?}"), "SessionScope([redacted])");
    for id in [i64::MIN, -1, 0] {
        for scope in [
            SessionScope {
                tenant_id: id,
                ..FIRST
            },
            SessionScope {
                owner_id: id,
                ..FIRST
            },
            SessionScope {
                token_id: id,
                ..FIRST
            },
            SessionScope {
                generation: id,
                ..FIRST
            },
        ] {
            let mut session = CapabilitySession::default();
            assert!(matches!(
                open(&mut session, scope),
                Err(SessionError::Locked)
            ));
            assert_denied(&mut session, scope);
            assert!(session.guard.is_none() && session.offline.is_none());
            if scope.generation > 0 {
                assert!(matches!(
                    session.open_keystore(":memory:".into(), &FakeSecureStore::new(), "open"),
                    Err(SessionError::Locked)
                ));
                assert!(matches!(
                    open(&mut session, FIRST),
                    Err(SessionError::Locked)
                ));
            }
        }
    }
}

#[test]
fn only_the_exact_scope_can_use_or_revoke_cached_cores() {
    let mut session = CapabilitySession::default();
    assert_denied(&mut session, FIRST);
    let (guard, offline) = cached(&mut session);
    for other in [
        SessionScope {
            tenant_id: 12,
            ..FIRST
        },
        SessionScope {
            owner_id: 23,
            ..FIRST
        },
        SessionScope {
            token_id: 34,
            ..FIRST
        },
        NEXT,
    ] {
        assert_denied(&mut session, other);
    }
    assert!(std::ptr::eq(
        session.scoped_guard(FIRST).unwrap(),
        guard.as_ptr()
    ));
    assert!(std::ptr::eq(
        session.scoped_offline(FIRST).unwrap(),
        offline.as_ptr()
    ));
}

#[test]
fn first_scoped_open_retires_legacy_cores_even_on_invalid_input() {
    for generation in [0, 1] {
        let mut session = CapabilitySession::default();
        session
            .open_keystore(":memory:".into(), &FakeSecureStore::new(), "open")
            .unwrap();
        assert!(session.is_unlocked());
        session.offline_core().unwrap();
        let old = handles(&session);
        let result = open(
            &mut session,
            SessionScope {
                generation,
                ..FIRST
            },
        );
        assert_eq!(result.is_ok(), generation == 1);
        assert_retired(old);
        assert!(!session.is_unlocked());
        assert!(session.offline.is_none());
    }
}

#[test]
fn invalid_first_generation_blocks_legacy_unlock_without_consuming_generation_one() {
    for generation in [i64::MIN, -1, 0] {
        let mut session = CapabilitySession::default();
        let invalid = SessionScope {
            generation,
            ..FIRST
        };
        assert!(matches!(
            open(&mut session, invalid),
            Err(SessionError::Locked)
        ));
        assert!(matches!(
            session.open_keystore(":memory:".into(), &FakeSecureStore::new(), "open"),
            Err(SessionError::Locked)
        ));
        open(&mut session, FIRST).unwrap();
        assert!(session.scoped_guard(FIRST).is_ok());
    }
}

#[test]
fn scoped_mode_blocks_unscoped_handles_and_cannot_be_downgraded() {
    let mut session = CapabilitySession::default();
    let old = cached(&mut session);
    assert!(!session.is_unlocked());
    assert!(session.guard_core_if_unlocked().is_none());
    assert!(matches!(session.guard_core(), Err(SessionError::Locked)));
    assert!(matches!(session.offline_core(), Err(SessionError::Locked)));
    assert_eq!(session.secure_get("missing".into()).unwrap(), None);
    assert!(matches!(
        session.secure_remove("missing".into()),
        Err(SessionError::Locked)
    ));
    assert!(matches!(
        session.open_keystore(":memory:".into(), &FakeSecureStore::new(), "open"),
        Err(SessionError::Locked)
    ));
    assert_retired(old);
    assert_denied(&mut session, FIRST);
    assert!(open(&mut session, FIRST).is_err());
}

#[test]
fn revoke_drops_both_cores_and_same_owner_relogin_needs_a_new_generation() {
    let mut session = CapabilitySession::default();
    let old = cached(&mut session);
    session.revoke(FIRST).unwrap();
    assert_retired(old);
    assert_denied(&mut session, FIRST);
    assert!(open(&mut session, FIRST).is_err());
    open(&mut session, NEXT).unwrap();
    assert_denied(&mut session, FIRST);
    assert!(session.scoped_guard(NEXT).is_ok());
}

#[test]
fn wiped_guard_cannot_keep_an_offline_capability_alive() {
    let mut session = CapabilitySession::default();
    let old = cached(&mut session);
    session.scoped_guard(FIRST).unwrap().mark_wiped().unwrap();
    assert!(!session.unscoped_vault_is_wiped());
    assert_denied(&mut session, FIRST);
    assert_retired(old);
}

#[test]
fn switching_then_returning_does_not_resurrect_old_work() {
    let mut session = CapabilitySession::default();
    let old = cached(&mut session);
    let other = SessionScope {
        tenant_id: 44,
        owner_id: 55,
        token_id: 66,
        ..NEXT
    };
    open(&mut session, other).unwrap();
    assert_retired(old);
    assert!(session.offline.is_none());
    assert_denied(&mut session, FIRST);
    for replay in [FIRST, NEXT, other] {
        assert!(matches!(
            open(&mut session, replay),
            Err(SessionError::Locked)
        ));
    }
    assert!(session.scoped_offline(other).is_ok());
    let back = SessionScope {
        generation: 3,
        ..FIRST
    };
    open(&mut session, back).unwrap();
    assert_denied(&mut session, FIRST);
    assert_denied(&mut session, other);
    assert!(session.scoped_guard(back).is_ok());
}

#[test]
fn malformed_switch_retires_cached_cores_and_consumes_the_generation() {
    let mut session = CapabilitySession::default();
    let old = cached(&mut session);
    let malformed = SessionScope {
        owner_id: 0,
        ..NEXT
    };
    let result = session.install(malformed, i64::MAX, now_ms, || unreachable!());
    assert!(matches!(result, Err(SessionError::Locked)));
    assert_retired(old);
    assert_denied(&mut session, FIRST);
    assert!(matches!(
        open(&mut session, NEXT),
        Err(SessionError::Locked)
    ));
    let fresh = SessionScope {
        generation: 3,
        ..NEXT
    };
    open(&mut session, fresh).unwrap();
    assert!(session.scoped_guard(fresh).is_ok());
}

#[test]
fn failed_switch_retires_before_unlock_and_consumes_the_attempted_generation() {
    let mut session = CapabilitySession::default();
    let old = cached(&mut session);
    let result = session.install(NEXT, i64::MAX, now_ms, || {
        assert_retired(old);
        Err(SessionError::Locked)
    });
    assert!(matches!(result, Err(SessionError::Locked)));
    assert_denied(&mut session, FIRST);
    assert_denied(&mut session, NEXT);
    assert!(open(&mut session, NEXT).is_err());
}

#[test]
fn failed_unlock_at_expiry_prevents_reopening_after_clock_rollback() {
    let mut session = CapabilitySession::default();
    let mut clock = [Some(90), Some(100)].into_iter();
    let result = session.install(
        FIRST,
        100,
        || clock.next().unwrap(),
        || Err(guard_core::GuardError::Database("open failed".into()).into()),
    );
    assert!(matches!(result, Err(SessionError::Guard(_))));

    let retry = session.install(NEXT, 100, || Some(99), unlock);
    assert!(matches!(retry, Err(SessionError::Locked)));
    assert!(session.guard.is_none() && session.fence.active.is_none());
}

#[test]
fn deadline_clock_failure_and_rollback_retire_even_before_a_matching_request() {
    for observed in [Some(100), Some(101), Some(98), None] {
        let mut session = CapabilitySession::default();
        let old = cached_at(&mut session, 90);
        assert_eq!(session.observe_time(Some(99)), Some(99));
        assert!(session.fence.active.is_some());
        let _ = session.observe_time(observed);
        assert_retired(old);
        assert_eq!(session.observe_time(Some(90)), None);
        assert!(session.fence.active.is_none());
        assert!(open(&mut session, FIRST).is_err());
        assert_denied(&mut session, FIRST);
    }
}

#[test]
fn even_a_mismatched_borrow_observes_expiry_and_drops_the_cache() {
    let mut session = CapabilitySession::default();
    let old = cached_at(&mut session, 99);
    assert!(matches!(
        session.scoped_offline(NEXT),
        Err(SessionError::Locked)
    ));
    assert_retired(old);
    assert_denied(&mut session, FIRST);
}

#[test]
fn invalid_or_expired_replacement_never_calls_the_keystore() {
    for (now, deadline) in [
        (None, 100),
        (Some(0), 100),
        (Some(89), 100),
        (Some(100), 100),
        (Some(101), 100),
        (Some(90), 0),
        (Some(90), -1),
    ] {
        let mut session = CapabilitySession::default();
        let old = cached_at(&mut session, 90);
        let result = session.install(NEXT, deadline, || now, || unreachable!());
        assert!(matches!(result, Err(SessionError::Locked)));
        assert_retired(old);
        assert!(open(&mut session, NEXT).is_err());
    }
}

#[test]
fn expiration_or_clock_failure_during_unlock_never_publishes_the_guard() {
    for after in [Some(100), Some(101), Some(98), None] {
        let mut session = CapabilitySession::default();
        let mut clock = [Some(99), after].into_iter();
        let result = session.install(FIRST, 100, || clock.next().unwrap(), unlock);
        assert!(matches!(result, Err(SessionError::Locked)));
        assert!(session.guard.is_none() && session.fence.active.is_none());
        assert!(open(&mut session, FIRST).is_err());
    }
}

#[test]
fn maximum_generation_cannot_wrap_or_reset() {
    let mut session = CapabilitySession::default();
    let last = SessionScope {
        generation: i64::MAX,
        ..FIRST
    };
    open(&mut session, last).unwrap();
    session.revoke(last).unwrap();
    for replay in [
        last,
        FIRST,
        SessionScope {
            generation: i64::MIN,
            ..FIRST
        },
    ] {
        assert!(matches!(
            open(&mut session, replay),
            Err(SessionError::Locked)
        ));
    }
}
