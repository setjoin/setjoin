//! Session generations and company revocation epochs advance independently.

use capability_session::revocation_company_fence::{
    CompanyGrant, CompanyScope, LiveAuthority, Operation, RevocationCompanyFence, Target,
};
use capability_session::{CapabilitySession, SessionError, SessionScope};
use guard_core::securestore::fake::FakeSecureStore;

const FIRST: LiveAuthority = LiveAuthority {
    session: SessionScope {
        tenant_id: 11,
        owner_id: 22,
        token_id: 33,
        generation: i64::MAX - 1,
    },
    revocation_epoch: 1,
    checked_at_utc_ms: 100,
    revoked: false,
};
const LAST: SessionScope = SessionScope {
    generation: i64::MAX,
    ..FIRST.session
};

fn open(
    session: &mut CapabilitySession,
    scope: SessionScope,
    deadline: i64,
) -> Result<(), SessionError> {
    session.open_scoped_keystore(
        scope,
        deadline,
        ":memory:".into(),
        &FakeSecureStore::new(),
        "open",
    )
}

fn bind(
    session: CapabilitySession,
    live: LiveAuthority,
    company: i64,
) -> Result<RevocationCompanyFence, SessionError> {
    let grant = CompanyGrant {
        session: live.session,
        scope: CompanyScope::ReadWrite(company),
        revocation_epoch: live.revocation_epoch,
        issued_at_utc_ms: 1,
        expires_at_utc_ms: i64::MAX,
    };
    RevocationCompanyFence::bind(session, grant, live.checked_at_utc_ms)
}

fn fresh(live: LiveAuthority, company: i64) -> Result<RevocationCompanyFence, SessionError> {
    let mut session = CapabilitySession::default();
    open(&mut session, live.session, i64::MAX).unwrap();
    bind(session, live, company)
}

#[track_caller]
fn locked<T>(result: Result<T, SessionError>) {
    assert!(matches!(result, Err(SessionError::Locked)));
}

#[track_caller]
fn denied(
    fence: &mut RevocationCompanyFence,
    caller: SessionScope,
    company: i64,
    operation: Operation,
    live: LiveAuthority,
) {
    locked(fence.with_authorized(
        caller,
        Target::Company(company),
        operation,
        Some(live),
        live.checked_at_utc_ms,
        |_| panic!("denied request reached the cores"),
    ));
}

#[track_caller]
fn check_access(fence: &mut RevocationCompanyFence, live: LiveAuthority, company: i64) {
    fence
        .with_authorized(
            live.session,
            Target::Company(company),
            Operation::Read,
            Some(live),
            live.checked_at_utc_ms,
            |mut access| {
                assert!(!access.guard().unwrap().is_wiped());
                assert!(!access.offline().unwrap().is_open("mail".into()));
            },
        )
        .unwrap();
}

#[test]
fn final_generation_replaces_cached_cores_and_survives_delayed_installs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mail.db").to_string_lossy().into_owned();
    let mut session = CapabilitySession::default();
    open(&mut session, FIRST.session, i64::MAX).unwrap();
    session
        .scoped_guard(FIRST.session)
        .unwrap()
        .meta_set("marker".into(), "previous".into())
        .unwrap();
    let old = session.scoped_offline(FIRST.session).unwrap();
    old.open_store("mail".into(), path, "standard".into())
        .unwrap();
    assert!(old.is_open("mail".into()));

    open(&mut session, LAST, i64::MAX).unwrap();
    locked(session.scoped_guard(FIRST.session));
    locked(session.scoped_offline(FIRST.session));
    locked(session.revoke(FIRST.session));
    for generation in [i64::MIN, 0, 1, i64::MAX - 1, i64::MAX] {
        let replay = SessionScope { generation, ..LAST };
        locked(open(&mut session, replay, i64::MAX));
    }
    let guard = session.scoped_guard(LAST).unwrap();
    assert_eq!(guard.meta_get("marker".into()).unwrap(), None);

    // A generation at the ceiling can still carry the first positive epoch.
    let current = LiveAuthority {
        session: LAST,
        ..FIRST
    };
    let mut fence = bind(session, current, 41).unwrap();
    check_access(&mut fence, current, 41);
    assert_eq!(fence.revocation_epoch(), 1);
}

#[test]
fn expired_final_install_consumes_the_generation_without_a_legacy_fallback() {
    let mut session = CapabilitySession::default();
    open(&mut session, FIRST.session, i64::MAX).unwrap();
    session.scoped_offline(FIRST.session).unwrap();
    locked(open(&mut session, LAST, 0));
    locked(session.scoped_guard(FIRST.session));
    locked(session.scoped_offline(FIRST.session));
    for generation in [i64::MAX, i64::MIN, 0, 1] {
        let replay = SessionScope { generation, ..LAST };
        locked(open(&mut session, replay, i64::MAX));
    }
    locked(session.open_keystore(":memory:".into(), &FakeSecureStore::new(), "open"));
    locked(session.guard_core());
    locked(session.offline_core());
}

#[test]
fn nonpositive_grant_epochs_never_bind() {
    for revocation_epoch in [i64::MIN, -1, 0] {
        let invalid = LiveAuthority {
            revocation_epoch,
            ..FIRST
        };
        locked(fresh(invalid, 41));
    }
}

#[test]
fn last_epoch_increment_retires_the_old_grant_and_allows_a_fresh_sign_in() {
    let current = LiveAuthority {
        revocation_epoch: i64::MAX - 1,
        ..FIRST
    };
    let mut fence = fresh(current, 41).unwrap();
    check_access(&mut fence, current, 41);
    let advanced = LiveAuthority {
        revocation_epoch: i64::MAX,
        ..current
    };
    denied(&mut fence, current.session, 41, Operation::Read, advanced);
    assert_eq!(fence.revocation_epoch(), i64::MAX);
    denied(&mut fence, current.session, 41, Operation::Read, current);
    assert_eq!(fence.revocation_epoch(), i64::MAX);

    let renewed = LiveAuthority {
        session: LAST,
        ..advanced
    };
    let mut replacement = fresh(renewed, 41).unwrap();
    denied(
        &mut replacement,
        current.session,
        41,
        Operation::Write,
        renewed,
    );
    replacement
        .with_authorized(
            LAST,
            Target::Company(41),
            Operation::Write,
            Some(renewed),
            renewed.checked_at_utc_ms,
            |access| {
                access
                    .guard()
                    .unwrap()
                    .meta_set("marker".into(), "renewed".into())
                    .unwrap();
            },
        )
        .unwrap();
}

#[test]
fn final_epoch_advance_precedes_stale_caller_wrong_company_and_clock_rollback() {
    let current = LiveAuthority {
        session: LAST,
        revocation_epoch: i64::MAX - 1,
        ..FIRST
    };
    let mut fence = fresh(current, 41).unwrap();
    check_access(&mut fence, current, 41);
    let advanced = LiveAuthority {
        revocation_epoch: i64::MAX,
        checked_at_utc_ms: current.checked_at_utc_ms - 1,
        ..current
    };
    denied(&mut fence, FIRST.session, 42, Operation::Write, advanced);
    assert_eq!(fence.revocation_epoch(), i64::MAX);
    denied(&mut fence, LAST, 41, Operation::Read, current);
    assert_eq!(fence.revocation_epoch(), i64::MAX);
}

#[test]
fn maximum_epoch_rejects_wrap_and_regression_even_without_a_revoke_flag() {
    let current = LiveAuthority {
        revocation_epoch: i64::MAX,
        ..FIRST
    };
    // Each sample must retire a live grant on its own.
    for revocation_epoch in [i64::MIN, -1, 0, 1, i64::MAX - 1] {
        let mut fence = fresh(current, 41).unwrap();
        check_access(&mut fence, current, 41);
        let regressed = LiveAuthority {
            revocation_epoch,
            ..current
        };
        denied(&mut fence, current.session, 41, Operation::Read, regressed);
        assert_eq!(fence.revocation_epoch(), i64::MAX);
        denied(&mut fence, current.session, 41, Operation::Write, current);
    }
}

#[test]
fn same_epoch_revocation_wins_over_wrong_target_but_stays_with_its_session() {
    let previous = LiveAuthority {
        revocation_epoch: i64::MAX,
        ..FIRST
    };
    let current = LiveAuthority {
        session: LAST,
        revocation_epoch: i64::MAX - 1,
        ..FIRST
    };
    let mut a = fresh(previous, 41).unwrap();
    let mut b = fresh(current, 42).unwrap();
    denied(&mut a, previous.session, 42, Operation::Write, previous);
    denied(&mut b, current.session, 41, Operation::Read, current);
    check_access(&mut a, previous, 41);
    check_access(&mut b, current, 42);

    let stop = LiveAuthority {
        revoked: true,
        ..previous
    };
    denied(&mut a, previous.session, 42, Operation::Write, stop);
    denied(&mut a, previous.session, 41, Operation::Read, previous);
    assert_eq!(a.revocation_epoch(), i64::MAX);

    locked(b.observe_live(Some(stop), stop.checked_at_utc_ms));
    assert_eq!(b.revocation_epoch(), current.revocation_epoch);
    denied(&mut b, previous.session, 42, Operation::Read, current);
    check_access(&mut b, current, 42);
}
