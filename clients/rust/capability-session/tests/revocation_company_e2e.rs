use capability_session::revocation_company_fence::{
    CompanyGrant, CompanyScope, LiveAuthority, Operation, RevocationCompanyFence, Target,
    MAX_CONSOLIDATION_COMPANIES,
};
use capability_session::{CapabilitySession, SessionError, SessionScope};
use guard_core::securestore::fake::FakeSecureStore;

const CURRENT: LiveAuthority = LiveAuthority {
    session: SessionScope {
        tenant_id: 11,
        owner_id: 22,
        token_id: 33,
        generation: 1,
    },
    revocation_epoch: 7,
    checked_at_utc_ms: 1_000,
    revoked: false,
};

fn bind(live: LiveAuthority, scope: CompanyScope) -> Result<RevocationCompanyFence, SessionError> {
    // The keystore checks system time. The fence starts its own clock at bind.
    let mut session = CapabilitySession::default();
    session
        .open_scoped_keystore(
            live.session,
            i64::MAX,
            ":memory:".into(),
            &FakeSecureStore::new(),
            "open",
        )
        .unwrap();
    session
        .scoped_guard(live.session)
        .unwrap()
        .meta_set("generation".into(), live.session.generation.to_string())
        .unwrap();
    let grant = CompanyGrant {
        session: live.session,
        scope,
        revocation_epoch: live.revocation_epoch,
        issued_at_utc_ms: 900,
        expires_at_utc_ms: 2_000,
    };
    RevocationCompanyFence::bind(session, grant, live.checked_at_utc_ms)
}

#[track_caller]
fn assert_read(fence: &mut RevocationCompanyFence, live: LiveAuthority, target: Target<'_>) {
    let generation = fence
        .with_authorized(
            live.session,
            target,
            Operation::Read,
            Some(live),
            live.checked_at_utc_ms,
            |access| {
                access
                    .guard()
                    .unwrap()
                    .meta_get("generation".into())
                    .unwrap()
            },
        )
        .unwrap();
    assert_eq!(generation, Some(live.session.generation.to_string()));
}

#[track_caller]
fn assert_locked(
    fence: &mut RevocationCompanyFence,
    live: LiveAuthority,
    target: Target<'_>,
    operation: Operation,
) {
    let result = fence.with_authorized(
        live.session,
        target,
        operation,
        Some(live),
        live.checked_at_utc_ms,
        |_| panic!("denied operation reached the session"),
    );
    assert!(matches!(result, Err(SessionError::Locked)));
}

#[test]
fn cross_company_request_cannot_hide_epoch_rollover_or_reuse_the_old_grant() {
    let mut first = bind(CURRENT, CompanyScope::ReadWrite(41)).unwrap();
    assert_locked(&mut first, CURRENT, Target::Company(42), Operation::Read);
    assert_read(&mut first, CURRENT, Target::Company(41));

    // The same wrong target now carries an epoch advance without a revoke flag.
    let advanced = LiveAuthority {
        revocation_epoch: 8,
        ..CURRENT
    };
    assert_locked(&mut first, advanced, Target::Company(42), Operation::Read);
    assert_eq!(first.revocation_epoch(), 8);
    assert_locked(&mut first, CURRENT, Target::Company(41), Operation::Read);
    assert_eq!(first.revocation_epoch(), 8);

    let next = LiveAuthority {
        session: SessionScope {
            generation: 2,
            ..CURRENT.session
        },
        ..advanced
    };
    let mut second = bind(next, CompanyScope::ReadWrite(42)).unwrap();
    assert_locked(&mut second, next, Target::Company(41), Operation::Write);
    let delayed = LiveAuthority {
        revoked: true,
        revocation_epoch: 9,
        ..CURRENT
    };
    assert!(matches!(
        second.observe_live(Some(delayed), delayed.checked_at_utc_ms),
        Err(SessionError::Locked)
    ));
    assert_eq!(second.revocation_epoch(), 8);
    assert!(matches!(
        second.authorize(
            CURRENT.session,
            Target::Company(42),
            Operation::Read,
            Some(next),
            next.checked_at_utc_ms,
        ),
        Err(SessionError::Locked)
    ));
    assert_read(&mut second, next, Target::Company(42));
}

#[test]
fn revocation_notification_immediately_blocks_the_cached_offline_session() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mail.db").to_string_lossy().into_owned();
    let mut fence = bind(CURRENT, CompanyScope::ReadWrite(41)).unwrap();
    let now = CURRENT.checked_at_utc_ms;
    fence
        .with_authorized(
            CURRENT.session,
            Target::Company(41),
            Operation::Write,
            Some(CURRENT),
            now,
            |mut access| {
                let offline = access.offline().unwrap();
                offline
                    .open_store("mail".into(), path, "standard".into())
                    .unwrap();
                assert!(offline.is_open("mail".into()));
            },
        )
        .unwrap();

    let revoked = LiveAuthority {
        revoked: true,
        ..CURRENT
    };
    assert!(matches!(
        fence.observe_live(Some(revoked), now),
        Err(SessionError::Locked)
    ));
    assert_eq!(fence.revocation_epoch(), CURRENT.revocation_epoch);
    // Even a clear sample in the same millisecond cannot restore access.
    assert_locked(&mut fence, CURRENT, Target::Company(41), Operation::Read);
    assert_locked(&mut fence, CURRENT, Target::Company(41), Operation::Write);
}

#[test]
fn rollback_inside_the_grant_window_is_terminal_even_after_clock_recovery() {
    let mut fence = bind(CURRENT, CompanyScope::ReadOnly(41)).unwrap();
    let later = LiveAuthority {
        checked_at_utc_ms: 1_500,
        ..CURRENT
    };
    fence
        .observe_live(Some(later), later.checked_at_utc_ms)
        .unwrap();
    assert_read(&mut fence, later, Target::Company(41));

    let rollback = LiveAuthority {
        checked_at_utc_ms: 1_499,
        ..CURRENT
    };
    assert_locked(&mut fence, rollback, Target::Company(41), Operation::Read);
    let recovered = LiveAuthority {
        checked_at_utc_ms: 1_501,
        ..CURRENT
    };
    assert_locked(&mut fence, recovered, Target::Company(41), Operation::Read);
}

#[test]
fn consolidation_caps_grants_and_requests_and_retires_on_write() {
    let ids: Vec<i64> = (1..=MAX_CONSOLIDATION_COMPANIES as i64 + 1).collect();
    let limit = &ids[..MAX_CONSOLIDATION_COMPANIES];
    let mut fence = bind(
        CURRENT,
        CompanyScope::GroupConsolidationReadOnly(limit.to_vec()),
    )
    .unwrap();
    assert_locked(
        &mut fence,
        CURRENT,
        Target::GroupConsolidation(&ids),
        Operation::Read,
    );
    assert_locked(
        &mut fence,
        CURRENT,
        Target::GroupConsolidation(&ids[1..]),
        Operation::Read,
    );
    // Pin the public contract independently of the implementation's limit.
    assert_read(&mut fence, CURRENT, Target::GroupConsolidation(&ids[..256]));
    assert_locked(
        &mut fence,
        CURRENT,
        Target::GroupConsolidation(limit),
        Operation::Write,
    );
    assert_locked(
        &mut fence,
        CURRENT,
        Target::GroupConsolidation(limit),
        Operation::Read,
    );
    assert!(matches!(
        bind(CURRENT, CompanyScope::GroupConsolidationReadOnly(ids)),
        Err(SessionError::Locked)
    ));
}
