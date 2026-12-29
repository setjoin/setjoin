use super::*;
use guard_core::securestore::fake::FakeSecureStore;
use std::sync::Arc;

const SESSION: SessionScope = SessionScope {
    tenant_id: 11,
    owner_id: 22,
    token_id: 33,
    generation: 4,
};
const NOW: i64 = 1_000;
const EPOCH: i64 = 7;
const LIVE: LiveAuthority = LiveAuthority {
    session: SESSION,
    revocation_epoch: EPOCH,
    checked_at_utc_ms: NOW,
    revoked: false,
};

fn live_at(now: i64) -> Option<LiveAuthority> {
    Some(LiveAuthority {
        checked_at_utc_ms: now,
        ..LIVE
    })
}

fn opened() -> CapabilitySession {
    let mut session = CapabilitySession::default();
    session
        .install(
            SESSION,
            NOW + 100,
            || Some(NOW),
            || CapabilitySession::unlock(":memory:".into(), &FakeSecureStore::new(), "open"),
        )
        .unwrap();
    session.cached_offline().unwrap();
    session
}

fn grant(scope: CompanyScope) -> CompanyGrant {
    CompanyGrant {
        session: SESSION,
        scope,
        revocation_epoch: EPOCH,
        issued_at_utc_ms: NOW,
        expires_at_utc_ms: NOW + 50,
    }
}

fn bound(scope: CompanyScope) -> RevocationCompanyFence {
    RevocationCompanyFence::bind(opened(), grant(scope), NOW).unwrap()
}

fn check(fence: &mut RevocationCompanyFence, target: Target<'_>, operation: Operation) -> bool {
    fence
        .authorize(SESSION, target, operation, Some(LIVE), NOW)
        .is_ok()
}

#[test]
fn with_authorized_uses_the_bound_cores_even_when_host_time_precedes_keystore_time() {
    let mut session = CapabilitySession::default();
    session
        .open_scoped_keystore(
            SESSION,
            i64::MAX,
            ":memory:".into(),
            &FakeSecureStore::new(),
            "open",
        )
        .unwrap();
    let guard = Arc::downgrade(session.guard.as_ref().unwrap());
    let mut fence =
        RevocationCompanyFence::bind(session, grant(CompanyScope::ReadOnly(41)), NOW).unwrap();
    let mut calls = 0;
    for (id, op) in [(42, Operation::Read), (41, Operation::Write)] {
        let denied =
            fence.with_authorized(SESSION, Target::Company(id), op, Some(LIVE), NOW, |_| {
                calls += 1;
            });
        assert!(matches!(denied, Err(SessionError::Locked)));
    }
    assert_eq!(calls, 0);
    assert!(fence.session.offline.is_none());
    let result = fence.with_authorized(
        SESSION,
        Target::Company(41),
        Operation::Read,
        live_at(NOW + 1),
        NOW + 1,
        |mut access| {
            calls += 1;
            assert!(std::ptr::eq(access.guard().unwrap(), guard.as_ptr()));
            access.offline().unwrap().is_open("mail".into())
        },
    );
    assert_eq!(calls, 1);
    assert!(matches!(result, Ok(false)));
    assert!(fence.session.offline.is_some());
}

#[test]
fn wipe_during_callback_blocks_further_guard_and_offline_borrows() {
    let mut fence = bound(CompanyScope::ReadWrite(41));
    fence
        .with_authorized(
            SESSION,
            Target::Company(41),
            Operation::Write,
            Some(LIVE),
            NOW,
            |mut access| {
                access.guard().unwrap().mark_wiped().unwrap();
                assert!(matches!(access.guard(), Err(SessionError::Locked)));
                assert!(matches!(access.offline(), Err(SessionError::Locked)));
            },
        )
        .unwrap();
    assert!(!check(&mut fence, Target::Company(41), Operation::Read));
    assert!(fence.session.guard.is_none() && fence.session.offline.is_none());
}

#[test]
fn with_authorized_skips_callback_and_retires_on_stop_or_consolidation_write() {
    for (live, op) in [
        (
            LiveAuthority {
                revoked: true,
                ..LIVE
            },
            Operation::Read,
        ),
        (
            LiveAuthority {
                revocation_epoch: EPOCH + 1,
                ..LIVE
            },
            Operation::Read,
        ),
        (LIVE, Operation::Write),
    ] {
        let mut fence = bound(CompanyScope::GroupConsolidationReadOnly(vec![41, 42]));
        let mut called = false;
        let result = fence.with_authorized(
            SESSION,
            Target::GroupConsolidation(&[41, 42]),
            op,
            Some(live),
            NOW,
            |_| called = true,
        );
        assert!(matches!(result, Err(SessionError::Locked)));
        assert!(!called);
        assert!(fence.session.guard.is_none() && fence.session.offline.is_none());
        assert!(!check(
            &mut fence,
            Target::GroupConsolidation(&[41, 42]),
            Operation::Read
        ));
    }
}

#[test]
fn misrouted_live_sample_cannot_mask_a_bound_consolidation_write() {
    let delayed = LiveAuthority {
        session: SessionScope {
            generation: 3,
            ..SESSION
        },
        ..LIVE
    };
    let ids = [41, 42];
    let mut fence = bound(CompanyScope::GroupConsolidationReadOnly(ids.to_vec()));
    for (caller, operation, remains_active) in [
        (SESSION, Operation::Read, true),
        (delayed.session, Operation::Write, true),
        (SESSION, Operation::Write, false),
    ] {
        let result = fence.authorize(
            caller,
            Target::GroupConsolidation(&ids),
            operation,
            Some(delayed),
            NOW,
        );
        assert!(matches!(result, Err(SessionError::Locked)));
        assert_eq!(
            check(
                &mut fence,
                Target::GroupConsolidation(&ids),
                Operation::Read
            ),
            remains_active
        );
    }
    assert!(fence.session.guard.is_none() && fence.session.offline.is_none());
}

#[test]
fn rollback_from_bind_or_a_later_observation_is_terminal_inside_the_grant_window() {
    for high in [NOW + 1, NOW + 10] {
        let mut fence =
            RevocationCompanyFence::bind(opened(), grant(CompanyScope::ReadOnly(41)), NOW + 1)
                .unwrap();
        if high > NOW + 1 {
            fence.observe_live(live_at(high), high).unwrap();
        }
        let mut called = false;
        let result = fence.with_authorized(
            SESSION,
            Target::Company(41),
            Operation::Read,
            live_at(high - 1),
            high - 1,
            |_| called = true,
        );
        assert!(matches!(result, Err(SessionError::Locked)));
        assert!(!called);
        assert!(fence.session.guard.is_none() && fence.session.offline.is_none());
        assert!(fence.observe_live(live_at(high), high).is_err());
    }
}

#[test]
fn notification_immediately_releases_both_cores_and_clear_cannot_revive_them() {
    for stop in [
        LiveAuthority {
            revoked: true,
            ..LIVE
        },
        LiveAuthority {
            revocation_epoch: EPOCH + 1,
            ..LIVE
        },
    ] {
        let mut fence = bound(CompanyScope::ReadWrite(41));
        let guard = Arc::downgrade(fence.session.guard.as_ref().unwrap());
        let offline = Arc::downgrade(fence.session.offline.as_ref().unwrap());
        assert!(check(&mut fence, Target::Company(41), Operation::Write));
        assert!(fence.observe_live(Some(stop), NOW).is_err());
        assert!(guard.upgrade().is_none());
        assert!(offline.upgrade().is_none());
        assert_eq!(fence.revocation_epoch(), stop.revocation_epoch);
        assert!(!check(&mut fence, Target::Company(41), Operation::Read));
        assert_eq!(fence.revocation_epoch(), stop.revocation_epoch);
    }
}

#[test]
fn mismatched_request_and_bad_clock_cannot_hide_a_stop_or_wrap_the_epoch() {
    let mut fence = bound(CompanyScope::ReadOnly(41));
    let stop = LiveAuthority {
        revocation_epoch: i64::MAX,
        ..LIVE
    };
    assert!(fence
        .authorize(
            SessionScope {
                generation: 3,
                ..SESSION
            },
            Target::Company(42),
            Operation::Write,
            Some(stop),
            0,
        )
        .is_err());
    assert!(fence.session.guard.is_none() && fence.session.offline.is_none());
    for epoch in [i64::MAX, i64::MIN, 0, EPOCH] {
        let replay = LiveAuthority {
            revocation_epoch: epoch,
            ..LIVE
        };
        assert!(fence.observe_live(Some(replay), NOW).is_err());
        assert_eq!(fence.revocation_epoch(), i64::MAX);
    }
}

#[test]
fn live_lookup_must_be_present_current_and_at_the_bound_epoch() {
    for live in [
        None,
        Some(LiveAuthority {
            checked_at_utc_ms: NOW - 1,
            ..LIVE
        }),
        Some(LiveAuthority {
            checked_at_utc_ms: NOW + 1,
            ..LIVE
        }),
        Some(LiveAuthority {
            revocation_epoch: EPOCH - 1,
            ..LIVE
        }),
        Some(LiveAuthority {
            revocation_epoch: 0,
            ..LIVE
        }),
    ] {
        let mut fence = bound(CompanyScope::ReadOnly(41));
        assert!(fence
            .authorize(SESSION, Target::Company(41), Operation::Read, live, NOW)
            .is_err());
        assert_eq!(fence.revocation_epoch(), EPOCH);
        assert!(fence.session.guard.is_none() && fence.session.offline.is_none());
        assert!(!check(&mut fence, Target::Company(41), Operation::Read));
    }
}

#[test]
fn grant_request_and_live_facts_must_bind_the_exact_scoped_session() {
    let mut fence = bound(CompanyScope::ReadWrite(41));
    for other in [
        SessionScope {
            tenant_id: 12,
            ..SESSION
        },
        SessionScope {
            owner_id: 23,
            ..SESSION
        },
        SessionScope {
            token_id: 34,
            ..SESSION
        },
        SessionScope {
            generation: 3,
            ..SESSION
        },
    ] {
        let mut wrong = grant(CompanyScope::ReadWrite(41));
        wrong.session = other;
        assert!(RevocationCompanyFence::bind(opened(), wrong, NOW).is_err());
        assert!(fence
            .authorize(other, Target::Company(41), Operation::Read, Some(LIVE), NOW)
            .is_err());
        let delayed = LiveAuthority {
            session: other,
            revocation_epoch: EPOCH + 1,
            revoked: true,
            ..LIVE
        };
        assert!(fence.observe_live(Some(delayed), NOW).is_err());
        assert_eq!(fence.revocation_epoch(), EPOCH);
        assert!(check(&mut fence, Target::Company(41), Operation::Write));
    }
}

#[test]
fn misrouted_notification_still_observes_the_grant_deadline() {
    let mut fence = bound(CompanyScope::ReadOnly(41));
    let deadline = NOW + 50;
    let delayed = LiveAuthority {
        session: SessionScope {
            generation: 3,
            ..SESSION
        },
        revocation_epoch: EPOCH + 1,
        checked_at_utc_ms: deadline,
        revoked: true,
    };
    assert!(fence.observe_live(Some(delayed), deadline).is_err());
    assert_eq!(fence.revocation_epoch(), EPOCH);
    assert!(fence.session.guard.is_none() && fence.session.offline.is_none());
}

#[test]
fn ordinary_company_access_never_crosses_company_or_promotes_a_reader() {
    for (scope, writable) in [
        (CompanyScope::ReadOnly(41), false),
        (CompanyScope::ReadWrite(41), true),
    ] {
        let mut fence = bound(scope);
        for op in [Operation::Read, Operation::Write] {
            for id in [i64::MIN, 0, 42, i64::MAX] {
                assert!(!check(&mut fence, Target::Company(id), op));
            }
            assert!(!check(&mut fence, Target::GroupConsolidation(&[41]), op));
        }
        assert!(check(&mut fence, Target::Company(41), Operation::Read));
        assert_eq!(
            check(&mut fence, Target::Company(41), Operation::Write),
            writable
        );
    }
}

#[test]
fn consolidation_only_admits_exact_group_reads_even_for_one_company() {
    for ids in [vec![41], vec![41, 42]] {
        let mut fence = bound(CompanyScope::GroupConsolidationReadOnly(ids.clone()));
        assert!(!check(&mut fence, Target::Company(41), Operation::Read));
        assert!(check(
            &mut fence,
            Target::GroupConsolidation(&ids),
            Operation::Read
        ));
        assert!(!check(
            &mut fence,
            Target::GroupConsolidation(&ids),
            Operation::Write
        ));
        assert!(!check(
            &mut fence,
            Target::GroupConsolidation(&ids),
            Operation::Read
        ));
        let mut fence = bound(CompanyScope::GroupConsolidationReadOnly(ids));
        assert!(!check(&mut fence, Target::Company(41), Operation::Write));
        assert!(fence.session.guard.is_none() && fence.session.offline.is_none());
    }
    let mut fence = bound(CompanyScope::GroupConsolidationReadOnly(vec![41, 42]));
    for ids in [
        &[][..],
        &[41],
        &[41, 41],
        &[42, 41],
        &[41, 43],
        &[41, 42, 43],
    ] {
        assert!(!check(
            &mut fence,
            Target::GroupConsolidation(ids),
            Operation::Read
        ));
    }
}

#[test]
fn consolidation_grants_and_requests_are_bounded_at_256_companies() {
    assert_eq!(MAX_CONSOLIDATION_COMPANIES, 256);
    let ids: Vec<i64> = (1..=MAX_CONSOLIDATION_COMPANIES as i64 + 1).collect();
    let limit = &ids[..MAX_CONSOLIDATION_COMPANIES];
    let mut fence = bound(CompanyScope::GroupConsolidationReadOnly(limit.to_vec()));
    assert!(!check(
        &mut fence,
        Target::GroupConsolidation(&ids),
        Operation::Read
    ));
    assert!(check(
        &mut fence,
        Target::GroupConsolidation(limit),
        Operation::Read
    ));
    let oversized = grant(CompanyScope::GroupConsolidationReadOnly(ids));
    assert!(matches!(
        RevocationCompanyFence::bind(opened(), oversized, NOW),
        Err(SessionError::Locked)
    ));
}

#[test]
fn missing_session_and_invalid_or_ambiguous_grants_cannot_bind() {
    let valid = grant(CompanyScope::ReadOnly(41));
    assert!(RevocationCompanyFence::bind(CapabilitySession::default(), valid, NOW).is_err());
    for scope in [
        CompanyScope::ReadOnly(0),
        CompanyScope::ReadWrite(-1),
        CompanyScope::GroupConsolidationReadOnly(vec![]),
        CompanyScope::GroupConsolidationReadOnly(vec![0, 41]),
        CompanyScope::GroupConsolidationReadOnly(vec![41, 41]),
        CompanyScope::GroupConsolidationReadOnly(vec![42, 41]),
    ] {
        assert!(RevocationCompanyFence::bind(opened(), grant(scope), NOW).is_err());
    }
    for (epoch, issued, end, now) in [
        (0, NOW, NOW + 1, NOW),
        (-1, NOW, NOW + 1, NOW),
        (EPOCH, 0, NOW + 1, NOW),
        (EPOCH, NOW + 1, NOW + 2, NOW),
        (EPOCH, NOW, NOW, NOW),
        (EPOCH, NOW, i64::MIN, NOW),
        (EPOCH, NOW, NOW + 1, NOW + 1),
        (EPOCH, NOW, NOW + 101, NOW + 100),
        (EPOCH, NOW, NOW + 1, 0),
    ] {
        let invalid = CompanyGrant {
            revocation_epoch: epoch,
            issued_at_utc_ms: issued,
            expires_at_utc_ms: end,
            ..grant(CompanyScope::ReadOnly(41))
        };
        assert!(RevocationCompanyFence::bind(opened(), invalid, now).is_err());
    }
}

#[test]
fn earliest_deadline_rollback_and_wipe_are_terminal() {
    for (grant_duration, stop) in [(50, NOW + 50), (101, NOW + 100), (50, NOW), (50, i64::MAX)] {
        let mut claims = grant(CompanyScope::ReadOnly(41));
        claims.expires_at_utc_ms = NOW + grant_duration;
        let mut fence = RevocationCompanyFence::bind(opened(), claims, NOW).unwrap();
        assert!(fence.observe_live(live_at(NOW + 49), NOW + 49).is_ok());
        assert!(fence.observe_live(live_at(stop), stop).is_err());
        assert!(fence.session.guard.is_none() && fence.session.offline.is_none());
        assert!(fence.observe_live(live_at(NOW + 49), NOW + 49).is_err());
    }
    let mut fence = bound(CompanyScope::ReadWrite(41));
    fence.session.guard.as_ref().unwrap().mark_wiped().unwrap();
    assert!(!check(&mut fence, Target::Company(41), Operation::Read));
    assert!(fence.session.guard.is_none() && fence.session.offline.is_none());
}
