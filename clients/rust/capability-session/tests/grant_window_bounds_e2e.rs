//! Exercise grant admission and point-of-use checks through a scoped vault.

use capability_session::revocation_company_fence::{
    CompanyGrant, CompanyScope, LiveAuthority, Operation, RevocationCompanyFence, Target,
};
use capability_session::{CapabilitySession, SessionError, SessionScope};
use guard_core::securestore::fake::FakeSecureStore;

const SESSION: SessionScope = SessionScope {
    tenant_id: 11,
    owner_id: 22,
    token_id: 33,
    generation: 1,
};
const COMPANY: i64 = 41;
const EPOCH: i64 = 7;
const ISSUED: i64 = 1_000;
const EXPIRES: i64 = 2_000;
const GRANT: CompanyGrant = CompanyGrant {
    session: SESSION,
    scope: CompanyScope::ReadOnly(COMPANY),
    revocation_epoch: EPOCH,
    issued_at_utc_ms: ISSUED,
    expires_at_utc_ms: EXPIRES,
};

fn opened(deadline: i64) -> CapabilitySession {
    // Only keystore setup samples wall time. The fence clock starts at bind.
    let mut session = CapabilitySession::default();
    session
        .open_scoped_keystore(
            SESSION,
            deadline,
            ":memory:".into(),
            &FakeSecureStore::new(),
            "open",
        )
        .unwrap();
    session
        .scoped_guard(SESSION)
        .unwrap()
        .meta_set("marker".into(), "bound".into())
        .unwrap();
    session
}

fn live(now: i64) -> LiveAuthority {
    LiveAuthority {
        session: SESSION,
        revocation_epoch: EPOCH,
        checked_at_utc_ms: now,
        revoked: false,
    }
}

#[track_caller]
fn assert_read(fence: &mut RevocationCompanyFence, now: i64) {
    let marker = fence
        .with_authorized(
            SESSION,
            Target::Company(COMPANY),
            Operation::Read,
            Some(live(now)),
            now,
            |access| access.guard().unwrap().meta_get("marker".into()).unwrap(),
        )
        .unwrap();
    assert_eq!(marker.as_deref(), Some("bound"));
}

#[track_caller]
fn assert_denied(fence: &mut RevocationCompanyFence, sample: LiveAuthority) {
    let result = fence.with_authorized(
        SESSION,
        Target::Company(COMPANY),
        Operation::Read,
        Some(sample),
        sample.checked_at_utc_ms,
        |_| panic!("denied read reached the vault"),
    );
    assert!(matches!(result, Err(SessionError::Locked)));
}

#[test]
fn bind_and_read_include_issuance_and_exclude_expiry() {
    for now in [ISSUED - 1, EXPIRES, EXPIRES + 1] {
        let result = RevocationCompanyFence::bind(opened(i64::MAX), GRANT, now);
        assert!(matches!(result, Err(SessionError::Locked)), "now={now}");
    }

    for start in [ISSUED, EXPIRES - 1] {
        let mut fence = RevocationCompanyFence::bind(opened(i64::MAX), GRANT, start).unwrap();
        assert_read(&mut fence, start);
        assert_read(&mut fence, EXPIRES - 1);
        assert_denied(&mut fence, live(EXPIRES));
        assert_denied(&mut fence, live(EXPIRES - 1));
    }
}

#[test]
fn bind_rejects_invalid_windows_and_nonpositive_epochs() {
    for (issued, expires, epoch) in [
        (-1, EXPIRES, EPOCH),
        (0, EXPIRES, EPOCH),
        (ISSUED, ISSUED, EPOCH),
        (ISSUED, ISSUED - 1, EPOCH),
        (ISSUED, EXPIRES, 0),
        (ISSUED, EXPIRES, -1),
    ] {
        let grant = CompanyGrant {
            issued_at_utc_ms: issued,
            expires_at_utc_ms: expires,
            revocation_epoch: epoch,
            ..GRANT
        };
        let result = RevocationCompanyFence::bind(opened(i64::MAX), grant, ISSUED);
        assert!(
            matches!(result, Err(SessionError::Locked)),
            "issued={issued}, expires={expires}, epoch={epoch}"
        );
    }
}

#[test]
fn earlier_session_deadline_limits_both_binding_and_reads() {
    let deadline = i64::MAX - 1;
    let grant = || CompanyGrant {
        expires_at_utc_ms: i64::MAX,
        ..GRANT
    };
    assert!(matches!(
        RevocationCompanyFence::bind(opened(deadline), grant(), deadline),
        Err(SessionError::Locked)
    ));
    let mut fence = RevocationCompanyFence::bind(opened(deadline), grant(), deadline - 1).unwrap();
    assert_read(&mut fence, deadline - 1);
    assert_denied(&mut fence, live(deadline));
    assert_denied(&mut fence, live(deadline - 1));
}

#[test]
fn rollback_from_bind_or_a_successful_read_is_terminal_inside_the_window() {
    let now = ISSUED + 1;
    let mut fence = RevocationCompanyFence::bind(opened(i64::MAX), GRANT, now).unwrap();
    assert_denied(&mut fence, live(now - 1));
    assert_denied(&mut fence, live(now + 1));

    let mut fence = RevocationCompanyFence::bind(opened(i64::MAX), GRANT, ISSUED).unwrap();
    assert_read(&mut fence, now);
    assert!(matches!(
        fence.observe_live(Some(live(now - 1)), now - 1),
        Err(SessionError::Locked)
    ));
    assert_denied(&mut fence, live(now + 1));
}

#[test]
fn epoch_mismatch_retires_the_grant_and_preserves_the_highest_epoch() {
    for (epoch, highest) in [(EPOCH - 1, EPOCH), (EPOCH + 1, EPOCH + 1)] {
        let mut fence = RevocationCompanyFence::bind(opened(i64::MAX), GRANT, ISSUED).unwrap();
        assert_read(&mut fence, ISSUED);
        let changed = LiveAuthority {
            revocation_epoch: epoch,
            ..live(EXPIRES - 1)
        };
        assert_denied(&mut fence, changed);
        assert_eq!(fence.revocation_epoch(), highest);
        assert_denied(&mut fence, live(EXPIRES - 1));
        assert_eq!(fence.revocation_epoch(), highest);
    }
}

#[test]
fn one_millisecond_grant_records_an_epoch_advance_even_at_expiry() {
    let grant = CompanyGrant {
        expires_at_utc_ms: ISSUED + 1,
        ..GRANT
    };
    let mut fence = RevocationCompanyFence::bind(opened(i64::MAX), grant, ISSUED).unwrap();
    assert_read(&mut fence, ISSUED);
    let advanced = LiveAuthority {
        revocation_epoch: EPOCH + 1,
        ..live(ISSUED + 1)
    };
    assert_denied(&mut fence, advanced);
    assert_eq!(fence.revocation_epoch(), EPOCH + 1);
    assert_denied(&mut fence, live(ISSUED));
    assert_eq!(fence.revocation_epoch(), EPOCH + 1);
}
