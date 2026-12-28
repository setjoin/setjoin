//! G19 (#1198) registration, timed admission and seating for a large webinar.

use setjoin_meet::artifact_authz::SessionState;
use setjoin_meet::host_transfer_guard::Membership;
use setjoin_meet::participant_role_cap::{Participant, Scope, MAX_PRESENTERS};
use setjoin_meet::rtc_session_policy::{Identity, Role as Admission};
use setjoin_meet::webinar_policy::{
    Denial, RegistrationMode, RegistrationState, Role, WebinarConfig, WebinarPolicy,
};
use setjoin_meet::webinar_recap_guard::{
    self as admission, Binding, Principal, Purpose, Token, Webinar,
};
use setjoin_meet::webinar_recap_scope_guard::{
    Account, Denial as RegistrationDenial, RegistrationGrant, RegistrationWindow, Scoped,
};

const EVENT: Webinar = Webinar {
    scope: admission::Scope {
        tenant_id: 7,
        meeting_id: 19,
        owner_id: 1,
        generation: 3,
    },
    open: true,
    max_attendees: 10_000,
    max_presenters: MAX_PRESENTERS,
    attendees: 0,
    presenters: 0,
    organizer_present: false,
};
const HOST: Participant = Participant {
    scope: Scope {
        tenant_id: EVENT.scope.tenant_id,
        meeting_id: EVENT.scope.meeting_id,
    },
    identity: Identity::User(EVENT.scope.owner_id),
    admission: Admission::Host,
};
const CONFIG: WebinarConfig = WebinarConfig {
    scope: HOST.scope,
    max_attendees: EVENT.max_attendees,
    max_presenters: EVENT.max_presenters,
    registration_mode: RegistrationMode::Open,
    qa_moderated: true,
    lobby_required_for_external: true,
    recording_notice_required: true,
};

fn member(id: i64) -> Participant {
    Participant {
        scope: HOST.scope,
        identity: Identity::User(id),
        admission: Admission::Member,
    }
}

fn principal(id: i64, role: admission::Role) -> Principal {
    Principal {
        binding: Binding {
            scope: EVENT.scope,
            principal_id: id,
            role,
        },
        membership: Membership::TenantMember,
        state: SessionState::Active,
    }
}

fn ticket(binding: Binding) -> Token {
    Token {
        binding,
        purpose: Purpose::Admission,
        revoked: false,
        issued_at_secs: 200,
        expires_at_secs: 300,
    }
}

fn scoped<T>(value: T) -> Scoped<T> {
    Scoped {
        account: Account {
            mailbox_id: 11,
            company_id: 12,
        },
        value,
    }
}

#[test]
fn registration_ends_as_admission_begins_and_each_can_close_early() -> Result<(), Denial> {
    let actor = scoped(principal(2, admission::Role::Attendee));
    let mut window = scoped(RegistrationWindow {
        scope: EVENT.scope,
        open: true,
    });
    let grant = scoped(RegistrationGrant {
        binding: actor.value.binding,
        state: SessionState::Active,
        issued_at_secs: 100,
        expires_at_secs: 200,
    });
    let register = |window: &Scoped<RegistrationWindow>, now| {
        actor.authorize_registration(window, Some(&grant), now)
    };
    assert_eq!(register(&window, 99), Err(RegistrationDenial::Forbidden));
    assert_eq!(register(&window, 100), Ok(()));
    let mut policy = WebinarPolicy::new(
        WebinarConfig {
            registration_mode: RegistrationMode::ApprovalRequired,
            ..CONFIG
        },
        HOST,
    )?;
    let attendee = member(2);
    let mut registration = policy.register(attendee)?;
    assert_eq!(registration.state(), RegistrationState::Pending);
    policy.review_registration(HOST, &mut registration, true)?;
    assert_eq!(registration.state(), RegistrationState::Approved);

    assert_eq!(register(&window, 199), Ok(()));
    assert_eq!(register(&window, 200), Err(RegistrationDenial::Forbidden));
    window.value.open = false;
    assert_eq!(register(&window, 199), Err(RegistrationDenial::Forbidden));

    let token = ticket(actor.value.binding);
    let admit = |event: &Webinar, now| {
        event.authorize_admission(&actor.value, &token, admission::Role::Attendee, now)
    };
    assert_eq!(admit(&EVENT, 199), Err(admission::Denial::InvalidToken));
    let closed = Webinar {
        open: false,
        ..EVENT
    };
    assert_eq!(admit(&closed, 200), Err(admission::Denial::Forbidden));
    assert_eq!(admit(&EVENT, 200), Ok(()));
    policy.join(attendee, &mut registration, Role::Attendee, true)?;
    assert_eq!(policy.role(attendee), Ok(Role::Attendee));
    policy.depart(attendee)?;
    assert_eq!(admit(&EVENT, 299), Ok(()));
    assert_eq!(admit(&EVENT, 300), Err(admission::Denial::InvalidToken));
    Ok(())
}

#[test]
fn presenter_admission_handles_one_second_and_invalid_windows_without_wraparound() {
    let role = admission::Role::Presenter;
    let actor = principal(30_000, role);
    let last = i64::MAX - 1;
    let invalid = Err(admission::Denial::InvalidToken);
    for (issued_at_secs, expires_at_secs, now, expected) in [
        (last, i64::MAX, last - 1, invalid),
        (last, i64::MAX, last, Ok(())),
        (last, i64::MAX, i64::MAX, invalid),
        (last, last, last, invalid),
        (last, 1, last, invalid),
        (0, i64::MAX, 1, invalid),
        (1, i64::MAX, i64::MIN, invalid),
    ] {
        let token = Token {
            issued_at_secs,
            expires_at_secs,
            ..ticket(actor.binding)
        };
        assert_eq!(
            EVENT.authorize_admission(&actor, &token, role, now),
            expected,
            "admission {issued_at_secs}..{expires_at_secs} at {now}"
        );
    }
}

#[test]
fn rescheduling_requires_current_claims_and_a_new_registration_handle() -> Result<(), Denial> {
    let attendee = member(2);
    let old = WebinarPolicy::new(CONFIG, HOST)?;
    let mut prior_registration = old.register(attendee)?;
    let mut actor = principal(2, admission::Role::Attendee);
    let prior_token = ticket(actor.binding);
    let role = admission::Role::Attendee;
    assert_eq!(
        EVENT.authorize_admission(&actor, &prior_token, role, 210),
        Ok(())
    );

    let mut rescheduled = EVENT;
    rescheduled.scope.generation += 1;
    actor.binding.scope = rescheduled.scope;
    assert_eq!(
        rescheduled.authorize_admission(&actor, &prior_token, role, 210),
        Err(admission::Denial::InvalidScope)
    );
    let current = ticket(actor.binding);
    assert_eq!(
        rescheduled.authorize_admission(&actor, &current, role, 210),
        Ok(())
    );
    let mut policy = WebinarPolicy::new(CONFIG, HOST)?;
    assert_eq!(
        policy.join(attendee, &mut prior_registration, Role::Attendee, true),
        Err(Denial::WrongScope)
    );
    let mut fresh = policy.register(attendee)?;
    policy.join(attendee, &mut fresh, Role::Attendee, true)?;
    assert_eq!(policy.role(attendee), Ok(Role::Attendee));
    Ok(())
}

#[test]
fn invalid_seat_limits_are_rejected_at_configuration_and_admission() {
    let actor = principal(2, admission::Role::Attendee);
    let token = ticket(actor.binding);
    for (max_attendees, max_presenters) in [
        (0, MAX_PRESENTERS),
        (EVENT.max_attendees, 0),
        (EVENT.max_attendees, MAX_PRESENTERS + 1),
    ] {
        let config = WebinarConfig {
            max_attendees,
            max_presenters,
            ..CONFIG
        };
        assert!(matches!(
            WebinarPolicy::new(config, HOST),
            Err(Denial::InvalidConfig)
        ));
        let event = Webinar {
            max_attendees,
            max_presenters,
            ..EVENT
        };
        assert_eq!(
            event.authorize_admission(&actor, &token, admission::Role::Attendee, 200),
            Err(admission::Denial::InvalidCapacity)
        );
    }
}

#[test]
fn full_audience_and_stage_release_exactly_one_seat_per_move() -> Result<(), Denial> {
    let mut policy = WebinarPolicy::new(CONFIG, HOST)?;
    let mut event = EVENT;
    for id in 2..2 + CONFIG.max_attendees as i64 {
        let attendee = member(id);
        let mut registration = policy.register(attendee)?;
        policy.join(attendee, &mut registration, Role::Attendee, true)?;
        event.attendees += 1;
    }
    let waiting = member(20_000);
    let mut registration = policy.register(waiting)?;
    let actor = principal(20_000, admission::Role::Attendee);
    let token = ticket(actor.binding);
    let admit = |event: &Webinar, now| {
        event.authorize_admission(&actor, &token, admission::Role::Attendee, now)
    };
    assert_eq!(admit(&event, 200), Err(admission::Denial::Full));
    assert_eq!(
        policy.join(waiting, &mut registration, Role::Attendee, true),
        Err(Denial::Capacity(Role::Attendee))
    );

    for id in 30_000..30_000 + MAX_PRESENTERS as i64 {
        let presenter = member(id);
        let mut speaker = policy.register(presenter)?;
        policy.join(HOST, &mut speaker, Role::Presenter, true)?;
        event.presenters += 1;
    }
    let organizer = principal(EVENT.scope.owner_id, admission::Role::Organizer);
    let organizer_token = ticket(organizer.binding);
    let admit_host = |event: &Webinar| {
        event.authorize_admission(
            &organizer,
            &organizer_token,
            admission::Role::Organizer,
            200,
        )
    };
    assert_eq!(admit_host(&event), Ok(()));
    event.organizer_present = true;
    assert_eq!(admit_host(&event), Err(admission::Denial::Full));

    let promoted = member(2);
    assert_eq!(
        policy.set_role(HOST, promoted, Role::Presenter),
        Err(Denial::Capacity(Role::Presenter))
    );
    assert_eq!(policy.role(promoted), Ok(Role::Attendee));
    policy.depart(member(30_000))?;
    policy.set_role(HOST, promoted, Role::Presenter)?;
    event.attendees -= 1;
    assert_eq!(policy.role(promoted), Ok(Role::Presenter));
    assert_eq!(
        policy.set_role(HOST, member(3), Role::Presenter),
        Err(Denial::Capacity(Role::Presenter))
    );
    assert_eq!(admit(&event, 299), Ok(()));
    policy.join(waiting, &mut registration, Role::Attendee, true)?;
    event.attendees += 1;
    assert_eq!(admit(&event, 299), Err(admission::Denial::Full));
    assert_eq!(
        policy.set_role(HOST, promoted, Role::Attendee),
        Err(Denial::Capacity(Role::Attendee))
    );
    assert_eq!(policy.role(waiting), Ok(Role::Attendee));
    assert_eq!(policy.role(promoted), Ok(Role::Presenter));
    Ok(())
}
