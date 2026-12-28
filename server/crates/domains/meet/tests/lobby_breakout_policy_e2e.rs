//! Exercise Meet's public admission, media and breakout policies with synthetic meeting facts.

use setjoin_contracts::ids::{ActorId, MeetingId, ReferenceId};
use setjoin_meet::{
    breakout_roster_cap as roster,
    host_transfer_guard::{Membership, Role},
    lobby_guest_policy::{Admission, Applicant, Decision, Error, Identity, Lobby, MeetingPolicy},
    rtc_session_policy as rtc, waiting_room_cap_guard as waiting,
};
use std::time::Instant;

#[test]
fn verified_member_and_anonymous_guest_with_matching_ids_have_separate_admissions() {
    let meeting = MeetingId::new(7).unwrap();
    let owner = ActorId::new(2).unwrap();
    let member = ActorId::new(3).unwrap();
    let guest = ReferenceId::new(3).unwrap();
    let mut lobby = Lobby::default();
    let policy = MeetingPolicy::new(
        owner,
        &[],
        &["example.org"],
        false,
        "00000000-0000-4000-8000-000000000007",
        &[],
    )
    .unwrap();
    lobby.apply_policy(meeting, policy).unwrap();
    let now = Instant::now();
    let applicant = Applicant::Authenticated {
        user: member,
        verified_tenant_domain: Some("example.org"),
    };
    assert_eq!(
        lobby.request(meeting, applicant, now),
        Ok(Admission::Admitted)
    );
    let request = || Applicant::Anonymous(guest);
    let Admission::Waiting(knock) = lobby.request(meeting, request(), now).unwrap() else {
        panic!("anonymous guest bypassed the lobby");
    };
    assert_eq!(knock.identity, Identity::Anonymous(guest));
    assert_eq!(
        lobby.decide(meeting, member, knock.id, Decision::Admit, now),
        Err(Error::Forbidden)
    );
    lobby
        .decide(meeting, owner, knock.id, Decision::Deny, now)
        .unwrap();
    assert_eq!(
        lobby.decide(meeting, owner, knock.id, Decision::Admit, now),
        Err(Error::StaleKnock)
    );
    assert!(!lobby.is_admitted(meeting, knock.identity));
    assert!(lobby.is_admitted(meeting, Identity::User(member)));
    let Admission::Waiting(retry) = lobby.request(meeting, request(), now).unwrap() else {
        panic!("denied guest bypassed moderation on retry");
    };
    assert_ne!(retry.id, knock.id);
    lobby
        .decide(meeting, owner, retry.id, Decision::Admit, now)
        .unwrap();
    assert!(lobby.is_admitted(meeting, knock.identity));
    assert!(lobby.pending(meeting, owner, now).unwrap().is_empty());
}

#[test]
fn guest_admission_is_bound_to_the_local_host_and_parent_room() {
    let host = waiting::Moderator {
        scope: waiting::Scope {
            tenant: ReferenceId::new(1).unwrap(),
            meeting: MeetingId::new(7).unwrap(),
        },
        identity: Identity::User(ActorId::new(2).unwrap()),
        membership: Membership::TenantMember,
        role: Role::Host,
        active: true,
    };
    let foreign = waiting::Moderator {
        scope: waiting::Scope {
            tenant: ReferenceId::new(9).unwrap(),
            ..host.scope
        },
        ..host
    };
    let mut queue = waiting::WaitingRoomCapGuard::new(host.scope.tenant);
    queue.open(host.scope, 1).unwrap();
    let guest = Identity::Anonymous(ReferenceId::new(4).unwrap());
    let knock = queue.knock(host.scope, guest, 0).unwrap();
    assert_eq!(
        queue.pending(host.scope, foreign, 1).err(),
        Some(waiting::Denial::InvalidScope)
    );
    assert_eq!(
        queue.decide(foreign, &knock, Decision::Admit, 1).err(),
        Some(waiting::Denial::InvalidScope)
    );
    let resolution = queue.decide(host, &knock, Decision::Admit, 2).unwrap();
    let waiting::Resolution::Admitted(Identity::Anonymous(id)) = resolution else {
        panic!("expected the original public guest");
    };
    assert_eq!(Identity::Anonymous(id), guest);

    // Model a separate committed media grant bound to the admitted guest and parent.
    let identity = rtc::Identity::Guest(id.get());
    let grant = rtc::Admission {
        room: 10,
        identity,
        role: rtc::Role::PublicGuest,
        granted: true,
        ended: false,
        banned: false,
        locked: false,
        existing_participant: false,
        guest_access: true,
        guest_allowed: true,
        lobby: rtc::Lobby::Admitted {
            room: 10,
            identity,
            first_mint_secs: 100,
        },
        recording_active: false,
    };
    let mut media = rtc::RtcSessionPolicy::default();
    for lobby in [rtc::Lobby::Direct, rtc::Lobby::Pending, rtc::Lobby::Denied] {
        let unadmitted = rtc::Admission { lobby, ..grant };
        assert_eq!(media.admit(unadmitted, 100), Err(rtc::Refusal::LobbyClosed));
    }
    for (guest_access, guest_allowed) in [(false, true), (true, false)] {
        let disabled = rtc::Admission {
            guest_access,
            guest_allowed,
            ..grant
        };
        assert_eq!(media.admit(disabled, 100), Err(rtc::Refusal::Denied));
    }
    let session = media.admit(grant, 100).unwrap();
    media.activate(session).unwrap();
    let child = rtc::Admission { room: 11, ..grant };
    assert_eq!(media.admit(child, 101), Err(rtc::Refusal::LobbyClosed));
    assert_eq!(media.leave(session), Ok(None));
}

#[test]
fn both_guest_classes_require_a_local_moderator_in_the_same_breakout() {
    use roster::{Denial, Role};
    use rtc::Identity::{Guest, User};

    let scope = roster::Scope {
        tenant_id: 1,
        meeting_id: 7,
    };
    let foreign = roster::Scope {
        tenant_id: 9,
        ..scope
    };
    let seat = |identity, role| roster::Participant {
        actor: roster::Actor { scope, identity },
        role,
        active: true,
    };
    let host = seat(User(2), Role::Host);
    let account = seat(User(4), Role::GuestAccount);
    let public = seat(Guest(4), Role::PublicGuest);
    let meeting = roster::Meeting {
        scope,
        main: 10,
        host_user_id: 2,
        ended: false,
        open_rooms: &[11, 12],
        participants: &[host, seat(User(3), Role::Member), account, public],
    };
    let policy = roster::Policy {
        scope,
        allow_cohosts: true,
        max_rooms: 2,
        max_participants_per_room: 3,
        guests: roster::GuestPolicy::RequireModerator,
    };
    let validate =
        |actor, rooms: &[roster::Room<'_>]| roster::validate(meeting, actor, policy, rooms);
    let foreign_host = roster::Actor {
        scope: foreign,
        ..host.actor
    };
    for guest in [account.actor, public.actor] {
        let supervised = [
            roster::Room {
                scope,
                id: 11,
                participants: &[User(2), guest.identity],
            },
            roster::Room {
                scope,
                id: 12,
                participants: &[User(3)],
            },
        ];
        assert_eq!(validate(guest, &supervised), Err(Denial::Forbidden));
        let unsupervised = [User(3), guest.identity];
        let mut separated = supervised;
        separated[0].participants = &[User(2)];
        separated[1].participants = &unsupervised;
        assert_eq!(
            validate(host.actor, &separated),
            Err(Denial::GuestIsolation)
        );

        assert_eq!(
            validate(foreign_host, &supervised),
            Err(Denial::InvalidScope)
        );
        let mut mixed = supervised;
        mixed[0].scope = foreign;
        assert_eq!(validate(host.actor, &mixed), Err(Denial::InvalidScope));
        assert_eq!(validate(host.actor, &supervised), Ok(()));
    }
}
