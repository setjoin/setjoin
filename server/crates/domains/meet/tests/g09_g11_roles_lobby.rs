#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, MeetingId, ReferenceId};
use setjoin_meet::{
    cohost_limit_acl_guard as acl, hand_raise_queue as hands, host_transfer_guard as transfer,
    lobby_guest_policy as lobby, lobby_knock_rate_guard as knock, participant_role_cap as cap,
    rtc_session_policy as rtc, waiting_room_guard::GUEST_LIMIT,
};
use std::time::Instant;

fn actor(id: i64) -> ActorId {
    ActorId::new(id).unwrap()
}

fn meeting() -> MeetingId {
    MeetingId::new(7).unwrap()
}

// G09: RTC sees meeting participation only. Checking original private-chat
// membership before issuing a grant remains the E-02 gap in meeting_join.
#[test]
fn locked_direct_entry_requires_participation_and_a_live_grant() {
    let mut policy = rtc::RtcSessionPolicy::default();
    let mut entry = rtc::Admission {
        room: 11,
        identity: rtc::Identity::User(2),
        role: rtc::Role::Member,
        granted: true,
        ended: false,
        banned: false,
        locked: true,
        existing_participant: false,
        guest_access: false,
        guest_allowed: false,
        lobby: rtc::Lobby::Direct,
        recording_active: false,
    };
    assert_eq!(policy.admit(entry, 1), Err(rtc::Refusal::LobbyClosed));
    entry.existing_participant = true;
    let session = policy.admit(entry, 2).unwrap();
    policy.activate(session).unwrap();
    policy.leave(session).unwrap();
    entry.granted = false;
    assert_eq!(policy.admit(entry, 3), Err(rtc::Refusal::Denied));
    entry.granted = true;
    entry.banned = true;
    assert_eq!(policy.admit(entry, 4), Err(rtc::Refusal::Denied));
}

#[test]
fn channel_roles_enforce_independent_limits_and_preserve_guest_class() {
    use cap::{Action::SetRole, Denial, Role::*};
    let participant = |id, admission| cap::Participant {
        scope: cap::Scope {
            tenant_id: 1,
            meeting_id: 7,
        },
        identity: rtc::Identity::User(id),
        admission,
    };
    let (mut roles, host) = cap::ParticipantRoleCap::new(
        participant(1, rtc::Role::Host),
        cap::Policy {
            max_cohosts: 1,
            max_presenters: 1,
        },
    )
    .unwrap();
    let member = roles.join(participant(2, rtc::Role::Member)).unwrap();
    let other = roles.join(participant(3, rtc::Role::Member)).unwrap();
    let guest = roles.join(participant(4, rtc::Role::GuestAccount)).unwrap();
    let mut foreign = participant(5, rtc::Role::Member);
    foreign.scope.meeting_id += 1;
    assert_eq!(roles.join(foreign).err(), Some(Denial::InvalidScope));
    assert_eq!(roles.role(&member), Ok(Attendee));
    assert_eq!(
        roles.change(&member, &member, SetRole(Host)),
        Err(Denial::SelfEscalation)
    );
    roles.change(&host, &member, SetRole(CoHost)).unwrap();
    roles.change(&host, &guest, SetRole(Presenter)).unwrap();
    assert_eq!(
        roles.change(&host, &other, SetRole(CoHost)),
        Err(Denial::CoHostLimit)
    );
    assert_eq!(
        roles.change(&host, &member, SetRole(Presenter)),
        Err(Denial::PresenterLimit)
    );
    assert_eq!(roles.role(&member), Ok(CoHost));
    assert_eq!(roles.role(&other), Ok(Attendee));
    roles.change(&host, &member, SetRole(Attendee)).unwrap();
    for role in [CoHost, Host] {
        assert_eq!(
            roles.change(&host, &guest, SetRole(role)),
            Err(Denial::GuestRestricted)
        );
    }
    assert_eq!(roles.role(&guest), Ok(Presenter));
    roles.change(&host, &other, SetRole(CoHost)).unwrap();
    assert_eq!(
        roles.change(&other, &guest, cap::Action::Kick),
        Err(Denial::Forbidden)
    );
    roles.change(&other, &member, cap::Action::Kick).unwrap();
    assert_eq!(roles.role(&member), Err(Denial::Inactive));
    assert_eq!(
        roles.join(participant(2, rtc::Role::Member)).err(),
        Some(Denial::Kicked)
    );
    assert_eq!(
        roles.change(&host, &host, SetRole(Attendee)),
        Err(Denial::LastHost)
    );
}

#[test]
fn lobby_lock_preserves_pending_knocks_and_only_moderators_can_admit() {
    use lobby::{Admission, Applicant, Decision, Error, Identity};
    let mut queue = lobby::Lobby::default();
    let id = meeting();
    let now = Instant::now();
    let policy = lobby::MeetingPolicy::new(
        actor(1),
        &[actor(2)],
        &["example.org"],
        false,
        "00000000-0000-4000-8000-000000000007",
        &[],
    )
    .unwrap();
    queue.apply_policy(id, policy).unwrap();
    let member = Applicant::Authenticated {
        user: actor(3),
        verified_tenant_domain: Some("EXAMPLE.ORG"),
    };
    assert_eq!(queue.request(id, member, now), Ok(Admission::Admitted));
    let guest = ReferenceId::new(3).unwrap();
    let Admission::Waiting(ticket) = queue.request(id, Applicant::Anonymous(guest), now).unwrap()
    else {
        panic!("anonymous request bypassed moderation");
    };
    assert_eq!(ticket.identity, Identity::Anonymous(guest));
    assert_eq!(
        queue.decide(id, actor(3), ticket.id, Decision::Admit, now),
        Err(Error::Forbidden)
    );
    queue.set_locked(id, actor(1), true).unwrap();
    assert_eq!(
        queue.decide(id, actor(2), ticket.id, Decision::Admit, now),
        Err(Error::Locked)
    );
    assert!(!queue.is_admitted(id, ticket.identity));
    assert_eq!(queue.pending(id, actor(1), now).unwrap(), &[ticket]);
    queue.set_locked(id, actor(1), false).unwrap();
    queue
        .decide(id, actor(2), ticket.id, Decision::Admit, now)
        .unwrap();
    assert!(queue.is_admitted(id, ticket.identity));
    assert_eq!(
        queue.decide(id, actor(1), ticket.id, Decision::Deny, now),
        Err(Error::StaleKnock)
    );
}

#[test]
fn finishing_knocks_releases_capacity_without_refunding_the_rolling_limit() {
    let scope = knock::Scope {
        tenant: ReferenceId::new(1).unwrap(),
        meeting: meeting(),
    };
    let mut guard = knock::LobbyKnockRateGuard::new(scope.tenant);
    let room = knock::Lobby {
        scope,
        active: true,
        locked: false,
        banned: &[],
        pending_limit: 1,
    };
    let user = knock::Actor {
        scope,
        identity: lobby::Identity::User(actor(2)),
        eligible: true,
        ip: [192, 0, 2, 10].into(),
    };
    let other = knock::Actor {
        identity: lobby::Identity::User(actor(3)),
        ..user
    };
    let first = guard.knock(room, user, "Alex", 0).unwrap();
    assert_eq!(
        guard.knock(room, user, "Alex", 0).err(),
        Some(knock::Denial::AlreadyPending)
    );
    assert_eq!(
        guard.knock(room, other, "Sam", 0).err(),
        Some(knock::Denial::QueueFull)
    );
    guard.finish(scope, &first).unwrap();
    for _ in 1..GUEST_LIMIT {
        let next = guard.knock(room, user, "Alex", 0).unwrap();
        guard.finish(scope, &first).unwrap();
        assert_eq!(
            guard.knock(room, other, "Sam", 0).err(),
            Some(knock::Denial::QueueFull)
        );
        guard.finish(scope, &next).unwrap();
    }
    assert_eq!(
        guard.knock(room, user, "Alex", 59_999).err(),
        Some(knock::Denial::RateLimited)
    );
    let retry = guard.knock(room, user, "Alex", 60_000).unwrap();
    guard.finish(scope, &retry).unwrap();
}

#[test]
fn host_transfer_invalidates_old_authority_and_host_loss_closes_the_meeting() {
    use transfer::{Change::*, Denial, Membership, Role};
    let member = |id| transfer::Participant {
        meeting: meeting(),
        identity: lobby::Identity::User(actor(id)),
        membership: Membership::TenantMember,
    };
    let (mut guard, owner) = transfer::HostTransferGuard::new(member(1)).unwrap();
    let successor = guard.join(member(2)).unwrap();
    assert_eq!(
        guard
            .join(transfer::Participant {
                membership: Membership::GuestAccount,
                ..member(3)
            })
            .err(),
        Some(Denial::Ineligible)
    );
    let initial = guard.epoch();
    let granted = guard
        .change(&owner, &successor, initial, GrantCoHost)
        .unwrap();
    assert_eq!(guard.role(&successor, granted), Ok(Role::CoHost));
    assert_eq!(
        guard.change(&successor, &owner, granted, TransferHost),
        Err(Denial::NotHost)
    );
    assert_eq!(
        guard.change(&owner, &successor, initial, TransferHost),
        Err(Denial::StaleEpoch)
    );
    let current = guard
        .change(&owner, &successor, granted, TransferHost)
        .unwrap();
    assert_eq!(guard.host(), Some(actor(2)));
    assert_eq!(guard.role(&successor, current), Ok(Role::Host));
    assert_eq!(guard.role(&owner, current), Ok(Role::Member));
    assert_eq!(
        guard.change(&owner, &successor, current, RevokeCoHost),
        Err(Denial::NotHost)
    );
    guard
        .change(&successor, &owner, current, GrantCoHost)
        .unwrap();
    let closed = guard.revoke(actor(2)).unwrap();
    assert_eq!(guard.host(), None);
    assert_eq!(guard.role(&owner, closed), Err(Denial::Closed));
}

#[test]
fn cohost_endpoint_rechecks_live_host_and_cannot_transfer_ownership() {
    use acl::{Denial, Role};
    let scope = acl::Scope {
        tenant_id: 1,
        meeting_id: 7,
        room: 11,
    };
    let seat = |id, role| acl::Participant {
        scope,
        identity: rtc::Identity::User(id),
        role,
        membership: acl::Membership::TenantMember,
        active: true,
    };
    let host = seat(1, Role::Host);
    let mut roster = [host, seat(2, Role::CoHost), seat(3, Role::Member)];
    let guard = acl::CohostLimitAclGuard::new(scope.tenant_id, 1).unwrap();
    let change = |roster: &mut [acl::Participant], identity, role| {
        guard.change(
            host,
            acl::Change {
                scope,
                identity,
                role,
            },
            |requested| {
                (requested == scope).then_some(acl::Room {
                    scope,
                    active: true,
                    participants: roster,
                })
            },
        )
    };
    assert_eq!(
        change(&mut roster, "u:3", "host"),
        Err(Denial::InvalidRequest)
    );
    assert_eq!(
        change(&mut roster, "u:3", "cohost"),
        Err(Denial::CoHostLimit)
    );
    assert_eq!(roster[2].role, Role::Member);
    change(&mut roster, "u:2", "member").unwrap();
    change(&mut roster, "u:3", "cohost").unwrap();
    assert_eq!(roster[2].role, Role::CoHost);
    roster[0].role = Role::Member;
    roster[1].role = Role::Host;
    assert_eq!(change(&mut roster, "u:3", "member"), Err(Denial::Forbidden));
    assert_eq!(roster[2].role, Role::CoHost);
}

#[test]
fn hand_moderation_moves_to_the_new_host_without_losing_pending_hands() {
    use hands::{Denial, Role};
    let scope = hands::Scope {
        tenant_id: 1,
        meeting_id: 7,
        room: 11,
    };
    let user = |id| hands::Participant {
        scope,
        identity: rtc::Identity::User(id),
    };
    let mut queue = hands::HandRaiseQueue::new(scope, 2).unwrap();
    let old = queue.join(user(1), Role::Host).unwrap();
    let new = queue.join(user(2), Role::CoHost).unwrap();
    let attendee = queue.join(user(3), Role::Member).unwrap();
    let hand = queue.raise(&attendee).unwrap();
    assert_eq!(queue.update_role(&new, Role::Host), Err(Denial::Forbidden));
    queue.update_role(&old, Role::Member).unwrap();
    queue.update_role(&new, Role::Host).unwrap();
    assert_eq!(queue.lower(&old, hand), Err(Denial::Forbidden));
    assert_eq!(queue.hands(&new).unwrap(), &[hand]);
    queue.lower(&new, hand).unwrap();
    assert!(queue.hands(&attendee).unwrap().is_empty());
}
