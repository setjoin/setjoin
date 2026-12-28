//! G09 (#1177) from DM authorization through RTC admission and removal.
//! This tests the policies together. The database join path still has gap E-02.

use setjoin_meet::rtc_session_policy as rtc;

// Calendar owns the standalone DM check. Share its implementation in this
// test without adding a production dependency between the two domains.
#[path = "../../calendar/src/dm_meeting_policy.rs"]
mod dm;

const CALL: dm::DmMeeting = dm::DmMeeting {
    scope: dm::Scope {
        tenant_id: 1,
        dm_thread_id: 12,
        meeting_id: 34,
    },
    organizer_id: 51,
};
const ROOM: rtc::RoomId = 78;
const HOST: dm::Actor = dm::Actor {
    tenant_id: CALL.scope.tenant_id,
    user_id: CALL.organizer_id,
    guest: false,
};
const PEER: dm::Actor = dm::Actor {
    user_id: 52,
    ..HOST
};
const OUTSIDER: dm::Actor = dm::Actor {
    user_id: 53,
    ..HOST
};
const HOST_ROW: dm::Membership = dm::Membership {
    tenant_id: CALL.scope.tenant_id,
    dm_thread_id: CALL.scope.dm_thread_id,
    user_id: HOST.user_id,
    active: true,
};
const PEER_ROW: dm::Membership = dm::Membership {
    user_id: PEER.user_id,
    ..HOST_ROW
};

fn check(
    actor: dm::Actor,
    row: Option<dm::Membership>,
    action: dm::Action,
) -> Result<(), dm::Denied> {
    dm::authorize(CALL.scope, Some(CALL), actor, row, action)
}

fn direct(actor: dm::Actor, row: Option<dm::Membership>) -> rtc::Admission {
    rtc::Admission {
        room: ROOM,
        identity: rtc::Identity::User(actor.user_id),
        role: if actor.user_id == CALL.organizer_id {
            rtc::Role::Host
        } else {
            rtc::Role::Member
        },
        granted: check(actor, row, dm::Action::Join).is_ok(),
        ended: false,
        banned: false,
        // Keep the lobby open so a lock cannot mask a missing DM check.
        locked: false,
        existing_participant: false,
        guest_access: false,
        guest_allowed: false,
        lobby: rtc::Lobby::Direct,
        recording_active: false,
    }
}

#[test]
fn original_pair_can_start_the_call_but_forwarding_the_link_grants_nothing() {
    let mut rtc = rtc::RtcSessionPolicy::default();
    let other_dm = dm::Membership {
        dm_thread_id: 13,
        user_id: OUTSIDER.user_id,
        ..PEER_ROW
    };
    let invalid_rows = [None, Some(PEER_ROW), Some(other_dm)];
    let host = rtc.admit(direct(HOST, Some(HOST_ROW)), 1).unwrap();
    rtc.activate(host).unwrap();
    for action in [
        dm::Action::ViewMetadata,
        dm::Action::ReceiveJoinUrl,
        dm::Action::ReceiveJoinToken,
        dm::Action::Join,
    ] {
        assert_eq!(check(HOST, Some(HOST_ROW), action), Ok(()));
        assert_eq!(check(PEER, Some(PEER_ROW), action), Ok(()));
        for row in invalid_rows {
            assert_eq!(
                check(OUTSIDER, row, action).map_err(dm::Denied::code),
                Err("notFound")
            );
        }
    }

    for row in invalid_rows {
        assert_eq!(
            rtc.admit(direct(OUTSIDER, row), 2),
            Err(rtc::Refusal::Denied)
        );
    }
    let peer = rtc.admit(direct(PEER, Some(PEER_ROW)), 3).unwrap();
    rtc.activate(peer).unwrap();
    assert_eq!(
        rtc.shutdown(),
        [HOST, PEER].map(|actor| rtc::Action::RemoveParticipant {
            room: ROOM,
            identity: rtc::Identity::User(actor.user_id),
        })
    );
}

#[test]
fn leaving_allows_reentry_but_dm_removal_blocks_a_previously_eligible_peer() {
    let mut rtc = rtc::RtcSessionPolicy::default();
    let first = rtc.admit(direct(PEER, Some(PEER_ROW)), 1).unwrap();
    rtc.activate(first).unwrap();
    assert_eq!(rtc.leave(first), Ok(None));

    let rejoin = |row| rtc::Admission {
        existing_participant: true,
        ..direct(PEER, Some(row))
    };
    let second = rtc.admit(rejoin(PEER_ROW), 2).unwrap();
    rtc.activate(second).unwrap();
    assert_eq!(rtc.leave(first), Err(rtc::Refusal::Inactive));
    assert_eq!(rtc.leave(second), Ok(None));

    // Membership changes between token issuance and the next join.
    let token = dm::Action::ReceiveJoinToken;
    assert_eq!(check(PEER, Some(PEER_ROW), token), Ok(()));
    let removed = dm::Membership {
        active: false,
        ..PEER_ROW
    };
    assert_eq!(check(PEER, Some(removed), token), Err(dm::Denied));
    assert_eq!(rtc.admit(rejoin(removed), 3), Err(rtc::Refusal::Denied));
}

#[test]
fn revoking_live_access_evicts_only_the_peer_and_fences_the_old_grant() {
    // This policy instance covers only this call's media sessions.
    let mut rtc = rtc::RtcSessionPolicy::default();
    let host = rtc.admit(direct(HOST, Some(HOST_ROW)), 1).unwrap();
    rtc.activate(host).unwrap();
    let grant = direct(PEER, Some(PEER_ROW));
    let peer = rtc.admit(grant, 2).unwrap();
    rtc.activate(peer).unwrap();

    assert_eq!(
        rtc.revoke_global(grant.identity).unwrap(),
        [rtc::Action::RemoveParticipant {
            room: ROOM,
            identity: grant.identity,
        }]
    );
    assert_eq!(rtc.activate(peer), Err(rtc::Refusal::Inactive));
    assert_eq!(rtc.admit(grant, 3), Err(rtc::Refusal::Revoked));
    assert_eq!(rtc.leave(host), Ok(None));
}
