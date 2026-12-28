//! Apply committed role and lifecycle changes through Meet's public policies.
//! The lobby callback records the removals a caller would send to the SFU.

use setjoin_contracts::ids::{ActorId, MeetingId, ReferenceId};
use setjoin_meet::{
    host_transfer_guard as transfer, lobby_guest_policy as lobby,
    rtc_session_policy::{
        Action::{RemoveParticipant, StopEgress},
        Admission, Consent, Identity, Lobby, Recording, RecordingAccess, Refusal, Role, RoomId,
        Round, RtcSessionPolicy, Session,
    },
};
use std::time::Instant;

const PARENT: RoomId = 11;
const BREAKOUT: RoomId = 12;
const NOW: u64 = 100;

fn grant(room: RoomId, user: i64, role: Role) -> Admission {
    Admission {
        room,
        identity: Identity::User(user),
        role,
        granted: true,
        ended: false,
        banned: false,
        locked: false,
        existing_participant: true,
        guest_access: false,
        guest_allowed: false,
        lobby: Lobby::Direct,
        recording_active: false,
    }
}

fn join(rtc: &mut RtcSessionPolicy, admission: Admission) -> Session {
    let session = rtc.admit(admission, NOW).unwrap();
    rtc.activate(session).unwrap();
    session
}

fn access(room: RoomId) -> RecordingAccess {
    RecordingAccess {
        room,
        live_parent: true,
        recording_enabled: true,
        drive_enabled: true,
        egress_ready: true,
    }
}

fn record(rtc: &mut RtcSessionPolicy, room: RoomId, host: Session, peer: Session) -> Round {
    let round = rtc.request_recording(host).unwrap();
    for session in [host, peer] {
        assert_eq!(rtc.consent(session, round, Consent::Granted), Ok(None));
    }
    rtc.start_recording(host, round, access(room)).unwrap();
    assert_eq!(rtc.recording(room), Some(Recording::Active(round)));
    round
}

#[test]
fn revocation_stops_only_the_affected_recording_and_evicts_connecting_media() {
    let mut rtc = RtcSessionPolicy::default();
    let host = join(&mut rtc, grant(PARENT, 1, Role::Host));
    let guest = grant(PARENT, 2, Role::GuestAccount);
    let active = join(&mut rtc, guest);
    let round = record(&mut rtc, PARENT, host, active);
    let child = Admission {
        room: BREAKOUT,
        ..guest
    };
    let connecting = rtc.admit(child, NOW).unwrap();

    let other = 21;
    let other_host = join(&mut rtc, grant(other, 3, Role::Host));
    let other_peer = join(&mut rtc, grant(other, 4, Role::Member));
    let unaffected = record(&mut rtc, other, other_host, other_peer);

    let identity = Identity::User(2);
    let stop = StopEgress {
        room: PARENT,
        round,
    };
    assert_eq!(
        rtc.revoke_global(identity).unwrap(),
        [
            stop,
            RemoveParticipant {
                room: PARENT,
                identity
            },
            RemoveParticipant {
                room: BREAKOUT,
                identity
            },
        ]
    );
    assert_eq!(rtc.recording(BREAKOUT), None);
    assert_eq!(rtc.activate(connecting), Err(Refusal::Inactive));
    assert_eq!(
        rtc.consent(active, round, Consent::Granted),
        Err(Refusal::Inactive)
    );
    assert!(rtc.revoke_global(identity).unwrap().is_empty());

    // A retry must still target the original job. Another room's acknowledgement
    // cannot release the parent or interrupt the unrelated recording.
    assert_eq!(
        rtc.confirm_stopped(PARENT, unaffected),
        Err(Refusal::StaleRound)
    );
    assert_eq!(rtc.recording(PARENT), Some(Recording::Stopping(round)));
    let replacement = grant(PARENT, 5, Role::Member);
    assert_eq!(
        rtc.admit(replacement, NOW),
        Err(Refusal::RecordingInProgress)
    );
    assert_eq!(rtc.stop_recording(host, round), Ok(Some(stop)));
    rtc.confirm_stopped(PARENT, round).unwrap();
    assert_eq!(rtc.recording(other), Some(Recording::Active(unaffected)));
    for stale in [guest, child, grant(31, 2, Role::Member)] {
        assert_eq!(rtc.admit(stale, NOW), Err(Refusal::Revoked));
    }
    let peer = join(&mut rtc, replacement);
    let next = record(&mut rtc, PARENT, host, peer);
    assert_ne!(next, round);
    assert_eq!(rtc.confirm_stopped(PARENT, round), Err(Refusal::StaleRound));
    assert_eq!(rtc.recording(PARENT), Some(Recording::Active(next)));
}

#[test]
fn revocation_during_voting_cancels_the_round_without_stopping_a_nonexistent_job() {
    let mut rtc = RtcSessionPolicy::default();
    let host = join(&mut rtc, grant(PARENT, 1, Role::Host));
    let peer = join(&mut rtc, grant(PARENT, 2, Role::Member));
    let departing = join(&mut rtc, grant(PARENT, 3, Role::Member));
    let first = rtc.request_recording(host).unwrap();
    for session in [host, peer] {
        assert_eq!(rtc.consent(session, first, Consent::Granted), Ok(None));
    }

    // Removing the only non-voter must never turn the existing votes into consent.
    let identity = Identity::User(3);
    assert_eq!(
        rtc.revoke_global(identity).unwrap(),
        [RemoveParticipant {
            room: PARENT,
            identity
        }]
    );
    assert_eq!(rtc.recording(PARENT), Some(Recording::Off));
    assert_eq!(
        rtc.consent(departing, first, Consent::Granted),
        Err(Refusal::Inactive)
    );
    assert_eq!(
        rtc.start_recording(host, first, access(PARENT)),
        Err(Refusal::StaleRound)
    );
    let next = rtc.request_recording(host).unwrap();
    assert_eq!(
        rtc.start_recording(host, next, access(PARENT)),
        Err(Refusal::ConsentRequired)
    );
    for session in [peer, host] {
        assert_eq!(rtc.consent(session, next, Consent::Granted), Ok(None));
    }
    rtc.start_recording(host, next, access(PARENT)).unwrap();
    assert_eq!(rtc.recording(PARENT), Some(Recording::Active(next)));
}

#[test]
fn host_downgrade_retires_privileged_media_and_requires_fresh_consent() {
    let participant = |id| transfer::Participant {
        meeting: MeetingId::new(7).unwrap(),
        identity: lobby::Identity::User(ActorId::new(id).unwrap()),
        membership: transfer::Membership::TenantMember,
    };
    let (mut roles, owner) = transfer::HostTransferGuard::new(participant(1)).unwrap();
    let successor = roles.join(participant(2)).unwrap();
    let before = roles.epoch();
    let mut rtc = RtcSessionPolicy::default();
    let old_host = join(&mut rtc, grant(PARENT, 1, Role::Host));
    let old_peer = join(&mut rtc, grant(PARENT, 2, Role::Member));
    let first = record(&mut rtc, PARENT, old_host, old_peer);

    let after = roles
        .change(&owner, &successor, before, transfer::Change::TransferHost)
        .unwrap();
    assert_eq!(
        roles.role(&owner, before),
        Err(transfer::Denial::StaleEpoch)
    );
    assert_eq!(roles.role(&owner, after), Ok(transfer::Role::Member));
    assert_eq!(roles.role(&successor, after), Ok(transfer::Role::Host));

    // Apply loss of the old host role before admitting either replacement.
    let stop = StopEgress {
        room: PARENT,
        round: first,
    };
    assert_eq!(rtc.leave(old_host), Ok(Some(stop)));
    assert_eq!(rtc.stop_recording(old_host, first), Err(Refusal::Inactive));
    let downgraded = grant(PARENT, 1, Role::Member);
    assert_eq!(
        rtc.admit(downgraded, NOW),
        Err(Refusal::RecordingInProgress)
    );
    rtc.confirm_stopped(PARENT, first).unwrap();
    let member = join(&mut rtc, downgraded);
    assert_eq!(rtc.leave(old_peer), Ok(None));
    let host = join(
        &mut rtc,
        grant(PARENT, roles.host().unwrap().get(), Role::Host),
    );
    assert_eq!(rtc.leave(old_host), Err(Refusal::Inactive));
    assert_eq!(rtc.request_recording(member), Err(Refusal::Denied));

    let next = rtc.request_recording(host).unwrap();
    assert_ne!(next, first);
    assert_eq!(rtc.consent(host, next, Consent::Granted), Ok(None));
    assert_eq!(
        rtc.consent(old_host, next, Consent::Granted),
        Err(Refusal::Inactive)
    );
    assert_eq!(
        rtc.consent(member, first, Consent::Granted),
        Err(Refusal::StaleRound)
    );
    assert_eq!(
        rtc.start_recording(host, next, access(PARENT)),
        Err(Refusal::ConsentRequired)
    );
    assert_eq!(rtc.consent(member, next, Consent::Granted), Ok(None));
    rtc.start_recording(host, next, access(PARENT)).unwrap();
    assert_eq!(rtc.stop_recording(old_host, next), Err(Refusal::Inactive));
    assert_eq!(rtc.stop_recording(member, next), Err(Refusal::Denied));
    assert_eq!(rtc.recording(PARENT), Some(Recording::Active(next)));
}

#[tokio::test]
async fn demoted_cohost_loses_moderation_then_revocation_fences_before_eviction_io() {
    use lobby::{Applicant, Decision, Error, MeetingPolicy};

    let meeting = MeetingId::new(7).unwrap();
    let host = ActorId::new(1).unwrap();
    let cohost = ActorId::new(2).unwrap();
    let target = lobby::Identity::User(cohost);
    let parent = "00000000-0000-4000-8000-000000000011";
    let child = "00000000-0000-4000-8000-000000000012";
    let policy = |cohosts: &[ActorId]| {
        MeetingPolicy::new(host, cohosts, &[], false, parent, &[child]).unwrap()
    };
    let applicant = || Applicant::Authenticated {
        user: cohost,
        verified_tenant_domain: None,
    };
    let now = Instant::now();
    let mut lobby = lobby::Lobby::default();
    lobby.apply_policy(meeting, policy(&[cohost])).unwrap();
    assert_eq!(
        lobby.request(meeting, applicant(), now),
        Ok(lobby::Admission::Admitted)
    );
    let anonymous = Applicant::Anonymous(ReferenceId::new(2).unwrap());
    let lobby::Admission::Waiting(knock) = lobby.request(meeting, anonymous, now).unwrap() else {
        panic!("anonymous admission requires moderation");
    };
    assert_eq!(lobby.pending(meeting, cohost, now).unwrap(), &[knock]);
    lobby.apply_policy(meeting, policy(&[])).unwrap();
    assert!(lobby.is_admitted(meeting, target));
    assert_eq!(
        lobby.decide(meeting, cohost, knock.id, Decision::Admit, now),
        Err(Error::Forbidden)
    );
    lobby
        .decide(meeting, host, knock.id, Decision::Admit, now)
        .unwrap();

    let mut removals = Vec::new();
    let eviction = lobby.revoke(target, async |room, identity| {
        removals.push((room.to_owned(), identity.to_owned()));
        if room == parent {
            Err(())
        } else {
            Ok(())
        }
    });
    assert!(!lobby.is_admitted(meeting, target));
    assert_eq!(
        lobby.request(meeting, applicant(), now),
        Err(Error::Revoked)
    );
    assert_eq!(eviction.await, Err(Error::EvictionFailed));
    assert_eq!(
        removals,
        [parent, child].map(|room| (room.to_owned(), "u:2".to_owned()))
    );
    assert!(lobby.is_admitted(meeting, knock.identity));
    assert_eq!(
        lobby.request(meeting, applicant(), now),
        Err(Error::Revoked)
    );
}
