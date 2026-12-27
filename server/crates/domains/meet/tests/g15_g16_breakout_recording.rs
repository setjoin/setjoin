#![forbid(unsafe_code)]

use setjoin_meet::rtc_session_policy::{Consent, Identity::*, RecordingAccess, Role};
use setjoin_meet::{
    breakout_allocator as alloc, breakout_room_cap_guard as cap, breakout_roster_cap as roster,
    caption_redact_guard as caption, poll_vote_integrity_guard as poll,
    recording_consent_gate as rec,
};
use std::collections::BTreeMap;

#[test]
fn pinned_seats_count_before_balancing_and_guests_stay_in_main() {
    use alloc::{Denial, GuestPolicy::*, Role::*};
    let seat = |identity, role, pinned_room| alloc::Participant {
        actor: alloc::Actor {
            meeting_id: 7,
            identity,
            verified: true,
            revoked: false,
        },
        role,
        pinned_room,
    };
    let host = seat(User(1), Host, None);
    let mut seats = [
        seat(User(4), Member, None),
        seat(Guest(2), PublicGuest, None),
        host,
        seat(User(2), Member, None),
        seat(User(3), Member, None),
        seat(User(5), CoHost, Some(20)),
        seat(User(6), GuestAccount, None),
    ];
    let room = |id, capacity| alloc::Room {
        meeting_id: 7,
        id,
        capacity,
    };
    let mut rooms = [room(30, 2), room(20, 2)];
    let plan = |rooms: &[alloc::Room], seats: &[alloc::Participant], policy| {
        alloc::allocate(7, 10, host.actor, rooms, seats, policy)
    };
    let expected = BTreeMap::from([
        (User(1), 10),
        (User(2), 30),
        (User(3), 20),
        (User(4), 30),
        (User(5), 20),
        (User(6), 10),
        (Guest(2), 10),
    ]);
    assert_eq!(plan(&rooms, &seats, KeepInMain).unwrap(), expected);
    rooms.reverse();
    seats.reverse();
    assert_eq!(plan(&rooms, &seats, KeepInMain).unwrap(), expected);
    assert_eq!(
        plan(&rooms, &seats, RejectIfPresent),
        Err(Denial::GuestPresent)
    );
    rooms[0].capacity = 1;
    assert_eq!(plan(&rooms, &seats, KeepInMain), Err(Denial::Capacity));
    rooms[0].capacity = alloc::MAX_ROOM_CAPACITY + 1;
    assert_eq!(plan(&rooms, &seats, KeepInMain), Err(Denial::InvalidRooms));
}

#[test]
fn room_and_total_limits_apply_independently_before_recall_freezes_assignments() {
    use cap::{Command::*, Denial, Phase};
    let scope = cap::Scope {
        tenant_id: 1,
        meeting_id: 7,
    };
    let participants = [1, 2, 3, 4, 5].map(|id| cap::Participant {
        actor: cap::Actor {
            scope,
            identity: User(id),
        },
        role: if id == 1 {
            cap::Role::Host
        } else {
            cap::Role::Member
        },
        active: true,
    });
    let host = participants[0].actor;
    let policy = cap::Policy {
        roster: roster::Policy {
            scope,
            allow_cohosts: false,
            max_rooms: 2,
            max_participants_per_room: 2,
            guests: cap::GuestPolicy::RequireModerator,
        },
        max_assignments: 3,
        max_countdown_secs: 10,
    };
    let draft = cap::Meeting {
        scope,
        main: 10,
        host_user_id: 1,
        ended: false,
        open_rooms: &[],
        participants: &participants,
    };
    let open = |labels: &[Option<&str>]| {
        cap::validate(draft, host, policy, Phase::Draft, Open { labels }, 100)
    };
    assert_eq!(open(&[None; 3]), Err(Denial::TooManyRooms));
    let phase = open(&[None; 2]).unwrap();
    let meeting = cap::Meeting {
        open_rooms: &[20, 30],
        ..draft
    };
    let assign = |phase, left: &[_], right: &[_]| {
        let rooms = [
            cap::Room {
                scope,
                id: 20,
                participants: left,
            },
            cap::Room {
                scope,
                id: 30,
                participants: right,
            },
        ];
        cap::validate(meeting, host, policy, phase, Assign { rooms: &rooms }, 100)
    };
    let pair = &[User(2), User(3)];
    assert_eq!(assign(phase, pair, &[User(4)]), Ok(Phase::Open));
    assert_eq!(
        assign(phase, &[User(2), User(3), User(4)], &[]),
        Err(Denial::RoomFull)
    );
    assert_eq!(
        assign(phase, pair, &[User(4), User(5)]),
        Err(Denial::TooManyAssignments)
    );
    assert_eq!(
        assign(phase, pair, &[User(2)]),
        Err(Denial::Roster(roster::Denial::DuplicateAssignment))
    );
    let recall = |countdown_secs| {
        cap::validate(meeting, host, policy, phase, Recall { countdown_secs }, 100)
    };
    assert_eq!(recall(11), Err(Denial::InvalidCountdown));
    let closing = recall(10).unwrap();
    assert_eq!(closing, Phase::Closing { deadline_secs: 110 });
    assert_eq!(
        assign(closing, pair, &[User(4)]),
        Err(Denial::InvalidTransition)
    );
}

const AUTH: poll::Authority = poll::Authority {
    scope: poll::Scope {
        tenant_id: 1,
        meeting_id: 7,
        poll_id: 8,
    },
    host_user_id: 1,
};
const HOST: poll::Participant = poll::Participant {
    scope: AUTH.scope,
    identity: User(1),
    role: Role::Host,
    active: true,
    guest_access: poll::GuestAccess::Denied,
};

fn open_poll(privacy: poll::Privacy) -> poll::PollVoteIntegrityGuard {
    let mut ballot = poll::PollVoteIntegrityGuard::create(
        AUTH,
        HOST,
        "Which days?",
        &["Monday", "Tuesday", "Friday"],
        2,
        privacy,
    )
    .unwrap();
    ballot.start(AUTH, HOST).unwrap();
    ballot
}

#[test]
fn rejected_votes_neither_consume_a_ballot_nor_change_published_counts() {
    use poll::{Denial, State};
    let mut ballot = open_poll(poll::Privacy::Standard);
    let member = poll::Participant {
        identity: User(2),
        role: Role::Member,
        ..HOST
    };
    let foreign = poll::Participant {
        scope: poll::Scope {
            tenant_id: 2,
            ..AUTH.scope
        },
        ..member
    };
    assert_eq!(ballot.vote(AUTH, foreign, &[0]), Err(Denial::InvalidScope));
    for invalid in [&[][..], &[0, 0], &[0, 3], &[0, 1, 2]] {
        assert_eq!(
            ballot.vote(AUTH, member, invalid),
            Err(Denial::InvalidSelection)
        );
    }
    ballot.vote(AUTH, member, &[1, 2]).unwrap();
    assert_eq!(ballot.vote(AUTH, member, &[0]), Err(Denial::AlreadyVoted));
    let guest = poll::Participant {
        identity: Guest(2),
        role: Role::PublicGuest,
        guest_access: poll::GuestAccess::ViewOnly,
        ..HOST
    };
    assert_eq!(ballot.vote(AUTH, guest, &[0]), Err(Denial::Forbidden));
    ballot
        .vote(
            AUTH,
            poll::Participant {
                guest_access: poll::GuestAccess::Vote,
                ..guest
            },
            &[1],
        )
        .unwrap();
    assert_eq!(ballot.view(AUTH, HOST).unwrap().state, State::Open);
    assert_eq!(ballot.publish(AUTH, HOST), Err(Denial::StillOpen));
    ballot.close(AUTH, HOST).unwrap();
    assert_eq!(ballot.vote(AUTH, HOST, &[0]), Err(Denial::Closed));
    assert_eq!(ballot.view(AUTH, HOST).unwrap().state, State::Closed);
    ballot.publish(AUTH, HOST).unwrap();
    assert_eq!(
        ballot.view(AUTH, member).unwrap().state,
        State::Published(&[0, 2, 1])
    );
}

#[test]
fn anonymous_publication_depends_on_the_smallest_nonempty_option() {
    use poll::{State, ANONYMITY_K as K};
    for scarce in [true, false] {
        let mut ballot = open_poll(poll::Privacy::Anonymous);
        for i in 0..K {
            let voter = poll::Participant {
                identity: User(2 + i as i64),
                role: Role::Member,
                ..HOST
            };
            let choices: &[usize] = if scarce && i == 0 { &[0] } else { &[0, 1] };
            ballot.vote(AUTH, voter, choices).unwrap();
        }
        ballot.close(AUTH, HOST).unwrap();
        ballot.publish(AUTH, HOST).unwrap();
        let expected = if scarce {
            State::Suppressed
        } else {
            State::Published(&[K, K, 0])
        };
        assert_eq!(ballot.view(AUTH, HOST).unwrap().state, expected);
    }
}

const SCOPE: rec::Scope = rec::Scope {
    tenant_id: 1,
    meeting_id: 7,
    room: 10,
};
const RECORDING: rec::Authority = rec::Authority {
    scope: SCOPE,
    host: User(1),
    access: RecordingAccess {
        room: SCOPE.room,
        live_parent: true,
        recording_enabled: true,
        drive_enabled: true,
        egress_ready: true,
    },
};

const fn participant(id: i64, role: Role) -> rec::Participant {
    rec::Participant {
        actor: rec::Actor {
            scope: SCOPE,
            identity: User(id),
        },
        role,
    }
}

const PAIR: [rec::Participant; 2] = [participant(1, Role::Host), participant(2, Role::Member)];

#[test]
fn live_captions_and_recording_require_independent_grants_and_withdrawals() {
    let [host, member] = PAIR.map(|p| p.actor);
    let mut gate = rec::RecordingConsentGate::new(SCOPE, 0).unwrap();
    let round = gate.request(host, RECORDING, &PAIR).unwrap();
    gate.consent(round, member, Consent::Granted).unwrap();
    assert_eq!(
        gate.start_or_resume(round, host, RECORDING),
        Err(rec::Refusal::ConsentRequired)
    );
    gate.consent(round, host, Consent::Granted).unwrap();
    assert_eq!(gate.authorize_capture(round), Err(rec::Refusal::WrongState));
    gate.start_or_resume(round, host, RECORDING).unwrap();
    gate.authorize_capture(round).unwrap();

    let mut captions = caption::CaptionGuard::new(SCOPE.room).unwrap();
    let speaker = caption::Participant {
        room: SCOPE.room,
        identity: member.identity,
    };
    let mut permissions = caption::Permissions {
        role: Role::Member,
        live_captions: None,
        transcription: Some(Consent::Granted),
        consent_from_ms: 0,
        may_export: true,
    };
    captions.update(speaker, Some(permissions)).unwrap();
    assert!(matches!(
        captions.push(speaker, 0, 100, "private"),
        Err(caption::Denial::ConsentRequired)
    ));

    assert_eq!(
        gate.consent(round, member, Consent::Withdrawn),
        Ok(rec::State::Stopped)
    );
    assert_eq!(gate.pending_stop(), Some(round));
    assert_eq!(gate.authorize_capture(round), Err(rec::Refusal::WrongState));
    gate.confirm_stopped(round).unwrap();
    let next = gate.request(host, RECORDING, &PAIR).unwrap();
    gate.consent(next, host, Consent::Granted).unwrap();

    permissions.live_captions = Some(Consent::Granted);
    permissions.transcription = None;
    permissions.consent_from_ms = 100;
    captions.update(speaker, Some(permissions)).unwrap();
    let live = captions.push(speaker, 100, 200, "live only").unwrap();
    assert_eq!(live.for_viewer(speaker).unwrap().text, "live only");
    assert!(captions.export(speaker).unwrap().is_empty());
    assert_eq!(
        gate.start_or_resume(next, host, RECORDING),
        Err(rec::Refusal::ConsentRequired)
    );
    gate.consent(next, member, Consent::Granted).unwrap();
    gate.start_or_resume(next, host, RECORDING).unwrap();
    permissions.live_captions = Some(Consent::Withdrawn);
    captions.update(speaker, Some(permissions)).unwrap();
    assert!(matches!(
        captions.push(speaker, 200, 300, "after withdrawal"),
        Err(caption::Denial::ConsentRequired)
    ));
    gate.authorize_capture(next).unwrap();
}

#[test]
fn late_join_requires_exact_stop_acknowledgement_and_fresh_unanimity() {
    use rec::Refusal;
    let [host, member] = PAIR.map(|p| p.actor);
    let mut gate = rec::RecordingConsentGate::new(SCOPE, 5).unwrap();
    let first = gate.request(host, RECORDING, &PAIR).unwrap();
    for actor in [host, member] {
        gate.consent(first, actor, Consent::Granted).unwrap();
    }
    gate.start_or_resume(first, host, RECORDING).unwrap();
    let guest = participant(3, Role::GuestAccount);
    let next = gate.joined(first, guest).unwrap();
    assert_eq!(next.generation, first.generation + 1);
    assert_eq!(gate.state(), rec::State::Paused);
    assert_eq!(gate.authorize_capture(first), Err(Refusal::WrongScope));
    assert_eq!(gate.authorize_capture(next), Err(Refusal::WrongState));
    assert_eq!(
        gate.consent(first, member, Consent::Granted),
        Err(Refusal::WrongScope)
    );
    assert_eq!(gate.confirm_stopped(next), Err(Refusal::WrongScope));
    assert_eq!(gate.pending_stop(), Some(first));
    assert_eq!(
        gate.start_or_resume(next, host, RECORDING),
        Err(Refusal::StopPending)
    );
    gate.confirm_stopped(first).unwrap();
    for actor in [guest.actor, host, member] {
        assert_eq!(
            gate.start_or_resume(next, host, RECORDING),
            Err(Refusal::ConsentRequired)
        );
        gate.consent(next, actor, Consent::Granted).unwrap();
    }
    gate.start_or_resume(next, host, RECORDING).unwrap();
    gate.authorize_capture(next).unwrap();
}

#[test]
fn transcript_withdrawal_redacts_only_that_speaker_and_regrant_cannot_restore_history() {
    let mut captions = caption::CaptionGuard::new(SCOPE.room).unwrap();
    let [host, member] = PAIR.map(|p| caption::Participant {
        room: SCOPE.room,
        identity: p.actor.identity,
    });
    let mut permissions = caption::Permissions {
        role: Role::Member,
        live_captions: Some(Consent::Granted),
        transcription: Some(Consent::Granted),
        consent_from_ms: 100,
        may_export: true,
    };
    captions
        .update(
            host,
            Some(caption::Permissions {
                role: Role::Host,
                ..permissions
            }),
        )
        .unwrap();
    captions.update(member, Some(permissions)).unwrap();
    assert!(matches!(
        captions.push(member, 99, 110, "early"),
        Err(caption::Denial::ConsentRequired)
    ));
    captions
        .push(member, 100, 200, "first\u{202e} line")
        .unwrap();
    captions.push(host, 200, 300, "reply").unwrap();
    assert_eq!(captions.export(host).unwrap().len(), 2);
    let own = captions.export(member).unwrap();
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].text, "first line");

    permissions.transcription = Some(Consent::Withdrawn);
    captions.update(member, Some(permissions)).unwrap();
    captions.push(member, 300, 400, "ephemeral").unwrap();
    assert!(captions.export(member).unwrap().is_empty());
    permissions.transcription = Some(Consent::Granted);
    permissions.consent_from_ms = 400;
    captions.update(member, Some(permissions)).unwrap();
    captions.push(member, 400, 500, "new line").unwrap();
    let lines: Vec<_> = captions
        .export(host)
        .unwrap()
        .into_iter()
        .map(|line| line.text.as_str())
        .collect();
    assert_eq!(lines, ["reply", "new line"]);
}
