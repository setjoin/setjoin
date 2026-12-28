//! G15 (#1187) exercises the public Meet guards with synthetic live meeting facts.

use setjoin_meet::{
    breakout_allocator as alloc, breakout_broadcast_guard as broadcast,
    breakout_timer_guard as timer, live_poll_guard as poll, poll_vote_integrity_guard as ballot,
    rtc_session_policy::{Identity::User, Role, RoomId},
    whiteboard_op_guard as board,
};

const MEETING: i64 = 7;
const MAIN: RoomId = 10;
const CHILDREN: [RoomId; 2] = [11, 12];
const HOST: timer::Actor = timer::Actor {
    meeting_id: MEETING,
    identity: User(1),
    role: Role::Host,
};

#[test]
fn only_the_host_can_start_and_recall_the_exact_open_children_once() {
    use timer::{BreakoutTimer, Denial, Tick};

    let rooms: Vec<RoomId> = (1..=timer::MAX_BREAKOUTS as RoomId + 1)
        .map(|offset| MAIN + offset)
        .collect();
    assert_eq!(
        BreakoutTimer::new(MEETING, 1, MAIN, &rooms).err(),
        Some(Denial::InvalidRooms)
    );
    let open = &rooms[..timer::MAX_BREAKOUTS];
    let mut clock = BreakoutTimer::new(MEETING, 1, MAIN, open).unwrap();
    let member = timer::Actor {
        identity: User(2),
        role: Role::Member,
        ..HOST
    };
    assert_eq!(clock.start(member, 0, 60, 5), Err(Denial::HostRequired));
    assert_eq!(
        clock.start(HOST, 0, timer::MAX_DURATION_SECS + 1, 5),
        Err(Denial::InvalidDuration)
    );
    assert_eq!(clock.tick(0), Ok(Tick::Ready));
    clock.start(HOST, 0, 60, 5).unwrap();
    assert_eq!(clock.close_early(member, 20), Err(Denial::HostRequired));
    let notice = clock.broadcast(HOST, 20, "  Wrap up  ").unwrap();
    assert_eq!(notice.rooms, open);
    assert_eq!(notice.text, "Wrap up");
    assert_eq!(
        clock.close_early(HOST, 21),
        Ok(Tick::Grace { remaining_secs: 5 })
    );
    assert_eq!(clock.close_early(HOST, 22), Err(Denial::NotRunning));
    assert_eq!(
        clock.broadcast(HOST, 23, "Late").err(),
        Some(Denial::NotRunning)
    );
    assert_eq!(clock.tick(25), Ok(Tick::Grace { remaining_secs: 1 }));
    assert_eq!(
        clock.tick(26),
        Ok(Tick::ReturnToMain {
            meeting_id: MEETING,
            from: open,
            to: MAIN,
        })
    );
    assert_eq!(clock.tick(26), Ok(Tick::Returned));
}

#[test]
fn rejected_broadcasts_spare_the_shared_quota_and_host_transfer_does_not_reset_it() {
    use broadcast::{Denial, MAX_BROADCASTS, WINDOW_SECS};

    let mut guard = broadcast::BreakoutBroadcastGuard::new(MEETING, MAIN).unwrap();
    let rooms = CHILDREN.map(|id| broadcast::BreakoutRoom {
        meeting_id: MEETING,
        id,
        active: id == 11,
    });
    let meeting = broadcast::Meeting {
        meeting_id: MEETING,
        host_user_id: 1,
        ended: false,
        rooms: &rooms,
    };
    assert_eq!(
        guard.broadcast(meeting, HOST, 0, &CHILDREN, b"Start").err(),
        Some(Denial::InvalidTargets)
    );
    let oversized = [b'a'; broadcast::MAX_BROADCAST_BYTES + 1];
    assert_eq!(
        guard.broadcast(meeting, HOST, 0, &[11], &oversized).err(),
        Some(Denial::InvalidMessage)
    );
    for _ in 0..MAX_BROADCASTS {
        let sent = guard.broadcast(meeting, HOST, 0, &[11], b" Go\n ").unwrap();
        assert_eq!(sent.meeting_id(), MEETING);
        assert_eq!(sent.rooms(), &[11]);
        assert_eq!(sent.text(), "Go");
    }
    let next = broadcast::Meeting {
        host_user_id: 2,
        ..meeting
    };
    let successor = timer::Actor {
        identity: User(2),
        ..HOST
    };
    assert_eq!(
        guard.broadcast(next, HOST, 1, &[11], b"Retry").err(),
        Some(Denial::HostRequired)
    );
    assert_eq!(
        guard
            .broadcast(next, successor, WINDOW_SECS - 1, &[11], b"Retry")
            .err(),
        Some(Denial::RateLimited)
    );
    let sent = guard
        .broadcast(next, successor, WINDOW_SECS, &[11], b"Next")
        .unwrap();
    assert_eq!(sent.text(), "Next");
    guard.end(MEETING).unwrap();
    assert_eq!(
        guard
            .broadcast(next, successor, WINDOW_SECS, &[11], b"Retry")
            .err(),
        Some(Denial::MeetingEnded)
    );
}

fn poll_host(room: RoomId) -> poll::Participant {
    poll::Participant {
        scope: poll::Scope {
            meeting_id: MEETING,
            room,
            poll_id: 42,
        },
        identity: HOST.identity,
        role: Role::Host,
        host_user_id: 1,
        active: true,
        guest_access: poll::GuestAccess::Denied,
    }
}

fn board_actor(person: poll::Participant) -> board::Actor {
    board::Actor {
        scope: board::Scope {
            tenant_id: 5,
            meeting_id: person.scope.meeting_id,
            room: person.scope.room,
        },
        identity: person.identity,
        role: person.role,
        active: person.active,
        revoked: false,
        can_write: true,
    }
}

const ORIGIN: board::Point = board::Point { x: 0.0, y: 0.0 };

#[test]
fn sibling_room_members_cannot_vote_or_draw_in_the_hosts_breakout() {
    let seat = |identity, role, pinned_room| alloc::Participant {
        actor: alloc::Actor {
            meeting_id: MEETING,
            identity,
            verified: true,
            revoked: false,
        },
        role,
        pinned_room,
    };
    let owner = seat(HOST.identity, alloc::Role::Host, Some(11));
    let members = [User(2), User(3)].map(|id| seat(id, alloc::Role::Member, None));
    let rooms = CHILDREN.map(|id| alloc::Room {
        meeting_id: MEETING,
        id,
        capacity: 2,
    });
    let allocate = |actor| {
        alloc::allocate(
            MEETING,
            MAIN,
            actor,
            &rooms,
            &[owner, members[0], members[1]],
            alloc::GuestPolicy::KeepInMain,
        )
    };
    assert_eq!(allocate(members[0].actor), Err(alloc::Denial::Forbidden));
    let plan = allocate(owner.actor).unwrap();
    assert_eq!((plan[&User(2)], plan[&User(3)]), (12, 11));

    // Model fresh admission in each assigned room after the moves commit.
    let host = poll_host(plan[&HOST.identity]);
    let [remote, local] = members.map(|member| poll::Participant {
        scope: poll::Scope {
            room: plan[&member.actor.identity],
            ..host.scope
        },
        identity: member.actor.identity,
        role: Role::Member,
        ..host
    });
    let mut vote =
        poll::LivePollGuard::create(host, "Continue?", &["Yes", "No"], poll::Privacy::Standard)
            .unwrap();
    assert_eq!(vote.vote(remote, 0), Err(poll::Denial::Forbidden));
    assert_eq!(vote.vote(local, 1), Ok(poll::Vote::Recorded));
    assert_eq!(vote.close(local), Err(poll::Denial::Forbidden));
    vote.close(host).unwrap();
    vote.publish(host).unwrap();
    assert_eq!(vote.view(remote).err(), Some(poll::Denial::Forbidden));
    assert_eq!(
        vote.view(local).unwrap().state,
        poll::State::Published(&[0, 1])
    );

    let scope = board_actor(host).scope;
    let mut canvas = board::WhiteboardOpGuard::new(scope).unwrap();
    let policy = board::Policy {
        scope,
        access: board::Access::Open,
    };
    let mark = || board::Operation {
        scope,
        id: 1,
        base_revision: 0,
        drawing: board::Drawing::Stroke(&[ORIGIN]),
    };
    assert_eq!(
        canvas
            .admit(policy, board_actor(remote), 0, 80, mark())
            .err(),
        Some(board::Denial::InvalidScope)
    );
    let accepted = canvas
        .admit(policy, board_actor(local), 0, 80, mark())
        .unwrap();
    assert_eq!(
        (accepted.scope, accepted.author, accepted.revision),
        (scope, 3, 1)
    );
}

#[test]
fn a_full_anonymous_poll_counts_only_distinct_voters_toward_each_threshold() {
    use poll::{Denial, Privacy, State, Vote, ANONYMITY_K, MAX_VOTERS};

    let host = poll_host(MAIN);
    for minority in [ANONYMITY_K - 1, ANONYMITY_K] {
        let mut vote = poll::LivePollGuard::create(
            host,
            "Next step?",
            &["Review", "Ship", "Defer"],
            Privacy::Anonymous,
        )
        .unwrap();
        let member = |id| poll::Participant {
            identity: User(id),
            role: Role::Member,
            ..host
        };
        for i in 0..MAX_VOTERS {
            let choice = usize::from(i >= minority);
            assert_eq!(vote.vote(member(i as i64 + 2), choice), Ok(Vote::Recorded));
        }
        assert_eq!(vote.vote(host, 0), Err(Denial::Capacity));
        assert_eq!(vote.vote(member(2), 1), Ok(Vote::AlreadyVoted));
        assert_eq!(vote.view(host).unwrap().state, State::Open);
        vote.close(host).unwrap();
        assert_eq!(vote.view(host).unwrap().state, State::Closed);
        vote.publish(host).unwrap();
        let counts = [minority, MAX_VOTERS - minority, 0];
        let expected = if minority < ANONYMITY_K {
            State::Suppressed
        } else {
            State::Published(&counts)
        };
        assert_eq!(vote.view(member(2)).unwrap().state, expected);
    }
}

#[test]
fn host_handoff_preserves_the_successors_ballot_but_transfers_publication_rights() {
    use ballot::{Denial, State};

    let authority = ballot::Authority {
        scope: ballot::Scope {
            tenant_id: 5,
            meeting_id: MEETING,
            poll_id: 43,
        },
        host_user_id: 1,
    };
    let host = ballot::Participant {
        scope: authority.scope,
        identity: HOST.identity,
        role: Role::Host,
        active: true,
        guest_access: ballot::GuestAccess::Denied,
    };
    let member = ballot::Participant {
        identity: User(2),
        role: Role::Member,
        ..host
    };
    let mut vote = ballot::PollVoteIntegrityGuard::create(
        authority,
        host,
        "Which sessions?",
        &["Planning", "Review", "Demo"],
        2,
        ballot::Privacy::Standard,
    )
    .unwrap();
    assert_eq!(vote.vote(authority, member, &[0]), Err(Denial::NotStarted));
    vote.start(authority, host).unwrap();
    assert_eq!(
        vote.vote(authority, member, &[0, 1, 2]),
        Err(Denial::InvalidSelection)
    );
    vote.vote(authority, member, &[0, 2]).unwrap();

    let next = ballot::Authority {
        host_user_id: 2,
        ..authority
    };
    let successor = ballot::Participant {
        role: Role::Host,
        ..member
    };
    assert_eq!(vote.vote(next, successor, &[1]), Err(Denial::AlreadyVoted));
    assert_eq!(vote.close(next, host), Err(Denial::Forbidden));
    vote.close(next, successor).unwrap();
    assert_eq!(vote.publish(next, host), Err(Denial::Forbidden));
    assert_eq!(vote.view(next, successor).unwrap().state, State::Closed);
    vote.publish(next, successor).unwrap();
    assert_eq!(
        vote.view(next, successor).unwrap().state,
        State::Published(&[1, 0, 1])
    );
}

#[test]
fn presenter_handoff_requires_a_rebase_and_only_admits_bounded_clean_text() {
    use board::{Access, Denial, Drawing, Operation, Policy};

    let host = board_actor(poll_host(11));
    let scope = host.scope;
    let member = board::Actor {
        identity: User(2),
        role: Role::Member,
        ..host
    };
    let mut canvas = board::WhiteboardOpGuard::new(scope).unwrap();
    let locked = |id| Policy {
        scope,
        access: Access::PresenterOnly(id),
    };
    let note = |base_revision, text| Operation {
        scope,
        id: 1,
        base_revision,
        drawing: Drawing::Text { at: ORIGIN, text },
    };
    let raw = "Plan\u{202e}\n A";
    assert_eq!(
        canvas.admit(locked(2), host, 0, 96, note(0, raw)).err(),
        Some(Denial::PresenterRequired)
    );
    let first = canvas
        .admit(locked(2), member, 0, 96, note(0, raw))
        .unwrap();
    assert_eq!((first.author, first.id, first.revision), (2, 1, 1));
    assert!(matches!(first.drawing, Drawing::Text { text, .. } if text == "Plan A"));
    assert_eq!(
        canvas.admit(locked(1), host, 1, 96, note(0, raw)).err(),
        Some(Denial::RevisionConflict)
    );
    let valid = "\u{e9}".repeat(board::MAX_TEXT_BYTES / 2);
    let oversized = valid.clone() + "\n";
    assert_eq!(
        canvas
            .admit(
                locked(1),
                host,
                1,
                oversized.len() + 80,
                note(1, &oversized)
            )
            .err(),
        Some(Denial::InvalidText)
    );
    let second = canvas
        .admit(locked(1), host, 1, valid.len() + 80, note(1, &valid))
        .unwrap();
    assert_eq!((second.author, second.id, second.revision), (1, 1, 2));
    assert!(matches!(second.drawing, Drawing::Text { text, .. } if text == valid));
    let revoked = board::Actor {
        revoked: true,
        ..host
    };
    assert_eq!(
        canvas.admit(locked(1), revoked, 2, 96, note(1, raw)).err(),
        Some(Denial::Forbidden)
    );
    assert_eq!(
        canvas.admit(locked(1), host, 2, 96, note(1, raw)).err(),
        Some(Denial::Duplicate)
    );
    assert_eq!(canvas.revision(), 2);
}

#[test]
fn failed_strokes_do_not_spend_a_slot_or_advance_the_shared_revision() {
    use board::{Denial, Drawing, MAX_OP_BYTES, MAX_POINTS, MAX_USER_OPS_PER_SECOND};

    let host = board_actor(poll_host(11));
    let scope = host.scope;
    let mut canvas = board::WhiteboardOpGuard::new(scope).unwrap();
    let policy = board::Policy {
        scope,
        access: board::Access::Open,
    };
    let points = [ORIGIN; MAX_POINTS + 1];
    let stroke = |base_revision, count| board::Operation {
        scope,
        id: base_revision + 1,
        base_revision,
        drawing: Drawing::Stroke(&points[..count]),
    };
    assert_eq!(
        canvas
            .admit(policy, host, 0, MAX_OP_BYTES + 1, stroke(0, MAX_POINTS))
            .err(),
        Some(Denial::FrameTooLarge)
    );
    assert_eq!(
        canvas
            .admit(policy, host, 0, MAX_OP_BYTES, stroke(0, MAX_POINTS + 1))
            .err(),
        Some(Denial::InvalidPointCount)
    );
    let limit = MAX_USER_OPS_PER_SECOND as u64;
    for revision in 0..limit {
        let accepted = canvas
            .admit(policy, host, 0, MAX_OP_BYTES, stroke(revision, MAX_POINTS))
            .unwrap();
        assert_eq!(accepted.revision, revision + 1);
    }
    assert_eq!(
        canvas.admit(policy, host, 999, 80, stroke(limit, 1)).err(),
        Some(Denial::RateLimited)
    );
    let member = board::Actor {
        identity: User(2),
        role: Role::Member,
        ..host
    };
    let other = canvas
        .admit(policy, member, 999, 80, stroke(limit, 1))
        .unwrap();
    assert_eq!(other.revision, limit + 1);
    let retry = board::Operation {
        id: limit + 1,
        ..stroke(other.revision, 1)
    };
    let accepted = canvas.admit(policy, host, 1000, 80, retry).unwrap();
    assert_eq!(
        (accepted.author, accepted.id, accepted.revision),
        (1, limit + 1, limit + 2)
    );
}
