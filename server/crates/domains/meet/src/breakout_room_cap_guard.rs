//! Preflight one command against a fresh, serialized meeting snapshot. Only
//! the command comes from the client. Recheck at commit and apply the returned
//! phase only with the reducer result. The caller owns scheduling and eviction.
//! This guard retains no tenant data and grants no media access.
#![forbid(unsafe_code)]

use super::breakout_roster_cap as roster;
pub use super::breakout_roster_cap::{Actor, GuestPolicy, Meeting, Participant, Role, Room, Scope};
use super::breakout_timer_guard::{BreakoutTimer, MAX_BREAKOUTS, MAX_GRACE_SECS};
use super::rtc_session_policy::Identity;

// Match the breakout room panel and the recording room plan. The general
// RTC seat and admission bounds are larger than the breakout plan limits.
pub const MAX_ROOMS: usize = MAX_BREAKOUTS;
pub const MAX_PER_ROOM: usize = 100;
pub const MAX_ASSIGNMENTS: usize = 500;
pub const MAX_COUNTDOWN_SECS: u64 = MAX_GRACE_SECS;
pub const MAX_LABEL_BYTES: usize = 512;

#[derive(Clone, Copy)]
pub struct Policy {
    /// Co-host delegation applies to roster replacements only.
    pub roster: roster::Policy,
    pub max_assignments: usize,
    /// Zero permits immediate recall only.
    pub max_countdown_secs: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Draft,
    Open,
    Closing { deadline_secs: i64 },
    Closed,
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    /// One entry per new room. None selects the localized default title.
    Open {
        labels: &'a [Option<&'a str>],
    },
    /// Replace all assignments atomically, including empty rooms. Omitted
    /// participants stay in or return to main.
    Assign {
        rooms: &'a [Room<'a>],
    },
    /// Zero closes immediately. A positive delay freezes all assignments.
    Recall {
        countdown_secs: u64,
    },
    Close,
}

/// Internal categories only. Keep the common breakout error on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidCountdown,
    TimeOverflow,
    InvalidTransition,
    InvalidRooms,
    TooManyRooms,
    InvalidLabel,
    RoomFull,
    TooManyAssignments,
    Roster(roster::Denial),
}

impl Policy {
    fn check(self) -> Result<(), Denial> {
        if !(1..=MAX_ROOMS).contains(&self.roster.max_rooms)
            || !(1..=MAX_PER_ROOM).contains(&self.roster.max_participants_per_room)
            || !(1..=MAX_ASSIGNMENTS).contains(&self.max_assignments)
            || self.max_countdown_secs > MAX_COUNTDOWN_SECS
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

fn authorize(
    meeting: Meeting<'_>,
    actor: Actor,
    policy: Policy,
    command: Command<'_>,
) -> Result<(), Denial> {
    let scope = meeting.scope;
    if scope.tenant_id <= 0
        || scope.meeting_id <= 0
        || scope != actor.scope
        || scope != policy.roster.scope
    {
        return Err(Denial::InvalidScope);
    }
    let Identity::User(1..) = actor.identity else {
        return Err(Denial::Forbidden);
    };
    if meeting.ended
        || meeting.host_user_id <= 0
        || meeting.participants.len() > roster::MAX_PARTICIPANTS
    {
        return Err(Denial::Forbidden);
    }
    // Require one unambiguous live grant before inspecting any child IDs,
    // phase, labels or occupancy. A guest account can have a user ID too.
    let host = Identity::User(meeting.host_user_id);
    if meeting.participants.iter().any(|p| p.actor.scope != scope) {
        return Err(Denial::InvalidScope);
    }
    let mut hosts = meeting
        .participants
        .iter()
        .filter(|p| p.role == Role::Host || p.actor.identity == host);
    let owner = hosts.next().ok_or(Denial::Forbidden)?;
    if !owner.active
        || owner.role != Role::Host
        || owner.actor.identity != host
        || hosts.next().is_some()
    {
        return Err(Denial::Forbidden);
    }
    if actor == owner.actor {
        return Ok(());
    }
    let mut grants = meeting.participants.iter().filter(|p| p.actor == actor);
    let caller = grants.next().ok_or(Denial::Forbidden)?;
    if policy.roster.allow_cohosts
        && matches!(command, Command::Assign { .. })
        && caller.active
        && caller.role == Role::CoHost
        && grants.next().is_none()
    {
        Ok(())
    } else {
        Err(Denial::Forbidden)
    }
}

fn valid_label(raw: &str) -> bool {
    raw.len() <= MAX_LABEL_BYTES && !raw.trim().is_empty() && !raw.chars().any(|c| {
        c.is_control()
            || matches!(c,
                '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
            )
    })
}

fn check_assignments(
    meeting: Meeting<'_>,
    actor: Actor,
    policy: Policy,
    rooms: &[Room<'_>],
) -> Result<(), Denial> {
    if rooms.len() > policy.roster.max_rooms {
        return Err(Denial::TooManyRooms);
    }
    let mut total = 0usize;
    for room in rooms {
        if room.scope != meeting.scope {
            return Err(Denial::InvalidScope);
        }
        let count = room.participants.len();
        if count > policy.roster.max_participants_per_room {
            return Err(Denial::RoomFull);
        }
        total = total.checked_add(count).ok_or(Denial::TooManyAssignments)?;
        if total > policy.max_assignments {
            return Err(Denial::TooManyAssignments);
        }
    }
    // The roster guard proves complete room coverage and consumes one seat
    // per admitted identity across the whole replacement, including guests.
    roster::validate(meeting, actor, policy.roster, rooms).map_err(Denial::Roster)
}

/// Supply server time in nonnegative seconds. Closing cannot be extended.
/// A scheduler must return everyone at the absolute deadline even if the
/// host disconnects. No ID allocation is needed to preflight an open.
pub fn validate(
    meeting: Meeting<'_>,
    actor: Actor,
    policy: Policy,
    phase: Phase,
    command: Command<'_>,
    now_secs: i64,
) -> Result<Phase, Denial> {
    if now_secs < 0 {
        return Err(Denial::InvalidTime);
    }
    let countdown_secs = match command {
        Command::Recall { countdown_secs } => countdown_secs,
        _ => 0,
    };
    if countdown_secs > MAX_COUNTDOWN_SECS {
        return Err(Denial::InvalidCountdown);
    }
    let delay = i64::try_from(countdown_secs).map_err(|_| Denial::TimeOverflow)?;
    let deadline_secs = now_secs.checked_add(delay).ok_or(Denial::TimeOverflow)?;
    authorize(meeting, actor, policy, command)?;
    policy.check()?;
    if countdown_secs > policy.max_countdown_secs {
        return Err(Denial::InvalidCountdown);
    }
    if meeting.main == 0 {
        return Err(Denial::InvalidRooms);
    }
    if meeting.open_rooms.len() > policy.roster.max_rooms {
        return Err(Denial::TooManyRooms);
    }
    match (phase, command) {
        (Phase::Draft, Command::Open { labels }) => {
            if !meeting.open_rooms.is_empty() || labels.is_empty() {
                return Err(Denial::InvalidRooms);
            }
            if labels.len() > policy.roster.max_rooms {
                return Err(Denial::TooManyRooms);
            }
            if labels.iter().flatten().any(|label| !valid_label(label)) {
                return Err(Denial::InvalidLabel);
            }
            Ok(Phase::Open)
        }
        (Phase::Open, Command::Assign { rooms }) => {
            check_assignments(meeting, actor, policy, rooms)?;
            Ok(Phase::Open)
        }
        (Phase::Open, Command::Recall { .. })
        | (Phase::Open | Phase::Closing { .. }, Command::Close) => {
            // The timer and manual close must target the same nonempty,
            // distinct set of children and must never include main.
            BreakoutTimer::new(
                meeting.scope.meeting_id,
                meeting.host_user_id,
                meeting.main,
                meeting.open_rooms,
            )
            .map_err(|_| Denial::InvalidRooms)?;
            if countdown_secs == 0 {
                Ok(Phase::Closed)
            } else {
                Ok(Phase::Closing { deadline_secs })
            }
        }
        _ => Err(Denial::InvalidTransition),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Identity::{Guest, User};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        meeting_id: 8,
    };
    const HOST: Actor = Actor {
        scope: SCOPE,
        identity: User(1),
    };
    const COHOST: Actor = Actor {
        scope: SCOPE,
        identity: User(2),
    };
    const PEOPLE: &[Participant] = &[
        participant(User(1), Role::Host),
        participant(User(2), Role::CoHost),
        participant(User(3), Role::Member),
        participant(User(4), Role::GuestAccount),
        participant(Guest(1), Role::PublicGuest),
    ];
    const LIVE: Meeting<'_> = Meeting {
        scope: SCOPE,
        main: 10,
        host_user_id: 1,
        ended: false,
        open_rooms: &[11, 12],
        participants: PEOPLE,
    };
    const DRAFT: Meeting<'_> = Meeting {
        open_rooms: &[],
        ..LIVE
    };
    const POLICY: Policy = Policy {
        roster: roster::Policy {
            scope: SCOPE,
            allow_cohosts: true,
            max_rooms: 2,
            max_participants_per_room: 2,
            guests: GuestPolicy::AllowGuestOnly,
        },
        max_assignments: 3,
        max_countdown_secs: MAX_COUNTDOWN_SECS,
    };
    const OPEN: Command<'_> = Command::Open {
        labels: &[Some("讨论"), None],
    };
    const ASSIGN: Command<'_> = Command::Assign {
        rooms: &[room(11, &[User(1), Guest(1)]), room(12, &[User(3)])],
    };
    const RECALL: Command<'_> = Command::Recall { countdown_secs: 30 };

    const fn participant(identity: Identity, role: Role) -> Participant {
        Participant {
            actor: Actor {
                scope: SCOPE,
                identity,
            },
            role,
            active: true,
        }
    }

    const fn room(id: u128, participants: &[Identity]) -> Room<'_> {
        Room {
            scope: SCOPE,
            id,
            participants,
        }
    }

    #[test]
    fn scope_and_live_grants_precede_room_and_phase_diagnostics() {
        for open_rooms in [LIVE.open_rooms, &[], &[0, 10, 10]] {
            let meeting = Meeting { open_rooms, ..LIVE };
            for scope in [
                Scope {
                    tenant_id: 9,
                    ..SCOPE
                },
                Scope {
                    meeting_id: 9,
                    ..SCOPE
                },
            ] {
                let foreign = Actor { scope, ..HOST };
                let policy = Policy {
                    roster: roster::Policy {
                        scope,
                        ..POLICY.roster
                    },
                    ..POLICY
                };
                assert_eq!(
                    validate(meeting, foreign, POLICY, Phase::Open, ASSIGN, 0),
                    Err(Denial::InvalidScope)
                );
                assert_eq!(
                    validate(meeting, HOST, policy, Phase::Open, ASSIGN, 0),
                    Err(Denial::InvalidScope)
                );
            }
            for identity in [User(0), User(3), User(4), User(99), Guest(1)] {
                let actor = Actor { identity, ..HOST };
                for command in [OPEN, ASSIGN, RECALL, Command::Close] {
                    assert_eq!(
                        validate(meeting, actor, POLICY, Phase::Closed, command, 0),
                        Err(Denial::Forbidden)
                    );
                }
            }
            for bad in [
                Meeting {
                    ended: true,
                    ..meeting
                },
                Meeting {
                    host_user_id: 2,
                    ..meeting
                },
            ] {
                assert_eq!(
                    validate(bad, HOST, POLICY, Phase::Open, ASSIGN, 0),
                    Err(Denial::Forbidden)
                );
            }
        }
    }

    #[test]
    fn stale_or_ambiguous_grants_fail_closed() {
        for actor in [HOST, COHOST] {
            let mut people = PEOPLE.to_vec();
            people.push(participant(actor.identity, Role::Member));
            let meeting = Meeting {
                participants: &people,
                ..LIVE
            };
            assert_eq!(
                validate(meeting, actor, POLICY, Phase::Open, ASSIGN, 0),
                Err(Denial::Forbidden)
            );
            people.pop();
            for p in &mut people {
                if p.actor == actor {
                    p.active = false;
                }
            }
            let meeting = Meeting {
                participants: &people,
                ..LIVE
            };
            assert_eq!(
                validate(meeting, actor, POLICY, Phase::Open, ASSIGN, 0),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn only_assignments_can_be_delegated() {
        for actor in [HOST, COHOST] {
            assert_eq!(
                validate(LIVE, actor, POLICY, Phase::Open, ASSIGN, 0),
                Ok(Phase::Open)
            );
        }
        let host_only = Policy {
            roster: roster::Policy {
                allow_cohosts: false,
                ..POLICY.roster
            },
            ..POLICY
        };
        assert_eq!(
            validate(LIVE, COHOST, host_only, Phase::Open, ASSIGN, 0),
            Err(Denial::Forbidden)
        );
        for command in [OPEN, RECALL, Command::Close] {
            assert_eq!(
                validate(LIVE, COHOST, POLICY, Phase::Open, command, 0),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn opening_checks_count_and_raw_utf8_before_trimming() {
        let open = |labels: &[Option<&str>]| {
            validate(
                DRAFT,
                HOST,
                POLICY,
                Phase::Draft,
                Command::Open { labels },
                0,
            )
        };
        assert_eq!(open(&[]), Err(Denial::InvalidRooms));
        assert_eq!(open(&[None; 3]), Err(Denial::TooManyRooms));
        let full = "é".repeat(MAX_LABEL_BYTES / 2);
        assert_eq!(open(&[Some(&full), None]), Ok(Phase::Open));
        for label in ["", "  ", &format!("{full} "), "\tname", "room\r", "room\n"] {
            assert_eq!(open(&[Some(label)]), Err(Denial::InvalidLabel));
        }
        for c in [
            '\0',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let label = format!("private{c}name");
            let denial = open(&[None, Some(&label)]);
            assert_eq!(denial, Err(Denial::InvalidLabel));
            assert_eq!(format!("{denial:?}"), "Err(InvalidLabel)");
        }
    }

    #[test]
    fn replacement_is_complete_bounded_and_unique() {
        let assign = |rooms: &[Room<'_>]| {
            validate(
                LIVE,
                HOST,
                POLICY,
                Phase::Open,
                Command::Assign { rooms },
                0,
            )
        };
        let empty = room(12, &[]);
        assert_eq!(
            assign(&[room(11, &[User(1), User(2), User(3)]), empty]),
            Err(Denial::RoomFull)
        );
        assert_eq!(
            assign(&[room(11, &[User(1), User(2)]), room(12, &[User(3), User(4)])]),
            Err(Denial::TooManyAssignments)
        );
        for rooms in [
            [room(11, &[User(3), User(3)]), empty],
            [room(11, &[Guest(1)]), room(12, &[Guest(1)])],
        ] {
            assert_eq!(
                assign(&rooms),
                Err(Denial::Roster(roster::Denial::DuplicateAssignment))
            );
        }
        for id in [0, LIVE.main, 12, 99] {
            assert_eq!(
                assign(&[room(id, &[]), empty]),
                Err(Denial::Roster(roster::Denial::InvalidRooms))
            );
        }
        assert_eq!(
            assign(&[empty]),
            Err(Denial::Roster(roster::Denial::InvalidRooms))
        );
        assert_eq!(
            assign(&[room(11, &[User(99)]), empty]),
            Err(Denial::Roster(roster::Denial::UnknownParticipant))
        );
        let foreign = Room {
            scope: Scope {
                tenant_id: 99,
                ..SCOPE
            },
            ..empty
        };
        assert_eq!(assign(&[room(11, &[]), foreign]), Err(Denial::InvalidScope));
        assert_eq!(
            assign(&[room(11, &[]), room(12, &[User(3)])]),
            Ok(Phase::Open)
        );
    }

    #[test]
    fn hard_limits_include_empty_rooms_and_every_occupied_seat() {
        let policy = Policy {
            roster: roster::Policy {
                max_rooms: MAX_ROOMS,
                max_participants_per_room: MAX_PER_ROOM,
                ..POLICY.roster
            },
            max_assignments: MAX_ASSIGNMENTS,
            ..POLICY
        };
        let open = |labels: &[Option<&str>]| {
            validate(
                DRAFT,
                HOST,
                policy,
                Phase::Draft,
                Command::Open { labels },
                0,
            )
        };
        assert_eq!(open(&[None; 20]), Ok(Phase::Open));
        assert_eq!(open(&[None; 21]), Err(Denial::TooManyRooms));

        let identities: Vec<_> = (2..=502).map(User).collect();
        let mut people = vec![participant(User(1), Role::Host)];
        people.extend(identities.iter().map(|&id| participant(id, Role::Member)));
        let ids: Vec<_> = (11..=30).collect();
        let meeting = Meeting {
            open_rooms: &ids,
            participants: &people,
            ..LIVE
        };
        let mut rooms: Vec<_> = ids.iter().map(|&id| room(id, &[])).collect();
        let (full_rooms, extra) = identities.as_chunks::<100>();
        for (child, seats) in rooms.iter_mut().zip(full_rooms) {
            child.participants = seats;
        }
        let assign = |rooms: &[Room<'_>]| {
            validate(
                meeting,
                HOST,
                policy,
                Phase::Open,
                Command::Assign { rooms },
                0,
            )
        };
        assert_eq!(assign(&rooms), Ok(Phase::Open));
        rooms[5].participants = extra;
        assert_eq!(assign(&rooms), Err(Denial::TooManyAssignments));
        rooms[0].participants = &identities[..101];
        assert_eq!(assign(&rooms), Err(Denial::RoomFull));
    }

    #[test]
    fn policy_values_are_never_clamped() {
        let check = |policy| validate(DRAFT, HOST, policy, Phase::Draft, OPEN, 0);
        for limit in [0, usize::MAX] {
            let rooms = roster::Policy {
                max_rooms: limit,
                ..POLICY.roster
            };
            let seats = roster::Policy {
                max_participants_per_room: limit,
                ..POLICY.roster
            };
            for policy in [
                Policy {
                    roster: rooms,
                    ..POLICY
                },
                Policy {
                    roster: seats,
                    ..POLICY
                },
                Policy {
                    max_assignments: limit,
                    ..POLICY
                },
            ] {
                assert_eq!(check(policy), Err(Denial::InvalidPolicy));
            }
        }
        assert_eq!(
            check(Policy {
                max_countdown_secs: MAX_COUNTDOWN_SECS + 1,
                ..POLICY
            }),
            Err(Denial::InvalidPolicy)
        );
    }

    #[test]
    fn countdown_is_checked_before_room_lookup() {
        for command in [OPEN, ASSIGN, RECALL, Command::Close] {
            assert_eq!(
                validate(DRAFT, HOST, POLICY, Phase::Open, command, -1),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            validate(DRAFT, HOST, POLICY, Phase::Open, RECALL, i64::MAX),
            Err(Denial::TimeOverflow)
        );
        let short = Policy {
            max_countdown_secs: 29,
            ..POLICY
        };
        assert_eq!(
            validate(DRAFT, HOST, short, Phase::Open, RECALL, 0),
            Err(Denial::InvalidCountdown)
        );
        for countdown_secs in [MAX_COUNTDOWN_SECS + 1, u64::MAX] {
            let command = Command::Recall { countdown_secs };
            assert_eq!(
                validate(DRAFT, HOST, POLICY, Phase::Open, command, 0),
                Err(Denial::InvalidCountdown)
            );
        }
        let max = Command::Recall {
            countdown_secs: MAX_COUNTDOWN_SECS,
        };
        assert_eq!(
            validate(LIVE, HOST, POLICY, Phase::Open, max, 0),
            Ok(Phase::Closing { deadline_secs: 300 })
        );
        assert_eq!(
            validate(
                LIVE,
                HOST,
                POLICY,
                Phase::Open,
                Command::Recall { countdown_secs: 0 },
                i64::MAX
            ),
            Ok(Phase::Closed)
        );
    }

    #[test]
    fn closing_freezes_the_plan_and_never_extends_a_deadline() {
        assert_eq!(
            validate(DRAFT, HOST, POLICY, Phase::Draft, OPEN, 0),
            Ok(Phase::Open)
        );
        assert_eq!(
            validate(LIVE, HOST, POLICY, Phase::Draft, OPEN, 0),
            Err(Denial::InvalidRooms)
        );
        let closing = Phase::Closing { deadline_secs: 40 };
        assert_eq!(
            validate(LIVE, HOST, POLICY, Phase::Open, RECALL, 10),
            Ok(closing)
        );
        for command in [OPEN, ASSIGN, RECALL] {
            for phase in [closing, Phase::Closed] {
                assert_eq!(
                    validate(LIVE, HOST, POLICY, phase, command, 11),
                    Err(Denial::InvalidTransition)
                );
            }
        }
        for phase in [Phase::Open, closing] {
            assert_eq!(
                validate(LIVE, HOST, POLICY, phase, Command::Close, 11),
                Ok(Phase::Closed)
            );
        }
        for open_rooms in [&[][..], &[11, 11], &[0], &[LIVE.main]] {
            let meeting = Meeting { open_rooms, ..LIVE };
            for command in [RECALL, Command::Close] {
                assert_eq!(
                    validate(meeting, HOST, POLICY, Phase::Open, command, 0),
                    Err(Denial::InvalidRooms)
                );
            }
        }
    }
}
