//! Check a complete replacement of the breakout roster for one live meeting.
//! Bind the caller to a verified session and supply current policy, open rooms
//! and admissions from authority. Only the proposed room assignments are input
//! from the client. Recheck against the same facts at commit. This check grants
//! no media access and does not replace reducer authorization or guest admission.
#![forbid(unsafe_code)]

pub use super::breakout_allocator::{Role, MAX_PARTICIPANTS, MAX_ROOM_CAPACITY};
pub use super::breakout_timer_guard::MAX_BREAKOUTS;
use super::cohost_quota_guard::MAX_COHOSTS;
use super::rtc_session_policy::{Identity, RoomId};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Actor {
    pub scope: Scope,
    pub identity: Identity,
}

#[derive(Clone, Copy)]
pub struct Participant {
    pub actor: Actor,
    pub role: Role,
    /// Requires current admission, entitlement and no revocation.
    pub active: bool,
}

#[derive(Clone, Copy)]
pub struct Meeting<'a> {
    pub scope: Scope,
    pub main: RoomId,
    pub host_user_id: i64,
    pub ended: bool,
    pub open_rooms: &'a [RoomId],
    pub participants: &'a [Participant],
}

#[derive(Clone, Copy)]
pub enum GuestPolicy {
    AllowGuestOnly,
    /// A tenant member, host or co-host must be assigned alongside guests.
    ForbidGuestOnly,
    /// Only a host or co-host in the same room can supervise guests.
    RequireModerator,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub scope: Scope,
    pub allow_cohosts: bool,
    pub max_rooms: usize,
    pub max_participants_per_room: usize,
    pub guests: GuestPolicy,
}

#[derive(Clone, Copy)]
pub struct Room<'a> {
    pub scope: Scope,
    pub id: RoomId,
    pub participants: &'a [Identity],
}

/// Internal reasons only. Never attach a participant, room or meeting ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    InvalidPolicy,
    InvalidRoster,
    InvalidRooms,
    TooManyRooms,
    RoomFull,
    UnknownParticipant,
    DuplicateAssignment,
    GuestIsolation,
    Capacity,
}

impl Meeting<'_> {
    fn authorize(self, actor: Actor, policy: Policy) -> Result<(), Denial> {
        if self.scope.tenant_id <= 0
            || self.scope.meeting_id <= 0
            || actor.scope != self.scope
            || policy.scope != self.scope
        {
            return Err(Denial::InvalidScope);
        }
        let Identity::User(user @ 1..) = actor.identity else {
            return Err(Denial::Forbidden);
        };
        if self.ended || self.host_user_id <= 0 || self.participants.len() > MAX_PARTICIPANTS {
            return Err(Denial::Forbidden);
        }
        // A second entry for the caller makes even a positive grant ambiguous.
        let mut matches = self.participants.iter().filter(|p| p.actor == actor);
        let caller = matches.next().ok_or(Denial::Forbidden)?;
        if !caller.active || matches.next().is_some() {
            return Err(Denial::Forbidden);
        }
        match caller.role {
            Role::Host if user == self.host_user_id => Ok(()),
            Role::CoHost if policy.allow_cohosts && user != self.host_user_id => Ok(()),
            _ => Err(Denial::Forbidden),
        }
    }

    fn check_rooms(self, policy: Policy, rooms: &[Room<'_>]) -> Result<(), Denial> {
        if !(1..=MAX_BREAKOUTS).contains(&policy.max_rooms)
            || !(1..=MAX_ROOM_CAPACITY).contains(&policy.max_participants_per_room)
        {
            return Err(Denial::InvalidPolicy);
        }
        if rooms.len() > policy.max_rooms || self.open_rooms.len() > policy.max_rooms {
            return Err(Denial::TooManyRooms);
        }
        if rooms.iter().any(|room| room.scope != self.scope) {
            return Err(Denial::InvalidScope);
        }
        // Equal counts and distinct known IDs prove coverage of every open child.
        if self.main == 0 || rooms.is_empty() || rooms.len() != self.open_rooms.len() {
            return Err(Denial::InvalidRooms);
        }
        for (index, room) in rooms.iter().enumerate() {
            if room.id == 0
                || room.id == self.main
                || !self.open_rooms.contains(&room.id)
                || rooms.iter().take(index).any(|other| other.id == room.id)
            {
                return Err(Denial::InvalidRooms);
            }
            if room.participants.len() > policy.max_participants_per_room {
                return Err(Denial::RoomFull);
            }
        }
        Ok(())
    }

    fn seats(self) -> Result<Vec<(Identity, Option<Role>)>, Denial> {
        let mut seats = Vec::new();
        seats
            .try_reserve_exact(self.participants.len())
            .map_err(|_| Denial::Capacity)?;
        let mut has_host = false;
        let mut cohosts_left = MAX_COHOSTS;
        for p in self.participants {
            if p.actor.scope != self.scope || !p.active {
                return Err(Denial::InvalidRoster);
            }
            match (p.actor.identity, p.role) {
                (Identity::User(id), Role::Host) if id == self.host_user_id => has_host = true,
                (Identity::User(1..), Role::CoHost) => {
                    cohosts_left = cohosts_left.checked_sub(1).ok_or(Denial::InvalidRoster)?;
                }
                (Identity::User(1..), Role::Member | Role::GuestAccount)
                | (Identity::Guest(1..), Role::PublicGuest) => {}
                _ => return Err(Denial::InvalidRoster),
            }
            seats.push((p.actor.identity, Some(p.role)));
        }
        seats.sort_unstable_by_key(|seat| seat.0);
        if !has_host
            || seats
                .chunk_by(|a, b| a.0 == b.0)
                .any(|group| group.len() > 1)
        {
            return Err(Denial::InvalidRoster);
        }
        Ok(seats)
    }
}

/// Include each open child exactly once, even if empty. Main-room capacity is
/// checked separately. Only moderators assigned to a child can supervise it.
pub fn validate(
    meeting: Meeting<'_>,
    actor: Actor,
    policy: Policy,
    rooms: &[Room<'_>],
) -> Result<(), Denial> {
    meeting.authorize(actor, policy)?;
    meeting.check_rooms(policy, rooms)?;
    let mut seats = meeting.seats()?;
    for room in rooms {
        let mut guest = false;
        let mut member = false;
        let mut moderator = false;
        for identity in room.participants {
            let index = seats
                .binary_search_by_key(identity, |seat| seat.0)
                .map_err(|_| Denial::UnknownParticipant)?;
            let (_, role) = seats.get_mut(index).ok_or(Denial::UnknownParticipant)?;
            // Consume the single seat across the whole plan, including within a room.
            match role.take().ok_or(Denial::DuplicateAssignment)? {
                Role::Host | Role::CoHost => moderator = true,
                Role::Member => member = true,
                Role::GuestAccount | Role::PublicGuest => guest = true,
            }
        }
        let allowed = match policy.guests {
            GuestPolicy::AllowGuestOnly => true,
            GuestPolicy::ForbidGuestOnly => member || moderator,
            GuestPolicy::RequireModerator => moderator,
        };
        if guest && !allowed {
            return Err(Denial::GuestIsolation);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Identity::{Guest, User};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        meeting_id: 9,
    };
    const HOST: Actor = actor(User(1));
    const COHOST: Actor = actor(User(2));
    const PEOPLE: &[Participant] = &[
        participant(HOST.identity, Role::Host),
        participant(COHOST.identity, Role::CoHost),
        participant(User(3), Role::Member),
        participant(User(4), Role::GuestAccount),
        participant(Guest(1), Role::PublicGuest),
    ];
    const MEETING: Meeting<'_> = Meeting {
        scope: SCOPE,
        main: 10,
        host_user_id: 1,
        ended: false,
        open_rooms: &[11, 12],
        participants: PEOPLE,
    };
    const POLICY: Policy = Policy {
        scope: SCOPE,
        allow_cohosts: true,
        max_rooms: 2,
        max_participants_per_room: 3,
        guests: GuestPolicy::ForbidGuestOnly,
    };

    const fn actor(identity: Identity) -> Actor {
        Actor {
            scope: SCOPE,
            identity,
        }
    }

    const fn participant(identity: Identity, role: Role) -> Participant {
        Participant {
            actor: actor(identity),
            role,
            active: true,
        }
    }

    fn room(id: RoomId, participants: &[Identity]) -> Room<'_> {
        Room {
            scope: SCOPE,
            id,
            participants,
        }
    }

    #[test]
    fn scope_must_match_even_with_identical_user_and_room_ids() {
        let rooms = [room(11, &[User(3)]), room(12, &[])];
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                meeting_id: 8,
                ..SCOPE
            },
        ] {
            let foreign = Actor { scope, ..HOST };
            assert_eq!(
                validate(MEETING, foreign, POLICY, &[]),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                validate(MEETING, HOST, Policy { scope, ..POLICY }, &[]),
                Err(Denial::InvalidScope)
            );
            let mut mixed = rooms;
            mixed[1].scope = scope;
            assert_eq!(
                validate(MEETING, HOST, POLICY, &mixed),
                Err(Denial::InvalidScope)
            );
            let mut people = PEOPLE.to_vec();
            people[2].actor.scope = scope;
            let meeting = Meeting {
                participants: &people,
                ..MEETING
            };
            assert_eq!(
                validate(meeting, HOST, POLICY, &rooms),
                Err(Denial::InvalidRoster)
            );
        }
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                meeting_id: -1,
                ..SCOPE
            },
        ] {
            assert_eq!(
                validate(
                    Meeting { scope, ..MEETING },
                    Actor { scope, ..HOST },
                    Policy { scope, ..POLICY },
                    &rooms,
                ),
                Err(Denial::InvalidScope)
            );
        }
    }

    #[test]
    fn authorization_precedes_policy_and_plan_diagnostics() {
        let invalid = Policy {
            max_rooms: 0,
            ..POLICY
        };
        for identity in [User(3), User(4), Guest(1), User(0), User(99)] {
            assert_eq!(
                validate(MEETING, actor(identity), invalid, &[]),
                Err(Denial::Forbidden)
            );
        }
        let host_only = Policy {
            allow_cohosts: false,
            ..invalid
        };
        assert_eq!(
            validate(MEETING, COHOST, host_only, &[]),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            validate(MEETING, HOST, host_only, &[]),
            Err(Denial::InvalidPolicy)
        );
        for meeting in [
            Meeting {
                ended: true,
                ..MEETING
            },
            Meeting {
                host_user_id: 2,
                ..MEETING
            },
        ] {
            for caller in [HOST, COHOST] {
                assert_eq!(
                    validate(meeting, caller, invalid, &[]),
                    Err(Denial::Forbidden)
                );
            }
        }
        for caller in [HOST, COHOST] {
            let mut people = PEOPLE.to_vec();
            people.push(participant(caller.identity, Role::GuestAccount));
            let meeting = Meeting {
                participants: &people,
                ..MEETING
            };
            assert_eq!(
                validate(meeting, caller, invalid, &[]),
                Err(Denial::Forbidden)
            );
            people.pop();
            for p in &mut people {
                if p.actor == caller {
                    p.active = false;
                }
            }
            let meeting = Meeting {
                participants: &people,
                ..MEETING
            };
            assert_eq!(
                validate(meeting, caller, invalid, &[]),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn each_identity_has_one_seat_in_the_entire_plan() {
        let rooms = [
            room(12, &[User(1), Guest(1), User(4)]),
            room(11, &[User(3), User(2)]),
        ];
        for caller in [HOST, COHOST] {
            assert_eq!(validate(MEETING, caller, POLICY, &rooms), Ok(()));
        }
        for id in [User(1), User(3), Guest(1), User(4)] {
            for rooms in [
                [room(11, &[User(2), id, id]), room(12, &[])],
                [room(11, &[User(2), id]), room(12, &[id])],
            ] {
                assert_eq!(
                    validate(MEETING, HOST, POLICY, &rooms),
                    Err(Denial::DuplicateAssignment)
                );
            }
        }
        for unknown in [User(0), Guest(-1), User(42), Guest(4)] {
            let participants = [unknown];
            let rooms = [room(11, &[]), room(12, &participants)];
            assert_eq!(
                validate(MEETING, HOST, POLICY, &rooms),
                Err(Denial::UnknownParticipant)
            );
        }
    }

    #[test]
    fn guest_isolation_depends_only_on_the_destination_room() {
        let allow = Policy {
            guests: GuestPolicy::AllowGuestOnly,
            ..POLICY
        };
        let strict = Policy {
            guests: GuestPolicy::RequireModerator,
            ..POLICY
        };
        for guests in [&[Guest(1)][..], &[User(4)], &[Guest(1), User(4)]] {
            let rooms = [room(11, &[User(1), User(2)]), room(12, guests)];
            for policy in [POLICY, strict] {
                assert_eq!(
                    validate(MEETING, HOST, policy, &rooms),
                    Err(Denial::GuestIsolation)
                );
            }
            assert_eq!(validate(MEETING, HOST, allow, &rooms), Ok(()));
        }
        let mixed = [room(11, &[User(4), User(3)]), room(12, &[])];
        assert_eq!(validate(MEETING, HOST, POLICY, &mixed), Ok(()));
        assert_eq!(
            validate(MEETING, HOST, strict, &mixed),
            Err(Denial::GuestIsolation)
        );
        for moderator in [User(1), User(2)] {
            let supervised = [Guest(1), User(4), moderator];
            let rooms = [room(11, &supervised), room(12, &[User(3)])];
            assert_eq!(validate(MEETING, HOST, strict, &rooms), Ok(()));
        }
    }

    #[test]
    fn reject_invalid_policy_even_for_empty_plans() {
        for max_rooms in [0, MAX_BREAKOUTS + 1, usize::MAX] {
            let policy = Policy {
                max_rooms,
                ..POLICY
            };
            assert_eq!(
                validate(MEETING, HOST, policy, &[]),
                Err(Denial::InvalidPolicy)
            );
        }
        for max_participants_per_room in [0, MAX_ROOM_CAPACITY + 1, usize::MAX] {
            let policy = Policy {
                max_participants_per_room,
                ..POLICY
            };
            assert_eq!(
                validate(MEETING, HOST, policy, &[]),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn room_inventory_is_complete_unique_and_excludes_main() {
        for id in [0, MEETING.main, 11] {
            let open_rooms = [11, id];
            let meeting = Meeting {
                open_rooms: &open_rooms,
                ..MEETING
            };
            let rooms = [room(11, &[]), room(id, &[])];
            assert_eq!(
                validate(meeting, HOST, POLICY, &rooms),
                Err(Denial::InvalidRooms)
            );
        }
        let rooms = [room(11, &[]), room(12, &[])];
        for open_rooms in [&[11, 11][..], &[11, 13], &[]] {
            let meeting = Meeting {
                open_rooms,
                ..MEETING
            };
            assert_eq!(
                validate(meeting, HOST, POLICY, &rooms),
                Err(Denial::InvalidRooms)
            );
        }
        assert_eq!(
            validate(MEETING, HOST, POLICY, &[room(11, &[])]),
            Err(Denial::InvalidRooms)
        );
        let meeting = Meeting {
            open_rooms: &[],
            ..MEETING
        };
        assert_eq!(
            validate(meeting, HOST, POLICY, &[]),
            Err(Denial::InvalidRooms)
        );
    }

    #[test]
    fn configured_caps_count_every_room_and_every_role() {
        let rooms = [room(11, &[]), room(12, &[User(1), User(2), User(4)])];
        assert_eq!(validate(MEETING, COHOST, POLICY, &rooms), Ok(()));
        let one = Policy {
            max_rooms: 1,
            ..POLICY
        };
        assert_eq!(
            validate(MEETING, COHOST, one, &rooms),
            Err(Denial::TooManyRooms)
        );
        let two = Policy {
            max_participants_per_room: 2,
            ..POLICY
        };
        assert_eq!(
            validate(MEETING, COHOST, two, &rooms),
            Err(Denial::RoomFull)
        );
    }

    #[test]
    fn reject_bad_admissions_even_if_unassigned() {
        let rooms = [room(11, &[]), room(12, &[])];
        for bad in [
            participant(User(3), Role::CoHost),
            participant(User(-1), Role::Member),
            participant(Guest(0), Role::PublicGuest),
            participant(User(5), Role::Host),
            participant(User(5), Role::PublicGuest),
            participant(Guest(5), Role::CoHost),
            participant(Guest(5), Role::Member),
            Participant {
                active: false,
                ..participant(User(5), Role::Member)
            },
        ] {
            let mut people = PEOPLE.to_vec();
            people.push(bad);
            let meeting = Meeting {
                participants: &people,
                ..MEETING
            };
            assert_eq!(
                validate(meeting, HOST, POLICY, &rooms),
                Err(Denial::InvalidRoster)
            );
        }
        let meeting = Meeting {
            participants: &PEOPLE[1..],
            ..MEETING
        };
        assert_eq!(
            validate(meeting, COHOST, POLICY, &rooms),
            Err(Denial::InvalidRoster)
        );
    }

    #[test]
    fn hard_caps_are_inclusive_and_bound_the_snapshot() {
        let policy = Policy {
            max_rooms: MAX_BREAKOUTS,
            max_participants_per_room: MAX_ROOM_CAPACITY,
            ..POLICY
        };
        let mut people = vec![participant(User(1), Role::Host)];
        people.extend(
            (2..)
                .take(MAX_COHOSTS)
                .map(|id| participant(User(id), Role::CoHost)),
        );
        people.extend(
            (100..)
                .take(MAX_PARTICIPANTS - people.len())
                .map(|id| participant(User(id), Role::Member)),
        );
        let ids: Vec<_> = people.iter().map(|p| p.actor.identity).collect();
        let open_rooms: Vec<_> = (11..).take(MAX_BREAKOUTS).collect();
        let mut rooms: Vec<_> = open_rooms.iter().map(|&id| room(id, &[])).collect();
        rooms[0].participants = &ids[..MAX_ROOM_CAPACITY];
        let meeting = Meeting {
            open_rooms: &open_rooms,
            participants: &people,
            ..MEETING
        };
        assert_eq!(validate(meeting, HOST, policy, &rooms), Ok(()));
        rooms[0].participants = &ids[..=MAX_ROOM_CAPACITY];
        assert_eq!(
            validate(meeting, HOST, policy, &rooms),
            Err(Denial::RoomFull)
        );
        rooms[0].participants = &[];
        rooms.push(room(99, &[]));
        assert_eq!(
            validate(meeting, HOST, policy, &rooms),
            Err(Denial::TooManyRooms)
        );
        rooms.pop();
        people[MAX_COHOSTS + 1].role = Role::CoHost;
        let meeting = Meeting {
            open_rooms: &open_rooms,
            participants: &people,
            ..MEETING
        };
        assert_eq!(
            validate(meeting, HOST, policy, &rooms),
            Err(Denial::InvalidRoster)
        );
        people.push(participant(User(9999), Role::Member));
        let meeting = Meeting {
            open_rooms: &open_rooms,
            participants: &people,
            ..MEETING
        };
        assert_eq!(
            validate(meeting, HOST, policy, &rooms),
            Err(Denial::Forbidden)
        );
    }
}
