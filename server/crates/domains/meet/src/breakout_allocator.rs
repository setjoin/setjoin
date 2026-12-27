//! Plan placements for one live meeting from committed rooms, admissions and
//! roles. The caller supplies the authenticated actor separately and rechecks
//! the snapshot before applying any plan. Only reducers can authorize moves.
//! This module performs no I/O and grants no media access.
#![forbid(unsafe_code)]

use super::breakout_timer_guard::MAX_BREAKOUTS;
use super::rtc_session_policy::{Identity, RoomId};
use std::collections::BTreeMap;

/// Match the lobby roster bound and the RTC seat limit per room.
pub const MAX_PARTICIPANTS: usize = 1024;
pub const MAX_ROOM_CAPACITY: usize = 256;
// Same delegation limit as host_transfer_guard and the lobby guards.
const MAX_COHOSTS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Actor {
    pub meeting_id: i64,
    pub identity: Identity,
    /// Positive server proof of current admission, including guest lifecycle.
    pub verified: bool,
    pub revoked: bool,
}

impl Actor {
    fn active_in(self, meeting_id: i64) -> bool {
        self.meeting_id == meeting_id && self.verified && !self.revoked
    }
}

/// Derive from live membership. Guest accounts have user IDs but cannot
/// exercise tenant roles, including moderator privileges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Host,
    CoHost,
    Member,
    GuestAccount,
    PublicGuest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Participant {
    pub actor: Actor,
    pub role: Role,
    /// Only moderators can reserve a location. Unpinned moderators stay
    /// in main and remain free to roam under the existing Meet controls.
    pub pinned_room: Option<RoomId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Room {
    pub meeting_id: i64,
    pub id: RoomId,
    pub capacity: usize,
}

/// Neither guest kind may enter a breakout, even by a pin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestPolicy {
    KeepInMain,
    RejectIfPresent,
}

/// Internal diagnostics only. Preserve the common breakout error on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidRooms,
    InvalidRoster,
    InvalidPin,
    GuestPresent,
    Capacity,
}

struct Load {
    capacity: usize,
    occupied: usize,
}

impl Load {
    fn reserve(&mut self) -> Result<(), Denial> {
        if self.occupied >= self.capacity {
            return Err(Denial::Capacity);
        }
        self.occupied = self.occupied.checked_add(1).ok_or(Denial::Capacity)?;
        Ok(())
    }
}

fn validate_roster(
    meeting_id: i64,
    actor: Actor,
    roster: &[Participant],
) -> Result<BTreeMap<Identity, &Participant>, Denial> {
    // Check the caller against live membership before reporting any room
    // or roster defects. Bound the lookup even on an oversized snapshot.
    if meeting_id <= 0
        || !actor.active_in(meeting_id)
        || !matches!(actor.identity, Identity::User(1..))
        || !roster
            .iter()
            .take(MAX_PARTICIPANTS)
            .any(|p| p.actor == actor && matches!(p.role, Role::Host | Role::CoHost))
    {
        return Err(Denial::Forbidden);
    }
    if roster.len() > MAX_PARTICIPANTS {
        return Err(Denial::InvalidRoster);
    }
    let mut participants = BTreeMap::new();
    let mut has_host = false;
    let mut cohosts_left = MAX_COHOSTS;
    for participant in roster {
        let identity = participant.actor.identity;
        if !participant.actor.active_in(meeting_id)
            || participants.insert(identity, participant).is_some()
        {
            return Err(Denial::InvalidRoster);
        }
        match (identity, participant.role) {
            (Identity::User(1..), Role::Host) if !has_host => has_host = true,
            (Identity::User(1..), Role::CoHost) => {
                cohosts_left = cohosts_left.checked_sub(1).ok_or(Denial::InvalidRoster)?;
            }
            (Identity::User(1..), Role::Member | Role::GuestAccount)
            | (Identity::Guest(1..), Role::PublicGuest) => {}
            _ => return Err(Denial::InvalidRoster),
        }
    }
    if !has_host {
        return Err(Denial::InvalidRoster);
    }
    Ok(participants)
}

/// Return exactly one destination per identity, including those staying in
/// main. Resolve main from the committed meeting and supply all open children
/// with their owning meeting IDs. Supply the complete active roster with one
/// host and at most 32 co-hosts. Reserve moderator pins first, then seat each
/// member in the least occupied child with space. No partial plan escapes on failure.
pub fn allocate(
    meeting_id: i64,
    main: RoomId,
    actor: Actor,
    rooms: &[Room],
    roster: &[Participant],
    guests: GuestPolicy,
) -> Result<BTreeMap<Identity, RoomId>, Denial> {
    let participants = validate_roster(meeting_id, actor, roster)?;
    if main == 0 || !(1..=MAX_BREAKOUTS).contains(&rooms.len()) {
        return Err(Denial::InvalidRooms);
    }
    let mut children = BTreeMap::new();
    for &room in rooms {
        if room.meeting_id != meeting_id
            || room.id == 0
            || room.id == main
            || !(1..=MAX_ROOM_CAPACITY).contains(&room.capacity)
        {
            return Err(Denial::InvalidRooms);
        }
        let load = Load {
            capacity: room.capacity,
            occupied: 0,
        };
        if children.insert(room.id, load).is_some() {
            return Err(Denial::InvalidRooms);
        }
    }

    let mut plan = BTreeMap::new();
    let mut parent = Load {
        capacity: MAX_ROOM_CAPACITY,
        occupied: 0,
    };
    for (&identity, participant) in &participants {
        let destination = match (participant.role, participant.pinned_room) {
            (Role::Host | Role::CoHost, pin) => pin.unwrap_or(main),
            (Role::Member, None) => continue,
            (Role::GuestAccount | Role::PublicGuest, None) => match guests {
                GuestPolicy::KeepInMain => main,
                GuestPolicy::RejectIfPresent => return Err(Denial::GuestPresent),
            },
            _ => return Err(Denial::InvalidPin),
        };
        if destination == main {
            parent.reserve()?;
        } else {
            children
                .get_mut(&destination)
                .ok_or(Denial::InvalidPin)?
                .reserve()?;
        }
        plan.insert(identity, destination);
    }

    // Pins have already consumed seats. Main is never overflow capacity for
    // members. Reject an impossible plan before starting the balancing pass.
    let free_seats: usize = children
        .values()
        .map(|load| load.capacity - load.occupied)
        .sum();
    if participants.len() - plan.len() > free_seats {
        return Err(Denial::Capacity);
    }

    // Both maps iterate in ID order. min_by_key keeps the first room on
    // ties. At most twenty rooms are examined for each member.
    for (identity, participant) in participants {
        if participant.role == Role::Member {
            let (&room, load) = children
                .iter_mut()
                .filter(|(_, load)| load.occupied < load.capacity)
                .min_by_key(|(_, load)| load.occupied)
                .ok_or(Denial::Capacity)?;
            load.reserve()?;
            plan.insert(identity, room);
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Identity::{Guest, User};

    const MEETING: i64 = 7;
    const MAIN: RoomId = 1;
    const HOST: Participant = participant(User(10), Role::Host);
    const COHOST: Participant = participant(User(11), Role::CoHost);
    const MEMBER: Participant = participant(User(2), Role::Member);
    const ACCOUNT: Participant = participant(User(3), Role::GuestAccount);
    const PUBLIC: Participant = participant(Guest(10), Role::PublicGuest);

    const fn participant(identity: Identity, role: Role) -> Participant {
        Participant {
            actor: Actor {
                meeting_id: MEETING,
                identity,
                verified: true,
                revoked: false,
            },
            role,
            pinned_room: None,
        }
    }

    fn room(id: RoomId, capacity: usize) -> Room {
        Room {
            meeting_id: MEETING,
            id,
            capacity,
        }
    }

    fn plan(rooms: &[Room], roster: &[Participant]) -> Result<BTreeMap<Identity, RoomId>, Denial> {
        allocate(
            MEETING,
            MAIN,
            HOST.actor,
            rooms,
            roster,
            GuestPolicy::KeepInMain,
        )
    }

    #[test]
    fn pins_precede_members_and_permutations_produce_the_same_plan() -> Result<(), Denial> {
        let mut rooms = [room(4, 1), room(3, 4), room(2, 4)];
        let mut roster = [
            MEMBER,
            Participant {
                pinned_room: Some(2),
                ..HOST
            },
            participant(User(1), Role::Member),
            participant(User(4), Role::Member),
            Participant {
                pinned_room: Some(4),
                ..COHOST
            },
            participant(User(5), Role::Member),
        ];
        let expected = BTreeMap::from([
            (User(10), 2),
            (User(11), 4),
            (User(1), 3),
            (User(2), 2),
            (User(4), 3),
            (User(5), 2),
        ]);
        assert_eq!(plan(&rooms, &roster)?, expected);
        rooms.reverse();
        roster.reverse();
        assert_eq!(
            allocate(
                MEETING,
                MAIN,
                COHOST.actor,
                &rooms,
                &roster,
                GuestPolicy::KeepInMain
            )?,
            expected
        );
        Ok(())
    }

    #[test]
    fn one_cohost_cannot_reserve_two_destinations() {
        let rooms = [room(2, 2), room(3, 2)];
        let pinned = |id| Participant {
            pinned_room: Some(id),
            ..COHOST
        };
        for other in [MAIN, 3] {
            assert_eq!(
                plan(&rooms, &[HOST, pinned(2), pinned(other)]),
                Err(Denial::InvalidRoster)
            );
        }
    }

    #[test]
    fn a_pin_cannot_import_a_room_from_another_meeting() {
        let foreign = Room {
            meeting_id: MEETING + 1,
            ..room(3, 2)
        };
        let pinned = Participant {
            pinned_room: Some(foreign.id),
            ..COHOST
        };
        let roster = [HOST, pinned, MEMBER];
        assert_eq!(
            plan(&[room(2, 2), foreign], &roster),
            Err(Denial::InvalidRooms)
        );
        assert_eq!(plan(&[room(2, 2)], &roster), Err(Denial::InvalidPin));
    }

    #[test]
    fn balancing_counts_pins_and_never_spills_members_into_main() -> Result<(), Denial> {
        let rooms = [room(3, 2), room(2, 2)];
        let mut roster = vec![
            HOST,
            Participant {
                pinned_room: Some(2),
                ..COHOST
            },
            MEMBER,
            participant(User(4), Role::Member),
            participant(User(5), Role::Member),
        ];
        assert_eq!(
            plan(&rooms, &roster)?,
            BTreeMap::from([
                (User(10), MAIN),
                (User(11), 2),
                (User(2), 3),
                (User(4), 2),
                (User(5), 3),
            ])
        );
        roster.push(participant(User(6), Role::Member));
        assert_eq!(plan(&rooms, &roster), Err(Denial::Capacity));
        Ok(())
    }

    #[test]
    fn uneven_capacities_fill_without_overflow_or_partial_assignment() -> Result<(), Denial> {
        let rooms = [room(2, 1), room(3, 3), room(4, 4)];
        let mut roster = vec![HOST, COHOST];
        for id in 1..=8 {
            roster.push(participant(User(id), Role::Member));
            let placements = plan(&rooms, &roster)?;
            assert_eq!(placements.len(), roster.len());
            assert_eq!(placements.get(&User(10)), Some(&MAIN));
            assert_eq!(placements.get(&User(11)), Some(&MAIN));
            let counts = rooms.map(|r| placements.values().filter(|&&dest| dest == r.id).count());
            assert_eq!(counts.iter().sum::<usize>(), id as usize);
            for (room, load) in rooms.iter().zip(counts) {
                assert!(load <= room.capacity);
                if load < room.capacity {
                    assert!(counts.iter().all(|&other| other <= load + 1));
                }
            }
        }
        roster.push(participant(User(9), Role::Member));
        assert_eq!(plan(&rooms, &roster), Err(Denial::Capacity));
        Ok(())
    }

    #[test]
    fn pins_cannot_overbook_or_target_an_unknown_room() {
        let rooms = [room(2, 1), room(3, 2)];
        let host = Participant {
            pinned_room: Some(2),
            ..HOST
        };
        let cohost = Participant {
            pinned_room: Some(2),
            ..COHOST
        };
        assert_eq!(plan(&rooms, &[host, cohost]), Err(Denial::Capacity));
        for id in [0, 9] {
            let bad = Participant {
                pinned_room: Some(id),
                ..COHOST
            };
            assert_eq!(plan(&rooms, &[HOST, bad]), Err(Denial::InvalidPin));
        }
        for target in [MEMBER, ACCOUNT, PUBLIC] {
            let bad = Participant {
                pinned_room: Some(2),
                ..target
            };
            assert_eq!(plan(&rooms, &[HOST, bad]), Err(Denial::InvalidPin));
        }
    }

    #[test]
    fn guest_fence_covers_both_identity_kinds_without_consuming_child_seats() -> Result<(), Denial>
    {
        let rooms = [room(2, 1)];
        let host = Participant {
            pinned_room: Some(MAIN),
            ..HOST
        };
        assert_eq!(
            plan(&rooms, &[host, PUBLIC, ACCOUNT, MEMBER])?,
            BTreeMap::from([
                (User(10), MAIN),
                (Guest(10), MAIN),
                (User(3), MAIN),
                (User(2), 2)
            ])
        );
        for guest in [PUBLIC, ACCOUNT] {
            assert_eq!(
                allocate(
                    MEETING,
                    MAIN,
                    HOST.actor,
                    &rooms,
                    &[HOST, guest],
                    GuestPolicy::RejectIfPresent
                ),
                Err(Denial::GuestPresent)
            );
        }
        Ok(())
    }

    #[test]
    fn only_a_live_verified_moderator_from_this_roster_can_allocate() {
        let rooms = [room(2, 1)];
        let roster = [HOST, MEMBER, PUBLIC, ACCOUNT];
        for actor in [
            Actor {
                meeting_id: 8,
                ..HOST.actor
            },
            Actor {
                verified: false,
                ..HOST.actor
            },
            Actor {
                revoked: true,
                ..HOST.actor
            },
            Actor {
                identity: User(0),
                ..HOST.actor
            },
            COHOST.actor,
            MEMBER.actor,
            PUBLIC.actor,
            ACCOUNT.actor,
        ] {
            assert_eq!(
                allocate(
                    MEETING,
                    MAIN,
                    actor,
                    &rooms,
                    &roster,
                    GuestPolicy::KeepInMain
                ),
                Err(Denial::Forbidden)
            );
        }
        let demoted = Participant {
            role: Role::Member,
            ..HOST
        };
        assert_eq!(plan(&rooms, &[demoted, COHOST]), Err(Denial::Forbidden));
    }

    #[test]
    fn unauthorized_callers_cannot_probe_invalid_rooms_or_rosters() {
        for actor in [
            MEMBER.actor,
            COHOST.actor,
            Actor {
                revoked: true,
                ..HOST.actor
            },
        ] {
            assert_eq!(
                allocate(
                    MEETING,
                    0,
                    actor,
                    &[],
                    &[HOST, MEMBER, MEMBER],
                    GuestPolicy::KeepInMain
                ),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn cohosts_require_one_host_and_are_bounded() -> Result<(), Denial> {
        let rooms = [room(2, 1)];
        assert_eq!(
            allocate(
                MEETING,
                MAIN,
                COHOST.actor,
                &rooms,
                &[COHOST, MEMBER],
                GuestPolicy::KeepInMain
            ),
            Err(Denial::InvalidRoster)
        );
        let mut roster = vec![HOST];
        roster.extend(
            (20..)
                .take(MAX_COHOSTS)
                .map(|id| participant(User(id), Role::CoHost)),
        );
        assert_eq!(plan(&rooms, &roster)?.len(), MAX_COHOSTS + 1);
        roster.push(COHOST);
        assert_eq!(plan(&rooms, &roster), Err(Denial::InvalidRoster));
        Ok(())
    }

    #[test]
    fn rejects_stale_or_inconsistent_participants_and_duplicate_seats() {
        let rooms = [room(2, 4)];
        for original in [HOST, MEMBER, PUBLIC, ACCOUNT] {
            for actor in [
                Actor {
                    revoked: true,
                    ..original.actor
                },
                Actor {
                    verified: false,
                    ..original.actor
                },
                Actor {
                    meeting_id: 8,
                    ..original.actor
                },
            ] {
                let bad = Participant { actor, ..original };
                let mut roster = vec![COHOST, bad];
                if original != HOST {
                    roster.push(HOST);
                }
                assert_eq!(
                    allocate(
                        MEETING,
                        MAIN,
                        COHOST.actor,
                        &rooms,
                        &roster,
                        GuestPolicy::KeepInMain
                    ),
                    Err(Denial::InvalidRoster)
                );
                if original == HOST {
                    assert_eq!(plan(&rooms, &roster), Err(Denial::Forbidden));
                }
            }
        }
        for bad in [
            HOST,
            MEMBER,
            PUBLIC,
            participant(User(2), Role::CoHost),
            participant(User(20), Role::Host),
            participant(Guest(4), Role::CoHost),
            participant(Guest(4), Role::Member),
            participant(User(4), Role::PublicGuest),
            participant(User(-1), Role::Member),
            participant(Guest(0), Role::PublicGuest),
        ] {
            assert_eq!(
                plan(&rooms, &[HOST, MEMBER, PUBLIC, bad]),
                Err(Denial::InvalidRoster)
            );
        }
    }

    #[test]
    fn rejects_empty_foreign_or_malformed_room_sets() {
        let good = room(2, 1);
        assert_eq!(plan(&[], &[HOST]), Err(Denial::InvalidRooms));
        assert_eq!(plan(&[good], &[]), Err(Denial::Forbidden));
        assert_eq!(
            allocate(
                MEETING,
                0,
                HOST.actor,
                &[good],
                &[HOST],
                GuestPolicy::KeepInMain
            ),
            Err(Denial::InvalidRooms)
        );
        for bad in [
            room(0, 1),
            room(MAIN, 1),
            room(2, 2),
            room(3, 0),
            room(3, MAX_ROOM_CAPACITY + 1),
            room(3, usize::MAX),
            Room {
                meeting_id: 8,
                ..room(3, 1)
            },
        ] {
            assert_eq!(plan(&[good, bad], &[HOST]), Err(Denial::InvalidRooms));
        }
    }

    #[test]
    fn room_and_roster_limits_are_inclusive() -> Result<(), Denial> {
        let mut rooms: Vec<_> = (2..)
            .take(MAX_BREAKOUTS)
            .map(|id| room(id, MAX_ROOM_CAPACITY))
            .collect();
        let mut roster = vec![HOST];
        roster.extend(
            (20..)
                .take(MAX_PARTICIPANTS - 1)
                .map(|id| participant(User(id), Role::Member)),
        );
        assert_eq!(plan(&rooms, &roster)?.len(), MAX_PARTICIPANTS);
        roster.push(COHOST);
        assert_eq!(plan(&rooms, &roster), Err(Denial::InvalidRoster));
        rooms.push(room(100, 1));
        assert_eq!(plan(&rooms, &[HOST]), Err(Denial::InvalidRooms));
        Ok(())
    }

    #[test]
    fn main_room_also_respects_the_rtc_seat_limit() -> Result<(), Denial> {
        let rooms = [room(2, 1)];
        let mut roster = vec![HOST];
        roster.extend(
            (1..)
                .take(MAX_ROOM_CAPACITY - 1)
                .map(|id| participant(Guest(id), Role::PublicGuest)),
        );
        assert_eq!(plan(&rooms, &roster)?.len(), MAX_ROOM_CAPACITY);
        roster.push(COHOST);
        assert_eq!(plan(&rooms, &roster), Err(Denial::Capacity));
        Ok(())
    }
}
