//! In-memory room discovery and booking decisions. Callers supply a scoped
//! directory, verified organizer, policy and complete free/busy evidence.
//! No decision reserves a room or replaces the transactional booking reducer.

use serde::{Deserialize, Serialize};
use setjoin_contracts::ids::ActorId;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Room {
    pub id: i64,
    pub name: String,
    pub building: String,
    pub floor: i32,
    pub capacity: u32,
    pub equipment: BTreeSet<String>,
    pub wheelchair_accessible: bool,
}

/// All requested tags must match exactly. The default selects every room.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoomFilter {
    pub min_capacity: u32,
    pub required_equipment: BTreeSet<String>,
    pub require_wheelchair_access: bool,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct Building<'a> {
    pub name: &'a str,
    pub floors: Vec<Floor<'a>>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct Floor<'a> {
    pub number: i32,
    pub rooms: Vec<&'a Room>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoomListError {
    InvalidRoom,
    DuplicateId(i64),
    InvalidEquipment,
}

/// Validate the full directory before excluding rooms. Buildings and room
/// names sort lexically, floors numerically, and equal room names by ID.
pub fn build_room_list<'a>(
    rooms: &'a [Room],
    filter: &RoomFilter,
) -> Result<Vec<Building<'a>>, RoomListError> {
    let valid_tags = |tags: &BTreeSet<String>| tags.iter().all(|tag| !tag.trim().is_empty());
    if !valid_tags(&filter.required_equipment) {
        return Err(RoomListError::InvalidEquipment);
    }
    let mut seen = BTreeSet::new();
    let mut buildings: BTreeMap<&str, BTreeMap<i32, Vec<&Room>>> = BTreeMap::new();
    for room in rooms {
        if room.id <= 0 || room.name.trim().is_empty() || room.building.trim().is_empty() {
            return Err(RoomListError::InvalidRoom);
        }
        if !seen.insert(room.id) {
            return Err(RoomListError::DuplicateId(room.id));
        }
        if !valid_tags(&room.equipment) {
            return Err(RoomListError::InvalidEquipment);
        }
        if room.capacity < filter.min_capacity
            || !filter.required_equipment.is_subset(&room.equipment)
            || (filter.require_wheelchair_access && !room.wheelchair_accessible)
        {
            continue;
        }
        buildings
            .entry(&room.building)
            .or_default()
            .entry(room.floor)
            .or_default()
            .push(room);
    }
    Ok(buildings
        .into_iter()
        .map(|(name, floors)| Building {
            name,
            floors: floors
                .into_iter()
                .map(|(number, mut rooms)| {
                    rooms.sort_unstable_by_key(|room| (&room.name, room.id));
                    Floor { number, rooms }
                })
                .collect(),
        })
        .collect())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BookingMode {
    AutoAccept,
    Manual,
    DeclineConflict,
}

/// Both lists contain internal user IDs. Empty lists grant no access.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CalendarProcessing {
    pub mode: BookingMode,
    pub booking_window_days: u32,
    pub max_duration_minutes: u32,
    pub allow_recurring: bool,
    /// Inclusive 0..=100 limit on skipped occurrences when double booking
    /// is disabled. A series must still have at least one free occurrence.
    pub conflict_percentage_allowed: u8,
    /// Permit double booking regardless of percentage. DeclineConflict
    /// always rejects overlaps, even when this flag is set.
    pub allow_conflicts: bool,
    pub book_in_policy_users: BTreeSet<i64>,
    pub request_in_policy_users: BTreeSet<i64>,
}

/// Resolve from trusted scheduling context. Guests count as external.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Organizer {
    Internal(ActorId),
    External,
}

/// Half-open interval in Unix seconds. Count an occurrence once even if it
/// overlaps several existing events. Unknown availability must fail upstream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Occurrence {
    pub start: i64,
    pub end: i64,
    pub conflicts: bool,
}

/// Supply the entire series in chronological order, including exceptions.
/// A series with one occurrence still requires recurring permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BookingRequest<'a> {
    Single(&'a Occurrence),
    Recurring(&'a [Occurrence]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BookingError {
    InvalidPolicy,
    EmptySeries,
    InvalidRange,
    TimeOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DeclineReason {
    Unauthorized,
    RecurringDisabled,
    OutsideBookingWindow,
    TooLong,
    Conflict,
}

/// Excluded zero-based occurrence indices must remain unbooked even if a
/// delegate approves the rest of the series.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum BookingDecision {
    Accept { excluded: Vec<usize> },
    RequestApproval { excluded: Vec<usize> },
    Decline(DeclineReason),
}

/// Each start must fall between `now` (Unix seconds) and the inclusive
/// rolling horizon. Duration is bounded separately for each occurrence.
/// Manual always requires approval. Otherwise direct booking takes precedence
/// over request-only membership, after every policy limit has passed.
pub fn evaluate_booking(
    policy: &CalendarProcessing,
    organizer: Organizer,
    now: i64,
    request: BookingRequest<'_>,
) -> Result<BookingDecision, BookingError> {
    use BookingDecision::Decline;
    use DeclineReason::*;

    if policy.conflict_percentage_allowed > 100
        || policy.max_duration_minutes == 0
        || policy
            .book_in_policy_users
            .first()
            .is_some_and(|id| *id <= 0)
        || policy
            .request_in_policy_users
            .first()
            .is_some_and(|id| *id <= 0)
    {
        return Err(BookingError::InvalidPolicy);
    }
    let Organizer::Internal(actor) = organizer else {
        return Ok(Decline(Unauthorized));
    };
    let direct = policy.book_in_policy_users.contains(&actor.get());
    if !direct && !policy.request_in_policy_users.contains(&actor.get()) {
        return Ok(Decline(Unauthorized));
    }

    let occurrences = match request {
        BookingRequest::Single(slot) => std::slice::from_ref(slot),
        BookingRequest::Recurring([]) => return Err(BookingError::EmptySeries),
        BookingRequest::Recurring(_) if !policy.allow_recurring => {
            return Ok(Decline(RecurringDisabled));
        }
        BookingRequest::Recurring(series) => series,
    };
    let horizon = now
        .checked_add(i64::from(policy.booking_window_days) * 86_400)
        .ok_or(BookingError::TimeOverflow)?;
    let max_seconds = i64::from(policy.max_duration_minutes) * 60;
    let mut previous_end = None;
    let mut excluded = Vec::new();
    for (index, slot) in occurrences.iter().enumerate() {
        if slot.start >= slot.end || previous_end.is_some_and(|end| slot.start < end) {
            return Err(BookingError::InvalidRange);
        }
        previous_end = Some(slot.end);
        let duration = slot
            .end
            .checked_sub(slot.start)
            .ok_or(BookingError::TimeOverflow)?;
        if !(now..=horizon).contains(&slot.start) {
            return Ok(Decline(OutsideBookingWindow));
        }
        if duration > max_seconds {
            return Ok(Decline(TooLong));
        }
        if slot.conflicts {
            if policy.mode == BookingMode::DeclineConflict {
                return Ok(Decline(Conflict));
            }
            if !policy.allow_conflicts {
                excluded.push(index);
            }
        }
    }

    // Compare the exact fraction without rounding. A single booking or a
    // fully blocked series cannot succeed with zero bookable occurrences.
    if excluded.len() == occurrences.len()
        || (excluded.len() as u128) * 100
            > (occurrences.len() as u128) * u128::from(policy.conflict_percentage_allowed)
    {
        return Ok(Decline(Conflict));
    }
    if direct && policy.mode != BookingMode::Manual {
        Ok(BookingDecision::Accept { excluded })
    } else {
        Ok(BookingDecision::RequestApproval { excluded })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use BookingDecision::{Accept, Decline, RequestApproval};
    use BookingRequest::{Recurring, Single};
    use DeclineReason::*;

    fn room(id: i64, building: &str, floor: i32, name: &str) -> Room {
        Room {
            id,
            building: building.into(),
            floor,
            name: name.into(),
            capacity: 8,
            equipment: BTreeSet::from(["display".into(), "camera".into()]),
            wheelchair_accessible: true,
        }
    }

    #[test]
    fn groups_by_building_and_numeric_floor_with_stable_room_order() {
        let rooms = [
            room(1, "West", 2, "Blue"),
            room(4, "East", 2, "Blue"),
            room(3, "East", 10, "Red"),
            room(2, "East", 2, "Blue"),
            room(5, "East", 2, "Amber"),
        ];
        let filter = RoomFilter::default();
        let tree = build_room_list(&rooms, &filter).unwrap();
        assert_eq!(tree.len(), 2);
        assert_eq!(tree[0].name, "East");
        assert_eq!(tree[0].floors.len(), 2);
        assert_eq!(tree[0].floors[0].number, 2);
        assert_eq!(tree[0].floors[0].rooms, [&rooms[4], &rooms[3], &rooms[1]]);
        assert_eq!(tree[0].floors[1].number, 10);
        assert_eq!(tree[0].floors[1].rooms, [&rooms[2]]);
        assert_eq!(tree[1].name, "West");
        assert_eq!(tree[1].floors[0].rooms, [&rooms[0]]);
        let mut reversed = rooms.clone();
        reversed.reverse();
        assert_eq!(tree, build_room_list(&reversed, &filter).unwrap());
    }

    #[test]
    fn filters_intersect_and_prune_empty_floors_and_buildings() {
        let mut rooms = [
            room(1, "West", 1, "A"),
            room(2, "East", 1, "B"),
            room(3, "East", 2, "C"),
            room(4, "East", 2, "D"),
        ];
        rooms[0].capacity = 7;
        rooms[1].equipment.remove("camera");
        rooms[2].wheelchair_accessible = false;
        rooms[3].equipment.insert("board".into());
        let mut filter = RoomFilter {
            min_capacity: 8,
            required_equipment: BTreeSet::from(["display".into(), "camera".into()]),
            require_wheelchair_access: true,
        };
        let tree = build_room_list(&rooms, &filter).unwrap();
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].name, "East");
        assert_eq!(tree[0].floors.len(), 1);
        assert_eq!(tree[0].floors[0].rooms, [&rooms[3]]);
        filter.min_capacity = 9;
        assert!(build_room_list(&rooms, &filter).unwrap().is_empty());
    }

    #[test]
    fn filtering_cannot_hide_duplicate_ids_or_malformed_rooms() {
        let mut rooms = [room(1, "East", 1, "A"), room(1, "West", 2, "B")];
        let filter = RoomFilter {
            min_capacity: 10,
            ..RoomFilter::default()
        };
        assert_eq!(
            build_room_list(&rooms, &filter),
            Err(RoomListError::DuplicateId(1))
        );
        rooms[1].id = 0;
        assert_eq!(
            build_room_list(&rooms, &filter),
            Err(RoomListError::InvalidRoom)
        );
        rooms[1].id = 2;
        rooms[1].equipment.insert(" ".into());
        assert_eq!(
            build_room_list(&rooms, &filter),
            Err(RoomListError::InvalidEquipment)
        );
    }

    fn policy() -> CalendarProcessing {
        CalendarProcessing {
            mode: BookingMode::AutoAccept,
            booking_window_days: 1,
            max_duration_minutes: 60,
            allow_recurring: true,
            conflict_percentage_allowed: 0,
            allow_conflicts: false,
            book_in_policy_users: BTreeSet::from([1, 3]),
            request_in_policy_users: BTreeSet::from([2, 3]),
        }
    }

    fn internal(id: i64) -> Organizer {
        Organizer::Internal(ActorId::new(id).unwrap())
    }

    const NOW: i64 = 100;
    const FREE: Occurrence = Occurrence {
        start: NOW,
        end: NOW + 3600,
        conflicts: false,
    };
    const BUSY: Occurrence = Occurrence {
        conflicts: true,
        ..FREE
    };
    const ACCEPT: BookingDecision = Accept {
        excluded: Vec::new(),
    };
    const APPROVAL: BookingDecision = RequestApproval {
        excluded: Vec::new(),
    };

    fn at(start: i64) -> Occurrence {
        Occurrence {
            start,
            end: start + 3600,
            conflicts: false,
        }
    }

    #[test]
    fn direct_booking_wins_overlap_but_manual_requires_approval() {
        let mut p = policy();
        for mode in [BookingMode::AutoAccept, BookingMode::DeclineConflict] {
            p.mode = mode;
            assert_eq!(
                evaluate_booking(&p, internal(1), NOW, Single(&FREE)),
                Ok(ACCEPT)
            );
            assert_eq!(
                evaluate_booking(&p, internal(2), NOW, Single(&FREE)),
                Ok(APPROVAL)
            );
            assert_eq!(
                evaluate_booking(&p, internal(3), NOW, Single(&FREE)),
                Ok(ACCEPT)
            );
        }
        p.mode = BookingMode::Manual;
        for id in [1, 2, 3] {
            assert_eq!(
                evaluate_booking(&p, internal(id), NOW, Single(&FREE)),
                Ok(APPROVAL)
            );
        }
    }

    #[test]
    fn external_unlisted_and_empty_lists_are_denied_including_manual() {
        for mode in [
            BookingMode::AutoAccept,
            BookingMode::Manual,
            BookingMode::DeclineConflict,
        ] {
            let mut p = CalendarProcessing { mode, ..policy() };
            for organizer in [Organizer::External, internal(4)] {
                assert_eq!(
                    evaluate_booking(&p, organizer, NOW, Single(&FREE)),
                    Ok(Decline(Unauthorized))
                );
            }
            p.book_in_policy_users.clear();
            p.request_in_policy_users.clear();
            assert_eq!(
                evaluate_booking(&p, internal(1), NOW, Single(&FREE)),
                Ok(Decline(Unauthorized))
            );
        }
    }

    #[test]
    fn rolling_window_includes_boundary_and_checks_later_starts() {
        let p = policy();
        let limit = NOW + 86_400;
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Recurring(&[FREE, at(limit)])),
            Ok(ACCEPT)
        );
        for start in [NOW - 1, limit + 1] {
            assert_eq!(
                evaluate_booking(&p, internal(1), NOW, Single(&at(start))),
                Ok(Decline(OutsideBookingWindow))
            );
        }
        assert_eq!(
            evaluate_booking(&p, internal(2), NOW, Recurring(&[FREE, at(limit + 1)])),
            Ok(Decline(OutsideBookingWindow))
        );
    }

    #[test]
    fn per_occurrence_duration_never_rounds_down_to_minutes() {
        let p = policy();
        let mut slots = [FREE, at(FREE.end)];
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Recurring(&slots)),
            Ok(ACCEPT)
        );
        slots[1].end += 1;
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Recurring(&slots)),
            Ok(Decline(TooLong))
        );
    }

    #[test]
    fn recurrence_requires_permission_even_for_one_date() {
        let p = CalendarProcessing {
            allow_recurring: false,
            ..policy()
        };
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Single(&FREE)),
            Ok(ACCEPT)
        );
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Recurring(&[FREE])),
            Ok(Decline(RecurringDisabled))
        );
    }

    #[test]
    fn exact_conflict_percentage_excludes_only_the_busy_dates() {
        let mut p = policy();
        let slots = [BUSY, at(FREE.end), at(FREE.end + 3600), at(FREE.end + 7200)];
        let series = Recurring(&slots);
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, series),
            Ok(Decline(Conflict))
        );
        p.conflict_percentage_allowed = 25;
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, series),
            Ok(Accept { excluded: vec![0] })
        );
        assert_eq!(
            evaluate_booking(&p, internal(2), NOW, series),
            Ok(RequestApproval { excluded: vec![0] })
        );
        p.conflict_percentage_allowed = 33;
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Recurring(&slots[..3])),
            Ok(Decline(Conflict))
        );
        p.conflict_percentage_allowed = 100;
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Recurring(&slots[..2])),
            Ok(Accept { excluded: vec![0] })
        );
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Single(&BUSY)),
            Ok(Decline(Conflict))
        );
    }

    #[test]
    fn multiple_conflicts_count_separately_and_preserve_series_indices() {
        let mut p = CalendarProcessing {
            conflict_percentage_allowed: 50,
            ..policy()
        };
        let mut slots = [FREE, at(FREE.end), at(FREE.end + 3600), at(FREE.end + 7200)];
        slots[1].conflicts = true;
        slots[3].conflicts = true;
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Recurring(&slots)),
            Ok(Accept {
                excluded: vec![1, 3]
            })
        );
        slots[2].conflicts = true;
        assert_eq!(
            evaluate_booking(&p, internal(2), NOW, Recurring(&slots)),
            Ok(Decline(Conflict))
        );
        p.conflict_percentage_allowed = 100;
        slots[0].conflicts = true;
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Recurring(&slots)),
            Ok(Decline(Conflict))
        );
        p.allow_conflicts = true;
        p.conflict_percentage_allowed = 0;
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Recurring(&slots)),
            Ok(ACCEPT)
        );
    }

    #[test]
    fn explicit_double_booking_never_overrides_decline_conflict() {
        let mut p = CalendarProcessing {
            allow_conflicts: true,
            ..policy()
        };
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Single(&BUSY)),
            Ok(ACCEPT)
        );
        p.mode = BookingMode::Manual;
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Single(&BUSY)),
            Ok(APPROVAL)
        );
        p.mode = BookingMode::DeclineConflict;
        p.conflict_percentage_allowed = 100;
        assert_eq!(
            evaluate_booking(&p, internal(3), NOW, Recurring(&[BUSY, at(FREE.end)])),
            Ok(Decline(Conflict))
        );
    }

    #[test]
    fn rejects_empty_duplicate_and_non_increasing_ranges() {
        let p = policy();
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Recurring(&[])),
            Err(BookingError::EmptySeries)
        );
        for end in [NOW, NOW - 1] {
            let slot = Occurrence { end, ..FREE };
            assert_eq!(
                evaluate_booking(&p, internal(1), NOW, Single(&slot)),
                Err(BookingError::InvalidRange)
            );
        }
        for second in [FREE, at(FREE.end - 1)] {
            assert_eq!(
                evaluate_booking(&p, internal(1), NOW, Recurring(&[FREE, second])),
                Err(BookingError::InvalidRange)
            );
        }
    }

    #[test]
    fn duration_and_window_overflow_are_errors() {
        let p = policy();
        let huge = Occurrence {
            start: i64::MIN,
            end: i64::MAX,
            conflicts: false,
        };
        assert_eq!(
            evaluate_booking(&p, internal(1), i64::MIN, Single(&huge)),
            Err(BookingError::TimeOverflow)
        );
        assert_eq!(
            evaluate_booking(&p, internal(1), i64::MAX, Single(&FREE)),
            Err(BookingError::TimeOverflow)
        );
    }

    #[test]
    fn invalid_policy_is_rejected_even_without_conflicts() {
        let mut p = policy();
        p.conflict_percentage_allowed = 101;
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Single(&FREE)),
            Err(BookingError::InvalidPolicy)
        );
        p.conflict_percentage_allowed = 0;
        p.request_in_policy_users.insert(-1);
        assert_eq!(
            evaluate_booking(&p, internal(1), NOW, Single(&FREE)),
            Err(BookingError::InvalidPolicy)
        );
    }
}
