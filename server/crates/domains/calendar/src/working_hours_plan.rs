//! In-memory scheduling preview over authorized snapshots. Every attendee is
//! required. Only half-open UTC windows leave the planner, with no identities,
//! event details or reasons for exclusions. Booking still rechecks availability.
//!
//! Weekly rules are predicates on the local clock. Project each constant-offset
//! part of the query separately: skipped minutes never occur, and both copies
//! of repeated minutes obey the same work and focus rules. A narrow window in
//! a fold therefore yields two distinct intervals, never the time between them.
#![forbid(unsafe_code)]

pub use crate::freebusy_sharing_policy::MAX_QUERY_DAYS;
use crate::vtimezone_validator::{resolve_timezone, TransitionCache, ZoneError};
use jiff::{
    civil::{Time, Weekday},
    SignedDuration, Timestamp,
};
use std::{collections::HashMap, ops::Range};

pub const MAX_ATTENDEES: usize = 100;
/// Work and focus rules together, including duplicates, per attendee.
pub const MAX_WEEKLY_WINDOWS: usize = 256;
/// Per attendee for raw busy intervals and each weekly expansion (before
/// merging), and per intersection for intermediate and returned windows.
pub const MAX_WINDOWS: usize = 4096;
/// Candidate shifts per attendee across work and focus, including empty clips.
const MAX_EXPANSION_STEPS: usize = 8192;
const MIDNIGHT: u16 = 1440;

type Window = Range<Timestamp>;

/// Minutes since local midnight on the starting weekday. An earlier end means
/// the next day. Equal endpoints are invalid. Use 0..1440 for a full day.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WeeklyWindow {
    pub weekday: Weekday,
    pub start_minute: u16,
    pub end_minute: u16,
}

/// Supply the complete authorized busy projection for this coverage, including
/// private events and one-off focus holds. Only `Publication::busy` is needed.
#[derive(Clone)]
pub struct BusySnapshot<'a> {
    pub coverage: Window,
    pub intervals: &'a [Window],
}

#[derive(Clone)]
pub struct Attendee<'a> {
    pub tzid: &'a str,
    /// Optional definition from the same calendar and revision as the snapshot.
    pub vtimezone: Option<&'a str>,
    /// Empty hours mean no availability. Multiple rules can split a shift.
    pub working_hours: &'a [WeeklyWindow],
    /// Recurring local exclusions take precedence over all working hours.
    pub focus_time: &'a [WeeklyWindow],
    /// Unknown or unauthorized coverage is distinct from known empty intervals.
    pub busy: Option<BusySnapshot<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    NoAttendees,
    InvalidWindow,
    InvalidDuration,
    InvalidWeeklyWindow,
    InvalidBusyInterval,
    Unavailable,
    TimeZone(ZoneError),
    OutOfRange,
    LimitExceeded,
}

use PlanError::*;

/// Return maximal common windows of at least `minimum` elapsed time, in UTC
/// order. Never truncate or silently drop an attendee. A successful empty
/// result means complete inputs were available but no meeting could fit.
pub fn plan_working_hours(
    query: Window,
    minimum: SignedDuration,
    attendees: &[Attendee<'_>],
) -> Result<Vec<Window>, PlanError> {
    if attendees.is_empty() {
        return Err(NoAttendees);
    }
    if attendees.len() > MAX_ATTENDEES {
        return Err(LimitExceeded);
    }
    if query.is_empty()
        || query.end.duration_since(query.start) > SignedDuration::from_hours(MAX_QUERY_DAYS * 24)
    {
        return Err(InvalidWindow);
    }
    if minimum <= SignedDuration::ZERO {
        return Err(InvalidDuration);
    }

    let mut common = vec![query.clone()];
    // Even an empty intersection must not mask later incomplete snapshots.
    for attendee in attendees {
        let busy = attendee.busy.as_ref().ok_or(Unavailable)?;
        if busy.coverage.start > query.start || busy.coverage.end < query.end {
            return Err(Unavailable);
        }
        if busy.intervals.len() > MAX_WINDOWS
            || attendee
                .working_hours
                .len()
                .checked_add(attendee.focus_time.len())
                .is_none_or(|n| n > MAX_WEEKLY_WINDOWS)
        {
            return Err(LimitExceeded);
        }
        let zone =
            resolve_timezone(attendee.tzid, attendee.vtimezone, query.clone()).map_err(TimeZone)?;
        let mut steps_left = MAX_EXPANSION_STEPS;
        let work = expand(&query, &zone, attendee.working_hours, &mut steps_left)?;
        let mut blocked = expand(&query, &zone, attendee.focus_time, &mut steps_left)?;
        for interval in busy.intervals {
            if interval.is_empty() {
                return Err(InvalidBusyInterval);
            }
            let clipped = interval.start.max(query.start)..interval.end.min(query.end);
            if !clipped.is_empty() {
                blocked.push(clipped);
            }
        }

        let working = intersect(&common, &union(work), minimum)?;
        common = intersect(&working, &gaps(&query, blocked), minimum)?;
    }
    Ok(common)
}

fn expand(
    query: &Window,
    zone: &TransitionCache,
    rules: &[WeeklyWindow],
    steps_left: &mut usize,
) -> Result<Vec<Window>, PlanError> {
    let mut days: HashMap<Weekday, Vec<Range<u16>>> = HashMap::new();
    for &WeeklyWindow {
        weekday,
        start_minute: start,
        end_minute: end,
    } in rules
    {
        if start >= MIDNIGHT || end > MIDNIGHT || start == end {
            return Err(InvalidWeeklyWindow);
        }
        let today = days.entry(weekday).or_default();
        if start < end {
            today.push(start..end);
        } else {
            today.push(start..MIDNIGHT);
            if end != 0 {
                days.entry(weekday.next()).or_default().push(0..end);
            }
        }
    }

    let mut windows = Vec::new();
    if days.is_empty() {
        return Ok(windows);
    }
    let mut start = query.start;
    for end in zone.transitions().iter().map(|t| t.at).chain([query.end]) {
        if start == end {
            continue; // A transition exactly at the lower bound.
        }
        let offset = zone.offset_at(start).map_err(TimeZone)?;
        let from = offset.to_datetime(start);
        let to = offset.to_datetime(end);
        let mut midnight = from.date().to_datetime(Time::midnight());
        while midnight < to {
            if let Some(shifts) = days.get(&midnight.date().weekday()) {
                // Each offset change can revisit every shift on this date.
                *steps_left = steps_left.checked_sub(shifts.len()).ok_or(LimitExceeded)?;
                let at = |minute: u16| {
                    midnight
                        .checked_add(SignedDuration::from_mins(i64::from(minute)))
                        .map_err(|_| OutOfRange)
                };
                for shift in shifts {
                    // Clip in civil time before converting either endpoint. The
                    // exclusive upper bound still uses this segment's offset.
                    let left = from.max(at(shift.start)?);
                    let right = to.min(at(shift.end)?);
                    if left < right {
                        let utc = |wall| offset.to_timestamp(wall).map_err(|_| OutOfRange);
                        push(&mut windows, utc(left)?..utc(right)?)?;
                    }
                }
            }
            midnight = midnight.tomorrow().map_err(|_| OutOfRange)?;
        }
        start = end;
    }
    Ok(windows)
}

fn push(windows: &mut Vec<Window>, window: Window) -> Result<(), PlanError> {
    if windows.len() >= MAX_WINDOWS {
        return Err(LimitExceeded);
    }
    windows.push(window);
    Ok(())
}

// Coalesce touching edges before measuring duration, including at midnight
// and transitions. An elapsed meeting can span either boundary.
fn union(mut windows: Vec<Window>) -> Vec<Window> {
    windows.sort_unstable_by_key(|w| w.start);
    let mut merged: Vec<Window> = Vec::new();
    for window in windows {
        match merged.last_mut() {
            Some(last) if window.start <= last.end => last.end = last.end.max(window.end),
            _ => merged.push(window),
        }
    }
    merged
}

// At most twice MAX_WINDOWS input spans (focus and busy), plus one gap.
fn gaps(query: &Window, mut blocked: Vec<Window>) -> Vec<Window> {
    blocked.sort_unstable_by_key(|w| w.start);
    let mut free = Vec::new();
    let mut cursor = query.start;
    for block in blocked {
        if cursor < block.start {
            free.push(cursor..block.start);
        }
        cursor = cursor.max(block.end);
    }
    if cursor < query.end {
        free.push(cursor..query.end);
    }
    free
}

fn intersect(
    left: &[Window],
    right: &[Window],
    minimum: SignedDuration,
) -> Result<Vec<Window>, PlanError> {
    let mut result = Vec::new();
    let mut a = left.iter().peekable();
    let mut b = right.iter().peekable();
    while let (Some(x), Some(y)) = (a.peek(), b.peek()) {
        let start = x.start.max(y.start);
        let end = x.end.min(y.end);
        if end > start && end.duration_since(start) >= minimum {
            push(&mut result, start..end)?;
        }
        if x.end <= y.end {
            a.next();
        } else {
            b.next();
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freebusy_sharing_policy::{Event, SharingLevel, SharingPolicy, Viewer};
    use crate::org_freebusy::{BusyStatus, Sensitivity};
    use Weekday::{Monday, Sunday};

    const MINUTE: SignedDuration = SignedDuration::from_mins(1);

    fn span(start: &str, end: &str) -> Window {
        start.parse().unwrap()..end.parse().unwrap()
    }

    fn rule(weekday: Weekday, start_minute: u16, end_minute: u16) -> WeeklyWindow {
        WeeklyWindow {
            weekday,
            start_minute,
            end_minute,
        }
    }

    fn person<'a>(tzid: &'a str, working_hours: &'a [WeeklyWindow]) -> Attendee<'a> {
        Attendee {
            tzid,
            vtimezone: None,
            working_hours,
            focus_time: &[],
            busy: Some(BusySnapshot {
                coverage: Timestamp::MIN..Timestamp::MAX,
                intervals: &[],
            }),
        }
    }

    #[test]
    fn overnight_intersects_split_shifts_across_week_and_zone_boundaries() {
        let query = span("2026-01-04T22:30Z", "2026-01-05T03:30Z");
        let night = [rule(Sunday, 1320, 180)];
        let focus = [rule(Sunday, 1425, 5)];
        let a = Attendee {
            focus_time: &focus,
            ..person("UTC", &night)
        };
        let split = [rule(Monday, 390, 540), rule(Monday, 240, 360)];
        let b = person("Asia/Kathmandu", &split);
        let minimum = SignedDuration::from_mins(15);
        // The ten minutes after focus time before the split are too short.
        let expected = vec![
            span("2026-01-04T22:30Z", "2026-01-04T23:45Z"),
            span("2026-01-05T00:45Z", "2026-01-05T03:00Z"),
        ];
        for people in [[a.clone(), b.clone()], [b, a]] {
            assert_eq!(
                plan_working_hours(query.clone(), minimum, &people),
                Ok(expected.clone())
            );
        }
    }

    #[test]
    fn different_dst_dates_change_the_intersection_from_week_to_week() {
        let query = span("2026-03-01T00:00Z", "2026-03-09T00:00Z");
        let eastern = [rule(Sunday, 540, 660)];
        let london = [rule(Sunday, 840, 960)];
        let blocks = [span("2026-03-08T14:30Z", "2026-03-08T16:00Z")];
        let attendees = [
            person("America/New_York", &eastern),
            Attendee {
                busy: Some(BusySnapshot {
                    coverage: query.clone(),
                    intervals: &blocks,
                }),
                ..person("Europe/London", &london)
            },
        ];
        // New York springs forward on March 8. London is still on GMT.
        assert_eq!(
            plan_working_hours(query, SignedDuration::from_mins(30), &attendees),
            Ok(vec![
                span("2026-03-01T14:00Z", "2026-03-01T16:00Z"),
                span("2026-03-08T14:00Z", "2026-03-08T14:30Z"),
            ])
        );
    }

    #[test]
    fn private_publication_and_focus_block_time_without_exposing_details() {
        let query = span("2026-01-05T09:00Z", "2026-01-05T12:00Z");
        let event = Event {
            window: span("2026-01-05T09:30Z", "2026-01-05T10:30Z"),
            status: BusyStatus::Busy,
            sensitivity: Sensitivity::Private,
            title: "Private appointment",
            location: "Private room",
            attendees: &[],
            notes: "Private notes",
        };
        let policy = SharingPolicy {
            window: query.clone(),
            external_allowlist: &[],
        };
        let viewer = Viewer::Delegate {
            level: SharingLevel::Full,
            private_read: true,
        };
        let published = policy
            .publish(viewer, query.clone(), Some(std::slice::from_ref(&event)))
            .unwrap();
        assert_eq!(published.events.first().unwrap().title, event.title);
        let hours = [rule(Monday, 540, 720)];
        let focus = [rule(Monday, 600, 660)];
        let attendee = Attendee {
            focus_time: &focus,
            busy: Some(BusySnapshot {
                coverage: query.clone(),
                intervals: &published.busy,
            }),
            ..person("UTC", &hours)
        };
        let result = plan_working_hours(query, MINUTE, &[attendee]);
        assert_eq!(
            result,
            Ok(vec![
                span("2026-01-05T09:00Z", "2026-01-05T09:30Z"),
                span("2026-01-05T11:00Z", "2026-01-05T12:00Z"),
            ])
        );
        for detail in [event.title, event.location, event.notes] {
            assert!(!format!("{result:?}").contains(detail));
        }
    }

    #[test]
    fn spring_gap_skips_nonexistent_minutes_and_measures_elapsed_duration() {
        let query = span("2026-03-08T05:00Z", "2026-03-08T10:00Z");
        let run = |hours: &[WeeklyWindow], minutes| {
            plan_working_hours(
                query.clone(),
                SignedDuration::from_mins(minutes),
                &[person("America/New_York", hours)],
            )
        };
        assert_eq!(run(&[rule(Sunday, 125, 175)], 1), Ok(vec![]));
        assert_eq!(
            run(&[rule(Sunday, 150, 210)], 30),
            Ok(vec![span("2026-03-08T07:00Z", "2026-03-08T07:30Z")])
        );
        let across = [rule(Sunday, 90, 210)];
        assert_eq!(
            run(&across, 60),
            Ok(vec![span("2026-03-08T06:30Z", "2026-03-08T07:30Z")])
        );
        assert_eq!(run(&across, 61), Ok(vec![]));
    }

    #[test]
    fn fold_repeats_only_matching_minutes_and_excludes_both_focus_copies() {
        let query = span("2026-11-01T05:00Z", "2026-11-01T07:00Z");
        let narrow = [rule(Sunday, 75, 105)];
        let zone = "America/New_York";
        assert_eq!(
            plan_working_hours(query.clone(), MINUTE, &[person(zone, &narrow)]),
            Ok(vec![
                span("2026-11-01T05:15Z", "2026-11-01T05:45Z"),
                span("2026-11-01T06:15Z", "2026-11-01T06:45Z"),
            ])
        );
        let hours = [rule(Sunday, 60, 120)];
        let attendee = Attendee {
            focus_time: &narrow,
            ..person(zone, &hours)
        };
        assert_eq!(
            plan_working_hours(query, MINUTE, &[attendee]),
            Ok(vec![
                span("2026-11-01T05:00Z", "2026-11-01T05:15Z"),
                span("2026-11-01T05:45Z", "2026-11-01T06:15Z"),
                span("2026-11-01T06:45Z", "2026-11-01T07:00Z"),
            ])
        );
    }

    #[test]
    fn custom_half_hour_change_at_query_start_uses_new_offset() {
        let query = span("2026-01-05T02:00Z", "2026-01-05T04:00Z");
        let hours = [rule(Monday, 120, 180)];
        let attendee = Attendee {
            vtimezone: Some(
                "BEGIN:VTIMEZONE\nTZID:Custom/Shift\nBEGIN:DAYLIGHT\n\
                DTSTART:20260105T020000\nTZOFFSETFROM:+0000\nTZOFFSETTO:+0030\n\
                END:DAYLIGHT\nEND:VTIMEZONE\n",
            ),
            ..person("Custom/Shift", &hours)
        };
        assert_eq!(
            plan_working_hours(query, MINUTE, &[attendee]),
            Ok(vec![span("2026-01-05T02:00Z", "2026-01-05T02:30Z")])
        );
    }

    #[test]
    fn dense_intraday_transitions_charge_even_nonoverlapping_shifts() {
        let mut zone = String::from("BEGIN:VTIMEZONE\nTZID:Custom/Dense\n");
        for minute in 0..32 {
            let (kind, from, to) = if minute % 2 == 0 {
                ("DAYLIGHT", "+0000", "+000001")
            } else {
                ("STANDARD", "+000001", "+0000")
            };
            zone.push_str(&format!(
                "BEGIN:{kind}\nDTSTART:20260105T00{minute:02}30\n\
                 TZOFFSETFROM:{from}\nTZOFFSETTO:{to}\nEND:{kind}\n"
            ));
        }
        zone.push_str("END:VTIMEZONE\n");
        let shifts = [rule(Monday, 540, 600); MAX_WEEKLY_WINDOWS];
        let (work, focus) = shifts.split_at(128);
        let attendee = Attendee {
            vtimezone: Some(&zone),
            focus_time: focus,
            ..person("Custom/Dense", work)
        };
        let run = |end| {
            let query = span("2026-01-05T00:00Z", end);
            plan_working_hours(query, MINUTE, std::slice::from_ref(&attendee))
        };
        // 32 segments × 256 shifts exhaust the budget without emitting a window.
        assert_eq!(run("2026-01-05T00:31Z"), Ok(vec![]));
        assert_eq!(run("2026-01-05T00:32Z"), Err(LimitExceeded));
    }

    #[test]
    fn clip_unsorted_blocks_and_merge_touching_hours_before_duration_filter() {
        let query = span("2026-01-05T00:00Z", "2026-01-05T02:00Z");
        let hours = [
            rule(Monday, 60, 120),
            rule(Sunday, 1260, 45),
            rule(Monday, 30, 60),
            rule(Monday, 30, 60),
        ];
        let blocks = [
            span("2026-01-05T02:00Z", "2026-01-05T03:00Z"),
            span("2026-01-05T01:45Z", "2026-01-05T02:30Z"),
            span("2026-01-04T23:00Z", "2026-01-05T00:15Z"),
        ];
        let attendee = Attendee {
            busy: Some(BusySnapshot {
                coverage: query.clone(),
                intervals: &blocks,
            }),
            ..person("UTC", &hours)
        };
        assert_eq!(
            plan_working_hours(query, SignedDuration::from_mins(90), &[attendee]),
            Ok(vec![span("2026-01-05T00:15Z", "2026-01-05T01:45Z")])
        );
    }

    #[test]
    fn invalid_or_incomplete_inputs_fail_even_after_empty_intersection() {
        let query = span("2026-01-05T00:00Z", "2026-01-06T00:00Z");
        let closed = person("UTC", &[]);
        let run = |other: Attendee<'_>| {
            plan_working_hours(query.clone(), MINUTE, &[closed.clone(), other])
        };
        assert_eq!(run(closed.clone()), Ok(vec![]));
        assert_eq!(
            run(Attendee {
                busy: None,
                ..closed.clone()
            }),
            Err(Unavailable)
        );
        let short = BusySnapshot {
            coverage: span("2026-01-05T01:00Z", "2026-01-06T00:00Z"),
            intervals: &[],
        };
        assert_eq!(
            run(Attendee {
                busy: Some(short),
                ..closed.clone()
            }),
            Err(Unavailable)
        );
        let bad = BusySnapshot {
            coverage: query.clone(),
            intervals: &[query.end..query.end],
        };
        assert_eq!(
            run(Attendee {
                busy: Some(bad),
                ..closed.clone()
            }),
            Err(InvalidBusyInterval)
        );
        for rule in [
            rule(Monday, 0, 0),
            rule(Sunday, 1440, 1),
            rule(Monday, 1, 1441),
        ] {
            assert_eq!(run(person("UTC", &[rule])), Err(InvalidWeeklyWindow));
            assert_eq!(
                run(Attendee {
                    focus_time: &[rule],
                    ..closed.clone()
                }),
                Err(InvalidWeeklyWindow)
            );
        }
        assert_eq!(
            run(person("Missing/Zone", &[])),
            Err(TimeZone(ZoneError::UnknownZone))
        );
        assert_eq!(
            run(Attendee {
                vtimezone: Some("invalid"),
                ..closed.clone()
            }),
            Err(TimeZone(ZoneError::InvalidComponent))
        );
    }

    #[test]
    fn query_and_attendee_bounds_fail_closed() {
        let query = span("2024-01-01T00:00Z", "2025-01-01T00:00Z");
        let attendees = vec![person("UTC", &[]); MAX_ATTENDEES];
        assert_eq!(
            plan_working_hours(query.clone(), MINUTE, &[]),
            Err(NoAttendees)
        );
        assert_eq!(
            plan_working_hours(query.clone(), MINUTE, &attendees),
            Ok(vec![])
        );
        assert_eq!(
            plan_working_hours(
                query.clone(),
                MINUTE,
                &vec![person("UTC", &[]); MAX_ATTENDEES + 1]
            ),
            Err(LimitExceeded)
        );
        assert_eq!(
            plan_working_hours(query.clone(), SignedDuration::ZERO, &attendees),
            Err(InvalidDuration)
        );
        let extended = query.start
            ..query
                .end
                .checked_add(SignedDuration::from_nanos(1))
                .unwrap();
        for bad in [extended, query.end..query.start, query.start..query.start] {
            assert_eq!(
                plan_working_hours(bad, MINUTE, &attendees),
                Err(InvalidWindow)
            );
        }
        let edge = Timestamp::MIN..Timestamp::MIN.checked_add(MINUTE).unwrap();
        assert_eq!(
            plan_working_hours(edge, MINUTE, &attendees),
            Err(TimeZone(ZoneError::OutOfRange))
        );
    }

    #[test]
    fn caps_count_duplicates_expansion_and_fragmentation_without_truncation() {
        let day = span("2026-01-05T00:00Z", "2026-01-06T00:00Z");
        let rules = [rule(Monday, 0, 1440); MAX_WEEKLY_WINDOWS];
        let attendee = person("UTC", &rules);
        let run =
            |a: Attendee<'_>| plan_working_hours(day.clone(), SignedDuration::from_secs(1), &[a]);
        assert_eq!(run(attendee.clone()), Ok(vec![day.clone()]));
        assert_eq!(
            run(Attendee {
                focus_time: &[rule(Monday, 0, 60)],
                ..attendee.clone()
            }),
            Err(LimitExceeded)
        );
        let year = span("2026-01-01T00:00Z", "2027-01-01T00:00Z");
        assert_eq!(
            plan_working_hours(year, MINUTE, std::slice::from_ref(&attendee)),
            Err(LimitExceeded)
        );

        let blocks: Vec<_> = (0..MAX_WINDOWS)
            .map(|i| {
                let start = day
                    .start
                    .checked_add(SignedDuration::from_secs(2 * i as i64 + 1))
                    .unwrap();
                start..start.checked_add(SignedDuration::from_secs(1)).unwrap()
            })
            .collect();
        let with_blocks = |intervals: &[Window]| {
            run(Attendee {
                busy: Some(BusySnapshot {
                    coverage: day.clone(),
                    intervals,
                }),
                ..attendee.clone()
            })
        };
        assert_eq!(with_blocks(&blocks), Err(LimitExceeded));
        assert_eq!(
            with_blocks(&vec![day.clone(); MAX_WINDOWS + 1]),
            Err(LimitExceeded)
        );
    }
}
