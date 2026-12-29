//! In-memory availability for external booking pages. Only appointment bounds
//! leave the generator. The booking reducer still rechecks and reserves a slot.
#![forbid(unsafe_code)]

use crate::recurrence_dst::{resolve_local, DstPolicy, FoldPolicy, GapPolicy};
use jiff::{
    civil::{Time, Weekday},
    tz::{Offset, TimeZone},
    SignedDuration, Timestamp, ToSpan,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;

/// Absolute response limit even when a caller requests more.
pub const MAX_SLOTS: usize = 4096;
/// Maximum weekly windows supplied per page, including duplicates.
pub const MAX_WORKING_HOURS: usize = 256;
const MINUTES_PER_DAY: u16 = 1440;
const DST: DstPolicy = DstPolicy {
    gap: GapPolicy::Skip,
    fold: FoldPolicy::First,
};

/// Half-open host-local window in minutes since midnight. Use 1440 for
/// midnight at the end of the day. Split overnight hours at midnight.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct WorkingHours {
    pub weekday: Weekday,
    pub start_minute: u16,
    pub end_minute: u16,
}

#[derive(Debug)]
pub struct BookingPage<'a> {
    pub zone: &'a TimeZone,
    pub working_hours: &'a [WorkingHours],
    pub duration_minutes: u16,
    pub buffer_before_minutes: u16,
    pub buffer_after_minutes: u16,
    pub min_notice_minutes: u32,
    /// Elapsed 24-hour days from now, in the page's supported range 1..=365.
    pub max_advance_days: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlotError {
    InvalidWindow,
    InvalidDuration,
    InvalidWorkingHours,
    InvalidHorizon,
    InvalidBusyInterval,
    OutOfRange,
}

impl BookingPage<'_> {
    // Preserve each window's own grid. Deduplicate before applying the cap,
    // including when the page supplies overlapping or unordered windows.
    fn weekly_starts(&self) -> Result<HashMap<Weekday, BTreeSet<u16>>, SlotError> {
        if !(1..=MINUTES_PER_DAY).contains(&self.duration_minutes) {
            return Err(SlotError::InvalidDuration);
        }
        if self.working_hours.len() > MAX_WORKING_HOURS {
            return Err(SlotError::InvalidWorkingHours);
        }
        let mut seen = HashSet::new();
        let mut starts = HashMap::new();
        for hours in self.working_hours {
            if hours.start_minute >= hours.end_minute || hours.end_minute > MINUTES_PER_DAY {
                return Err(SlotError::InvalidWorkingHours);
            }
            if !seen.insert(hours) {
                continue;
            }
            let day = starts.entry(hours.weekday).or_insert_with(BTreeSet::new);
            let mut minute = hours.start_minute;
            while let Some(end) = minute.checked_add(self.duration_minutes) {
                if end > hours.end_minute {
                    break;
                }
                day.insert(minute);
                minute = end;
            }
        }
        Ok(starts)
    }
}

/// Return the earliest `limit` appointments (up to [`MAX_SLOTS`]) wholly inside
/// `window` and the notice/horizon bounds. All intervals are half-open. Supply
/// complete busy time including holds and both buffer margins. Buffers affect
/// conflicts only, never the displayed duration or spacing of alternatives.
///
/// Each start is resolved independently in the host zone. Gaps have no start.
/// Folds use only the first occurrence, even when it is busy. Omit appointments
/// spanning a clock change, but allow one ending exactly at the transition.
pub fn generate_slots(
    page: &BookingPage<'_>,
    now: Timestamp,
    window: Range<Timestamp>,
    busy: &[Range<Timestamp>],
    limit: usize,
) -> Result<Vec<Range<Timestamp>>, SlotError> {
    use SlotError::*;
    if window.is_empty() {
        return Err(InvalidWindow);
    }
    if !(1..=365).contains(&page.max_advance_days) {
        return Err(InvalidHorizon);
    }
    if busy.iter().any(|span| span.end < span.start) {
        return Err(InvalidBusyInterval);
    }
    let starts = page.weekly_starts()?;
    let notice = SignedDuration::from_mins(i64::from(page.min_notice_minutes));
    let hours = i64::from(page.max_advance_days)
        .checked_mul(24)
        .ok_or(OutOfRange)?;
    let earliest = window
        .start
        .max(now.checked_add(notice).map_err(|_| OutOfRange)?);
    let latest = window.end.min(
        now.checked_add(SignedDuration::from_hours(hours))
            .map_err(|_| OutOfRange)?,
    );
    let limit = limit.min(MAX_SLOTS);
    if earliest >= latest || limit == 0 || starts.is_empty() {
        return Ok(Vec::new());
    }

    let duration = SignedDuration::from_mins(i64::from(page.duration_minutes));
    let before = SignedDuration::from_mins(i64::from(page.buffer_before_minutes));
    let after = SignedDuration::from_mins(i64::from(page.buffer_after_minutes));
    let mut intervals: Vec<_> = busy.iter().filter(|span| !span.is_empty()).collect();
    intervals.sort_unstable_by_key(|span| span.start);
    let mut intervals = intervals.into_iter().peekable();
    let mut slots = Vec::new();
    let first = page.zone.to_datetime(earliest).date();
    // A fold can move the local date back before the end of the window.
    let last = Offset::MAX.to_datetime(latest).date();
    for date in first.series(1.day()).take_while(|&date| date <= last) {
        let Some(minutes) = starts.get(&date.weekday()) else {
            continue;
        };
        let midnight = date.to_datetime(Time::midnight());
        for &minute in minutes {
            let local = midnight
                .checked_add(SignedDuration::from_mins(i64::from(minute)))
                .map_err(|_| OutOfRange)?;
            let Some(start) = resolve_local(page.zone, local, DST).map_err(|_| OutOfRange)? else {
                continue;
            };
            if start < earliest {
                continue;
            }
            let end = start.checked_add(duration).map_err(|_| OutOfRange)?;
            if end > latest {
                return Ok(slots);
            }
            if page
                .zone
                .following(start)
                .next()
                .is_some_and(|t| t.timestamp() < end)
            {
                continue;
            }

            // Starts increase, so expired busy intervals can never block a
            // later slot. The first remaining interval has the earliest start.
            let from = start.checked_sub(before).map_err(|_| OutOfRange)?;
            let to = end.checked_add(after).map_err(|_| OutOfRange)?;
            while intervals.next_if(|span| span.end <= from).is_some() {}
            if intervals.peek().is_some_and(|span| span.start < to) {
                continue;
            }
            slots.push(start..end);
            if slots.len() == limit {
                return Ok(slots);
            }
        }
    }
    Ok(slots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Weekday::{Monday, Saturday, Sunday, Tuesday};

    static UTC: TimeZone = TimeZone::UTC;

    fn ts(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn hours(weekday: Weekday, start_minute: u16, end_minute: u16) -> WorkingHours {
        WorkingHours {
            weekday,
            start_minute,
            end_minute,
        }
    }

    fn page<'a>(zone: &'a TimeZone, working_hours: &'a [WorkingHours]) -> BookingPage<'a> {
        BookingPage {
            zone,
            working_hours,
            duration_minutes: 30,
            buffer_before_minutes: 0,
            buffer_after_minutes: 0,
            min_notice_minutes: 0,
            max_advance_days: 30,
        }
    }

    #[test]
    fn host_weekday_midnight_and_partial_window_edges() {
        let tokyo = TimeZone::get("Asia/Tokyo").unwrap();
        let schedule = [hours(Monday, 1380, 1440), hours(Tuesday, 0, 70)];
        let page = page(&tokyo, &schedule);
        let window = ts("2026-01-05T14:01Z")..ts("2026-01-05T15:59Z");
        assert_eq!(
            generate_slots(&page, window.start, window, &[], 10).unwrap(),
            [
                ts("2026-01-05T14:30Z")..ts("2026-01-05T15:00Z"),
                ts("2026-01-05T15:00Z")..ts("2026-01-05T15:30Z"),
            ]
        );
    }

    #[test]
    fn buffers_check_half_open_busy_edges_without_moving_slots() {
        let schedule = [hours(Monday, 540, 570)];
        let mut page = page(&UTC, &schedule);
        page.buffer_before_minutes = 10;
        page.buffer_after_minutes = 5;
        let slot = ts("2026-01-05T09:00Z")..ts("2026-01-05T09:30Z");
        let available = |busy: &[Range<Timestamp>]| {
            generate_slots(&page, slot.start, slot.clone(), busy, 10).unwrap()
        };
        let touching = [
            ts("2026-01-05T09:35Z")..ts("2026-01-05T10:00Z"),
            ts("2026-01-05T09:15Z")..ts("2026-01-05T09:15Z"),
            ts("2026-01-05T08:00Z")..ts("2026-01-05T08:50Z"),
        ];
        assert_eq!(available(&touching), std::slice::from_ref(&slot));
        for conflict in [
            ts("2026-01-05T08:50Z")..ts("2026-01-05T08:51Z"),
            ts("2026-01-05T09:34Z")..ts("2026-01-05T09:35Z"),
            ts("2026-01-05T09:29:59Z")..ts("2026-01-05T09:30Z"),
        ] {
            assert!(available(&[conflict]).is_empty());
        }
    }

    #[test]
    fn overlapping_holds_block_every_intersecting_slot_until_the_last_end() {
        let schedule = [hours(Monday, 540, 720)];
        let page = page(&UTC, &schedule);
        let window = ts("2026-01-05T09:00Z")..ts("2026-01-05T12:00Z");
        let available = |end| {
            let busy = [
                ts("2026-01-05T10:00Z")..ts("2026-01-05T10:15Z"),
                ts("2026-01-05T10:20Z")..end,
                ts("2026-01-05T09:30Z")..ts("2026-01-05T10:30Z"),
            ];
            generate_slots(&page, window.start, window.clone(), &busy, 2).unwrap()
        };
        let first = window.start..ts("2026-01-05T09:30Z");
        let last_start = ts("2026-01-05T11:30Z");
        assert_eq!(
            available(ts("2026-01-05T11:00Z")),
            [first.clone(), ts("2026-01-05T11:00Z")..last_start]
        );
        assert_eq!(
            available(ts("2026-01-05T11:00:00.000000001Z")),
            [first, last_start..window.end]
        );
    }

    #[test]
    fn cap_counts_only_distinct_free_starts_in_time_order() {
        let schedule = [
            hours(Monday, 600, 720),
            hours(Monday, 540, 660),
            hours(Monday, 540, 660),
        ];
        let page = page(&UTC, &schedule);
        let window = ts("2026-01-05T08:00Z")..ts("2026-01-05T12:00Z");
        let busy = [
            ts("2026-01-05T09:10Z")..ts("2026-01-05T09:20Z"),
            ts("2026-01-05T08:30Z")..ts("2026-01-05T10:00Z"),
        ];
        let slots =
            |limit| generate_slots(&page, window.start, window.clone(), &busy, limit).unwrap();
        assert!(slots(0).is_empty());
        assert_eq!(
            slots(2),
            [
                ts("2026-01-05T10:00Z")..ts("2026-01-05T10:30Z"),
                ts("2026-01-05T10:30Z")..ts("2026-01-05T11:00Z"),
            ]
        );
    }

    #[test]
    fn working_hours_limit_counts_duplicates_before_expansion() {
        let schedule = [hours(Monday, 540, 600); MAX_WORKING_HOURS];
        let starts = page(&UTC, &schedule).weekly_starts().unwrap();
        assert_eq!(starts.get(&Monday), Some(&BTreeSet::from([540, 570])));
        let oversized = [hours(Monday, 540, 600); MAX_WORKING_HOURS + 1];
        assert_eq!(
            page(&UTC, &oversized).weekly_starts(),
            Err(SlotError::InvalidWorkingHours)
        );
    }

    #[test]
    fn oversized_limit_is_bounded() {
        let schedule = [hours(Monday, 0, 1440)];
        let mut page = page(&UTC, &schedule);
        page.duration_minutes = 1;
        let window = ts("2026-01-05T00:00Z")..ts("2026-02-01T00:00Z");
        let slots = generate_slots(&page, window.start, window, &[], usize::MAX).unwrap();
        assert_eq!(slots.len(), MAX_SLOTS);
    }

    #[test]
    fn notice_and_elapsed_horizon_include_exact_bounds_across_dst() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let schedule = [hours(Saturday, 540, 600), hours(Sunday, 570, 630)];
        let mut page = page(&ny, &schedule);
        page.min_notice_minutes = 30;
        page.max_advance_days = 1;
        let now = ts("2026-03-07T14:00Z");
        let window = now..ts("2026-03-09T00:00Z");
        assert_eq!(
            generate_slots(&page, now, window, &[], 10).unwrap(),
            [
                ts("2026-03-07T14:30Z")..ts("2026-03-07T15:00Z"),
                ts("2026-03-08T13:30Z")..ts("2026-03-08T14:00Z"),
            ]
        );
    }

    #[test]
    fn spring_gap_skips_missing_starts_and_keeps_both_edges() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let schedule = [hours(Sunday, 60, 240)];
        let page = page(&ny, &schedule);
        let window = ts("2026-03-08T05:00Z")..ts("2026-03-08T09:00Z");
        assert_eq!(
            generate_slots(&page, window.start, window, &[], 10).unwrap(),
            [
                ts("2026-03-08T06:00Z")..ts("2026-03-08T06:30Z"),
                ts("2026-03-08T06:30Z")..ts("2026-03-08T07:00Z"),
                ts("2026-03-08T07:00Z")..ts("2026-03-08T07:30Z"),
                ts("2026-03-08T07:30Z")..ts("2026-03-08T08:00Z"),
            ]
        );
    }

    #[test]
    fn half_hour_jump_skips_straddling_slot_and_preserves_local_grid() {
        let zone = TimeZone::get("Australia/Lord_Howe").unwrap();
        let schedule = [hours(Sunday, 105, 200)];
        let page = page(&zone, &schedule);
        let window = ts("2026-10-03T14:00Z")..ts("2026-10-03T17:00Z");
        // 01:45 crosses the jump, 02:15 does not exist, 02:45 is valid.
        assert_eq!(
            generate_slots(&page, window.start, window, &[], 10).unwrap(),
            [ts("2026-10-03T15:45Z")..ts("2026-10-03T16:15Z")]
        );
    }

    #[test]
    fn fold_across_midnight_keeps_first_minute_of_the_next_date() {
        // Newfoundland rolled back from Sunday 00:01 to Saturday 23:01.
        let zone = TimeZone::get("America/St_Johns").unwrap();
        let schedule = [hours(Sunday, 0, 1)];
        let mut page = page(&zone, &schedule);
        page.duration_minutes = 1;
        let window = ts("2009-11-01T02:29Z")..ts("2009-11-01T02:45Z");
        assert_eq!(
            generate_slots(&page, window.start, window, &[], 10).unwrap(),
            [ts("2009-11-01T02:30Z")..ts("2009-11-01T02:31Z")]
        );
    }

    #[test]
    fn fall_notice_in_the_second_hour_and_elapsed_horizon_bound_the_whole_slot() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let schedule = [hours(Sunday, 60, 210)];
        let mut page = page(&ny, &schedule);
        page.min_notice_minutes = 22 * 60 + 30;
        page.max_advance_days = 1;
        let window = ts("2026-11-01T05:00Z")..ts("2026-11-01T08:30Z");
        let available = |now| generate_slots(&page, now, window.clone(), &[], 10).unwrap();

        // Notice opens at the second 01:00. The 24-hour horizon ends at 02:30 EST.
        assert_eq!(
            available(ts("2026-10-31T07:30Z")),
            [ts("2026-11-01T07:00Z")..ts("2026-11-01T07:30Z")]
        );
        assert!(available(ts("2026-10-31T07:29:59Z")).is_empty());
    }

    #[test]
    fn fall_fold_offers_only_first_occurrence_even_if_busy() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let schedule = [hours(Sunday, 60, 150)];
        let page = page(&ny, &schedule);
        let window = ts("2026-11-01T04:00Z")..ts("2026-11-01T08:00Z");
        let busy = [ts("2026-11-01T05:30Z")..ts("2026-11-01T06:00Z")];
        assert_eq!(
            generate_slots(&page, window.start, window, &busy, 10).unwrap(),
            [
                ts("2026-11-01T05:00Z")..ts("2026-11-01T05:30Z"),
                ts("2026-11-01T07:00Z")..ts("2026-11-01T07:30Z"),
            ]
        );
    }

    #[test]
    fn invalid_inputs_and_overflow_fail_without_partial_results() {
        use SlotError::*;
        let schedule = [hours(Monday, 540, 600)];
        let mut page = page(&UTC, &schedule);
        let now = ts("2026-01-05T00:00Z");
        let window = now..ts("2026-01-06T00:00Z");
        let run = |page: &BookingPage<'_>| generate_slots(page, now, window.clone(), &[], 10);
        assert_eq!(
            generate_slots(&page, now, now..now, &[], 10),
            Err(InvalidWindow)
        );
        assert_eq!(
            generate_slots(&page, now, window.clone(), &[window.end..now], 10),
            Err(InvalidBusyInterval)
        );
        assert_eq!(
            generate_slots(&page, Timestamp::MAX, window.clone(), &[], 10),
            Err(OutOfRange)
        );
        page.duration_minutes = 0;
        assert_eq!(run(&page), Err(InvalidDuration));
        page.duration_minutes = 30;
        page.max_advance_days = 366;
        assert_eq!(run(&page), Err(InvalidHorizon));
        page.max_advance_days = 1;
        let invalid = [hours(Monday, 540, 600), hours(Tuesday, 0, 1441)];
        page.working_hours = &invalid;
        assert_eq!(run(&page), Err(InvalidWorkingHours));
    }
}
