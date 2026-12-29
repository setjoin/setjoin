//! Bounded expansion of one timed series with explicit RDATE starts.
//!
//! [Series::expand] owns RRULE admission and the scan budget. It rejects
//! SECONDLY, MINUTELY and HOURLY before iteration and charges up to 36,600
//! civil days from the first period, including filtered and pre-window days.
//! A small COUNT or output limit cannot bypass that bound.
//! The default DST policy shifts a gap by its actual width and selects the
//! first instant in a fold. Neither adjustment changes the next wall time.
#![forbid(unsafe_code)]

use crate::recurrence_dst::{ExpansionError, Occurrence, Series, MAX_OCCURRENCES};
use jiff::Timestamp;
use std::collections::BTreeSet;
use std::ops::Range;

/// Expand events overlapping a half-open window of at most
/// [MAX_WINDOW_DAYS](crate::recurrence_dst::MAX_WINDOW_DAYS) elapsed days.
/// EXDATE and RDATE each admit at most [MAX_OCCURRENCES] raw entries, even
/// for duplicates. Both lists name exact instants. Resolve local values with
/// [resolve_local](crate::recurrence_dst::resolve_local) and the series policy.
///
/// RDATE inherits the master duration and is independent of COUNT and UNTIL.
/// A detached override wins over EXDATE, which wins over either inclusion.
/// The requested `limit` must be in `1..=MAX_OCCURRENCES`. Exceeding it
/// discards the entire result, including any previously expanded starts.
pub fn expand(
    series: &Series<'_>,
    rdates: &[Timestamp],
    window: Range<Timestamp>,
    limit: usize,
) -> Result<Vec<Occurrence>, ExpansionError> {
    if rdates.len() > MAX_OCCURRENCES {
        return Err(ExpansionError::ExceptionLimit);
    }
    // Validate the window, limit, EXDATEs and overrides before building any
    // additional sets. RDATE can add instances but never remove an RRULE hit.
    let mut events = series.expand(window.clone(), limit)?;
    if rdates.is_empty() {
        return Ok(events);
    }

    let mut pending: BTreeSet<_> = rdates.iter().copied().collect();
    for event in &events {
        pending.remove(&event.recurrence_id);
    }
    let mut emit = |event: Occurrence| {
        if event.start < window.end && event.end > window.start {
            if events.len() >= limit {
                return Err(ExpansionError::OccurrenceLimit);
            }
            events.push(event);
        }
        Ok(())
    };

    // Remove the original even for a cancellation or a move out of view.
    // A move into view can have an RDATE outside the requested window.
    for item in series.overrides {
        if !pending.remove(&item.recurrence_id) {
            continue;
        }
        if let Some(span) = &item.replacement {
            emit(Occurrence {
                recurrence_id: item.recurrence_id,
                start: span.start,
                end: span.end,
                overridden: true,
            })?;
        }
    }
    for id in series.exdates {
        pending.remove(id);
    }
    for &start in pending.range(..window.end) {
        emit(Occurrence {
            recurrence_id: start,
            start,
            end: start
                .checked_add(series.duration)
                .map_err(|_| ExpansionError::OutOfRange)?,
            overridden: false,
        })?;
    }
    events.sort_unstable_by_key(|event| (event.start, event.recurrence_id));
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recurrence_dst::{DstPolicy, FoldPolicy, GapPolicy, Override, MAX_WINDOW_DAYS};
    use jiff::{tz::TimeZone, SignedDuration};

    static UTC: TimeZone = TimeZone::UTC;

    fn ts(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn series<'a>(zone: &'a TimeZone, local: &str, rrule: &'a str) -> Series<'a> {
        Series {
            dtstart: local.parse().unwrap(),
            zone,
            duration: SignedDuration::from_hours(1),
            rrule,
            policy: DstPolicy::default(),
            exdates: &[],
            overrides: &[],
        }
    }

    fn starts(events: Vec<Occurrence>) -> Vec<Timestamp> {
        events.into_iter().map(|event| event.start).collect()
    }

    #[test]
    fn refuses_subdaily_rules_even_with_small_count_or_large_interval() {
        let start = ts("2026-01-01T00:00Z");
        let window = start..ts("2026-01-02T00:00Z");
        for rule in [
            "FREQ=SECONDLY",
            "rrule:count=1;freq=secondly",
            "FREQ=MINUTELY;INTERVAL=2147483647",
            "FREQ=HOURLY",
            "FREQ=DAILY;BYSECOND=0,1",
        ] {
            let s = series(&UTC, "2026-01-01T00:00", rule);
            assert_eq!(
                expand(&s, &[start], window.clone(), 1),
                Err(ExpansionError::UnsupportedRule),
                "{rule}"
            );
        }
    }

    #[test]
    fn malformed_rules_cannot_fall_back_to_rdates() {
        let start = ts("2026-01-01T00:00Z");
        for rule in [
            "   ",
            "\t",
            "FREQ=DAILY;\tCOUNT=1",
            "FREQ=DAILY\u{000c}",
            "FREQ=DAILY;FREQ=SECONDLY",
            "FREQ=DAILY;INTERVAL=0",
            "FREQ=DAILY;COUNT=18446744073709551616",
            "FREQ=DAILY\r\nRRULE:FREQ=SECONDLY",
        ] {
            let s = series(&UTC, "2026-01-01T00:00", rule);
            assert_eq!(
                expand(&s, &[start], start..ts("2026-01-02T00:00Z"), 1),
                Err(ExpansionError::InvalidRule)
            );
        }
    }

    #[test]
    fn scan_charges_every_nonmatching_day_before_a_narrow_window() {
        let s = series(
            &UTC,
            "2000-01-01T00:00",
            "FREQ=DAILY;BYMONTH=2;BYMONTHDAY=31;COUNT=1",
        );
        let end = ts("2000-01-01T00:00Z")
            .checked_add(SignedDuration::from_hours(36_600 * 24))
            .unwrap();
        let start = end.checked_sub(SignedDuration::from_hours(1)).unwrap();
        assert_eq!(
            starts(expand(&s, &[start], start..end, 1).unwrap()),
            [start]
        );
        let beyond = end.checked_add(SignedDuration::from_nanos(1)).unwrap();
        assert_eq!(
            expand(&s, &[start], start..beyond, 1),
            Err(ExpansionError::ScanLimit)
        );
    }

    #[test]
    fn window_and_requested_limit_have_hard_bounds() {
        let s = series(&UTC, "2026-01-01T00:00", "FREQ=DAILY;COUNT=1");
        let start = ts("2026-01-01T00:00Z");
        let end = start
            .checked_add(SignedDuration::from_hours(MAX_WINDOW_DAYS * 24))
            .unwrap();
        assert_eq!(
            expand(&s, &[], start..end, MAX_OCCURRENCES).unwrap().len(),
            1
        );
        let beyond = end.checked_add(SignedDuration::from_nanos(1)).unwrap();
        for window in [start..start, end..start, start..beyond] {
            assert_eq!(
                expand(&s, &[start], window, 1),
                Err(ExpansionError::InvalidWindow)
            );
        }
        for limit in [0, MAX_OCCURRENCES + 1, usize::MAX] {
            assert_eq!(
                expand(&s, &[start], start..end, limit),
                Err(ExpansionError::OccurrenceLimit)
            );
        }
    }

    #[test]
    fn raw_exception_budgets_apply_before_deduplication_and_clipping() {
        let mut s = series(&UTC, "2026-01-01T00:00", "");
        let window = ts("2026-01-01T00:00Z")..ts("2026-01-02T00:00Z");
        let full = vec![window.end; MAX_OCCURRENCES];
        let too_many = vec![window.end; MAX_OCCURRENCES + 1];
        s.exdates = &full;
        assert_eq!(expand(&s, &full, window.clone(), 1).unwrap().len(), 1);
        assert_eq!(
            expand(&s, &too_many, window.clone(), 1),
            Err(ExpansionError::ExceptionLimit)
        );
        s.exdates = &too_many;
        assert_eq!(
            expand(&s, &[], window, 1),
            Err(ExpansionError::ExceptionLimit)
        );
    }

    #[test]
    fn a_full_rdate_list_and_the_master_share_one_hard_output_cap() {
        let s = series(&UTC, "2026-01-01T00:00", "");
        let start = ts("2026-01-01T00:00Z");
        let window = start..ts("2026-01-02T00:00Z");
        let dates: Vec<_> = (1..=MAX_OCCURRENCES)
            .map(|n| {
                start
                    .checked_add(SignedDuration::from_secs(n as i64))
                    .unwrap()
            })
            .collect();
        assert_eq!(
            expand(&s, &dates, window.clone(), MAX_OCCURRENCES),
            Err(ExpansionError::OccurrenceLimit)
        );
        let s = Series {
            exdates: std::slice::from_ref(&start),
            ..s
        };
        assert_eq!(
            starts(expand(&s, &dates, window, MAX_OCCURRENCES).unwrap()),
            dates
        );
    }

    #[test]
    fn output_budget_counts_only_distinct_visible_instances() {
        let mut s = series(&UTC, "2026-01-01T09:00", "FREQ=DAILY;COUNT=2");
        let first = ts("2026-01-01T09:00Z");
        let excluded = ts("2026-01-02T09:00Z");
        let extra = ts("2026-01-04T09:00Z");
        s.exdates = std::slice::from_ref(&excluded);
        let window = ts("2026-01-01T09:30Z")..ts("2026-01-05T00:00Z");
        let overlap = ts("2026-01-01T08:45Z");
        let touches = ts("2026-01-01T08:30Z");
        let dates = [extra, excluded, extra, first, overlap, touches, window.end];
        let result = expand(&s, &dates, window.clone(), 3).unwrap();
        assert_eq!(starts(result), [overlap, first, extra]);
        assert_eq!(
            expand(&s, &dates, window, 2),
            Err(ExpansionError::OccurrenceLimit)
        );
    }

    #[test]
    fn rdate_overrides_apply_once_by_original_id_even_across_window_edges() {
        let mut s = series(&UTC, "2026-01-01T09:00", "FREQ=DAILY;COUNT=1");
        let first = ts("2026-01-01T09:00Z");
        let moved = ts("2026-01-03T09:00Z");
        let canceled = ts("2026-01-01T10:00Z");
        let replacement = ts("2026-01-01T11:00Z")..ts("2026-01-01T11:15Z");
        let overrides = [
            Override {
                recurrence_id: first,
                replacement: Some(replacement.clone()),
            },
            Override {
                recurrence_id: moved,
                replacement: Some(replacement.clone()),
            },
            Override {
                recurrence_id: canceled,
                replacement: None,
            },
        ];
        s.overrides = &overrides;
        s.exdates = std::slice::from_ref(&moved);
        let window = ts("2026-01-01T00:00Z")..ts("2026-01-02T00:00Z");
        let dates = [first, moved, canceled];
        assert_eq!(
            expand(&s, &dates, window.clone(), 2).unwrap(),
            [first, moved].map(|recurrence_id| Occurrence {
                recurrence_id,
                start: replacement.start,
                end: replacement.end,
                overridden: true,
            })
        );
        assert_eq!(
            expand(&s, &dates, window, 1),
            Err(ExpansionError::OccurrenceLimit)
        );
    }

    #[test]
    fn rdate_duration_overflow_discards_prior_results() {
        let s = series(&UTC, "2026-01-01T09:00", "");
        let last = Timestamp::MAX
            .checked_sub(SignedDuration::from_nanos(1))
            .unwrap();
        let start = last.checked_sub(SignedDuration::from_hours(2)).unwrap();
        assert_eq!(
            expand(&s, &[start, last], start..Timestamp::MAX, 2),
            Err(ExpansionError::OutOfRange)
        );
    }

    #[test]
    fn spring_gap_shift_deduplicates_and_skip_preserves_count() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let mut s = series(&ny, "2026-03-08T02:30", "FREQ=DAILY;COUNT=2");
        let window = ts("2026-03-08T00:00Z")..ts("2026-03-11T00:00Z");
        let shifted = ts("2026-03-08T07:30Z");
        let next = ts("2026-03-09T06:30Z");
        assert_eq!(
            starts(expand(&s, &[shifted], window.clone(), 2).unwrap()),
            [shifted, next]
        );
        s.policy.gap = GapPolicy::Skip;
        assert_eq!(
            starts(expand(&s, &[shifted], window, 3).unwrap()),
            [shifted, next, ts("2026-03-10T06:30Z")]
        );
    }

    #[test]
    fn fall_fold_preserves_the_exact_side_of_each_exception() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let mut s = series(&ny, "2026-11-01T01:30", "FREQ=DAILY;COUNT=1");
        let window = ts("2026-11-01T00:00Z")..ts("2026-11-02T00:00Z");
        let first = ts("2026-11-01T05:30Z");
        let second = ts("2026-11-01T06:30Z");
        assert_eq!(
            starts(expand(&s, &[second], window.clone(), 2).unwrap()),
            [first, second]
        );
        s.exdates = std::slice::from_ref(&first);
        assert!(expand(&s, &[first], window.clone(), 1).unwrap().is_empty());
        s.policy.fold = FoldPolicy::Second;
        assert_eq!(starts(expand(&s, &[first], window, 1).unwrap()), [second]);
    }
}
