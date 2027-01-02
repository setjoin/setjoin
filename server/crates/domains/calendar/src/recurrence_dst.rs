//! In-memory expansion of timed calendar series. Generate dates in the master's
//! civil time zone, then resolve each wall time independently. A shifted start
//! never changes the clock time of the following occurrence.
//!
//! EXDATE and RECURRENCE-ID are exact instants, as in the CalDAV writer.
//! A detached occurrence replaces the original even when EXDATE also names it.
//! COUNT counts valid original starts before cancellations and windowing.
#![forbid(unsafe_code)]

use jiff::{
    civil::{Date, DateTime, Weekday},
    tz::{AmbiguousOffset, Offset, TimeZone},
    SignedDuration, Span, Timestamp, ToSpan,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// Upper bound on each exception list and on returned events.
pub const MAX_OCCURRENCES: usize = 4096;
/// Maximum elapsed length of one query, in 24-hour days.
pub const MAX_WINDOW_DAYS: i64 = 3660;
/// Bound work from the first period, including periods without matches.
const MAX_SCAN_DAYS: usize = 36_600;
const MAX_RULE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GapPolicy {
    /// Preserve minutes and seconds by adding the actual transition width.
    #[default]
    ShiftForward,
    /// Omit nonexistent local times without spending COUNT.
    Skip,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FoldPolicy {
    #[default]
    First,
    Second,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DstPolicy {
    pub gap: GapPolicy,
    pub fold: FoldPolicy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpansionError {
    InvalidRule,
    UnsupportedRule,
    InvalidWindow,
    InvalidDuration,
    DuplicateOverride,
    ExceptionLimit,
    OccurrenceLimit,
    ScanLimit,
    OutOfRange,
}

/// Resolve a wall time using the same policy for series starts and local
/// exception inputs. An already absolute exception needs no conversion.
pub fn resolve_local(
    zone: &TimeZone,
    local: DateTime,
    policy: DstPolicy,
) -> Result<Option<Timestamp>, ExpansionError> {
    let candidate = zone.to_ambiguous_timestamp(local);
    match candidate.offset() {
        AmbiguousOffset::Gap { .. } if policy.gap == GapPolicy::Skip => return Ok(None),
        AmbiguousOffset::Fold { .. } if policy.fold == FoldPolicy::Second => candidate.later(),
        _ => candidate.compatible(),
    }
    .map(Some)
    .map_err(|_| ExpansionError::OutOfRange)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Override {
    pub recurrence_id: Timestamp,
    /// A replacement can change both start and duration. None cancels the slot.
    pub replacement: Option<Range<Timestamp>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Occurrence {
    /// Always the original resolved start, even for a moved exception.
    pub recurrence_id: Timestamp,
    pub start: Timestamp,
    pub end: Timestamp,
    pub overridden: bool,
}

#[derive(Debug)]
pub struct Series<'a> {
    pub dtstart: DateTime,
    pub zone: &'a TimeZone,
    pub duration: SignedDuration,
    /// DAILY, WEEKLY, MONTHLY or YEARLY with optional INTERVAL, COUNT or
    /// inclusive UNTIL, WKST, BYDAY, BYMONTH, BYMONTHDAY and BYSETPOS.
    /// Empty means a single event. Unsupported parts fail explicitly.
    pub rrule: &'a str,
    pub policy: DstPolicy,
    pub exdates: &'a [Timestamp],
    pub overrides: &'a [Override],
}

impl Series<'_> {
    /// Return events overlapping the half-open window in effective start order.
    /// Invalid inputs and exceeded limits return an error without partial data.
    pub fn expand(
        &self,
        window: Range<Timestamp>,
        limit: usize,
    ) -> Result<Vec<Occurrence>, ExpansionError> {
        use ExpansionError::*;
        if window.is_empty()
            || window.end.duration_since(window.start)
                > SignedDuration::from_hours(MAX_WINDOW_DAYS * 24)
        {
            return Err(InvalidWindow);
        }
        if !(1..=MAX_OCCURRENCES).contains(&limit) {
            return Err(OccurrenceLimit);
        }
        if !self.duration.is_positive() {
            return Err(InvalidDuration);
        }
        if self.exdates.len() > MAX_OCCURRENCES || self.overrides.len() > MAX_OCCURRENCES {
            return Err(ExceptionLimit);
        }

        let rule = Rule::parse(self.rrule)?;
        let excluded: BTreeSet<_> = self.exdates.iter().copied().collect();
        let mut overrides = BTreeMap::new();
        let mut horizon = window
            .end
            .checked_sub(SignedDuration::from_nanos(1))
            .map_err(|_| OutOfRange)?;
        for item in self.overrides {
            if overrides
                .insert(item.recurrence_id, item.replacement.as_ref())
                .is_some()
            {
                return Err(DuplicateOverride);
            }
            if let Some(span) = &item.replacement {
                if span.is_empty() {
                    return Err(InvalidDuration);
                }
                // A later original can move into this window. Validate its
                // membership in the series before accepting the replacement.
                if span.start < window.end && span.end > window.start {
                    horizon = horizon.max(item.recurrence_id);
                }
            }
        }

        let mut events = Vec::new();
        let mut emit = |id: Timestamp| {
            let (start, end, overridden) = match overrides.get(&id) {
                Some(Some(span)) => (span.start, span.end, true),
                Some(None) => return Ok(()),
                None if excluded.contains(&id) || id >= window.end => return Ok(()),
                None => (
                    id,
                    id.checked_add(self.duration).map_err(|_| OutOfRange)?,
                    false,
                ),
            };
            if start < window.end && end > window.start {
                if events.len() >= limit {
                    return Err(OccurrenceLimit);
                }
                events.push(Occurrence {
                    recurrence_id: id,
                    start,
                    end,
                    overridden,
                });
            }
            Ok(())
        };
        if let Some(rule) = rule {
            rule.visit(self, horizon, emit)?;
        } else if let Some(id) = resolve_local(self.zone, self.dtstart, self.policy)? {
            emit(id)?;
        }
        events.sort_unstable_by_key(|event| (event.start, event.recurrence_id));
        Ok(events)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Frequency {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

enum Until {
    Date(Date),
    Local(DateTime),
    Utc(Timestamp),
}

impl Until {
    fn parse(value: &str) -> Result<Self, ExpansionError> {
        use ExpansionError::InvalidRule;
        if value.len() == 8 {
            return Date::strptime("%Y%m%d", value)
                .map(Self::Date)
                .map_err(|_| InvalidRule);
        }
        let local = value.strip_suffix('Z').unwrap_or(value);
        if local.len() != 15 {
            return Err(InvalidRule);
        }
        let dt = DateTime::strptime("%Y%m%dT%H%M%S", local).map_err(|_| InvalidRule)?;
        if value.ends_with('Z') {
            TimeZone::UTC
                .to_timestamp(dt)
                .map(Self::Utc)
                .map_err(|_| InvalidRule)
        } else {
            Ok(Self::Local(dt))
        }
    }
}

struct Rule {
    freq: Frequency,
    interval: usize,
    count: Option<usize>,
    until: Option<Until>,
    week_start: Weekday,
    days: Vec<(Weekday, Option<i16>)>,
    months: Vec<i16>,
    month_days: Vec<i16>,
    positions: Vec<i16>,
}

fn weekday(token: &str) -> Result<Weekday, ExpansionError> {
    match token {
        "MO" => Ok(Weekday::Monday),
        "TU" => Ok(Weekday::Tuesday),
        "WE" => Ok(Weekday::Wednesday),
        "TH" => Ok(Weekday::Thursday),
        "FR" => Ok(Weekday::Friday),
        "SA" => Ok(Weekday::Saturday),
        "SU" => Ok(Weekday::Sunday),
        _ => Err(ExpansionError::InvalidRule),
    }
}

fn positive(value: &str) -> Result<usize, ExpansionError> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ExpansionError::InvalidRule);
    }
    value
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=2_147_483_647).contains(n))
        .ok_or(ExpansionError::InvalidRule)
}

fn number(value: &str, min: i16, max: i16) -> Result<i16, ExpansionError> {
    let digits = if min < 0 {
        value.strip_prefix(['+', '-']).unwrap_or(value)
    } else {
        value
    };
    let width = if max < 100 { 2 } else { 3 };
    if digits.len() > width || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ExpansionError::InvalidRule);
    }
    value
        .parse::<i16>()
        .ok()
        .filter(|n| *n != 0 && (min..=max).contains(n))
        .ok_or(ExpansionError::InvalidRule)
}

fn numbers(list: Option<&str>, min: i16, max: i16) -> Result<Vec<i16>, ExpansionError> {
    let mut values = list
        .into_iter()
        .flat_map(|s| s.split(','))
        .map(|s| number(s, min, max))
        .collect::<Result<Vec<_>, _>>()?;
    values.sort_unstable();
    values.dedup();
    Ok(values)
}

impl Rule {
    fn parse(raw: &str) -> Result<Option<Self>, ExpansionError> {
        use ExpansionError::{InvalidRule, UnsupportedRule};
        if raw.len() > MAX_RULE_BYTES || !raw.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
            return Err(InvalidRule);
        }
        let raw = raw.trim().to_ascii_uppercase();
        if raw.is_empty() {
            // A skipped DTSTART has no later slot to fill, unlike COUNT=1.
            return Ok(None);
        }
        let body = raw.strip_prefix("RRULE:").unwrap_or(&raw);
        let mut parts = BTreeMap::new();
        for part in body.split(';') {
            let (key, value) = part.trim().split_once('=').ok_or(InvalidRule)?;
            if value.is_empty() || parts.insert(key, value).is_some() {
                return Err(InvalidRule);
            }
        }
        let freq = match parts.remove("FREQ").ok_or(InvalidRule)? {
            "DAILY" => Frequency::Daily,
            "WEEKLY" => Frequency::Weekly,
            "MONTHLY" => Frequency::Monthly,
            "YEARLY" => Frequency::Yearly,
            _ => return Err(UnsupportedRule),
        };
        let interval = parts
            .remove("INTERVAL")
            .map(positive)
            .transpose()?
            .unwrap_or(1);
        let count = parts.remove("COUNT").map(positive).transpose()?;
        let until = parts.remove("UNTIL").map(Until::parse).transpose()?;
        let week_start = parts
            .remove("WKST")
            .map(weekday)
            .transpose()?
            .unwrap_or(Weekday::Monday);
        let months = numbers(parts.remove("BYMONTH"), 1, 12)?;
        let month_days = numbers(parts.remove("BYMONTHDAY"), -31, 31)?;
        let positions = numbers(parts.remove("BYSETPOS"), -366, 366)?;
        let mut days = Vec::new();
        if let Some(list) = parts.remove("BYDAY") {
            for token in list.split(',') {
                let (prefix, name) = token
                    .split_at_checked(token.len().saturating_sub(2))
                    .ok_or(InvalidRule)?;
                let ordinal = if prefix.is_empty() {
                    None
                } else if matches!(freq, Frequency::Monthly | Frequency::Yearly) {
                    Some(number(prefix, -53, 53)?)
                } else {
                    return Err(InvalidRule);
                };
                days.push((weekday(name)?, ordinal));
            }
            days.sort_unstable_by_key(|&(day, ordinal)| (day.to_monday_zero_offset(), ordinal));
            days.dedup();
        }
        if !parts.is_empty() {
            return Err(UnsupportedRule);
        }
        if (count.is_some() && until.is_some())
            || (freq == Frequency::Weekly && !month_days.is_empty())
            || (!positions.is_empty()
                && days.is_empty()
                && months.is_empty()
                && month_days.is_empty())
        {
            return Err(InvalidRule);
        }
        Ok(Some(Self {
            freq,
            interval,
            count,
            until,
            week_start,
            days,
            months,
            month_days,
            positions,
        }))
    }

    fn matches_date(&self, date: Date, anchor: Date) -> bool {
        if !self.months.is_empty() && !self.months.contains(&i16::from(date.month())) {
            return false;
        }
        let day = i16::from(date.day());
        let last = i16::from(date.days_in_month());
        if !self.month_days.is_empty()
            && !self.month_days.contains(&day)
            && !self.month_days.contains(&(day - last - 1))
        {
            return false;
        }
        if !self.days.is_empty() {
            let (index, length) = if self.freq == Frequency::Yearly && self.months.is_empty() {
                (date.day_of_year(), date.days_in_year())
            } else {
                (day, last)
            };
            return self.days.iter().any(|&(weekday, ordinal)| {
                date.weekday() == weekday
                    && ordinal
                        .is_none_or(|n| n == 1 + (index - 1) / 7 || n == -1 - (length - index) / 7)
            });
        }
        if !self.month_days.is_empty() {
            return true;
        }
        // Inherit missing components from DTSTART. A 31st or leap day
        // simply has no match in a shorter month.
        match self.freq {
            Frequency::Daily => true,
            Frequency::Weekly => date.weekday() == anchor.weekday(),
            Frequency::Monthly => date.day() == anchor.day(),
            Frequency::Yearly => {
                date.day() == anchor.day()
                    && (!self.months.is_empty() || date.month() == anchor.month())
            }
        }
    }

    fn period(&self, anchor: Date) -> Result<(Date, Span), ExpansionError> {
        Ok(match self.freq {
            Frequency::Daily => (anchor, 1.day()),
            Frequency::Weekly => {
                let offset = anchor.weekday().since(self.week_start);
                let first = anchor
                    .checked_sub(offset.days())
                    .map_err(|_| ExpansionError::OutOfRange)?;
                (first, 1.week())
            }
            Frequency::Monthly => (anchor.first_of_month(), 1.month()),
            Frequency::Yearly => (anchor.first_of_year(), 1.year()),
        })
    }

    fn visit(
        &self,
        series: &Series<'_>,
        horizon: Timestamp,
        mut emit: impl FnMut(Timestamp) -> Result<(), ExpansionError>,
    ) -> Result<(), ExpansionError> {
        let anchor = series.dtstart.date();
        let (first, step) = self.period(anchor)?;
        // Use an upper bound on wall dates even if the window ends in a
        // fold or a future override was moved back into the window.
        let upper_offset = series.zone.to_fixed_offset().unwrap_or(Offset::MAX);
        let mut through = upper_offset.to_datetime(horizon).date();
        match self.until {
            Some(Until::Date(date)) => through = through.min(date),
            Some(Until::Local(dt)) => through = through.min(dt.date()),
            Some(Until::Utc(ts)) => through = through.min(upper_offset.to_datetime(ts).date()),
            None => {}
        }

        let mut seen = 0;
        let mut previous = None;
        let mut dates = Vec::new();
        let mut remaining = MAX_SCAN_DAYS;
        for (index, base) in first.series(step).take(MAX_SCAN_DAYS + 1).enumerate() {
            if base > through {
                break;
            }
            let length = match self.freq {
                Frequency::Daily => 1,
                Frequency::Weekly => 7,
                Frequency::Monthly => base.days_in_month() as usize,
                Frequency::Yearly => base.days_in_year() as usize,
            };
            remaining = remaining
                .checked_sub(length)
                .ok_or(ExpansionError::ScanLimit)?;
            if index % self.interval != 0 {
                continue;
            }
            // Rank the complete period before clipping either edge.
            dates.clear();
            dates.extend(
                base.series(1.day())
                    .take(length)
                    .filter(|&d| self.matches_date(d, anchor)),
            );
            if !self.positions.is_empty() && series.policy.gap == GapPolicy::Skip {
                dates.retain(|date| {
                    let wall = date.to_datetime(series.dtstart.time());
                    !matches!(
                        series.zone.to_ambiguous_timestamp(wall).offset(),
                        AmbiguousOffset::Gap { .. }
                    )
                });
            }
            for (pos, &date) in dates.iter().enumerate() {
                if date < anchor || date > through {
                    continue;
                }
                if !self.positions.is_empty()
                    && !self.positions.contains(&(pos as i16 + 1))
                    && !self.positions.contains(&(pos as i16 - dates.len() as i16))
                {
                    continue;
                }
                let wall = date.to_datetime(series.dtstart.time());
                if matches!(self.until, Some(Until::Local(end)) if wall > end) {
                    return Ok(());
                }
                let Some(id) = resolve_local(series.zone, wall, series.policy)? else {
                    continue;
                };
                // A whole-day gap can shift one slot onto the next.
                if previous == Some(id)
                    || id > horizon
                    || matches!(self.until, Some(Until::Utc(end)) if id > end)
                {
                    continue;
                }
                previous = Some(id);
                emit(id)?;
                seen += 1;
                if self.count == Some(seen) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static UTC: TimeZone = TimeZone::UTC;

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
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

    fn starts(s: &Series<'_>, from: &str, to: &str) -> Vec<Timestamp> {
        s.expand(ts(from)..ts(to), MAX_OCCURRENCES)
            .unwrap()
            .into_iter()
            .map(|event| event.start)
            .collect()
    }

    #[test]
    fn skipped_single_gap_has_no_next_day_occurrence_or_override() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let mut s = series(&ny, "2026-03-08T02:30", "");
        s.policy.gap = GapPolicy::Skip;
        let from = "2026-03-08T00:00Z";
        let to = "2026-03-11T00:00Z";
        assert!(starts(&s, from, to).is_empty());

        let overrides = [Override {
            recurrence_id: ts("2026-03-09T06:30Z"),
            replacement: Some(ts("2026-03-08T12:00Z")..ts("2026-03-08T13:00Z")),
        }];
        s.overrides = &overrides;
        assert!(starts(&s, from, to).is_empty());
    }

    #[test]
    fn shifted_single_gap_uses_the_shifted_id_for_exdate_and_override() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let mut s = series(&ny, "2026-03-08T02:30", "");
        s.policy.gap = GapPolicy::ShiftForward;
        let from = "2026-03-08T00:00Z";
        let to = "2026-03-11T00:00Z";
        let shifted = ts("2026-03-08T07:30Z");
        assert_eq!(starts(&s, from, to), [shifted]);
        s.exdates = std::slice::from_ref(&shifted);
        assert!(starts(&s, from, to).is_empty());

        let moved = ts("2026-03-08T12:00Z");
        let overrides = [Override {
            recurrence_id: shifted,
            replacement: Some(moved..ts("2026-03-08T13:00Z")),
        }];
        s.overrides = &overrides;
        assert_eq!(starts(&s, from, to), [moved]);
    }

    #[test]
    fn explicit_daily_count_one_skips_gap_without_spending_count() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let mut s = series(&ny, "2026-03-08T02:30", "FREQ=DAILY;COUNT=1");
        s.policy.gap = GapPolicy::Skip;
        assert_eq!(
            starts(&s, "2026-03-08T00:00Z", "2026-03-11T00:00Z"),
            [ts("2026-03-09T06:30Z")]
        );
    }

    #[test]
    fn gap_does_not_change_subsequent_wall_times_or_spend_skipped_count() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let mut s = series(&ny, "2026-03-01T02:30", "FREQ=WEEKLY;COUNT=3");
        let from = "2026-03-01T00:00Z";
        let to = "2026-04-01T00:00Z";
        assert_eq!(
            starts(&s, from, to),
            [
                ts("2026-03-01T07:30Z"),
                ts("2026-03-08T07:30Z"),
                ts("2026-03-15T06:30Z"),
            ]
        );
        s.policy.gap = GapPolicy::Skip;
        assert_eq!(
            starts(&s, from, to),
            [
                ts("2026-03-01T07:30Z"),
                ts("2026-03-15T06:30Z"),
                ts("2026-03-22T06:30Z"),
            ]
        );
    }

    #[test]
    fn gap_width_comes_from_the_zone() {
        let zone = TimeZone::get("Australia/Lord_Howe").unwrap();
        let wall = "2026-10-04T02:15".parse().unwrap();
        let id = resolve_local(&zone, wall, DstPolicy::default())
            .unwrap()
            .unwrap();
        assert_eq!(id, ts("2026-10-03T15:45Z"));
        assert_eq!(
            zone.to_datetime(id),
            "2026-10-04T02:45".parse::<DateTime>().unwrap()
        );
    }

    #[test]
    fn skipped_calendar_day_does_not_duplicate_a_shifted_start() {
        let apia = TimeZone::get("Pacific/Apia").unwrap();
        let s = series(&apia, "2011-12-29T09:00", "FREQ=DAILY;COUNT=3");
        assert_eq!(
            starts(&s, "2011-12-29T00:00Z", "2012-01-02T00:00Z"),
            [
                ts("2011-12-29T19:00Z"),
                ts("2011-12-30T19:00Z"),
                ts("2011-12-31T19:00Z")
            ]
        );
    }

    #[test]
    fn fold_selects_one_instant_and_exdate_matches_only_that_instant() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let mut s = series(&ny, "2026-10-25T01:30", "FREQ=WEEKLY; COUNT=2");
        let from = "2026-11-01T00:00Z";
        let to = "2026-11-02T00:00Z";
        let first = ts("2026-11-01T05:30Z");
        let second = ts("2026-11-01T06:30Z");
        assert_eq!(starts(&s, from, to), [first]);
        s.exdates = std::slice::from_ref(&first);
        assert!(starts(&s, from, to).is_empty());
        s.policy.fold = FoldPolicy::Second;
        assert_eq!(starts(&s, from, to), [second]);
        s.exdates = std::slice::from_ref(&second);
        assert!(starts(&s, from, to).is_empty());
    }

    #[test]
    fn detached_move_wins_over_exdate_and_cancel_does_not_refill_count() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let mut s = series(&ny, "2026-03-07T02:30", "FREQ=DAILY;COUNT=3");
        let gap = ts("2026-03-08T07:30Z");
        let start = ts("2026-03-10T10:00Z");
        let end = ts("2026-03-10T10:20Z");
        let exdates = [ts("2026-03-07T07:30Z"), gap, start];
        s.exdates = &exdates;
        let overrides = [
            Override {
                recurrence_id: gap,
                replacement: Some(start..end),
            },
            Override {
                recurrence_id: ts("2026-03-09T06:30Z"),
                replacement: None,
            },
            Override {
                recurrence_id: ts("2026-03-10T06:30Z"),
                replacement: Some(start..end),
            },
        ];
        s.overrides = &overrides;
        assert_eq!(
            s.expand(ts("2026-03-01T00:00Z")..ts("2026-04-01T00:00Z"), 1)
                .unwrap(),
            [Occurrence {
                recurrence_id: gap,
                start,
                end,
                overridden: true
            }]
        );
    }

    #[test]
    fn moves_cross_both_window_edges_and_are_sorted_by_replacement() {
        let mut s = series(&UTC, "2026-06-01T09:00", "FREQ=DAILY");
        let overrides = [
            Override {
                recurrence_id: ts("2026-06-01T09:00Z"),
                replacement: Some(ts("2026-06-05T15:00Z")..ts("2026-06-05T16:00Z")),
            },
            Override {
                recurrence_id: ts("2026-06-05T09:00Z"),
                replacement: Some(ts("2026-06-06T09:00Z")..ts("2026-06-06T10:00Z")),
            },
            Override {
                recurrence_id: ts("2026-06-30T09:00Z"),
                replacement: Some(ts("2026-06-05T07:30Z")..ts("2026-06-05T08:30Z")),
            },
        ];
        s.overrides = &overrides;
        assert_eq!(
            starts(&s, "2026-06-05T08:00Z", "2026-06-06T09:00Z"),
            [ts("2026-06-05T07:30Z"), ts("2026-06-05T15:00Z")]
        );
        assert!(starts(&s, "2026-06-05T08:30Z", "2026-06-05T15:00Z").is_empty());
    }

    #[test]
    fn until_is_inclusive_in_its_own_time_basis() {
        let ny = TimeZone::get("America/New_York").unwrap();
        for until in ["20260308", "20260308T023000", "20260308T073000Z"] {
            let rule = format!("rrule:freq=daily;until={until}");
            let s = series(&ny, "2026-03-07T02:30", &rule);
            assert_eq!(
                starts(&s, "2026-03-07T00:00Z", "2026-03-11T00:00Z"),
                [ts("2026-03-07T07:30Z"), ts("2026-03-08T07:30Z")]
            );
        }
    }

    #[test]
    fn intervals_use_week_start_and_calendar_periods() {
        let s = series(
            &UTC,
            "2026-03-03T09:00",
            "FREQ=WEEKLY;INTERVAL=2;WKST=SU;BYDAY=TU,SU;COUNT=3",
        );
        assert_eq!(
            starts(&s, "2026-03-01T00:00Z", "2026-04-01T00:00Z"),
            [
                ts("2026-03-03T09:00Z"),
                ts("2026-03-15T09:00Z"),
                ts("2026-03-17T09:00Z"),
            ]
        );
        let s = series(&UTC, "2026-01-31T09:00", "FREQ=MONTHLY;COUNT=2");
        assert_eq!(
            starts(&s, "2026-01-01T00:00Z", "2026-05-01T00:00Z"),
            [ts("2026-01-31T09:00Z"), ts("2026-03-31T09:00Z")]
        );
        let s = series(&UTC, "2024-02-29T09:00", "FREQ=YEARLY;COUNT=2");
        assert_eq!(
            starts(&s, "2024-01-01T00:00Z", "2030-01-01T00:00Z"),
            [ts("2024-02-29T09:00Z"), ts("2028-02-29T09:00Z")]
        );
    }

    #[test]
    fn relative_dates_rank_full_period_before_window_clipping() {
        let s = series(
            &UTC,
            "2026-06-30T09:00",
            "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1",
        );
        assert_eq!(
            starts(&s, "2026-06-01T00:00Z", "2026-07-15T00:00Z"),
            [ts("2026-06-30T09:00Z")]
        );
        let s = series(&UTC, "2026-03-08T09:00", "FREQ=YEARLY;BYMONTH=3;BYDAY=2SU");
        assert_eq!(
            starts(&s, "2026-03-01T00:00Z", "2027-04-01T00:00Z"),
            [ts("2026-03-08T09:00Z"), ts("2027-03-14T09:00Z")]
        );
    }

    #[test]
    fn skipped_gap_does_not_occupy_a_bysetpos_position() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let mut s = series(
            &ny,
            "2026-02-08T02:30",
            "FREQ=MONTHLY;BYDAY=SU;BYSETPOS=2;COUNT=2",
        );
        let from = "2026-03-01T00:00Z";
        let to = "2026-05-01T00:00Z";
        assert_eq!(starts(&s, from, to), [ts("2026-03-08T07:30Z")]);
        s.policy.gap = GapPolicy::Skip;
        let second = ts("2026-03-15T06:30Z");
        assert_eq!(starts(&s, from, to), [second]);
        s.exdates = std::slice::from_ref(&second);
        assert!(starts(&s, from, to).is_empty());

        let mut s = series(&ny, "2026-02-01T02:30", "FREQ=MONTHLY;BYDAY=SU;BYSETPOS=-4");
        s.policy.gap = GapPolicy::Skip;
        assert_eq!(
            starts(&s, from, "2026-03-02T00:00Z"),
            [ts("2026-03-01T07:30Z")]
        );
    }

    #[test]
    fn by_lists_are_sorted_and_unique_after_parsing() {
        let rule = Rule::parse(
            "FREQ=YEARLY;BYMONTH=12,3,03;BYMONTHDAY=31,-1,1,-1;\
             BYDAY=SU,1MO,MO,-1MO,+1MO,SU;BYSETPOS=2,-1,1,2",
        )
        .unwrap()
        .unwrap();
        assert_eq!(rule.months, [3, 12]);
        assert_eq!(rule.month_days, [-1, 1, 31]);
        assert_eq!(
            rule.days,
            [
                (Weekday::Monday, None),
                (Weekday::Monday, Some(-1)),
                (Weekday::Monday, Some(1)),
                (Weekday::Sunday, None),
            ]
        );
        assert_eq!(rule.positions, [-1, 1, 2]);
    }

    #[test]
    fn expansion_rejects_signs_on_unsigned_parts_and_overlong_selectors() {
        for part in [
            "COUNT=+1",
            "INTERVAL=+1",
            "BYMONTH=+1",
            "BYMONTH=001",
            "BYMONTHDAY=-001",
            "BYDAY=+001TH",
            "BYDAY=TH;BYSETPOS=0001",
        ] {
            let rule = format!("FREQ=YEARLY;{part}");
            let s = series(&UTC, "2026-01-01T09:00", &rule);
            assert_eq!(
                s.expand(ts("2026-01-01T00:00Z")..ts("2026-01-02T00:00Z"), 1),
                Err(ExpansionError::InvalidRule),
                "{rule}"
            );
        }
    }

    #[test]
    fn malformed_and_unsupported_rules_fail_closed() {
        for rule in [
            "RRULE:",
            "\x0b",
            "FREQ=DAILY;\x0cCOUNT=2",
            "FREQ=HOURLY",
            "FREQ=DAILY;FREQ=DAILY",
            "FREQ=DAILY;INTERVAL=0",
            "FREQ=WEEKLY;BYDAY=",
            "FREQ=DAILY;BYDAY=é",
            "FREQ=DAILY;COUNT=0",
            "FREQ=DAILY;UNTIL=20260230",
            "FREQ=DAILY;COUNT=1;UNTIL=20260101",
            "FREQ=DAILY;BYHOUR=7",
            "FREQ=MONTHLY;BYSETPOS=0",
            "FREQ=DAILY;INTERVAL=99999999999999999999999",
        ] {
            assert!(Rule::parse(rule).is_err(), "{rule}");
        }
        assert!(Rule::parse(&" ".repeat(MAX_RULE_BYTES + 1)).is_err());
    }

    #[test]
    fn caps_bound_output_window_and_even_a_series_with_no_matches() {
        use ExpansionError::*;
        let mut s = series(&UTC, "2026-01-01T09:00", "FREQ=DAILY");
        let start = ts("2026-01-01T00:00Z");
        let window = start..ts("2026-01-03T00:00Z");
        for limit in [0, 1, MAX_OCCURRENCES + 1] {
            assert_eq!(s.expand(window.clone(), limit), Err(OccurrenceLimit));
        }
        assert_eq!(s.expand(window.clone(), 2).unwrap().len(), 2);
        assert_eq!(s.expand(start..start, 1), Err(InvalidWindow));
        assert_eq!(
            s.expand(start..ts("2040-01-01T00:00Z"), 1),
            Err(InvalidWindow)
        );
        s.rrule = "FREQ=DAILY;BYMONTH=2;BYMONTHDAY=31;COUNT=1";
        assert!(s.expand(window.clone(), 1).unwrap().is_empty());
        s.dtstart = "1800-01-01T09:00".parse().unwrap();
        assert_eq!(s.expand(window, 1), Err(ScanLimit));
    }

    #[test]
    fn scan_limit_counts_empty_days_and_full_positioned_periods() {
        let start = ts("2000-01-01T00:00Z");
        let end = start
            .checked_add(SignedDuration::from_hours(24 * MAX_SCAN_DAYS as i64))
            .unwrap();
        let window = end.checked_sub(SignedDuration::from_hours(24)).unwrap()..end;
        let mut s = series(&UTC, "2000-01-01T09:00", "FREQ=DAILY;INTERVAL=2147483647");
        assert!(s.expand(window.clone(), 1).unwrap().is_empty());
        s.rrule = "FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=31;BYSETPOS=-1";
        assert_eq!(s.expand(window, 1), Err(ExpansionError::ScanLimit));
    }

    #[test]
    fn invalid_exceptions_and_arithmetic_overflow_return_errors() {
        use ExpansionError::*;
        let mut s = series(&UTC, "2026-01-01T09:00", "");
        let start = ts("2026-01-01T09:00Z");
        let window = start..ts("2026-01-02T00:00Z");
        let cancel = Override {
            recurrence_id: start,
            replacement: None,
        };
        let overrides = [cancel.clone(), cancel];
        s.overrides = &overrides;
        assert_eq!(s.expand(window.clone(), 1), Err(DuplicateOverride));
        s.overrides = &[];
        let excessive = vec![start; MAX_OCCURRENCES + 1];
        s.exdates = &excessive;
        assert_eq!(s.expand(window.clone(), 1), Err(ExceptionLimit));
        s.exdates = &[];
        s.duration = SignedDuration::ZERO;
        assert_eq!(s.expand(window.clone(), 1), Err(InvalidDuration));
        s.duration = SignedDuration::MAX;
        assert_eq!(s.expand(window, 1), Err(OutOfRange));
    }
}
