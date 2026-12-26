//! Preflight one timed RRULE before calling the calendar expander.
//!
//! [admit] charges complete civil periods from DTSTART, including skipped
//! intervals, nonmatching days and days before the requested window. COUNT
//! and BYSETPOS can reduce output without reducing this work. [expand] also
//! enforces the actual output limit after exceptions and zone resolution.
#![forbid(unsafe_code)]

use crate::recurrence_dst::{
    resolve_local, DstPolicy, ExpansionError, GapPolicy, Occurrence, Series, MAX_OCCURRENCES,
    MAX_WINDOW_DAYS,
};
use crate::recurrence_expansion_cap;
use jiff::{
    civil::{Date, DateTime, Weekday},
    tz::Offset,
    SignedDuration, Timestamp, ToSpan,
};
use std::ops::Range;
use ExpansionError::{
    DuplicateOverride, ExceptionLimit, InvalidDuration, InvalidRule, InvalidWindow,
    OccurrenceLimit, OutOfRange, ScanLimit, UnsupportedRule,
};

const MAX_RULE_BYTES: usize = 4096;
const MAX_SCAN_DAYS: usize = 36_600;
const MAX_SPAN: SignedDuration = SignedDuration::from_hours(MAX_WINDOW_DAYS * 24);
/// Raw entries per BY list, including duplicates.
pub const MAX_BY_VALUES: usize = 64;
/// One unit per raw exception, scanned day and potential BY comparison.
pub const MAX_STEPS: usize = 1_000_000;

/// Return the conservative step charge for a nonempty RRULE. Callers must
/// still enforce the output limit during expansion. COUNT and each raw
/// exception list are independently capped at [MAX_OCCURRENCES]. The
/// half-open window and inclusive UNTIL distance from DTSTART are each
/// bounded by [MAX_WINDOW_DAYS]. All absolute times must be at or after epoch.
pub fn admit(
    series: &Series<'_>,
    rdates: &[Timestamp],
    window: Range<Timestamp>,
    limit: usize,
) -> Result<usize, ExpansionError> {
    if window.is_empty()
        || window.start < Timestamp::UNIX_EPOCH
        || window.end.duration_since(window.start) > MAX_SPAN
    {
        return Err(InvalidWindow);
    }
    if !(1..=MAX_OCCURRENCES).contains(&limit) {
        return Err(OccurrenceLimit);
    }
    if !series.duration.is_positive() {
        return Err(InvalidDuration);
    }
    let raw = series.rrule;
    if raw.len() > MAX_RULE_BYTES || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(InvalidRule);
    }
    // A skipped gap still needs a reference instant for the UNTIL bound.
    let start = resolve_local(
        series.zone,
        series.dtstart,
        DstPolicy {
            gap: GapPolicy::ShiftForward,
            ..series.policy
        },
    )?
    .ok_or(OutOfRange)?;
    if start < Timestamp::UNIX_EPOCH {
        return Err(OutOfRange);
    }

    let mut rule = String::new();
    rule.try_reserve_exact(raw.len()).map_err(|_| ScanLimit)?;
    rule.push_str(raw);
    rule.make_ascii_uppercase();
    let fields = Fields::parse(rule.strip_prefix("RRULE:").unwrap_or(&rule))?;
    let cost = fields.day_cost()?;
    let (horizon, exceptions) = exception_budget(series, rdates, &window)?;

    // Match recurrence_dst's upper bound across a fold, even when a
    // detached occurrence has moved back into the requested window.
    let offset = series.zone.to_fixed_offset().unwrap_or(Offset::MAX);
    let mut through = offset.to_datetime(horizon).date();
    if let Some(value) = fields.until {
        through = through.min(until_date(value, series.dtstart, start, offset)?);
    }
    let days = fields.scan_days(series.dtstart.date(), through)?;
    if days > MAX_SCAN_DAYS {
        return Err(ScanLimit);
    }
    days.checked_mul(cost)
        .and_then(|steps| steps.checked_add(exceptions))
        .filter(|&steps| steps <= MAX_STEPS)
        .ok_or(ScanLimit)
}

/// Apply admission and expansion to exactly the same series and bounds.
/// Any error discards the whole result, including independent RDATEs.
pub fn expand(
    series: &Series<'_>,
    rdates: &[Timestamp],
    window: Range<Timestamp>,
    limit: usize,
) -> Result<Vec<Occurrence>, ExpansionError> {
    admit(series, rdates, window.clone(), limit)?;
    recurrence_expansion_cap::expand(series, rdates, window, limit)
}

fn exception_budget(
    series: &Series<'_>,
    rdates: &[Timestamp],
    window: &Range<Timestamp>,
) -> Result<(Timestamp, usize), ExpansionError> {
    if series.exdates.len() > MAX_OCCURRENCES
        || rdates.len() > MAX_OCCURRENCES
        || series.overrides.len() > MAX_OCCURRENCES
    {
        return Err(ExceptionLimit);
    }
    let entries = series
        .exdates
        .len()
        .checked_add(rdates.len())
        .and_then(|n| n.checked_add(series.overrides.len()))
        .ok_or(ExceptionLimit)?;
    if series
        .exdates
        .iter()
        .chain(rdates)
        .any(|&t| t < Timestamp::UNIX_EPOCH)
    {
        return Err(OutOfRange);
    }
    let mut horizon = window
        .end
        .checked_sub(SignedDuration::from_nanos(1))
        .map_err(|_| OutOfRange)?;
    let mut ids = Vec::new();
    ids.try_reserve_exact(series.overrides.len())
        .map_err(|_| ExceptionLimit)?;
    for item in series.overrides {
        if item.recurrence_id < Timestamp::UNIX_EPOCH {
            return Err(OutOfRange);
        }
        ids.push(item.recurrence_id);
        if let Some(span) = &item.replacement {
            if span.start < Timestamp::UNIX_EPOCH {
                return Err(OutOfRange);
            }
            if span.is_empty() {
                return Err(InvalidDuration);
            }
            if span.start < window.end && span.end > window.start {
                horizon = horizon.max(item.recurrence_id);
            }
        }
    }
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair.first() == pair.last()) {
        return Err(DuplicateOverride);
    }
    Ok((horizon, entries))
}

fn until_date(
    value: &str,
    anchor: DateTime,
    start: Timestamp,
    offset: Offset,
) -> Result<Date, ExpansionError> {
    if value.len() == 8 && value.bytes().all(|b| b.is_ascii_digit()) {
        let date = Date::strptime("%Y%m%d", value).map_err(|_| InvalidRule)?;
        if date < anchor.date() || date.duration_since(anchor.date()) > MAX_SPAN {
            return Err(InvalidRule);
        }
        return Ok(date);
    }
    let local = value.strip_suffix('Z').unwrap_or(value);
    if local.len() != 15
        || !local.bytes().enumerate().all(|(i, b)| {
            if i == 8 {
                b == b'T'
            } else {
                b.is_ascii_digit()
            }
        })
        || local.get(13..).is_none_or(|ss| ss > "59")
    {
        return Err(InvalidRule);
    }
    let end = DateTime::strptime("%Y%m%dT%H%M%S", local).map_err(|_| InvalidRule)?;
    if value.ends_with('Z') {
        let utc = Offset::UTC.to_timestamp(end).map_err(|_| OutOfRange)?;
        if utc < start || utc.duration_since(start) > MAX_SPAN {
            return Err(InvalidRule);
        }
        Ok(offset.to_datetime(utc).date())
    } else {
        if end < anchor || end.duration_since(anchor) > MAX_SPAN {
            return Err(InvalidRule);
        }
        Ok(end.date())
    }
}

// Fixed slots keep duplicates visible and bound memory independently of
// the number of delimiters. Retain raw BY lists until they have been charged.
#[derive(Default)]
struct Fields<'a> {
    freq: Option<&'a str>,
    count: Option<&'a str>,
    until: Option<&'a str>,
    interval: Option<&'a str>,
    wkst: Option<&'a str>,
    days: Option<&'a str>,
    months: Option<&'a str>,
    month_days: Option<&'a str>,
    positions: Option<&'a str>,
}

impl<'a> Fields<'a> {
    fn parse(body: &'a str) -> Result<Self, ExpansionError> {
        let mut fields = Self::default();
        for part in body.split(';') {
            let (key, value) = part.split_once('=').ok_or(InvalidRule)?;
            let slot = match key {
                "FREQ" => &mut fields.freq,
                "COUNT" => &mut fields.count,
                "UNTIL" => &mut fields.until,
                "INTERVAL" => &mut fields.interval,
                "WKST" => &mut fields.wkst,
                "BYDAY" => &mut fields.days,
                "BYMONTH" => &mut fields.months,
                "BYMONTHDAY" => &mut fields.month_days,
                "BYSETPOS" => &mut fields.positions,
                _ => return Err(UnsupportedRule),
            };
            if value.is_empty() || slot.replace(value).is_some() {
                return Err(InvalidRule);
            }
        }
        let freq = fields.freq.ok_or(InvalidRule)?;
        if !matches!(freq, "DAILY" | "WEEKLY" | "MONTHLY" | "YEARLY") {
            return Err(UnsupportedRule);
        }
        if (fields.count.is_some() && fields.until.is_some())
            || (freq == "WEEKLY" && fields.month_days.is_some())
            || (fields.positions.is_some()
                && fields.days.is_none()
                && fields.months.is_none()
                && fields.month_days.is_none())
        {
            return Err(InvalidRule);
        }
        if let Some(interval) = fields.interval {
            positive(interval)?;
        }
        if let Some(count) = fields.count {
            if positive(count)? > MAX_OCCURRENCES {
                return Err(OccurrenceLimit);
            }
        }
        Ok(fields)
    }

    fn day_cost(&self) -> Result<usize, ExpansionError> {
        let mut cost = 1usize;
        charge_list(&mut cost, self.months, 1, |token| {
            if token.len() > 2 || positive(token)? > 12 {
                return Err(InvalidRule);
            }
            Ok(())
        })?;
        charge_list(&mut cost, self.days, 1, |token| {
            let (prefix, name) = token
                .split_at_checked(token.len().checked_sub(2).ok_or(InvalidRule)?)
                .ok_or(InvalidRule)?;
            weekday(name)?;
            if !prefix.is_empty() {
                if !matches!(self.freq, Some("MONTHLY" | "YEARLY")) {
                    return Err(InvalidRule);
                }
                signed(prefix, 53)?;
            }
            Ok(())
        })?;
        // Month days and positions can each be searched twice, once
        // from the front of the period and again from the back.
        charge_list(&mut cost, self.month_days, 2, |token| signed(token, 31))?;
        charge_list(&mut cost, self.positions, 2, |token| signed(token, 366))?;
        Ok(cost)
    }

    fn scan_days(&self, anchor: Date, through: Date) -> Result<usize, ExpansionError> {
        let wkst = weekday(self.wkst.unwrap_or("MO"))?;
        let week = |date: Date| {
            date.checked_sub(date.weekday().since(wkst).days())
                .map_err(|_| OutOfRange)
        };
        // Rank the entire last period even when the window ends mid-period.
        let (first, last, width) = match self.freq {
            Some("DAILY") => (anchor, through, 1),
            Some("WEEKLY") => (week(anchor)?, week(through)?, 7),
            Some("MONTHLY") => (anchor.first_of_month(), through.last_of_month(), 1),
            Some("YEARLY") => (anchor.first_of_year(), through.last_of_year(), 1),
            _ => return Err(UnsupportedRule),
        };
        if last < first {
            return Ok(0);
        }
        let days = last.since(first).map_err(|_| OutOfRange)?.get_days();
        usize::try_from(days)
            .map_err(|_| ScanLimit)?
            .checked_add(width)
            .ok_or(ScanLimit)
    }
}

fn charge_list(
    cost: &mut usize,
    list: Option<&str>,
    weight: usize,
    validate: impl Fn(&str) -> Result<(), ExpansionError>,
) -> Result<(), ExpansionError> {
    if let Some(list) = list {
        for (index, token) in list.split(',').enumerate() {
            if index >= MAX_BY_VALUES {
                return Err(ScanLimit);
            }
            validate(token)?;
            *cost = cost.checked_add(weight).ok_or(ScanLimit)?;
        }
    }
    Ok(())
}

fn positive(value: &str) -> Result<usize, ExpansionError> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidRule);
    }
    value
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=2_147_483_647).contains(n))
        .ok_or(InvalidRule)
}

fn signed(value: &str, max: u16) -> Result<(), ExpansionError> {
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.len() > 3 || (max < 100 && digits.len() > 2) {
        return Err(InvalidRule);
    }
    let n = value.parse::<i16>().map_err(|_| InvalidRule)?;
    if n == 0 || n.unsigned_abs() > max {
        return Err(InvalidRule);
    }
    Ok(())
}

fn weekday(value: &str) -> Result<Weekday, ExpansionError> {
    match value {
        "MO" => Ok(Weekday::Monday),
        "TU" => Ok(Weekday::Tuesday),
        "WE" => Ok(Weekday::Wednesday),
        "TH" => Ok(Weekday::Thursday),
        "FR" => Ok(Weekday::Friday),
        "SA" => Ok(Weekday::Saturday),
        "SU" => Ok(Weekday::Sunday),
        _ => Err(InvalidRule),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recurrence_dst::Override;
    use jiff::tz::TimeZone;

    static UTC: TimeZone = TimeZone::UTC;
    const EPOCH: Timestamp = Timestamp::UNIX_EPOCH;

    fn ts(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn series(rule: &str) -> Series<'_> {
        Series {
            dtstart: UTC.to_datetime(EPOCH),
            zone: &UTC,
            duration: SignedDuration::from_hours(1),
            policy: DstPolicy::default(),
            rrule: rule,
            exdates: &[],
            overrides: &[],
        }
    }

    fn day() -> Range<Timestamp> {
        EPOCH..ts("1970-01-02T00:00Z")
    }

    fn check(rule: &str) -> Result<usize, ExpansionError> {
        admit(&series(rule), &[], day(), MAX_OCCURRENCES)
    }

    #[test]
    fn count_and_interval_are_checked_before_expansion() {
        assert_eq!(check(&format!("FREQ=DAILY;COUNT={MAX_OCCURRENCES}")), Ok(1));
        assert_eq!(
            check(&format!("FREQ=DAILY;COUNT={}", MAX_OCCURRENCES + 1)),
            Err(OccurrenceLimit)
        );
        for rule in [
            "",
            "RRULE:",
            "INTERVAL=1",
            "FREQ=DAILY;",
            "FREQ=DAILY;COUNT=0",
            "FREQ=DAILY;COUNT=-1",
            "FREQ=DAILY;COUNT=+1",
            "FREQ=DAILY;COUNT=18446744073709551616",
            "FREQ=DAILY;UNTIL=19700102;COUNT=1",
            "FREQ=DAILY;COUNT=1;UNTIL=19700102",
            "FREQ=DAILY;interval=00",
            "FREQ=DAILY;INTERVAL=2147483648",
            "FREQ=DAILY;COUNT=2;count=1",
            "FREQ=DAILY;freq=WEEKLY",
            "FREQ=DAILY;WKST=XX",
            "FREQ=SECONDLY;COUNT=1",
            "FREQ=MINUTELY",
            "FREQ=HOURLY",
            "FREQ=DAILY;BYSECOND=1",
        ] {
            assert!(check(rule).is_err(), "{rule}");
        }
        assert_eq!(
            expand(&series("FREQ=DAILY;INTERVAL=0"), &[EPOCH], day(), 1),
            Err(InvalidRule)
        );
    }

    #[test]
    fn rejects_controls_unicode_and_oversize_rules() {
        for ch in [
            '\0', '\t', '\r', '\n', '\u{7f}', '\u{85}', '\u{2028}', '\u{2029}', '\u{202e}',
            '\u{2066}',
        ] {
            assert_eq!(check(&format!("FREQ=DAILY{ch}")), Err(InvalidRule));
        }
        assert_eq!(check(&"X".repeat(MAX_RULE_BYTES + 1)), Err(InvalidRule));
    }

    #[test]
    fn until_horizon_is_inclusive_and_independent_of_the_query() {
        // Epoch plus 3,660 days. Exercise all three supported representations.
        for value in ["19800109", "19800109T000000", "19800109T000000Z"] {
            assert_eq!(check(&format!("FREQ=DAILY;UNTIL={value}")), Ok(1));
        }
        for value in [
            "19800110",
            "19800109T000001",
            "19800109T000001Z",
            "19691231",
            "19691231T235959Z",
            "19700229",
            "19700101T000060Z",
            "19700101Z",
        ] {
            assert_eq!(
                check(&format!("FREQ=DAILY;UNTIL={value}")),
                Err(InvalidRule),
                "{value}"
            );
        }
        let mut s = series("FREQ=DAILY;UNTIL=19700101T000000Z");
        s.dtstart = "1970-01-01T01:00".parse().unwrap();
        assert_eq!(admit(&s, &[], day(), 1), Err(InvalidRule));
        let zone = TimeZone::fixed(Offset::constant(1));
        s.zone = &zone;
        assert_eq!(admit(&s, &[], day(), 1), Ok(1));
    }

    #[test]
    fn window_and_output_bounds_apply_even_before_dtstart() {
        let mut s = series("FREQ=DAILY");
        s.dtstart = "2000-01-01T00:00".parse().unwrap();
        let end = EPOCH.checked_add(MAX_SPAN).unwrap();
        assert_eq!(admit(&s, &[], EPOCH..end, 1), Ok(0));
        let beyond = end.checked_add(SignedDuration::from_nanos(1)).unwrap();
        for window in [end..end, end..EPOCH, EPOCH..beyond] {
            assert_eq!(admit(&s, &[], window, 1), Err(InvalidWindow));
        }
        for limit in [0, MAX_OCCURRENCES + 1, usize::MAX] {
            assert_eq!(admit(&s, &[], day(), limit), Err(OccurrenceLimit));
        }
        s.duration = SignedDuration::ZERO;
        assert_eq!(admit(&s, &[], day(), 1), Err(InvalidDuration));
    }

    #[test]
    fn negative_instants_include_fractions_and_invisible_exceptions() {
        let before = EPOCH.checked_sub(SignedDuration::from_nanos(1)).unwrap();
        let mut s = series("FREQ=DAILY");
        assert_eq!(admit(&s, &[], before..EPOCH, 1), Err(InvalidWindow));
        assert_eq!(admit(&s, &[before], day(), 1), Err(OutOfRange));
        s.exdates = std::slice::from_ref(&before);
        assert_eq!(admit(&s, &[], day(), 1), Err(OutOfRange));
        s.exdates = &[];
        s.dtstart = UTC.to_datetime(before);
        assert_eq!(admit(&s, &[], day(), 1), Err(OutOfRange));
        for item in [
            Override {
                recurrence_id: before,
                replacement: None,
            },
            Override {
                recurrence_id: EPOCH,
                replacement: Some(before..EPOCH),
            },
        ] {
            let s = Series {
                overrides: std::slice::from_ref(&item),
                ..series("FREQ=DAILY")
            };
            assert_eq!(admit(&s, &[], day(), 1), Err(OutOfRange));
        }
    }

    #[test]
    fn raw_lists_are_bounded_before_deduplication_or_clipping() {
        let full = vec![day().end; MAX_OCCURRENCES];
        let many = vec![day().end; MAX_OCCURRENCES + 1];
        let mut s = series("FREQ=DAILY;COUNT=1");
        s.exdates = &full;
        assert_eq!(admit(&s, &full, day(), 1), Ok(1 + 2 * MAX_OCCURRENCES));
        assert_eq!(admit(&s, &many, day(), 1), Err(ExceptionLimit));
        s.exdates = &many;
        assert_eq!(admit(&s, &[], day(), 1), Err(ExceptionLimit));
        for (part, token) in [
            ("BYMONTH", "1"),
            ("BYMONTHDAY", "-1"),
            ("BYDAY", "MO"),
            ("BYDAY=MO;BYSETPOS", "-1"),
        ] {
            let values = vec![token; MAX_BY_VALUES].join(",");
            let rule = format!("FREQ=MONTHLY;{part}={values}");
            assert!(check(&rule).is_ok());
            assert_eq!(check(&format!("{rule},{token}")), Err(ScanLimit));
        }
    }

    #[test]
    fn invalid_selectors_cannot_bypass_the_budget() {
        for rule in [
            "FREQ=DAILY;BYSETPOS=1",
            "FREQ=DAILY;BYMONTH=0",
            "FREQ=DAILY;BYMONTH=13",
            "FREQ=MONTHLY;BYDAY=MO;BYSETPOS=0",
            "FREQ=YEARLY;BYMONTH=1;BYSETPOS=-367",
            "FREQ=MONTHLY;BYMONTHDAY=-32",
            "FREQ=WEEKLY;BYMONTHDAY=1",
            "FREQ=DAILY;BYDAY=1MO",
            "FREQ=MONTHLY;BYDAY=-54SU",
            "FREQ=YEARLY;BYDAY=0SU",
            "FREQ=MONTHLY;BYDAY=MO,,TU",
            "FREQ=DAILY;BYDAY=TU;byday=MO",
        ] {
            assert_eq!(check(rule), Err(InvalidRule), "{rule}");
        }
    }

    #[test]
    fn complete_periods_are_charged_before_position_selection() {
        assert_eq!(check("FREQ=WEEKLY;WKST=SU"), Ok(7));
        assert_eq!(check("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=-1"), Ok(365 * 4));
        let s = series("rrule:freq=monthly;byday=mo,tu,we,th,fr;bysetpos=-1");
        assert_eq!(admit(&s, &[], day(), 1), Ok(31 * 8));
        let events = expand(&s, &[], EPOCH..ts("1970-02-01T00:00Z"), 1).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events.first().map(|e| e.start),
            Some(ts("1970-01-30T00:00Z"))
        );
    }

    #[test]
    fn filtered_and_skipped_periods_and_distant_moves_still_cost_steps() {
        let s = series("FREQ=DAILY;COUNT=1;INTERVAL=2147483647;BYMONTH=2;BYMONTHDAY=31");
        let end = EPOCH
            .checked_add(SignedDuration::from_hours(36_600 * 24))
            .unwrap();
        let start = end.checked_sub(SignedDuration::from_nanos(1)).unwrap();
        assert_eq!(admit(&s, &[], start..end, 1), Ok(MAX_SCAN_DAYS * 4));
        let beyond = end.checked_add(SignedDuration::from_nanos(1)).unwrap();
        assert_eq!(admit(&s, &[], start..beyond, 1), Err(ScanLimit));
        let moved = Override {
            recurrence_id: end,
            replacement: Some(day()),
        };
        let with_move = Series {
            overrides: std::slice::from_ref(&moved),
            ..s
        };
        assert_eq!(admit(&with_move, &[], day(), 1), Err(ScanLimit));
        let values = vec!["1"; 16].join(",");
        let rule = format!("FREQ=DAILY;COUNT=1;BYDAY=MO;BYSETPOS={values}");
        assert_eq!(admit(&series(&rule), &[], start..end, 1), Err(ScanLimit));
        let capped = series("FREQ=DAILY;UNTIL=19700101");
        assert_eq!(admit(&capped, &[], start..beyond, 1), Ok(1));
    }

    #[test]
    fn one_extra_exception_exhausts_the_combined_step_budget() {
        // One scan, one BYDAY and 15 two-sided position comparisons per day.
        let positions = vec!["-1"; 15].join(",");
        let rule = format!("FREQ=DAILY;BYDAY=MO;BYSETPOS={positions}");
        let end = EPOCH
            .checked_add(SignedDuration::from_hours(31_250 * 24))
            .unwrap();
        let start = end.checked_sub(SignedDuration::from_nanos(1)).unwrap();
        assert_eq!(admit(&series(&rule), &[], start..end, 1), Ok(MAX_STEPS));
        assert_eq!(
            admit(&series(&rule), &[EPOCH], start..end, 1),
            Err(ScanLimit)
        );
    }

    #[test]
    fn invalid_detached_occurrences_fail_even_outside_the_window() {
        let id = day().end;
        let cancel = Override {
            recurrence_id: id,
            replacement: None,
        };
        let duplicates = [cancel.clone(), cancel];
        let mut s = Series {
            overrides: &duplicates,
            ..series("FREQ=DAILY")
        };
        assert_eq!(admit(&s, &[], day(), 1), Err(DuplicateOverride));
        let empty = Override {
            recurrence_id: id,
            replacement: Some(id..id),
        };
        s.overrides = std::slice::from_ref(&empty);
        assert_eq!(admit(&s, &[], day(), 1), Err(InvalidDuration));
    }

    #[test]
    fn output_limit_is_shared_by_the_rule_and_inclusions() {
        let s = series("FREQ=DAILY;COUNT=1");
        let extra = ts("1970-01-01T10:00Z");
        assert_eq!(expand(&s, &[extra], day(), 1), Err(OccurrenceLimit));
        let s = Series {
            exdates: &[EPOCH],
            ..s
        };
        assert_eq!(
            expand(&s, &[extra], day(), 1)
                .unwrap()
                .first()
                .map(|e| e.start),
            Some(extra)
        );
    }
}
