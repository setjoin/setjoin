//! Bounded RFC 5545 VTIMEZONE resolution for one calendar definition and UTC
//! window. Keep the result with its owning calendar and definition revision.
//! DTSTART and RDATE are local times in TZOFFSETFROM. YEARLY rules may use
//! INTERVAL, COUNT or inclusive UTC UNTIL, and one BYMONTH with an ordinal
//! BYDAY or BYMONTHDAY. Unsupported rule parts fail closed.
#![forbid(unsafe_code)]

use crate::ical_wire::valid_tzid_syntax;
use crate::recurrence_dst::{DstPolicy, FoldPolicy, GapPolicy, MAX_WINDOW_DAYS};
use jiff::{
    civil::{Date, DateTime, Weekday},
    tz::{Offset, TimeZone},
    SignedDuration, Timestamp,
};
use std::ops::Range;

pub const MAX_OBSERVANCES: usize = 64;
/// Includes history and the margin used to disambiguate window edges.
pub const MAX_TRANSITIONS: usize = 4096;
const MAX_BYTES: usize = 64 * 1024;
const MAX_LINE_BYTES: usize = 1024;
const MAX_LINES: usize = 1024;
const MAX_INTERVAL: usize = 100;
const MAX_RULE_PERIODS: usize = 512;
const MAX_OFFSET: i32 = 18 * 3600;
// Two valid offsets can put occurrences of the same wall time 36 hours apart.
const MARGIN: SignedDuration = SignedDuration::from_hours(36);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneError {
    InvalidWindow,
    InvalidTzid,
    TzidMismatch,
    UnknownZone,
    InputLimit,
    InvalidComponent,
    ObservanceLimit,
    InvalidDateTime,
    InvalidOffset,
    InvalidRule,
    UnsupportedRule,
    RuleLimit,
    TransitionLimit,
    NonMonotonic,
    DiscontinuousOffset,
    OutOfRange,
}

use ZoneError::*;
type Result<T> = std::result::Result<T, ZoneError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneSource {
    Iana,
    /// A matching definition was supplied but the installed IANA zone won.
    IanaPreferred,
    /// Explicit validation, or the fallback for a TZID absent from Jiff.
    Custom,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Standard,
    Daylight,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transition {
    pub at: Timestamp,
    pub from: Offset,
    pub to: Offset,
    pub kind: Kind,
}

#[derive(Debug)]
pub struct TransitionCache {
    tzid: String,
    source: ZoneSource,
    window: Range<Timestamp>,
    initial: Offset,
    changes: Vec<Transition>,
}

impl TransitionCache {
    pub fn tzid(&self) -> &str {
        &self.tzid
    }

    pub fn source(&self) -> ZoneSource {
        self.source
    }

    /// Only onsets in the requested half-open window.
    pub fn transitions(&self) -> &[Transition] {
        let first = self.changes.partition_point(|t| t.at < self.window.start);
        let end = self.changes.partition_point(|t| t.at < self.window.end);
        self.changes.get(first..end).unwrap_or_default()
    }

    fn offset_before(&self, index: usize) -> Offset {
        index
            .checked_sub(1)
            .and_then(|i| self.changes.get(i))
            .map_or(self.initial, |t| t.to)
    }

    pub fn offset_at(&self, at: Timestamp) -> Result<Offset> {
        if !self.window.contains(&at) {
            return Err(OutOfRange);
        }
        let index = self.changes.partition_point(|t| t.at <= at);
        Ok(self.offset_before(index))
    }

    /// Apply the event expander's gap/fold policy before checking the window.
    /// In a gap the old offset shifts the result by the actual gap width.
    pub fn resolve_local(&self, local: DateTime, policy: DstPolicy) -> Result<Option<Timestamp>> {
        let index = self
            .changes
            .partition_point(|t| t.from.max(t.to).to_datetime(t.at) <= local);
        let mut offset = self.offset_before(index);
        let mut skip = false;
        if let Some(t) = self.changes.get(index) {
            if local >= t.from.min(t.to).to_datetime(t.at) {
                if t.to > t.from {
                    skip = policy.gap == GapPolicy::Skip;
                } else if policy.fold == FoldPolicy::Second {
                    offset = t.to;
                }
            }
        }
        let at = offset.to_timestamp(local).map_err(|_| OutOfRange)?;
        if !self.window.contains(&at) {
            return Err(OutOfRange);
        }
        Ok((!skip).then_some(at))
    }

    fn finish(mut self, padded: Range<Timestamp>) -> Result<Self> {
        if self.initial.seconds().unsigned_abs() > MAX_OFFSET.unsigned_abs() {
            return Err(InvalidOffset);
        }
        let mut current = self.initial;
        let mut previous = None;
        let mut wall_end = None;
        for t in &self.changes {
            // Overlapping wall-clock discontinuities would make a binary
            // search ambiguous even when the UTC instants are distinct.
            if previous.is_some_and(|at| at >= t.at)
                || wall_end.is_some_and(|end| end > t.from.min(t.to).to_datetime(t.at))
            {
                return Err(NonMonotonic);
            }
            if t.from != current {
                return Err(DiscontinuousOffset);
            }
            if t.to.seconds().unsigned_abs() > MAX_OFFSET.unsigned_abs() {
                return Err(InvalidOffset);
            }
            previous = Some(t.at);
            wall_end = Some(t.from.max(t.to).to_datetime(t.at));
            current = t.to;
        }
        // Validate the full chain first. Retain only the offsets needed to
        // resolve this window, including folds straddling either endpoint.
        self.changes.retain(|t| {
            if t.at < padded.start {
                self.initial = t.to;
            }
            padded.contains(&t.at)
        });
        self.changes.shrink_to_fit();
        Ok(self)
    }
}

fn padded_window(window: &Range<Timestamp>) -> Result<Range<Timestamp>> {
    if window.is_empty()
        || window.end.duration_since(window.start)
            > SignedDuration::from_hours(MAX_WINDOW_DAYS * 24)
    {
        return Err(InvalidWindow);
    }
    let start = window.start.checked_sub(MARGIN).map_err(|_| OutOfRange)?;
    let end = window.end.checked_add(MARGIN).map_err(|_| OutOfRange)?;
    Ok(start..end)
}

fn check_id(id: &str) -> Result<()> {
    if id.len() > 255
        || !valid_tzid_syntax(id)
        || id.split('/').any(|part| matches!(part, "" | "." | ".."))
        || id.eq_ignore_ascii_case("Etc/Unknown")
    {
        return Err(InvalidTzid);
    }
    Ok(())
}

/// Prefer Jiff's IANA data. A supplied component must validate and match the
/// requested ID exactly, even if IANA wins. Never substitute UTC for a miss.
pub fn resolve_timezone(
    tzid: &str,
    definition: Option<&str>,
    window: Range<Timestamp>,
) -> Result<TransitionCache> {
    check_id(tzid)?;
    let padded = padded_window(&window)?;
    let custom = definition
        .map(|raw| validate_vtimezone(raw, window.clone()))
        .transpose()?;
    if custom.as_ref().is_some_and(|c| c.tzid() != tzid) {
        return Err(TzidMismatch);
    }
    let Ok(zone) = TimeZone::get(tzid) else {
        return custom.ok_or(UnknownZone);
    };
    let initial = zone.to_offset(padded.start);
    let mut from = initial;
    let mut changes = Vec::new();
    for t in zone
        .following(padded.start)
        .take_while(|t| t.timestamp() < padded.end)
    {
        if changes.len() >= MAX_TRANSITIONS {
            return Err(TransitionLimit);
        }
        changes.push(Transition {
            at: t.timestamp(),
            from,
            to: t.offset(),
            kind: if t.dst().is_dst() {
                Kind::Daylight
            } else {
                Kind::Standard
            },
        });
        from = t.offset();
    }
    let cache = TransitionCache {
        tzid: tzid.to_owned(),
        source: if custom.is_some() {
            ZoneSource::IanaPreferred
        } else {
            ZoneSource::Iana
        },
        window,
        initial,
        changes,
    };
    cache.finish(padded)
}

/// RFC 5545 UTC-OFFSET is signed HHMM[SS], with negative zero forbidden.
pub fn parse_offset(value: &str) -> Result<Offset> {
    let (sign, digits) = value.split_at_checked(1).ok_or(InvalidOffset)?;
    if !matches!(sign, "+" | "-")
        || !matches!(digits.len(), 4 | 6)
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(InvalidOffset);
    }
    let mut total = 0i32;
    let (pairs, _) = digits.as_bytes().as_chunks::<2>();
    for (pair, scale) in pairs.iter().zip([3600, 60, 1]) {
        let part = std::str::from_utf8(pair)
            .ok()
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|&n| n < 60)
            .ok_or(InvalidOffset)?;
        total = total
            .checked_add(part.checked_mul(scale).ok_or(InvalidOffset)?)
            .ok_or(InvalidOffset)?;
    }
    if total > MAX_OFFSET || (sign == "-" && total == 0) {
        return Err(InvalidOffset);
    }
    if sign == "-" {
        total = total.checked_neg().ok_or(InvalidOffset)?;
    }
    Offset::from_seconds(total).map_err(|_| InvalidOffset)
}

fn local_time(value: &str) -> Result<DateTime> {
    if value.len() != 15
        || !value.bytes().enumerate().all(|(i, b)| {
            if i == 8 {
                b.eq_ignore_ascii_case(&b'T')
            } else {
                b.is_ascii_digit()
            }
        })
        || value.get(13..).is_none_or(|s| s > "59")
    {
        return Err(InvalidDateTime);
    }
    DateTime::strptime("%Y%m%dT%H%M%S", value.to_ascii_uppercase()).map_err(|_| InvalidDateTime)
}

fn unfold(raw: &str) -> Result<Vec<String>> {
    if raw.len() > MAX_BYTES {
        return Err(InputLimit);
    }
    let mut lines: Vec<String> = Vec::new();
    for line in raw.lines() {
        if line.is_empty() || line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(InvalidComponent);
        }
        if let Some(tail) = line.strip_prefix([' ', '\t']) {
            let last = lines.last_mut().ok_or(InvalidComponent)?;
            if last
                .len()
                .checked_add(tail.len())
                .is_none_or(|n| n > MAX_LINE_BYTES)
            {
                return Err(InputLimit);
            }
            last.push_str(tail);
        } else {
            if line.len() > MAX_LINE_BYTES || lines.len() >= MAX_LINES {
                return Err(InputLimit);
            }
            lines.push(line.to_owned());
        }
    }
    Ok(lines)
}

fn once<T>(field: &mut Option<T>, value: T) -> Result<()> {
    if field.replace(value).is_some() {
        return Err(InvalidComponent);
    }
    Ok(())
}

#[derive(Default)]
struct Observance<'a> {
    start: Option<DateTime>,
    from: Option<Offset>,
    to: Option<Offset>,
    rule: Option<&'a str>,
    dates: Vec<DateTime>,
}

impl<'a> Observance<'a> {
    fn property(&mut self, name: &str, value: &'a str) -> Result<()> {
        match name {
            "DTSTART" | "DTSTART;VALUE=DATE-TIME" => once(&mut self.start, local_time(value)?),
            "TZOFFSETFROM" => once(&mut self.from, parse_offset(value)?),
            "TZOFFSETTO" => once(&mut self.to, parse_offset(value)?),
            "RRULE" => once(&mut self.rule, value),
            "RDATE" | "RDATE;VALUE=DATE-TIME" => {
                for date in value.split(',') {
                    if self.dates.len() >= MAX_TRANSITIONS {
                        return Err(TransitionLimit);
                    }
                    self.dates.push(local_time(date)?);
                }
                Ok(())
            }
            "TZNAME" | "COMMENT" => Ok(()),
            _ => Err(InvalidComponent),
        }
    }
}

/// Validate a standalone component and compile its own observances, including
/// the history needed for the offset in effect at the start of the window.
/// STANDARD and DAYLIGHT may occur in either wire order.
pub fn validate_vtimezone(raw: &str, window: Range<Timestamp>) -> Result<TransitionCache> {
    let padded = padded_window(&window)?;
    let lines = unfold(raw)?;
    let [begin, body @ .., end] = lines.as_slice() else {
        return Err(InvalidComponent);
    };
    if !begin.eq_ignore_ascii_case("BEGIN:VTIMEZONE") || !end.eq_ignore_ascii_case("END:VTIMEZONE")
    {
        return Err(InvalidComponent);
    }
    let mut tzid = None;
    let mut last_modified = None;
    let mut url = None;
    let mut open = None;
    let mut observances = Vec::new();
    for line in body {
        let (name, value) = line.split_once(':').ok_or(InvalidComponent)?;
        let name = name.to_ascii_uppercase();
        if value.is_empty() {
            return Err(InvalidComponent);
        }
        match (name.as_str(), &mut open) {
            ("TZID", None) => {
                check_id(value)?;
                once(&mut tzid, value)?;
            }
            ("BEGIN", None) => {
                if observances.len() >= MAX_OBSERVANCES {
                    return Err(ObservanceLimit);
                }
                let kind = match value.to_ascii_uppercase().as_str() {
                    "STANDARD" => Kind::Standard,
                    "DAYLIGHT" => Kind::Daylight,
                    _ => return Err(InvalidComponent),
                };
                open = Some((kind, value, Observance::default()));
            }
            ("END", Some(_)) => {
                let (kind, start, obs) = open.take().ok_or(InvalidComponent)?;
                if !value.eq_ignore_ascii_case(start) {
                    return Err(InvalidComponent);
                }
                observances.push((kind, obs));
            }
            (key, _) if key.starts_with("X-") => {}
            (key, Some((_, _, obs))) => obs.property(key, value)?,
            ("LAST-MODIFIED", None) => once(&mut last_modified, utc_time(value)?)?,
            ("TZURL", None) => once(&mut url, value)?,
            _ => return Err(InvalidComponent),
        }
    }
    if open.is_some() || observances.is_empty() {
        return Err(InvalidComponent);
    }
    let tzid = tzid.ok_or(InvalidTzid)?;
    // Include all explicit dates so collisions cannot hide outside the window.
    let mut through = padded.end;
    for (_, obs) in &observances {
        let from = obs.from.ok_or(InvalidOffset)?;
        for &date in obs.start.iter().chain(&obs.dates) {
            through = through.max(from.to_timestamp(date).map_err(|_| OutOfRange)?);
        }
    }
    let mut changes = Vec::new();
    for (kind, obs) in observances {
        obs.expand(kind, through, &mut changes)?;
    }
    changes.sort_unstable_by_key(|t| t.at);
    let initial = changes.first().ok_or(InvalidComponent)?.from;
    let cache = TransitionCache {
        tzid: tzid.to_owned(),
        source: ZoneSource::Custom,
        window,
        initial,
        changes,
    };
    cache.finish(padded)
}

// A single yearly candidate avoids both Cartesian BY-list expansion and
// day-by-day searches. Missing leap days and fifth weekdays still cost a period.
struct Yearly {
    month: i8,
    day: Day,
    interval: i16,
    count: Option<usize>,
    until: Option<Timestamp>,
}

enum Day {
    MonthDay(i8),
    Weekday(i8, Weekday),
}

fn ordinal(value: &str, max: i8) -> Result<i8> {
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.len() > 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidRule);
    }
    value
        .parse::<i8>()
        .ok()
        .filter(|&n| n != 0 && (-max..=max).contains(&n))
        .ok_or(InvalidRule)
}

fn positive(value: &str) -> Result<usize> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidRule);
    }
    value
        .parse::<usize>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or(InvalidRule)
}

fn utc_time(value: &str) -> Result<Timestamp> {
    let dt = local_time(value.strip_suffix(['Z', 'z']).ok_or(InvalidDateTime)?)?;
    Offset::UTC.to_timestamp(dt).map_err(|_| OutOfRange)
}

impl Yearly {
    fn parse(rule: &str, start: DateTime) -> Result<Self> {
        let rule = rule.to_ascii_uppercase();
        let mut fields = std::collections::BTreeMap::new();
        for part in rule.split(';') {
            let (key, value) = part.split_once('=').ok_or(InvalidRule)?;
            if value.is_empty() || fields.insert(key, value).is_some() {
                return Err(InvalidRule);
            }
        }
        if fields.remove("FREQ").ok_or(InvalidRule)? != "YEARLY" {
            return Err(UnsupportedRule);
        }
        let interval = fields
            .remove("INTERVAL")
            .map(positive)
            .transpose()?
            .unwrap_or(1);
        let count = fields.remove("COUNT").map(positive).transpose()?;
        if interval > MAX_INTERVAL || count.is_some_and(|n| n > MAX_RULE_PERIODS) {
            return Err(RuleLimit);
        }
        let until = fields
            .remove("UNTIL")
            .map(|s| utc_time(s).map_err(|_| InvalidRule))
            .transpose()?;
        if count.is_some() && until.is_some() {
            return Err(InvalidRule);
        }
        let month = fields.remove("BYMONTH");
        let day = match (fields.remove("BYMONTHDAY"), fields.remove("BYDAY")) {
            (None, None) => Day::MonthDay(start.day()),
            (Some(d), None) if month.is_some() => Day::MonthDay(ordinal(d, 31)?),
            (None, Some(d)) if month.is_some() => {
                let (n, day) = d
                    .split_at_checked(d.len().checked_sub(2).ok_or(InvalidRule)?)
                    .ok_or(InvalidRule)?;
                let weekday = match day {
                    "MO" => Weekday::Monday,
                    "TU" => Weekday::Tuesday,
                    "WE" => Weekday::Wednesday,
                    "TH" => Weekday::Thursday,
                    "FR" => Weekday::Friday,
                    "SA" => Weekday::Saturday,
                    "SU" => Weekday::Sunday,
                    _ => return Err(InvalidRule),
                };
                Day::Weekday(ordinal(n, 5)?, weekday)
            }
            _ => return Err(UnsupportedRule),
        };
        if !fields.is_empty() {
            return Err(UnsupportedRule);
        }
        let month = match month {
            Some(s) if s.len() <= 2 && positive(s)? <= 12 => s.parse().map_err(|_| InvalidRule)?,
            Some(_) => return Err(InvalidRule),
            None => start.month(),
        };
        let rule = Self {
            month,
            day,
            interval: i16::try_from(interval).map_err(|_| RuleLimit)?,
            count,
            until,
        };
        // RFC 5545 leaves unsynchronized DTSTART and RRULE undefined.
        if rule.date(start.year()) != Some(start.date()) {
            return Err(InvalidRule);
        }
        Ok(rule)
    }

    fn date(&self, year: i16) -> Option<Date> {
        let first = Date::new(year, self.month, 1).ok()?;
        match self.day {
            Day::Weekday(n, wd) => first.nth_weekday_of_month(n, wd).ok(),
            Day::MonthDay(n) => {
                let day = if n < 0 {
                    first.days_in_month().checked_add(n)?.checked_add(1)?
                } else {
                    n
                };
                Date::new(year, self.month, day).ok()
            }
        }
    }
}

impl Observance<'_> {
    fn expand(
        mut self,
        kind: Kind,
        through: Timestamp,
        changes: &mut Vec<Transition>,
    ) -> Result<()> {
        let start = self.start.ok_or(InvalidDateTime)?;
        let from = self.from.ok_or(InvalidOffset)?;
        let to = self.to.ok_or(InvalidOffset)?;
        if kind == Kind::Daylight && from == to {
            return Err(InvalidOffset);
        }
        if self.dates.iter().any(|&date| date < start) {
            return Err(NonMonotonic);
        }
        self.dates.push(start);
        if let Some(raw) = self.rule {
            let rule = Yearly::parse(raw, start)?;
            let first = from.to_timestamp(start).map_err(|_| OutOfRange)?;
            let horizon = rule.until.map_or(through, |until| until.min(through));
            if first > horizon {
                return Err(InvalidRule);
            }
            let last_year = from.to_datetime(horizon).year();
            let mut year = start.year();
            let mut seen = 1usize;
            let mut remaining = MAX_RULE_PERIODS - 1; // DTSTART is the first period.
            while year < last_year && rule.count != Some(seen) {
                year = year.checked_add(rule.interval).ok_or(OutOfRange)?;
                if year > last_year {
                    break;
                }
                remaining = remaining.checked_sub(1).ok_or(RuleLimit)?;
                let Some(date) = rule.date(year) else {
                    continue;
                };
                let local = date.to_datetime(start.time());
                if from.to_timestamp(local).map_err(|_| OutOfRange)? > horizon {
                    break;
                }
                self.dates.push(local);
                seen = seen.checked_add(1).ok_or(RuleLimit)?;
            }
        }
        // DTSTART, RDATE and RRULE form a set within this observance only.
        self.dates.sort_unstable();
        self.dates.dedup();
        if changes
            .len()
            .checked_add(self.dates.len())
            .is_none_or(|n| n > MAX_TRANSITIONS)
        {
            return Err(TransitionLimit);
        }
        for date in self.dates {
            changes.push(Transition {
                at: from.to_timestamp(date).map_err(|_| OutOfRange)?,
                from,
                to,
                kind,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recurrence_dst::resolve_local;

    // Same order and rule forms as the CalDAV writer, including a fold.
    const EASTERN: &str = "BEGIN:VTIMEZONE\r\n\
        TZID:Custom/Eastern\r\n\
        BEGIN:STANDARD\r\n\
        DTSTART:20241103T020000\r\n\
        TZOFFSETFROM:-0400\r\n\
        TZOFFSETTO:-0500\r\n\
        RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n\
        END:STANDARD\r\n\
        BEGIN:DAYLIGHT\r\n\
        DTSTART:20240310T020000\r\n\
        RRULE:FREQ=YEARLY;BYMONTH=3;\r\n BYDAY=2SU\r\n\
        TZOFFSETFROM:-0500\r\n\
        TZOFFSETTO:-0400\r\n\
        END:DAYLIGHT\r\n\
        END:VTIMEZONE\r\n";

    const FIXED: &str = "BEGIN:STANDARD\nDTSTART:20240101T000000\n\
        TZOFFSETFROM:+0545\nTZOFFSETTO:+0545\nEND:STANDARD\n";

    fn component(body: &str) -> String {
        format!("BEGIN:VTIMEZONE\nTZID:Custom/Test\n{body}END:VTIMEZONE\n")
    }

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn window() -> Range<Timestamp> {
        ts("2026-01-01T00:00Z")..ts("2027-01-01T00:00Z")
    }

    #[test]
    fn offset_syntax_and_second_precision() {
        for (s, seconds) in [
            ("+0000", 0),
            ("+1800", 64800),
            ("-180000", -64800),
            ("-000001", -1),
            ("+175959", 64799),
            ("-0330", -12600),
        ] {
            assert_eq!(parse_offset(s).unwrap().seconds(), seconds);
        }
        for s in [
            "", "é123", "0000", "+18:00", "-0000", "-000000", "+180001", "-1801", "+1900", "+1260",
            "+123460", "+000", "+00000", "+0x00", "+0100 ",
        ] {
            assert_eq!(parse_offset(s), Err(InvalidOffset), "{s}");
        }
    }

    #[test]
    fn yearly_rules_match_iana_at_every_boundary_without_drift() {
        let range = ts("2024-01-01T00:00Z")..ts("2034-01-01T00:00Z");
        let custom = resolve_timezone("Custom/Eastern", Some(EASTERN), range.clone()).unwrap();
        let iana = resolve_timezone("America/New_York", None, range.clone()).unwrap();
        assert_eq!(custom.source(), ZoneSource::Custom);
        assert_eq!(iana.source(), ZoneSource::Iana);
        assert_eq!(custom.transitions().len(), 20);
        assert_eq!(custom.transitions(), iana.transitions());
        for t in custom.transitions() {
            let before = t.at.checked_sub(SignedDuration::from_nanos(1)).unwrap();
            assert_eq!(custom.offset_at(before), Ok(t.from));
            assert_eq!(custom.offset_at(t.at), Ok(t.to));
        }
        assert_eq!(custom.offset_at(range.end), Err(OutOfRange));
        let spring = ts("2026-03-08T07:00Z");
        let autumn = ts("2026-11-01T06:00Z");
        let clipped = validate_vtimezone(EASTERN, spring..autumn).unwrap();
        assert_eq!(clipped.transitions().len(), 1);
        assert_eq!(clipped.transitions()[0].at, spring);
        let summer = ts("2026-08-01T00:00Z");
        let carry = validate_vtimezone(EASTERN, summer..autumn).unwrap();
        assert!(carry.transitions().is_empty());
        assert_eq!(carry.offset_at(summer).unwrap().seconds(), -14400);
    }

    #[test]
    fn gaps_and_folds_follow_the_event_policy_even_at_a_window_edge() {
        let cache = validate_vtimezone(EASTERN, window()).unwrap();
        let ny = TimeZone::get("America/New_York").unwrap();
        let alternate = DstPolicy {
            gap: GapPolicy::Skip,
            fold: FoldPolicy::Second,
        };
        for wall in [
            "2026-03-08T01:59:59",
            "2026-03-08T02:00",
            "2026-03-08T02:30",
            "2026-03-08T03:00",
            "2026-11-01T01:00",
            "2026-11-01T01:30",
            "2026-11-01T02:00",
        ] {
            let local = wall.parse().unwrap();
            for policy in [DstPolicy::default(), alternate] {
                assert_eq!(
                    cache.resolve_local(local, policy).unwrap(),
                    resolve_local(&ny, local, policy).unwrap()
                );
            }
        }
        let narrow = ts("2026-11-01T06:15Z")..ts("2026-11-01T06:45Z");
        let local = "2026-11-01T01:30".parse().unwrap();
        for c in [
            validate_vtimezone(EASTERN, narrow.clone()).unwrap(),
            resolve_timezone("America/New_York", None, narrow).unwrap(),
        ] {
            assert_eq!(
                c.resolve_local(local, DstPolicy::default()),
                Err(OutOfRange)
            );
            assert_eq!(
                c.resolve_local(local, alternate),
                Ok(Some(ts("2026-11-01T06:30Z")))
            );
        }
    }

    #[test]
    fn southern_hemisphere_half_hour_and_last_weekday() {
        let raw = component(
            "BEGIN:STANDARD\nDTSTART:20240407T020000\n\
            TZOFFSETFROM:+1100\nTZOFFSETTO:+1030\nRRULE:FREQ=YEARLY;BYMONTH=4;BYDAY=1SU\n\
            END:STANDARD\nBEGIN:DAYLIGHT\nDTSTART:20241006T020000\n\
            TZOFFSETFROM:+1030\nTZOFFSETTO:+1100\nRRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=1SU\n\
            END:DAYLIGHT\n",
        );
        let cache = validate_vtimezone(&raw, window()).unwrap();
        let iana = resolve_timezone("Australia/Lord_Howe", None, window()).unwrap();
        assert_eq!(cache.transitions(), iana.transitions());
        let local = "2026-10-04T02:15".parse().unwrap();
        assert_eq!(
            cache.resolve_local(local, DstPolicy::default()),
            Ok(Some(ts("2026-10-03T15:45Z")))
        );
        let last = raw
            .replace("20241006", "20241027")
            .replace("10;BYDAY=1SU", "10;BYDAY=-1SU");
        let cache = validate_vtimezone(&last, window()).unwrap();
        assert_eq!(cache.transitions()[1].at, ts("2026-10-24T15:30Z"));
    }

    #[test]
    fn rdates_form_a_set_and_until_is_inclusive_in_utc() {
        let range = ts("2023-01-01T00:00Z")..ts("2030-01-01T00:00Z");
        let fixed = FIXED.replace(
            "END:STANDARD",
            "RRULE:FREQ=YEARLY;INTERVAL=2;UNTIL=20251231T181500Z\n\
            RDATE:20240101T000000,20270101T000000\nEND:STANDARD",
        );
        let dates = |s: &str| {
            validate_vtimezone(&component(s), range.clone())
                .unwrap()
                .transitions()
                .iter()
                .map(|t| t.at)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            dates(&fixed),
            [
                ts("2023-12-31T18:15Z"),
                ts("2025-12-31T18:15Z"),
                ts("2026-12-31T18:15Z"),
            ]
        );
        assert_eq!(dates(&fixed.replace("181500Z", "181459Z")).len(), 2);
        assert_eq!(
            dates(&fixed.replace("UNTIL=20251231T181500Z", "COUNT=2")),
            dates(&fixed)
        );
        let leap = FIXED
            .replace("20240101", "20240229")
            .replace("END:STANDARD", "RRULE:FREQ=YEARLY;COUNT=2\nEND:STANDARD");
        assert_eq!(
            dates(&leap),
            [ts("2024-02-28T18:15Z"), ts("2028-02-28T18:15Z")]
        );
    }

    #[test]
    fn month_end_rules_keep_the_original_clock_and_initial_offset() {
        let body = FIXED.replace("20240101", "20240131").replace(
            "END:STANDARD",
            "RRULE:FREQ=YEARLY;BYMONTH=1;BYMONTHDAY=-1\nEND:STANDARD",
        );
        let cache = validate_vtimezone(&component(&body), window()).unwrap();
        assert_eq!(cache.transitions()[0].at, ts("2026-01-30T18:15Z"));
        assert_eq!(cache.changes.len(), 1);

        let before = ts("2022-01-01T00:00Z")..ts("2023-01-01T00:00Z");
        let first = validate_vtimezone(EASTERN, before.clone()).unwrap();
        assert!(first.transitions().is_empty());
        assert_eq!(first.offset_at(before.start).unwrap().seconds(), -18000);
    }

    #[test]
    fn iana_precedence_requires_a_valid_matching_definition() {
        let raw = component(FIXED).replace("Custom/Test", "UTC");
        let cache = resolve_timezone("UTC", Some(&raw), window()).unwrap();
        assert_eq!(cache.source(), ZoneSource::IanaPreferred);
        assert_eq!(cache.offset_at(window().start), Ok(Offset::UTC));
        assert_eq!(
            resolve_timezone("UTC", Some(EASTERN), window()).unwrap_err(),
            TzidMismatch
        );
        assert_eq!(
            resolve_timezone("UTC", Some(&raw.replace("+0545", "-0000")), window()).unwrap_err(),
            InvalidOffset
        );
        assert_eq!(
            resolve_timezone("Custom/Test", None, window()).unwrap_err(),
            UnknownZone
        );
        for id in [
            "",
            "Etc/Unknown",
            "../UTC",
            "A\nB",
            "A//B",
            &"z".repeat(256),
        ] {
            assert_eq!(
                resolve_timezone(id, None, window()).unwrap_err(),
                InvalidTzid
            );
        }
    }

    #[test]
    fn rejects_unbalanced_duplicate_missing_and_nonlocal_fields() {
        let raw = component(FIXED);
        for bad in [
            component(""),
            raw.replace("TZID:Custom/Test\n", ""),
            raw.replace("TZID:", "TZID:A\nTZID:"),
            raw.replace("END:STANDARD", "END:DAYLIGHT"),
            raw.replace("BEGIN:STANDARD", "BEGIN:STANDARD\nBEGIN:STANDARD"),
            raw.replace("TZOFFSETTO:+0545\n", ""),
            raw.replace("TZOFFSETFROM:+0545\n", ""),
            raw.replace("TZOFFSETFROM:", "TZOFFSETFROM:+0000\nTZOFFSETFROM:"),
            raw.replace("DTSTART:", "DTSTART;TZID=UTC:"),
            raw.replace("20240101T000000", "20240101T000000Z"),
            raw.replace("20240101T000000", "20240230T000000"),
            raw.replace("20240101T000000", "20240101T000060"),
            raw.replace("END:VTIMEZONE", ""),
            raw.repeat(2),
        ] {
            assert!(validate_vtimezone(&bad, window()).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_collisions_discontinuities_and_overlapping_clock_changes() {
        let err = |raw: &str| validate_vtimezone(raw, window()).unwrap_err();
        assert_eq!(err(&component(&FIXED.repeat(2))), NonMonotonic);
        assert_eq!(
            err(&EASTERN.replace("TZOFFSETFROM:-0400", "TZOFFSETFROM:-0330")),
            DiscontinuousOffset
        );
        let raw = component(
            "BEGIN:DAYLIGHT\nDTSTART:20260101T000000\n\
            TZOFFSETFROM:+0000\nTZOFFSETTO:+0100\nEND:DAYLIGHT\n\
            BEGIN:STANDARD\nDTSTART:20260101T013000\n\
            TZOFFSETFROM:+0100\nTZOFFSETTO:+0000\nEND:STANDARD\n",
        );
        assert_eq!(err(&raw), NonMonotonic);
        assert_eq!(err(&raw.replace("013000", "010000")), NonMonotonic);
    }

    #[test]
    fn rejects_nonprogressing_unsupported_and_oversize_rules() {
        for rule in [
            "FREQ=SECONDLY",
            "FREQ=MONTHLY",
            "FREQ=YEARLY;FREQ=YEARLY",
            "FREQ=YEARLY;INTERVAL=0",
            "FREQ=YEARLY;INTERVAL=101",
            "FREQ=YEARLY;COUNT=0",
            "FREQ=YEARLY;COUNT=513",
            "FREQ=YEARLY;COUNT=18446744073709551616",
            "FREQ=YEARLY;UNTIL=20250101T000000",
            "FREQ=YEARLY;UNTIL=20230101T000000Z",
            "FREQ=YEARLY;UNTIL=20250101T000000Z;COUNT=2",
            "FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=31",
            "FREQ=YEARLY;BYMONTH=2;BYDAY=0FR",
            "FREQ=YEARLY;BYMONTH=1;BYDAY=2MO",
            "FREQ=YEARLY;BYMONTH=1;BYDAY=éA",
            "FREQ=YEARLY;BYMONTH=1,2",
            "FREQ=YEARLY;RRULE=FREQ=YEARLY",
            "FREQ=YEARLY\nRRULE:FREQ=YEARLY",
        ] {
            let body = FIXED.replace("END:STANDARD", &format!("RRULE:{rule}\nEND:STANDARD"));
            assert!(
                validate_vtimezone(&component(&body), window()).is_err(),
                "{rule}"
            );
        }
    }

    #[test]
    fn history_empty_periods_and_aggregate_output_are_bounded() {
        let err = |raw: &str| validate_vtimezone(raw, window()).unwrap_err();
        assert_eq!(err(&"z".repeat(MAX_BYTES + 1)), InputLimit);
        let allowed: String = (0..MAX_OBSERVANCES)
            .map(|year| FIXED.replace("20240101", &format!("{}0101", 1900 + year)))
            .collect();
        let cache = validate_vtimezone(&component(&allowed), window()).unwrap();
        assert!(cache.changes.is_empty());
        assert_eq!(cache.offset_at(window().start).unwrap().seconds(), 20700);
        assert_eq!(
            err(&format!("{}\n x", "a".repeat(MAX_LINE_BYTES))),
            InputLimit
        );
        assert_eq!(
            err(&component(&FIXED.repeat(MAX_OBSERVANCES + 1))),
            ObservanceLimit
        );
        let annual = FIXED.replace("END:STANDARD", "RRULE:FREQ=YEARLY\nEND:STANDARD");
        assert_eq!(
            err(&component(&annual.replace("20240101", "12000229"))),
            RuleLimit
        );
        let mut many = String::new();
        for day in 1..=10 {
            many.push_str(&annual.replace("20240101", &format!("160001{day:02}")));
        }
        assert_eq!(err(&component(&many)), TransitionLimit);
        let start = window().start;
        for range in [start..start, start..ts("2050-01-01T00:00Z")] {
            assert_eq!(
                validate_vtimezone(EASTERN, range).unwrap_err(),
                InvalidWindow
            );
        }
        assert_eq!(
            validate_vtimezone(
                EASTERN,
                Timestamp::MAX
                    .checked_sub(SignedDuration::from_hours(1))
                    .unwrap()..Timestamp::MAX
            )
            .unwrap_err(),
            OutOfRange
        );
    }
}
