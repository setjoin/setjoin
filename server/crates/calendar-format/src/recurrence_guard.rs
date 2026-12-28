//! Strict, read-only admission of one finite RFC 5545 VEVENT series (#1564).
//! Inspect original bytes before a permissive parser can discard bad values,
//! pick a side of a fold or substitute UTC for an unknown zone.
#![forbid(unsafe_code)]

use jiff::{civil::DateTime, tz::TimeZone, Timestamp};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};
use Denial::*;

mod rule;
#[cfg(test)]
mod tests;

pub const MAX_PAYLOAD_BYTES: usize = 65_536;
pub const MAX_UID_BYTES: usize = 1024;
pub const MAX_EXDATES: usize = 256;
pub const MAX_OVERRIDES: usize = 128;
pub const MAX_OCCURRENCES: usize = 4096;
const MAX_LINE_BYTES: usize = 8192;
const MAX_LINES: usize = 2048;
const MAX_TZID_BYTES: usize = 128;

/// Server-resolved resource and revision. The UID is case sensitive.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SeriesScope<'a> {
    pub tenant_id: i64,
    pub owner_mailbox_id: i64,
    pub calendar_id: i64,
    pub generation: i64,
    pub uid: &'a str,
}

impl fmt::Debug for SeriesScope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SeriesScope([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    LimitExceeded,
    InvalidCalendar,
    InvalidRule,
    InvalidTime,
    InvalidZone,
    DuplicateInstance,
    OrphanInstance,
}

/// Counts only. A moved occurrence may also have an EXDATE for its original start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub original_starts: usize,
    pub exdates: usize,
    pub overrides: usize,
}

/// Supply a fresh authorized binding (None for missing or revoked access)
/// and the independently resolved write target. Neither comes from the feed.
/// This check grants no rights and does not replace a revision check at commit.
pub fn validate_recurrence(
    authorized: Option<SeriesScope<'_>>,
    target: SeriesScope<'_>,
    payload: &[u8],
) -> Result<Summary, Denial> {
    if target.tenant_id <= 0
        || target.owner_mailbox_id <= 0
        || target.calendar_id <= 0
        || target.generation <= 0
        || !valid_uid(target.uid)
        || authorized != Some(target)
    {
        return Err(AccessDenied);
    }
    let lines = logical_lines(payload)?;
    parse_series(&lines, target.uid)?.validate(|_| Ok(()))
}

pub(super) fn valid_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= MAX_UID_BYTES
        && uid.trim() == uid
        && !uid.chars().any(char::is_control)
        && !uid.contains(['\\', ';', ','])
}

pub(super) fn parse_series<'a>(lines: &'a [String], uid: &str) -> Result<Series<'a>, Denial> {
    let mut series = Series::default();
    let mut zone = None;
    let mut lines = lines.iter().map(String::as_str).peekable();
    let wrapped = lines
        .next_if(|s| s.eq_ignore_ascii_case("BEGIN:VCALENDAR"))
        .is_some();
    let mut closed = false;
    while let Some(line) = lines.next() {
        if wrapped && line.eq_ignore_ascii_case("END:VCALENDAR") {
            closed = true;
            break;
        }
        if wrapped
            && line.split_once(':').is_some_and(|(key, value)| {
                match key.to_ascii_uppercase().as_str() {
                    "VERSION" => value == "2.0",
                    "CALSCALE" => value.eq_ignore_ascii_case("GREGORIAN"),
                    "PRODID" => !value.is_empty(),
                    _ => false,
                }
            })
        {
            continue;
        }
        if !line.eq_ignore_ascii_case("BEGIN:VEVENT") {
            return Err(InvalidCalendar);
        }
        let mut event = Event::default();
        loop {
            let line = lines.next().ok_or(InvalidCalendar)?;
            if line.eq_ignore_ascii_case("END:VEVENT") {
                break;
            }
            event.property(line, uid, &mut zone)?;
        }
        series.add(event)?;
    }
    if wrapped != closed || lines.next().is_some() {
        return Err(InvalidCalendar);
    }
    Ok(series)
}

// Bound allocation before decoding and before joining folded lines. Remove
// exactly one continuation byte so extra spaces cannot repair invalid tokens.
pub(super) fn logical_lines(payload: &[u8]) -> Result<Vec<String>, Denial> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(LimitExceeded);
    }
    let text = std::str::from_utf8(payload).map_err(|_| InvalidCalendar)?;
    let mut lines: Vec<String> = Vec::new();
    for (index, raw) in text.split_inclusive('\n').enumerate() {
        if index >= MAX_LINES {
            return Err(LimitExceeded);
        }
        let line = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        let fragment = if let Some(rest) = line.strip_prefix([' ', '\t']) {
            rest
        } else {
            lines.push(String::new());
            line
        };
        let dest = lines.last_mut().ok_or(InvalidCalendar)?;
        if dest.len() + fragment.len() > MAX_LINE_BYTES {
            return Err(LimitExceeded);
        }
        if fragment.is_empty() || fragment.chars().any(char::is_control) {
            return Err(InvalidCalendar);
        }
        dest.push_str(fragment);
    }
    Ok(lines)
}

#[derive(Default)]
pub(super) struct Series<'a> {
    pub(super) master: Option<Event<'a>>,
    pub(super) overrides: BTreeMap<Identity, Replacement>,
}

pub(super) struct Replacement {
    pub(super) start: Timestamp,
    pub(super) end: Option<Timestamp>,
}

impl<'a> Series<'a> {
    pub(super) fn add(&mut self, event: Event<'a>) -> Result<(), Denial> {
        if !event.uid {
            return Err(InvalidCalendar);
        }
        let start = event.start.as_ref().ok_or(InvalidTime)?;
        if event
            .end
            .is_some_and(|end| end.all_day != start.id.all_day || end.at <= start.id.at)
        {
            return Err(InvalidTime);
        }
        if let Some(id) = event.recurrence_id {
            if event.rule.is_some() || !event.exdates.is_empty() || id.all_day != start.id.all_day {
                return Err(InvalidCalendar);
            }
            if self.overrides.len() >= MAX_OVERRIDES {
                return Err(LimitExceeded);
            }
            let replacement = Replacement {
                start: start.id.at,
                end: event.end.map(|end| end.at),
            };
            if self.overrides.insert(id, replacement).is_some() {
                return Err(DuplicateInstance);
            }
        } else if self.master.replace(event).is_some() {
            return Err(InvalidCalendar);
        }
        Ok(())
    }

    pub(super) fn validate(
        &self,
        mut visit: impl FnMut(Identity) -> Result<(), Denial>,
    ) -> Result<Summary, Denial> {
        let master = self.master.as_ref().ok_or(OrphanInstance)?;
        let start = master.start.as_ref().ok_or(InvalidTime)?;
        let rule = rule::Rule::parse(master.rule.ok_or(InvalidRule)?, start)?;
        let exdates = master.exdates.len();
        let overrides = self.overrides.len();
        // Test both sets against the original schedule, before any moves or exclusions.
        let mut pending = master.exdates.clone();
        pending.extend(self.overrides.keys().copied());
        let original_starts = rule.check(start, |id| {
            pending.remove(&id);
            visit(id)
        })?;
        if !pending.is_empty() {
            return Err(OrphanInstance);
        }
        Ok(Summary {
            original_starts,
            exdates,
            overrides,
        })
    }
}

#[derive(Default)]
pub(super) struct Event<'a> {
    pub(super) uid: bool,
    pub(super) start: Option<Start>,
    pub(super) end: Option<Identity>,
    pub(super) recurrence_id: Option<Identity>,
    pub(super) rule: Option<&'a str>,
    pub(super) exdates: BTreeSet<Identity>,
}

impl<'a> Event<'a> {
    fn property(
        &mut self,
        line: &'a str,
        uid: &str,
        zone: &mut Option<TimeZone>,
    ) -> Result<(), Denial> {
        let (head, value) = line
            .split_once(super::unquoted(':'))
            .ok_or(InvalidCalendar)?;
        let mut parts = head.split(super::unquoted(';'));
        let name = parts.next().ok_or(InvalidCalendar)?.to_ascii_uppercase();
        match name.as_str() {
            "UID" if !self.uid && parts.next().is_none() => {
                if value != uid {
                    return Err(AccessDenied);
                }
                self.uid = true;
            }
            "RRULE" if self.rule.is_none() && parts.next().is_none() => self.rule = Some(value),
            "DTSTART" | "DTEND" | "RECURRENCE-ID" | "EXDATE" => {
                let form = Form::parse(parts, zone)?;
                match name.as_str() {
                    "DTSTART" if self.start.is_none() => self.start = Some(form.read(value)?),
                    "DTEND" if self.end.is_none() => self.end = Some(form.read(value)?.id),
                    "RECURRENCE-ID" if self.recurrence_id.is_none() => {
                        self.recurrence_id = Some(form.read(value)?.id);
                    }
                    "EXDATE" => {
                        for item in value.split(',') {
                            if self.exdates.len() >= MAX_EXDATES {
                                return Err(LimitExceeded);
                            }
                            if !self.exdates.insert(form.read(item)?.id) {
                                return Err(DuplicateInstance);
                            }
                        }
                    }
                    _ => return Err(InvalidCalendar),
                }
            }
            "DTSTAMP" | "CREATED" | "LAST-MODIFIED" if parts.next().is_none() => {
                Form::UTC.read(value)?;
            }
            // Only non-recurrence metadata may bypass the grammar. In particular
            // RDATE, EXRULE, nested components and custom zone definitions fail.
            "SUMMARY" | "DESCRIPTION" | "LOCATION" | "STATUS" | "SEQUENCE" | "TRANSP"
            | "ORGANIZER" | "ATTENDEE" => {
                for param in parts {
                    let (key, _) = param.split_once('=').ok_or(InvalidCalendar)?;
                    if key.trim().eq_ignore_ascii_case("TZID") {
                        return Err(InvalidZone);
                    }
                }
            }
            _ => return Err(InvalidCalendar),
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Identity {
    pub(super) all_day: bool,
    pub(super) at: Timestamp,
}

pub(super) struct Start {
    pub(super) id: Identity,
    pub(super) wall: DateTime,
    pub(super) zone: TimeZone,
}

struct Form {
    all_day: bool,
    zone: Option<TimeZone>,
}

impl Form {
    const UTC: Self = Self {
        all_day: false,
        zone: None,
    };

    fn parse<'a>(
        params: impl Iterator<Item = &'a str>,
        cached: &mut Option<TimeZone>,
    ) -> Result<Self, Denial> {
        let mut all_day = None;
        let mut zone = None;
        for param in params {
            let (key, value) = param.split_once('=').ok_or(InvalidCalendar)?;
            let value = value
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(value);
            match key.to_ascii_uppercase().as_str() {
                "VALUE" if all_day.is_none() => {
                    all_day = Some(match value.to_ascii_uppercase().as_str() {
                        "DATE" => true,
                        "DATE-TIME" => false,
                        _ => return Err(InvalidTime),
                    });
                }
                "TZID" if zone.is_none() => zone = Some(named_zone(value, cached)?),
                _ => return Err(InvalidCalendar),
            }
        }
        Ok(Self {
            all_day: all_day.unwrap_or(false),
            zone,
        })
    }

    fn read(&self, raw: &str) -> Result<Start, Denial> {
        let utc = raw.ends_with(['Z', 'z']);
        if self.all_day {
            if utc || self.zone.is_some() {
                return Err(InvalidTime);
            }
        } else if utc == self.zone.is_some() {
            return Err(InvalidTime);
        }
        let value = raw.strip_suffix(['Z', 'z']).unwrap_or(raw);
        let wall = civil(value, self.all_day)?;
        let zone = self.zone.clone().unwrap_or(TimeZone::UTC);
        let at = resolve(&zone, wall)?;
        Ok(Start {
            id: Identity {
                all_day: self.all_day,
                at,
            },
            wall,
            zone,
        })
    }
}

pub(super) fn named_zone(name: &str, cached: &mut Option<TimeZone>) -> Result<TimeZone, Denial> {
    // One database lookup per series. Exclude paths, POSIX specifications
    // and Jiff's special unknown-zone sentinel even when they resemble UTC.
    if name.len() > MAX_TZID_BYTES
        || (name != "UTC" && !name.contains('/'))
        || name.starts_with("posix/")
        || name.starts_with("right/")
        || name.split('/').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
        })
    {
        return Err(InvalidZone);
    }
    if cached.is_none() {
        *cached = Some(TimeZone::get(name).map_err(|_| InvalidZone)?);
    }
    cached
        .as_ref()
        .filter(|z| z.iana_name() == Some(name))
        .cloned()
        .ok_or(InvalidZone)
}

fn civil(value: &str, all_day: bool) -> Result<DateTime, Denial> {
    let mut cursor = super::Cursor {
        s: value.as_bytes(),
        at: 0,
    };
    let year = cursor.digits(4).ok_or(InvalidTime)? as i16;
    let month = cursor.digits(2).ok_or(InvalidTime)? as i8;
    let day = cursor.digits(2).ok_or(InvalidTime)? as i8;
    let (hour, minute, second) = if all_day {
        (0, 0, 0)
    } else {
        cursor
            .byte(b'T')
            .or_else(|| cursor.byte(b't'))
            .ok_or(InvalidTime)?;
        (
            cursor.digits(2).ok_or(InvalidTime)? as i8,
            cursor.digits(2).ok_or(InvalidTime)? as i8,
            cursor.digits(2).ok_or(InvalidTime)? as i8,
        )
    };
    if year == 0 || !cursor.done() {
        return Err(InvalidTime);
    }
    DateTime::new(year, month, day, hour, minute, second, 0).map_err(|_| InvalidTime)
}

fn resolve(zone: &TimeZone, wall: DateTime) -> Result<Timestamp, Denial> {
    zone.to_ambiguous_timestamp(wall)
        .unambiguous()
        .map_err(|_| InvalidTime)
}
