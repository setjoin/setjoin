//! Project only the trusted Calendar delta. The wire master and original
//! occurrence IDs are never rewritten to fit the client's lookback.
use super::{
    air::UtcDateTime, bit, calendar_times, decimal, fields, inline, server_attendees, utc, Element,
    Node, Result, BAD,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use jiff::{
    civil::{DateTime, Time},
    tz::{Offset, TimeZone},
    SignedDuration, Timestamp,
};
use setjoin_calendar::{
    recurrence_depth_cap::{admit, MAX_STEPS},
    recurrence_dst::{Series, MAX_OCCURRENCES, MAX_WINDOW_DAYS},
};
use setjoin_calendar_format::recurrence_guard::MAX_OVERRIDES;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

/// One work limit for the entire snapshot, including filtered-out changes
/// and the suffix that would be delivered on a later page.
#[derive(Default)]
pub(super) struct Budget {
    steps: usize,
}

pub(super) fn eligible(
    nodes: &[Node<'_>],
    adding: bool,
    master_end: UtcDateTime,
    cutoff: Option<UtcDateTime>,
    budget: &mut Budget,
) -> Result<bool> {
    let [subject, start, end, uid, zone, all_day, recurrence, attendees, exceptions] = fields(
        nodes,
        4,
        [0x26, 0x27, 0x12, 0x28, 0x05, 0x06, 0x1b, 0x07, 0x14],
    )?;
    let start = start.map(inline).transpose()?;
    let end = end.map(inline).transpose()?;
    // A Change may be sparse only if no time decision is required. A
    // master end alone says nothing about the last live occurrence.
    let times = calendar_times(start, end, adding || cutoff.is_some())?;
    if times.is_some_and(|(_, actual)| actual != master_end) {
        return Err(BAD);
    }
    for field in [subject, uid].into_iter().flatten() {
        inline(field)?;
    }
    if let Some(attendees) = attendees {
        server_attendees(attendees)?;
    }
    let all_day = all_day
        .map(|e| bit(inline(e)?))
        .transpose()?
        .unwrap_or(false);
    let zone: Option<[u8; 172]> = zone
        .map(|e| {
            STANDARD
                .decode(inline(e)?)
                .map_err(|_| BAD)?
                .try_into()
                .map_err(|_| BAD)
        })
        .transpose()?;
    let expand = recurrence.is_some() && (cutoff.is_some() || exceptions.is_some());
    let zone = zone
        .as_ref()
        .filter(|_| expand || (all_day && times.is_some()))
        .map(time_zone)
        .transpose()?
        .unwrap_or(TimeZone::UTC);
    if all_day {
        for boundary in [start, end].into_iter().flatten() {
            if zone.to_datetime(instant(boundary)?).time() != Time::midnight() {
                return Err(BAD);
            }
        }
    }
    let Some(recurrence) = recurrence else {
        if exceptions.is_some() {
            return Err(BAD);
        }
        return Ok(cutoff.is_none_or(|floor| master_end > floor));
    };
    let rule = pattern(recurrence)?;
    // Unfiltered Sync still accepts a partial change or an open rule.
    // A newly supplied exception list always needs a proven original set.
    if !expand {
        return Ok(true);
    }
    let master = instant(start.ok_or(BAD)?)?..instant(end.ok_or(BAD)?)?;
    let mut edits = exceptions.map(overrides).transpose()?.unwrap_or_default();
    let last = rule.last_end(master, &zone, all_day, &mut edits, budget)?;
    let Some(floor) = cutoff else {
        return Ok(true);
    };
    if let Some(last) = last {
        let wall = TimeZone::UTC.to_datetime(last);
        if utc(&wall.strftime("%Y%m%dT%H%M%SZ").to_string())? > floor {
            return Ok(true);
        }
    }
    // A bounded prefix can prove overlap but cannot prove expiry of an
    // endless series. Withhold the page instead of silently dropping it.
    if rule.count.is_none() && rule.until.is_none() {
        return Err(BAD);
    }
    Ok(false)
}

fn instant(raw: &str) -> Result<Timestamp> {
    utc(raw)?;
    let wall = DateTime::strptime("%Y%m%dT%H%M%SZ", raw).map_err(|_| BAD)?;
    TimeZone::UTC.to_timestamp(wall).map_err(|_| BAD)
}

struct Pattern {
    rrule: String,
    count: Option<usize>,
    until: Option<Timestamp>,
    scan_days: i64,
}

fn selector(field: Option<&Element<'_>>, max: u32) -> Result<Option<u32>> {
    let n = field.map(decimal).transpose()?;
    if n.is_some_and(|n| !(1..=max).contains(&n)) {
        return Err(BAD);
    }
    Ok(n)
}

// MS-ASCAL Recurrence selectors on code page 4. DayOfWeek is a bit mask
// beginning on Sunday. WeekOfMonth 5 means the last match in the month.
fn pattern(recurrence: &Element<'_>) -> Result<Pattern> {
    let [kind, until, count, interval, days, day, week, month] = fields(
        &recurrence.children,
        4,
        [0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23],
    )?;
    let until = until.map(|e| instant(inline(e)?)).transpose()?;
    let count = selector(count, 999)?;
    if until.is_some() && count.is_some() {
        return Err(BAD);
    }
    let interval = selector(interval, 999)?.unwrap_or(1);
    let days = selector(days, 127)?;
    let day = selector(day, 31)?;
    let week = selector(week, 5)?;
    let month = selector(month, 12)?;
    let (freq, period_days) = match (decimal(kind.ok_or(BAD)?)?, days, day, week, month) {
        (0, None, None, None, None) => ("DAILY", 1),
        (0, Some(_), None, None, None) => ("DAILY", 7),
        (1, Some(_), None, None, None) => ("WEEKLY", 7),
        (2, None, Some(_), None, None) | (3, Some(_), None, Some(_), None) => ("MONTHLY", 62),
        (5, None, Some(_), None, Some(_)) | (6, Some(_), None, Some(_), Some(_)) => ("YEARLY", 366),
        _ => return Err(BAD),
    };
    let mut rrule = format!("FREQ={freq};INTERVAL={interval};WKST=SU");
    if let Some(mask) = days {
        let names: Vec<_> = ["SU", "MO", "TU", "WE", "TH", "FR", "SA"]
            .into_iter()
            .enumerate()
            .filter_map(|(i, name)| (mask & (1 << i) != 0).then_some(name))
            .collect();
        rrule.push_str(&format!(";BYDAY={}", names.join(",")));
    }
    if let Some(day) = day {
        rrule.push_str(&format!(";BYMONTHDAY={day}"));
    }
    if let Some(week) = week {
        let position = if week == 5 { -1 } else { week as i32 };
        rrule.push_str(&format!(";BYSETPOS={position}"));
    }
    if let Some(month) = month {
        rrule.push_str(&format!(";BYMONTH={month}"));
    }
    let mut scan_days = MAX_WINDOW_DAYS;
    if let Some(count) = count {
        rrule.push_str(&format!(";COUNT={count}"));
        // Tighten short scans, but never infer exhaustion from this estimate.
        scan_days = scan_days.min(i64::from(count) * i64::from(interval) * period_days + 2);
    }
    Ok(Pattern {
        rrule,
        count: count.map(|n| n as usize),
        until,
        scan_days,
    })
}

enum Edit {
    Cancel,
    Keep,
    Move(Range<Timestamp>),
}

fn overrides(exceptions: &Element<'_>) -> Result<BTreeMap<Timestamp, Edit>> {
    if !(1..=MAX_OVERRIDES).contains(&exceptions.children.len()) {
        return Err(BAD);
    }
    let mut edits = BTreeMap::new();
    for node in &exceptions.children {
        let Node::Element(item) = node else {
            return Err(BAD);
        };
        if (item.page, item.tag) != (4, 0x13) {
            return Err(BAD);
        }
        let [original, deleted, start, end, subject] =
            fields(&item.children, 4, [0x16, 0x15, 0x27, 0x12, 0x26])?;
        let id = instant(inline(original.ok_or(BAD)?)?)?;
        let deleted = deleted
            .map(|e| bit(inline(e)?))
            .transpose()?
            .unwrap_or(false);
        let subject = subject.map(inline).transpose()?;
        let edit = match (deleted, start, end) {
            (true, None, None) if subject.is_none() => Edit::Cancel,
            (false, None, None) if subject.is_some() => Edit::Keep,
            (false, Some(start), Some(end)) => {
                let moved = instant(inline(start)?)?..instant(inline(end)?)?;
                if moved.is_empty() {
                    return Err(BAD);
                }
                Edit::Move(moved)
            }
            _ => return Err(BAD),
        };
        if edits.insert(id, edit).is_some() {
            return Err(BAD);
        }
    }
    Ok(edits)
}

impl Pattern {
    fn last_end(
        &self,
        master: Range<Timestamp>,
        zone: &TimeZone,
        all_day: bool,
        edits: &mut BTreeMap<Timestamp, Edit>,
        budget: &mut Budget,
    ) -> Result<Option<Timestamp>> {
        let dtstart = zone.to_datetime(master.start);
        let dtend = zone.to_datetime(master.end);
        let span = dtend.duration_since(dtstart);
        if !span.is_positive()
            || zone.to_ambiguous_timestamp(dtend).unambiguous().ok() != Some(master.end)
        {
            return Err(BAD);
        }
        // UNTIL includes the original start at that instant. The iterator's
        // upper bound is exclusive and all Calendar times are whole seconds.
        let stop = match self.until {
            Some(until) => until.checked_add(SignedDuration::from_secs(1)),
            None => master
                .start
                .checked_add(SignedDuration::from_hours(self.scan_days * 24)),
        }
        .map_err(|_| BAD)?;
        let window = master.start..stop;
        let series = Series {
            dtstart,
            zone,
            duration: master.end.duration_since(master.start),
            rrule: &self.rrule,
            policy: Default::default(),
            exdates: &[],
            overrides: &[],
        };
        let work = admit(&series, &[], window.clone(), MAX_OCCURRENCES).map_err(|_| BAD)?;
        budget.steps = budget
            .steps
            .checked_add(work + edits.len())
            .filter(|&n| n <= MAX_STEPS)
            .ok_or(BAD)?;
        // Expand originals first. COUNT includes cancelled slots and an edit
        // must identify an exact original, even when its new end is old.
        let originals = series.expand(window, MAX_OCCURRENCES).map_err(|_| BAD)?;
        if originals.first().map(|e| e.start) != Some(master.start)
            || self.count.is_some_and(|n| originals.len() != n)
        {
            return Err(BAD);
        }
        let mut starts = BTreeSet::new();
        let mut latest = None;
        for occurrence in originals {
            let wall = zone.to_datetime(occurrence.start);
            // No projection through a local gap or ambiguous fold. Preserve
            // both civil boundaries over normal offset changes, even all day.
            if wall.time() != dtstart.time() || zone.to_ambiguous_timestamp(wall).is_ambiguous() {
                return Err(BAD);
            }
            let interval = match edits.remove(&occurrence.recurrence_id) {
                Some(Edit::Cancel) => continue,
                Some(Edit::Move(moved)) => {
                    if all_day
                        && [moved.start, moved.end]
                            .into_iter()
                            .any(|at| zone.to_datetime(at).time() != Time::midnight())
                    {
                        return Err(BAD);
                    }
                    moved
                }
                Some(Edit::Keep) | None => {
                    let end = wall.checked_add(span).map_err(|_| BAD)?;
                    let end = zone
                        .to_ambiguous_timestamp(end)
                        .unambiguous()
                        .map_err(|_| BAD)?;
                    occurrence.start..end
                }
            };
            if interval.is_empty() || !starts.insert(interval.start) {
                return Err(BAD);
            }
            latest = latest.max(Some(interval.end));
        }
        if !edits.is_empty() {
            return Err(BAD);
        }
        Ok(latest)
    }
}

// The 172-byte TIME_ZONE_INFORMATION carries Windows biases (minutes to
// add to local time to get UTC) and relative SYSTEMTIME transition rules.
// Use those rules directly, independent of localized display names and TZDB.
fn time_zone(raw: &[u8; 172]) -> Result<TimeZone> {
    let word = |i: usize| i32::from_le_bytes([raw[i], raw[i + 1], raw[i + 2], raw[i + 3]]);
    let bias = |i| {
        word(0)
            .checked_add(word(i))
            .filter(|n| (-840..=840).contains(n))
            .ok_or(BAD)
    };
    let standard = bias(84)?;
    let transition = |offset: usize| -> Result<Option<String>> {
        let values: [u16; 8] = std::array::from_fn(|i| {
            let index = offset + i * 2;
            u16::from_le_bytes([raw[index], raw[index + 1]])
        });
        if values == [0; 8] {
            return Ok(None);
        }
        let [year, month, weekday, week, hour, minute, second, ms] = values;
        if year != 0
            || !(1..=12).contains(&month)
            || weekday > 6
            || !(1..=5).contains(&week)
            || hour > 23
            || minute > 59
            || second > 59
            || ms != 0
        {
            return Err(BAD);
        }
        Ok(Some(format!(
            "M{month}.{week}.{weekday}/{hour}:{minute:02}:{second:02}"
        )))
    };
    let posix = |minutes: i32| {
        let sign = if minutes < 0 { "-" } else { "" };
        let n = minutes.abs();
        format!("{sign}{}:{:02}", n / 60, n % 60)
    };
    match (transition(68)?, transition(152)?) {
        (None, None) if word(84) == 0 => Ok(TimeZone::fixed(
            Offset::from_seconds(-standard * 60).map_err(|_| BAD)?,
        )),
        (Some(fall), Some(spring)) if fall != spring => {
            let daylight = bias(168)?;
            if standard == daylight {
                return Err(BAD);
            }
            TimeZone::posix(&format!(
                "STD{}DST{},{spring},{fall}",
                posix(standard),
                posix(daylight)
            ))
            .map_err(|_| BAD)
        }
        _ => Err(BAD),
    }
}
