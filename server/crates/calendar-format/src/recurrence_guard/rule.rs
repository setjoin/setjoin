//! Validate original starts without materializing a recurrence set.

use super::{resolve, Denial, Form, Identity, Start, MAX_OCCURRENCES};
use jiff::{
    civil::{Date, Weekday},
    SignedDuration, Span, Timestamp, ToSpan,
};
use std::collections::{BTreeMap, BTreeSet};
use Denial::*;

const MAX_RULE_BYTES: usize = 4096;
const MAX_BY_VALUES: usize = 64;
const MAX_SCAN_DAYS: usize = 36_600;
const MAX_STEPS: usize = 1_000_000;
const MAX_INTERVAL: usize = 3660;
const MAX_UNTIL: SignedDuration = SignedDuration::from_hours(3660 * 24);

#[derive(Clone, Copy, Eq, PartialEq)]
enum Frequency {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

pub(super) struct Rule {
    freq: Frequency,
    interval: usize,
    count: Option<usize>,
    until: Option<Timestamp>,
    week_start: Weekday,
    months: Vec<i16>,
    month_days: Vec<i16>,
    days: Vec<(Weekday, Option<i16>)>,
    positions: Vec<i16>,
}

fn positive(s: &str, max: usize) -> Result<usize, Denial> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidRule);
    }
    match s.parse::<usize>() {
        Err(_) | Ok(0) => Err(InvalidRule),
        Ok(n) if n > max => Err(LimitExceeded),
        Ok(n) => Ok(n),
    }
}

fn signed(s: &str, max: i16) -> Result<i16, Denial> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    let width = if max > 99 { 3 } else { 2 };
    if digits.len() > width {
        return Err(InvalidRule);
    }
    s.parse::<i16>()
        .ok()
        .filter(|&n| n != 0 && (-max..=max).contains(&n))
        .ok_or(InvalidRule)
}

fn weekday(s: &str) -> Result<Weekday, Denial> {
    match s {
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

fn list<T: Eq>(
    raw: Option<&str>,
    parse: impl Fn(&str) -> Result<T, Denial>,
) -> Result<Vec<T>, Denial> {
    let mut values = Vec::new();
    for token in raw.into_iter().flat_map(|s| s.split(',')) {
        if values.len() == MAX_BY_VALUES {
            return Err(LimitExceeded);
        }
        let value = parse(token)?;
        if values.contains(&value) {
            return Err(InvalidRule);
        }
        values.push(value);
    }
    Ok(values)
}

impl Rule {
    pub(super) fn parse(raw: &str, start: &Start) -> Result<Self, Denial> {
        if raw.len() > MAX_RULE_BYTES {
            return Err(LimitExceeded);
        }
        if !raw.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(InvalidRule);
        }
        let upper = raw.to_ascii_uppercase();
        let mut fields = BTreeMap::new();
        for part in upper.split(';') {
            let (key, value) = part.split_once('=').ok_or(InvalidRule)?;
            if value.is_empty() || fields.insert(key, value).is_some() || fields.len() > 8 {
                return Err(InvalidRule);
            }
        }
        let freq = match fields.remove("FREQ") {
            Some("DAILY") => Frequency::Daily,
            Some("WEEKLY") => Frequency::Weekly,
            Some("MONTHLY") => Frequency::Monthly,
            Some("YEARLY") => Frequency::Yearly,
            _ => return Err(InvalidRule),
        };
        let interval = positive(fields.remove("INTERVAL").unwrap_or("1"), MAX_INTERVAL)?;
        let count = fields
            .remove("COUNT")
            .map(|s| positive(s, MAX_OCCURRENCES))
            .transpose()?;
        let until = fields.remove("UNTIL");
        if count.is_some() == until.is_some() {
            return Err(InvalidRule);
        }
        let until = if let Some(raw) = until {
            // A zoned or absolute DTSTART requires UTC UNTIL. DATE stays DATE.
            let end = Form {
                all_day: start.id.all_day,
                zone: None,
            }
            .read(raw)?
            .id
            .at;
            if end < start.id.at {
                return Err(InvalidRule);
            }
            if end.duration_since(start.id.at) > MAX_UNTIL {
                return Err(LimitExceeded);
            }
            Some(end)
        } else {
            None
        };
        let week_start = weekday(fields.remove("WKST").unwrap_or("MO"))?;
        let months = list(fields.remove("BYMONTH"), |s| {
            if s.len() > 2 || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(InvalidRule);
            }
            signed(s, 12)
        })?;
        let month_days = list(fields.remove("BYMONTHDAY"), |s| signed(s, 31))?;
        let positions = list(fields.remove("BYSETPOS"), |s| signed(s, 366))?;
        let days = list(fields.remove("BYDAY"), |token| {
            let split = token.len().checked_sub(2).ok_or(InvalidRule)?;
            let (prefix, day) = token.split_at(split); // ASCII checked above.
            let ordinal = if prefix.is_empty() {
                None
            } else if matches!(freq, Frequency::Monthly | Frequency::Yearly) {
                Some(signed(prefix, 53)?)
            } else {
                return Err(InvalidRule);
            };
            Ok((weekday(day)?, ordinal))
        })?;
        if !fields.is_empty()
            || (freq == Frequency::Weekly && !month_days.is_empty())
            || (!positions.is_empty()
                && days.is_empty()
                && months.is_empty()
                && month_days.is_empty())
        {
            return Err(InvalidRule);
        }
        Ok(Self {
            freq,
            interval,
            count,
            until,
            week_start,
            months,
            month_days,
            days,
            positions,
        })
    }

    fn matches(&self, date: Date, anchor: Date) -> bool {
        if !self.months.is_empty() && !self.months.contains(&i16::from(date.month())) {
            return false;
        }
        let day = i16::from(date.day());
        let last = i16::from(date.days_in_month());
        if !selected(&self.month_days, day, last) {
            return false;
        }
        if !self.days.is_empty() {
            let (index, length) = if self.freq == Frequency::Yearly && self.months.is_empty() {
                (date.day_of_year(), date.days_in_year())
            } else {
                (day, last)
            };
            let weekday = date.weekday();
            return self.days.iter().any(|&(wanted, ordinal)| {
                weekday == wanted
                    && ordinal
                        .is_none_or(|n| n == 1 + (index - 1) / 7 || n == -1 - (length - index) / 7)
            });
        }
        if !self.month_days.is_empty() {
            return true;
        }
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

    fn first_period(&self, anchor: Date) -> Result<(Date, Span), Denial> {
        Ok(match self.freq {
            Frequency::Daily => (anchor, 1.day()),
            Frequency::Weekly => {
                let offset = anchor.weekday().since(self.week_start);
                (
                    anchor.checked_sub(offset.days()).map_err(|_| InvalidTime)?,
                    1.week(),
                )
            }
            Frequency::Monthly => (anchor.first_of_month(), 1.month()),
            Frequency::Yearly => (anchor.first_of_year(), 1.year()),
        })
    }

    pub(super) fn check(
        &self,
        start: &Start,
        pending: &mut BTreeSet<Identity>,
    ) -> Result<usize, Denial> {
        let anchor = start.wall.date();
        let (mut base, step) = self.first_period(anchor)?;
        let through = self.until.map(|end| start.zone.to_datetime(end).date());
        let day_cost = 1
            + self.months.len()
            + self.month_days.len() * 2
            + self.days.len()
            + self.positions.len() * 2;
        let mut budget = MAX_SCAN_DAYS.min(MAX_STEPS / day_cost);
        let mut period = 0usize;
        let mut seen = 0;
        let mut dates = Vec::new();
        loop {
            let length = match self.freq {
                Frequency::Daily => 1,
                Frequency::Weekly => 7,
                Frequency::Monthly => base.days_in_month() as usize,
                Frequency::Yearly => base.days_in_year() as usize,
            };
            // Charge the whole period, including skipped intervals and empty filters.
            budget = budget.checked_sub(length).ok_or(LimitExceeded)?;
            let last = base
                .checked_add(((length - 1) as i64).days())
                .map_err(|_| InvalidTime)?;
            if period.is_multiple_of(self.interval) {
                // BYSETPOS ranks the entire period before DTSTART/UNTIL clipping.
                dates.clear();
                dates.extend(
                    base.series(1.day())
                        .take(length)
                        .filter(|&d| self.matches(d, anchor)),
                );
                for (index, &date) in dates.iter().enumerate() {
                    if date < anchor
                        || through.is_some_and(|end| date > end)
                        || !selected(&self.positions, index as i16 + 1, dates.len() as i16)
                    {
                        continue;
                    }
                    let at = resolve(&start.zone, date.to_datetime(start.wall.time()))?;
                    if self.until.is_some_and(|end| at > end) {
                        break;
                    }
                    if seen == 0 && date != anchor {
                        return Err(InvalidRule);
                    }
                    seen += 1;
                    if seen > MAX_OCCURRENCES {
                        return Err(LimitExceeded);
                    }
                    pending.remove(&Identity {
                        all_day: start.id.all_day,
                        at,
                    });
                    if self.count == Some(seen) {
                        return Ok(seen);
                    }
                }
            }
            if seen == 0 {
                return Err(InvalidRule);
            }
            if through.is_some_and(|end| last >= end) {
                return Ok(seen);
            }
            period += 1;
            base = base.checked_add(step).map_err(|_| InvalidTime)?;
        }
    }
}

fn selected(positions: &[i16], index: i16, length: i16) -> bool {
    positions.is_empty() || positions.contains(&index) || positions.contains(&(index - length - 1))
}
