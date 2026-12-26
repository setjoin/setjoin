//! Excel date and time functions. Calendar arithmetic uses the 1900 serial
//! internally, including the phantom day. Convert only at workbook boundaries.

use super::{parse_number_text, EvalContext, Value, ERR_NAME, ERR_NUM, ERR_VALUE};
use crate::{date::days_in_month, ExcelDate, Workbook};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_DAY: i32 = 2_958_465;
const SECONDS: f64 = 86_400.0;
const MAX_HOLIDAYS: usize = 65_536;
type Calculation<T> = Result<T, String>;

/// The epoch selected by the workbook's OOXML date1904 property.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DateSystem {
    #[default]
    Excel1900,
    Excel1904,
}

impl Workbook {
    /// Create an empty workbook using the selected date system.
    pub fn with_date_system(system: DateSystem) -> Self {
        let mut book = Self::new();
        if system == DateSystem::Excel1904 {
            book.meta.date_1904 = true;
            book.meta.workbook_pr = Some(r#"<workbookPr date1904="1"/>"#.to_owned());
        }
        book
    }

    pub fn date_system(&self) -> DateSystem {
        if self.date_1904() {
            DateSystem::Excel1904
        } else {
            DateSystem::Excel1900
        }
    }

    /// Supply a local civil clock reading (in ExcelDate's 1900 epoch) for
    /// subsequent calculations. None restores the UTC system clock.
    pub fn set_local_clock(&mut self, reading: Option<ExcelDate>) {
        self.calc.local_clock = reading;
    }

    pub(crate) fn clock_sample(&self) -> f64 {
        self.calc.local_clock.map_or_else(
            || match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(elapsed) => 25_569.0 + elapsed.as_secs_f64() / SECONDS,
                Err(before) => 25_569.0 - before.duration().as_secs_f64() / SECONDS,
            },
            |date| date.in_system(false).serial(),
        )
    }
}

pub(crate) fn volatile_function(name: &str) -> bool {
    let name = match name.split_once('.') {
        Some((prefix, rest)) if prefix.eq_ignore_ascii_case("_xlfn") => rest,
        _ => name,
    };
    name.eq_ignore_ascii_case("TODAY") || name.eq_ignore_ascii_case("NOW")
}

impl DateSystem {
    fn epoch(self) -> i32 {
        match self {
            Self::Excel1900 => 0,
            Self::Excel1904 => 1462,
        }
    }

    fn output(self, day: i32) -> Calculation<f64> {
        if !(self.epoch()..=MAX_DAY).contains(&day) {
            return Err(ERR_NUM.into());
        }
        Ok(f64::from(day - self.epoch()))
    }

    fn serial(self, value: Value) -> Calculation<f64> {
        let n = match value.scalar()? {
            Value::Text(text) => match parse_number_text(&text) {
                Some(n) => n,
                None => {
                    let (date, time) = parse_datetime(&text)?;
                    let base = match date {
                        Some(day) => self.output(day)?,
                        None => 0.0,
                    };
                    base + time.unwrap_or_default()
                }
            },
            value => value.coerce_number()?,
        };
        if !(0.0..f64::from(MAX_DAY + 1 - self.epoch())).contains(&n) {
            return Err(ERR_NUM.into());
        }
        Ok(n)
    }

    fn day(self, value: Value) -> Calculation<i32> {
        Ok(self.serial(value)? as i32 + self.epoch())
    }
}

#[derive(Clone, Copy)]
struct Date {
    year: i32,
    month: i32,
    day: i32,
}

fn month_length(year: i32, month: i32) -> i32 {
    if year == 1900 && month == 2 {
        29
    } else {
        days_in_month(year, month as u32) as i32
    }
}

impl Date {
    fn split(serial: i32) -> Calculation<Self> {
        let (year, month, day) = match serial {
            0 => (1900, 1, 0),
            60 => (1900, 2, 29),
            _ => ExcelDate::from_serial(f64::from(serial))
                .ok()
                .and_then(ExcelDate::to_ymd)
                .ok_or(ERR_NUM)?,
        };
        Ok(Self {
            year,
            month: month as i32,
            day: day as i32,
        })
    }

    fn last(self) -> i32 {
        month_length(self.year, self.month)
    }
}

// DATE normalizes both month and day. Bound inputs before doing arithmetic,
// including values far beyond the range of an integer conversion.
fn integer(value: Value) -> Calculation<i32> {
    let n = value.coerce_number()?.trunc();
    if !(-10_000_000.0..=10_000_000.0).contains(&n) {
        return Err(ERR_NUM.into());
    }
    Ok(n as i32)
}

fn month_start(year: i32, month: i32) -> Calculation<i32> {
    ExcelDate::from_ymd(year, month as u32, 1)
        .map(|date| date.serial() as i32)
        .map_err(|_| ERR_NUM.into())
}

fn normalized_day(year: i32, month: i32, day: i32) -> Calculation<i32> {
    let year = year + (month - 1).div_euclid(12);
    let month = (month - 1).rem_euclid(12) + 1;
    let first = match (year, month) {
        (1899, 12) => -30,
        (10000, 1) => MAX_DAY + 1,
        _ => month_start(year, month)?,
    };
    Ok(first + day - 1)
}

fn digits(text: &str) -> Calculation<i32> {
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ERR_VALUE.into());
    }
    text.parse().map_err(|_| ERR_VALUE.into())
}

fn month_name(field: &str) -> Option<i32> {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    MONTHS
        .iter()
        .position(|name| {
            name.eq_ignore_ascii_case(field)
                || name
                    .get(..3)
                    .is_some_and(|short| short.eq_ignore_ascii_case(field))
        })
        .map(|i| i as i32 + 1)
}

fn parse_date(text: &str) -> Calculation<i32> {
    let separator = text
        .chars()
        .find(|c| matches!(c, '/' | '-' | ' '))
        .ok_or(ERR_VALUE)?;
    let mut parts = text.split(separator);
    let a = parts.next().ok_or(ERR_VALUE)?;
    let b = parts.next().ok_or(ERR_VALUE)?;
    let c = parts.next().ok_or(ERR_VALUE)?;
    let (y, month, d) = if let Some(month) = month_name(a) {
        (c, month, b.strip_suffix(',').unwrap_or(b))
    } else if let Some(month) = month_name(b) {
        (c, month, a)
    } else if a.len() == 4 && b.len() <= 2 {
        (a, digits(b)?, c)
    } else if a.len() <= 2 {
        (c, digits(a)?, b)
    } else {
        return Err(ERR_VALUE.into());
    };
    if parts.next().is_some() || y.len() != 4 || d.len() > 2 {
        return Err(ERR_VALUE.into());
    }
    let (year, day) = (digits(y)?, digits(d)?);
    if !(1..=month_length(year, month)).contains(&day) {
        return Err(ERR_VALUE.into());
    }
    Ok(month_start(year, month)? + day - 1)
}

fn parse_time(text: &str) -> Calculation<f64> {
    let upper = text.trim().to_ascii_uppercase();
    let pm = upper.ends_with("PM");
    let suffix = upper
        .strip_suffix("AM")
        .or_else(|| upper.strip_suffix("PM"));
    let mut fields = suffix.unwrap_or(&upper).trim_end().split(':');
    let mut hour = digits(fields.next().ok_or(ERR_VALUE)?)?;
    let minute = digits(fields.next().ok_or(ERR_VALUE)?)?;
    let second = match fields.next() {
        Some(s) => {
            let (whole, fraction) = s.split_once('.').unwrap_or((s, "0"));
            digits(whole)?;
            if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ERR_VALUE.into());
            }
            s.parse::<f64>().map_err(|_| ERR_VALUE)?
        }
        None => 0.0,
    };
    if suffix.is_some() {
        if !(1..=12).contains(&hour) {
            return Err(ERR_VALUE.into());
        }
        hour = hour % 12 + if pm { 12 } else { 0 };
    }
    if fields.next().is_some() || hour > 23 || minute > 59 || second >= 60.0 {
        return Err(ERR_VALUE.into());
    }
    Ok((f64::from(hour * 3600 + minute * 60) + second) / SECONDS)
}

fn parse_datetime(text: &str) -> Calculation<(Option<i32>, Option<f64>)> {
    let text = text.trim();
    let Some((prefix, _)) = text.split_once(':') else {
        return Ok((Some(parse_date(text)?), None));
    };
    if let Some((date, _)) = prefix.rsplit_once([' ', 'T', 't']) {
        let time = text.get(date.len() + 1..).ok_or(ERR_VALUE)?;
        return Ok((Some(parse_date(date)?), Some(parse_time(time)?)));
    }
    Ok((None, Some(parse_time(text)?)))
}

// Monday is zero. Excel's weekday sequence runs continuously through day 60.
fn weekday(day: i32) -> i32 {
    (day - 2).rem_euclid(7)
}

fn week(name: &str, day: i32, kind: i32) -> Calculation<f64> {
    let wd = weekday(day);
    let first = match kind {
        1 | 17 => 6,
        2 => 0,
        3 if name == "WEEKDAY" => return Ok(f64::from(wd)),
        11..=16 => kind - 11,
        21 if name != "WEEKDAY" => 0,
        _ => return Err(ERR_NUM.into()),
    };
    if name == "WEEKDAY" {
        return Ok(f64::from((wd - first).rem_euclid(7) + 1));
    }
    let year = Date::split(day)?.year;
    let jan = month_start(year, 1)?;
    if kind == 21 {
        // Each ISO week belongs to the year of its Thursday.
        let thursday = day + 3 - wd;
        let start = if thursday < jan {
            jan - 337 - month_length(year - 1, 2)
        } else if thursday >= jan + 337 + month_length(year, 2) {
            return Ok(1.0);
        } else {
            jan
        };
        return Ok(f64::from((thursday - start) / 7 + 1));
    }
    Ok(f64::from(
        (day - jan + (weekday(jan) - first).rem_euclid(7)) / 7 + 1,
    ))
}

fn weekend(value: Value) -> Calculation<u8> {
    match value.scalar()? {
        Value::Empty => Ok(0b1100000),
        Value::Text(mask) => {
            if mask.len() != 7
                || !mask.bytes().all(|b| matches!(b, b'0' | b'1'))
                || mask == "1111111"
            {
                return Err(ERR_VALUE.into());
            }
            Ok(mask
                .bytes()
                .enumerate()
                .fold(0, |bits, (i, b)| bits | ((b - b'0') << i)))
        }
        value => match integer(value)? {
            code @ 1..=7 => Ok((1 << ((code + 4) % 7)) | (1 << ((code + 5) % 7))),
            code @ 11..=17 => Ok(1 << ((code - 5) % 7)),
            _ => Err(ERR_NUM.into()),
        },
    }
}

struct WorkCalendar {
    weekend: u8,
    holidays: Vec<i32>,
}

impl WorkCalendar {
    fn new(mask: u8, holidays: Value, ctx: &mut EvalContext<'_>) -> Calculation<Self> {
        let values = match holidays.dereference() {
            Value::RangeRef { origin, items, .. } => {
                let rows = u64::from(origin.row_end - origin.row_start + 1);
                let cols = u64::from(origin.column_end - origin.column_start + 1);
                if rows * cols > MAX_HOLIDAYS as u64 {
                    return Err(ERR_NUM.into());
                }
                items
            }
            Value::Array { values, .. } | Value::Range(values) => values,
            Value::Empty => Vec::new(),
            value => vec![value],
        };
        if values.len() > MAX_HOLIDAYS || !ctx.charge(16 * values.len()) {
            return Err(ERR_NUM.into());
        }
        let mut calendar = Self {
            weekend: mask,
            holidays: Vec::new(),
        };
        for value in values {
            if matches!(value, Value::Empty) {
                continue;
            }
            let day = ctx.workbook.date_system().day(value)?;
            if calendar.is_weekday(day) {
                calendar.holidays.push(day);
            }
        }
        calendar.holidays.sort_unstable();
        calendar.holidays.dedup();
        Ok(calendar)
    }

    fn is_weekday(&self, day: i32) -> bool {
        self.weekend & (1 << weekday(day)) == 0
    }

    // Inclusive. At most six individual days and two binary searches.
    fn count(&self, start: i32, end: i32) -> i32 {
        let len = end - start + 1;
        let whole = len / 7 * (7 - self.weekend.count_ones() as i32);
        let extra = (0..len % 7).filter(|i| self.is_weekday(start + i)).count();
        let lo = self.holidays.partition_point(|d| *d < start);
        let hi = self.holidays.partition_point(|d| *d <= end);
        whole + extra as i32 - (hi - lo) as i32
    }

    fn advance(&self, start: i32, offset: i32, epoch: i32) -> Calculation<i32> {
        if offset == 0 {
            return Ok(start);
        }
        let distance = |n| {
            if offset > 0 {
                self.count(start + 1, start + n)
            } else {
                self.count(start - n, start - 1)
            }
        };
        let mut hi = if offset > 0 {
            MAX_DAY - start
        } else {
            start - epoch
        };
        let target = offset.abs();
        let mut lo = target;
        if lo > hi || distance(hi) < target {
            return Err(ERR_NUM.into());
        }
        // Lower bound over the finite serial domain, at most 22 iterations.
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if distance(mid) < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(start + offset.signum() * lo)
    }
}

fn datedif(start: i32, end: i32, unit: &str) -> Calculation<i32> {
    if start > end {
        return Err(ERR_NUM.into());
    }
    let a = Date::split(start)?;
    let b = Date::split(end)?;
    let borrow = i32::from(b.day < a.day);
    let months = (b.year - a.year) * 12 + b.month - a.month - borrow;
    match unit.to_ascii_uppercase().as_str() {
        "D" => Ok(end - start),
        "Y" => Ok(months / 12),
        "M" => Ok(months),
        "YM" => Ok(months % 12),
        "YD" => Ok(end - normalized_day(a.year + months / 12, a.month, a.day)?),
        "MD" if borrow == 0 => Ok(b.day - a.day),
        "MD" => Ok(end - normalized_day(b.year, b.month - 1, a.day)?),
        _ => Err(ERR_NUM.into()),
    }
}

fn days360(a: Date, b: Date, european: bool) -> i32 {
    if (a.year, a.month, a.day) == (b.year, b.month, b.day) {
        return 0;
    }
    let mut start = a.day.min(30);
    if !european && a.day == a.last() {
        start = 30;
    }
    let end = if european || start == 30 {
        b.day.min(30)
    } else {
        b.day
    };
    (b.year - a.year) * 360 + (b.month - a.month) * 30 + end - start
}

fn yearfrac(start: i32, end: i32, basis: i32) -> Calculation<f64> {
    let (start, end) = (start.min(end), start.max(end));
    let a = Date::split(start)?;
    let b = Date::split(end)?;
    let denominator = match basis {
        // NASD treats two February month-ends as whole months.
        0 if a.month == 2 && b.month == 2 && a.day == a.last() && b.day == b.last() => {
            return Ok(f64::from(b.year - a.year));
        }
        0 | 4 => return Ok(f64::from(days360(a, b, basis == 4)) / 360.0),
        2 => 360.0,
        3 => 365.0,
        1 if a.year == b.year => f64::from(337 + month_length(a.year, 2)),
        1 if b.year == a.year + 1 && (b.month, b.day) <= (a.month, a.day) => {
            let leap = (a.month <= 2 && month_length(a.year, 2) == 29)
                || ((b.month, b.day) >= (2, 29) && month_length(b.year, 2) == 29);
            if leap {
                366.0
            } else {
                365.0
            }
        }
        1 => {
            // Long spans use the mean length of all calendar years touched.
            let days = normalized_day(b.year + 1, 1, 1)? - month_start(a.year, 1)?;
            f64::from(days) / f64::from(b.year - a.year + 1)
        }
        _ => return Err(ERR_NUM.into()),
    };
    Ok(f64::from(end - start) / denominator)
}

pub(super) fn evaluate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    let name = name.strip_prefix("_XLFN.").unwrap_or(name);
    let arity = match name {
        "TODAY" | "NOW" => 0..=0,
        "DAY" | "MONTH" | "YEAR" | "DATEVALUE" | "HOUR" | "MINUTE" | "SECOND" | "TIMEVALUE"
        | "ISOWEEKNUM" => 1..=1,
        "WEEKDAY" | "WEEKNUM" => 1..=2,
        "DAYS" | "EDATE" | "EOMONTH" => 2..=2,
        "DAYS360" | "YEARFRAC" | "NETWORKDAYS" | "WORKDAY" => 2..=3,
        "NETWORKDAYS.INTL" | "WORKDAY.INTL" => 2..=4,
        "DATE" | "TIME" | "DATEDIF" => 3..=3,
        _ => return Value::error(ERR_NAME),
    };
    if !arity.contains(&args.len()) {
        return Value::error(ERR_VALUE);
    }
    match calculate(name, args, ctx) {
        Ok(n) => Value::Number(n),
        Err(error) => Value::Error(error),
    }
}

fn calculate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Calculation<f64> {
    let system = ctx.workbook.date_system();
    let mut args = args.into_iter();
    let mut next = || args.next().unwrap_or(Value::Empty);
    match name {
        "NOW" | "TODAY" => {
            let reading = *ctx
                .budget
                .clock_sample
                .get_or_insert_with(|| ctx.workbook.clock_sample());
            if !(f64::from(system.epoch())..f64::from(MAX_DAY + 1)).contains(&reading) {
                return Err(ERR_NUM.into());
            }
            let now = reading - f64::from(system.epoch());
            Ok(if name == "NOW" { now } else { now.floor() })
        }
        "DATE" => {
            let mut year = integer(next())?;
            if !(0..=9999).contains(&year) {
                return Err(ERR_NUM.into());
            }
            if year < 1900 {
                year += 1900;
            }
            system.output(normalized_day(year, integer(next())?, integer(next())?)?)
        }
        "DATEVALUE" | "TIMEVALUE" => {
            let (date, time) = parse_datetime(&next().coerce_text()?)?;
            if name == "DATEVALUE" {
                system.output(date.ok_or(ERR_VALUE)?)
            } else {
                time.ok_or_else(|| ERR_VALUE.to_owned())
            }
        }
        "YEAR" | "MONTH" | "DAY" => {
            let date = Date::split(system.day(next())?)?;
            Ok(f64::from(match name {
                "YEAR" => date.year,
                "MONTH" => date.month,
                _ => date.day,
            }))
        }
        "TIME" => {
            let (h, m, s) = (integer(next())?, integer(next())?, integer(next())?);
            if h.abs().max(m.abs()).max(s.abs()) > 32767 {
                return Err(ERR_NUM.into());
            }
            let seconds = h * 3600 + m * 60 + s;
            if seconds < 0 {
                return Err(ERR_NUM.into());
            }
            Ok(f64::from(seconds % 86400) / SECONDS)
        }
        "HOUR" | "MINUTE" | "SECOND" => {
            let seconds = (system.serial(next())?.fract() * SECONDS).round() as i32 % 86400;
            Ok(f64::from(match name {
                "HOUR" => seconds / 3600,
                "MINUTE" => seconds / 60 % 60,
                _ => seconds % 60,
            }))
        }
        "WEEKDAY" | "WEEKNUM" | "ISOWEEKNUM" => {
            let day = system.day(next())?;
            let kind = match next() {
                _ if name == "ISOWEEKNUM" => 21,
                Value::Empty => 1,
                value => integer(value)?,
            };
            week(name, day, kind)
        }
        "DAYS" => Ok(f64::from(system.day(next())? - system.day(next())?)),
        "EDATE" | "EOMONTH" => {
            let date = Date::split(system.day(next())?)?;
            let month = date.month + integer(next())?;
            let first = normalized_day(date.year, month, 1)?;
            let last = normalized_day(date.year, month + 1, 1)? - 1;
            system.output(if name == "EOMONTH" {
                last
            } else {
                (first + date.day - 1).min(last)
            })
        }
        "DATEDIF" | "DAYS360" | "YEARFRAC" => {
            let start = system.day(next())?;
            let end = system.day(next())?;
            match name {
                "DATEDIF" => Ok(f64::from(datedif(start, end, &next().coerce_text()?)?)),
                "DAYS360" => Ok(f64::from(days360(
                    Date::split(start)?,
                    Date::split(end)?,
                    next().coerce_bool()?,
                ))),
                _ => yearfrac(start, end, integer(next())?),
            }
        }
        "NETWORKDAYS" | "NETWORKDAYS.INTL" | "WORKDAY" | "WORKDAY.INTL" => {
            let start = system.day(next())?;
            let network = name.starts_with("NETWORK");
            let arg = if network {
                system.day(next())?
            } else {
                integer(next())?
            };
            let mask = weekend(if name.ends_with(".INTL") {
                next()
            } else {
                Value::Empty
            })?;
            let calendar = WorkCalendar::new(mask, next(), ctx)?;
            if network {
                let count = calendar.count(start.min(arg), start.max(arg));
                Ok(f64::from(if start > arg { -count } else { count }))
            } else {
                system.output(calendar.advance(start, arg, system.epoch())?)
            }
        }
        _ => Err(ERR_NAME.into()),
    }
}
