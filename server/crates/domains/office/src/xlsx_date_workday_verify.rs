//! X13 Stage A (#1087). Independent expected results for already-coerced
//! whole-day arguments in the Excel 1900 system. No workbook or clock access.
#![forbid(unsafe_code)]

/// Serial zero is January day zero. The last day is 9999-12-31.
pub const MAX_SERIAL: i32 = 2_958_465;
/// Applied before removing duplicate and weekend holidays.
pub const MAX_HOLIDAYS: usize = 65_536;

/// Compare the entire result, including the Excel error literal.
pub type Calculation = Result<i32, &'static str>;
const NUM: &str = "#NUM!";
const VALUE: &str = "#VALUE!";

fn serial(day: i32) -> Calculation {
    (0..=MAX_SERIAL).contains(&day).then_some(day).ok_or(NUM)
}

// Count Gregorian leap days through the previous year, then include serial
// 60 once for every year after 1900. Only called for years 1899..=10000.
fn january_first(year: i32) -> i32 {
    let leaps = |y: i32| y / 4 - y / 100 + y / 400;
    1 + (year - 1900) * 365 + leaps(year - 1) - leaps(1899) + i32::from(year > 1900)
}

fn month_length(year: i32, month: i32) -> i32 {
    match month {
        2 if year == 1900 => 29, // Excel's fictitious February 29
        2 if year % 400 == 0 || (year % 4 == 0 && year % 100 != 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn month_start(year: i32, month: i32) -> i32 {
    january_first(year) + (1..month).map(|m| month_length(year, m)).sum::<i32>()
}

// Allow the adjacent months for boundary expressions such as DATE(9999,13,0).
fn normalize_month(year: i32, month: i32) -> Result<(i32, i32), &'static str> {
    let index = month.checked_sub(1).ok_or(NUM)?;
    let target = (year + index.div_euclid(12), index.rem_euclid(12) + 1);
    ((1899, 12)..=(10000, 1))
        .contains(&target)
        .then_some(target)
        .ok_or(NUM)
}

/// DATE normalizes month and day overflow, including day zero.
pub fn date(year: i32, month: i32, day: i32) -> Calculation {
    let year = match year {
        0..=1899 => year + 1900,
        1900..=9999 => year,
        _ => return Err(NUM),
    };
    let (year, month) = normalize_month(year, month)?;
    serial((month_start(year, month) - 1).checked_add(day).ok_or(NUM)?)
}

struct Date {
    year: i32,
    month: i32,
    day: i32,
}

fn split(day: i32) -> Result<Date, &'static str> {
    serial(day)?;
    let (mut year, mut upper) = (1900, 10000);
    while upper - year > 1 {
        let mid = (year + upper) / 2;
        if january_first(mid) <= day {
            year = mid;
        } else {
            upper = mid;
        }
    }
    let mut day = day - january_first(year) + 1;
    for month in 1..=12 {
        let length = month_length(year, month);
        if day <= length {
            return Ok(Date { year, month, day });
        }
        day -= length;
    }
    Err(NUM)
}

/// DATEDIF accepts complete intervals and their case-insensitive residual units.
pub fn datedif(start: i32, end: i32, unit: &str) -> Calculation {
    if start > end || unit.len() > 2 {
        return Err(NUM);
    }
    let a = split(start)?;
    let b = split(end)?;
    let borrow = b.day < a.day;
    let months = (b.year - a.year) * 12 + b.month - a.month - i32::from(borrow);
    match unit.to_ascii_uppercase().as_str() {
        "Y" => Ok(months / 12),
        "M" => Ok(months),
        "D" => Ok(end - start),
        "YM" => Ok(months % 12),
        "YD" => Ok(end - date(a.year + months / 12, a.month, a.day)?),
        // MD borrows the actual previous month length, even for a start
        // day of 31 following a short month. Do not clamp as EDATE does.
        "MD" if borrow => {
            let (year, month) = normalize_month(b.year, b.month - 1)?;
            Ok(b.day + month_length(year, month) - a.day)
        }
        "MD" => Ok(b.day - a.day),
        _ => Err(NUM),
    }
}

fn shift_month(start: i32, months: i32, month_end: bool) -> Calculation {
    let from = split(start)?;
    let (year, month) = normalize_month(from.year, from.month.checked_add(months).ok_or(NUM)?)?;
    let last = month_length(year, month);
    let day = if month_end { last } else { from.day.min(last) };
    serial(month_start(year, month) + day - 1)
}

/// EDATE clamps the starting day to the last day in the destination month.
pub fn edate(start: i32, months: i32) -> Calculation {
    shift_month(start, months, false)
}

/// EOMONTH returns the last day of the destination month.
pub fn eomonth(start: i32, months: i32) -> Calculation {
    shift_month(start, months, true)
}

// Monday = 0. Excel's sequence runs continuously through serial 60 (Wednesday).
fn weekday(day: i32) -> i32 {
    (day - 2).rem_euclid(7)
}

/// WEEKNUM type 1 starts on Sunday, 2 on Monday, 11..=17 on Monday
/// through Sunday respectively. Type 21 selects ISO week numbering.
pub fn weeknum(day: i32, return_type: i32) -> Calculation {
    let first = match return_type {
        1 => 6,
        2 => 0,
        11..=17 => return_type - 11,
        21 => return isoweeknum(day),
        _ => return Err(NUM),
    };
    let jan = january_first(split(day)?.year);
    Ok(1 + (day - jan + (weekday(jan) - first).rem_euclid(7)) / 7)
}

/// ISOWEEKNUM assigns each Monday-based week to the year of its Thursday.
pub fn isoweeknum(day: i32) -> Calculation {
    let year = split(day)?.year;
    let thursday = day + 3 - weekday(day);
    let iso_year = if thursday < january_first(year) {
        year - 1
    } else if thursday >= january_first(year + 1) {
        year + 1
    } else {
        year
    };
    Ok(1 + (thursday - january_first(iso_year)) / 7)
}

/// Excel INTL weekend argument. Mask bits run Monday through Sunday,
/// with '1' excluding that weekday. Codes 1..=7 and 11..=17 are numeric.
#[derive(Clone, Copy, Debug)]
pub enum Weekend<'a> {
    Mask(&'a str),
    Code(i32),
}

impl Weekend<'_> {
    fn bits(self) -> Result<u8, &'static str> {
        match self {
            Self::Mask(mask) => {
                if mask.len() != 7 || mask == "1111111" {
                    return Err(VALUE);
                }
                let mut bits = 0;
                for (i, byte) in mask.bytes().enumerate() {
                    match byte {
                        b'0' => (),
                        b'1' => bits |= 1 << i,
                        _ => return Err(VALUE),
                    }
                }
                Ok(bits)
            }
            Self::Code(code @ 1..=7) => Ok((1 << ((code + 4) % 7)) | (1 << ((code + 5) % 7))),
            Self::Code(code @ 11..=17) => Ok(1 << ((code - 5) % 7)),
            Self::Code(_) => Err(NUM),
        }
    }
}

struct Calendar {
    weekend: u8,
    holidays: Vec<i32>,
}

impl Calendar {
    fn new(weekend: Weekend<'_>, holidays: &[i32]) -> Result<Self, &'static str> {
        let weekend = weekend.bits()?;
        if holidays.len() > MAX_HOLIDAYS {
            return Err(NUM);
        }
        let mut calendar = Self {
            weekend,
            holidays: Vec::with_capacity(holidays.len()),
        };
        for &day in holidays {
            if calendar.is_weekday(serial(day)?) {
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

    // Workdays in [0, boundary). Every partial week starts on serial
    // zero's weekday, so only the remainder needs individual checks.
    fn before(&self, boundary: i32) -> i32 {
        let whole = boundary / 7 * (7 - self.weekend.count_ones() as i32);
        let extra = (0..boundary % 7).filter(|&d| self.is_weekday(d)).count();
        let excluded = self.holidays.partition_point(|&d| d < boundary);
        whole + extra as i32 - excluded as i32
    }
}

/// NETWORKDAYS includes both endpoints and excludes Saturday and Sunday.
pub fn networkdays(start: i32, end: i32, holidays: &[i32]) -> Calculation {
    networkdays_intl(start, end, Weekend::Code(1), holidays)
}

/// NETWORKDAYS.INTL negates the inclusive count when the dates are reversed.
pub fn networkdays_intl(
    start: i32,
    end: i32,
    weekend: Weekend<'_>,
    holidays: &[i32],
) -> Calculation {
    serial(start)?;
    serial(end)?;
    let calendar = Calendar::new(weekend, holidays)?;
    let count = calendar.before(start.max(end) + 1) - calendar.before(start.min(end));
    Ok(if start > end { -count } else { count })
}

/// WORKDAY uses Saturday and Sunday as the weekend.
pub fn workday(start: i32, days: i32, holidays: &[i32]) -> Calculation {
    workday_intl(start, days, Weekend::Code(1), holidays)
}

/// WORKDAY.INTL excludes the starting day for either direction of travel.
/// A zero shift preserves the input even when it falls on a holiday.
pub fn workday_intl(start: i32, days: i32, weekend: Weekend<'_>, holidays: &[i32]) -> Calculation {
    serial(start)?;
    if !(-MAX_SERIAL..=MAX_SERIAL).contains(&days) {
        return Err(NUM);
    }
    let calendar = Calendar::new(weekend, holidays)?;
    // Find the one-based ordinal of the desired workday. The last workday
    // strictly before start has ordinal before(start).
    let target = match days {
        0 => return Ok(start),
        1.. => calendar.before(start + 1) + days,
        _ => calendar.before(start) + days + 1,
    };
    if target < 1 || target > calendar.before(MAX_SERIAL + 1) {
        return Err(NUM);
    }
    // First day reaching this ordinal, at most 22 probes over the full epoch.
    let (mut lo, mut hi) = (0, MAX_SERIAL);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if calendar.before(mid + 1) < target {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Ok(lo)
}

#[cfg(test)]
mod tests {
    use super::Weekend::{Code, Mask};
    use super::*;

    const MONDAY: i32 = 45_292; // 2024-01-01

    #[test]
    fn date_normalizes_across_the_phantom_day_and_centuries() {
        for (year, month, day, expected) in [
            (0, 1, 0, 0),
            (1900, 1, 1, 1),
            (1900, 2, 28, 59),
            (1900, 2, 29, 60),
            (1900, 3, 0, 60),
            (1900, 3, 1, 61),
            (1900, 2, 30, 61),
            (1904, 1, 1, 1462),
            (100, 2, 29, 36_585),
            (2100, 2, 29, 73_110),
            (2023, 13, 1, MONDAY),
            (2025, 0, -1, 45_625),
            (9999, 12, 31, MAX_SERIAL),
            (9999, 13, 0, MAX_SERIAL),
        ] {
            assert_eq!(date(year, month, day), Ok(expected), "{year}-{month}-{day}");
        }
        assert_eq!(datedif(59, 61, "D"), Ok(2));
        assert_eq!(networkdays(59, 61, &[]), Ok(3));
        assert_eq!(workday(59, 2, &[]), Ok(61));
        assert_eq!(networkdays(1, 1, &[]), Ok(0)); // Excel Sunday
        assert_eq!(networkdays_intl(60, 60, Mask("0010000"), &[]), Ok(0));
    }

    #[test]
    fn date_and_month_shift_bounds() {
        assert_eq!(date(-1, 1, 1), Err("#NUM!"));
        assert_eq!(date(10000, 1, 1), Err(NUM));
        assert_eq!(date(1900, 1, -1), Err(NUM));
        assert_eq!(date(9999, 12, 32), Err(NUM));
        assert_eq!(edate(1, -1), Err(NUM));
        assert_eq!(eomonth(MAX_SERIAL, 1), Err(NUM));
        assert_eq!(eomonth(MAX_SERIAL, 0), Ok(MAX_SERIAL));
        for n in [i32::MIN, i32::MAX] {
            assert_eq!(date(2024, n, 1), Err(NUM));
            assert_eq!(date(2024, 1, n), Err(NUM));
            assert_eq!(edate(31, n), Err(NUM));
            assert_eq!(eomonth(31, n), Err(NUM));
            assert_eq!(workday(31, n, &[]), Err(NUM));
        }
    }

    #[test]
    fn month_shifts_clamp_and_select_month_ends() {
        assert_eq!(edate(0, 0), Ok(0));
        assert_eq!(edate(31, 1), Ok(60));
        assert_eq!(edate(60, 0), Ok(60));
        assert_eq!(eomonth(59, 0), Ok(60));
        assert_eq!(edate(45_382, -1), Ok(45_351)); // March 31 to leap day
        assert_eq!(edate(45_351, -12), Ok(44_985));
        assert_eq!(edate(45_351, 1), Ok(45_380)); // preserve March 29
        assert_eq!(eomonth(45_351, 1), Ok(45_382));
        assert_eq!(eomonth(73_110, -1), Ok(73_109)); // 2100 is common
    }

    #[test]
    fn datedif_complete_and_residual_units() {
        // 2020-12-31 to 2024-02-29
        for (unit, expected) in [
            ("Y", 3),
            ("M", 37),
            ("D", 1155),
            ("MD", 29),
            ("YM", 1),
            ("YD", 60),
        ] {
            assert_eq!(datedif(44_196, 45_351, unit), Ok(expected), "{unit}");
            assert_eq!(datedif(60, 60, unit), Ok(0));
            assert_eq!(datedif(61, 60, unit), Err(NUM));
        }
        assert_eq!(datedif(43_890, 44_255, "y"), Ok(0));
        assert_eq!(datedif(43_890, 44_255, "M"), Ok(11));
        assert_eq!(datedif(44_957, 44_986, "md"), Ok(-2)); // borrow 28 days
        for unit in ["", "Q", "MY", "Y ", "DAYS"] {
            assert_eq!(datedif(0, 1, unit), Err("#NUM!"));
        }
    }

    #[test]
    fn week_starts_and_iso_rollovers() {
        assert_eq!(weeknum(MONDAY + 6, 1), Ok(2));
        assert_eq!(weeknum(MONDAY + 6, 2), Ok(1));
        for kind in 11..=17 {
            let next = MONDAY + if kind == 11 { 7 } else { kind - 11 };
            assert_eq!(weeknum(next - 1, kind), Ok(1));
            assert_eq!(weeknum(next, kind), Ok(2));
        }
        assert_eq!(weeknum(44_197, 2), Ok(1));
        assert_eq!(weeknum(44_197, 21), Ok(53));
        assert_eq!(isoweeknum(44_196), Ok(53));
        assert_eq!(isoweeknum(44_200), Ok(1));
        assert_eq!(isoweeknum(45_656), Ok(1));
        assert_eq!(isoweeknum(MAX_SERIAL), Ok(52));
        assert_eq!(weeknum(1, 3), Err(NUM));
    }

    #[test]
    fn signed_inclusive_counts_and_exclusive_shifts() {
        let mon = MONDAY;
        let holidays = [mon + 4, mon + 1, mon + 1, mon + 5, mon - 7];
        assert_eq!(networkdays(mon, mon + 6, &holidays), Ok(3));
        assert_eq!(networkdays(mon + 6, mon, &holidays), Ok(-3));
        assert_eq!(networkdays(mon, mon, &holidays), Ok(1));
        assert_eq!(networkdays(mon + 1, mon + 1, &holidays), Ok(0));
        assert_eq!(workday(mon, 3, &holidays), Ok(mon + 7));
        assert_eq!(workday(mon + 7, -3, &holidays), Ok(mon));
        assert_eq!(workday(mon + 5, -1, &holidays), Ok(mon + 3));
        assert_eq!(workday(mon + 5, 0, &holidays), Ok(mon + 5));
        assert_eq!(workday(mon + 1, 0, &holidays), Ok(mon + 1));
        assert_eq!(workday_intl(mon, 1, Code(7), &[]), Ok(mon + 1));
        assert_eq!(networkdays_intl(mon, mon + 6, Code(11), &[]), Ok(6));
        assert_eq!(workday_intl(mon, -1, Code(12), &[]), Ok(mon - 1));
    }

    #[test]
    fn every_valid_mask_agrees_with_a_short_calendar_walk() {
        for bits in 0..127 {
            let mask = format!("{bits:07b}");
            let weekend = Mask(&mask);
            let holidays = [MONDAY - 1, MONDAY + 2];
            let open = |offset: i32| {
                let weekday = offset.rem_euclid(7) as usize;
                mask.as_bytes()[weekday] == b'0' && !holidays.contains(&(MONDAY + offset))
            };
            let count = (-8..=10).filter(|&d| open(d)).count() as i32;
            assert_eq!(
                networkdays_intl(MONDAY - 8, MONDAY + 10, weekend, &holidays),
                Ok(count),
                "{mask}"
            );
            for sign in [-1, 1] {
                let third = (1..=28).map(|n| sign * n).filter(|&d| open(d)).nth(2);
                assert_eq!(
                    workday_intl(MONDAY, 3 * sign, weekend, &holidays),
                    third.map(|d| MONDAY + d).ok_or(NUM),
                    "{mask}, {sign}"
                );
            }
        }
    }

    #[test]
    fn invalid_weekends_are_rejected_even_for_zero_shifts() {
        for mask in ["", "000001", "00000110", "00000x1", "1111111"] {
            assert_eq!(networkdays_intl(1, 7, Mask(mask), &[]), Err("#VALUE!"));
            assert_eq!(workday_intl(1, 0, Mask(mask), &[]), Err("#VALUE!"));
        }
        for code in [0, 8, 10, 18, i32::MAX] {
            assert_eq!(workday_intl(1, 1, Code(code), &[]), Err(NUM));
        }
    }

    #[test]
    fn serial_and_holiday_limits_are_checked_before_counting() {
        for day in [-1, MAX_SERIAL + 1] {
            assert_eq!(weeknum(day, 1), Err(NUM));
            assert_eq!(isoweeknum(day), Err(NUM));
            assert_eq!(datedif(day, day, "D"), Err(NUM));
            assert_eq!(edate(day, 0), Err(NUM));
            assert_eq!(eomonth(day, 0), Err(NUM));
            assert_eq!(networkdays(day, 1, &[]), Err(NUM));
            assert_eq!(networkdays(1, day, &[]), Err(NUM));
            assert_eq!(networkdays(1, 7, &[day]), Err(NUM));
            assert_eq!(workday(day, 0, &[]), Err(NUM));
            assert_eq!(workday(1, 0, &[day]), Err(NUM));
        }
        let mut holidays = vec![MONDAY; MAX_HOLIDAYS];
        assert_eq!(networkdays(MONDAY, MONDAY + 1, &holidays), Ok(1));
        holidays.push(MONDAY);
        assert_eq!(networkdays(1, 7, &holidays), Err(NUM));
        assert_eq!(workday(1, 0, &holidays), Err(NUM));
    }

    #[test]
    fn full_epoch_shifts_and_unreachable_workdays() {
        let daily = Mask("0000000");
        assert_eq!(
            networkdays_intl(0, MAX_SERIAL, daily, &[]),
            Ok(MAX_SERIAL + 1)
        );
        assert_eq!(workday_intl(0, MAX_SERIAL, daily, &[]), Ok(MAX_SERIAL));
        assert_eq!(workday_intl(MAX_SERIAL, -MAX_SERIAL, daily, &[]), Ok(0));
        assert_eq!(workday(0, -1, &[]), Err(NUM));
        assert_eq!(workday(MAX_SERIAL, 1, &[]), Err(NUM));
        assert_eq!(workday_intl(0, 1_000_000, Mask("1111110"), &[]), Err(NUM));
    }
}
