//! Excel serial dates. Calendar constructors default to the 1900 system.
//!
//! Calendar conversions here use the 1900 epoch. For workbook serials use
//! [`Workbook::serial_day`](crate::Workbook::serial_day). Worksheet functions
//! apply the same workbook date system in `functions_x13`.
//! Serial 60 is Excel's fictitious 1900-02-29: it stays representable as a
//! serial but has no calendar date, so `to_ymd` returns `None`.

use crate::error::{Error, Result};

/// Excel's maximum serial for 9999-12-31 in the 1900 system.
const MAX_SERIAL: i64 = 2_958_465;

/// A finite serial value with its workbook date base.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ExcelDate {
    serial: f64,
    // None denotes an unbound raw serial, interpreted on assignment.
    date1904: Option<bool>,
}

impl ExcelDate {
    /// Wrap a raw serial. Cell assignment binds it to the workbook epoch.
    /// Standalone calendar methods assume 1900. Calendar validity is reported by
    /// [`ExcelDate::to_ymd`]; readers may hold serials outside 1900..=9999
    /// when a date-formatted cell contains one, without inventing a date.
    pub fn from_serial(serial: f64) -> Result<Self> {
        if !serial.is_finite() {
            return Err(Error::Invalid(format!(
                "date serial must be finite, got {serial}"
            )));
        }
        Ok(Self {
            serial,
            date1904: None,
        })
    }

    /// Build a date from a Gregorian calendar day in 1900..=9999.
    pub fn from_ymd(year: i32, month: u32, day: u32) -> Result<Self> {
        validate_ymd(year, month, day)?;
        Ok(Self {
            date1904: Some(false),
            serial: serial_from_ymd(year, month, day) as f64,
        })
    }

    /// Build a date and time from calendar fields in 1900..=9999.
    pub fn from_ymd_hms(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> Result<Self> {
        validate_ymd(year, month, day)?;
        if hour > 23 || minute > 59 || second > 59 {
            return Err(Error::Invalid(format!(
                "time {hour:02}:{minute:02}:{second:02} is outside 00:00:00..=23:59:59"
            )));
        }
        let fraction =
            (f64::from(hour) * 3600.0 + f64::from(minute) * 60.0 + f64::from(second)) / 86_400.0;
        Ok(Self {
            date1904: Some(false),
            serial: serial_from_ymd(year, month, day) as f64 + fraction,
        })
    }

    /// Interpret a raw serial using the specified workbook date system.
    pub fn from_workbook_serial(serial: f64, date1904: bool) -> Result<Self> {
        Ok(Self {
            date1904: Some(date1904),
            ..Self::from_serial(serial)?
        })
    }

    pub(crate) fn in_system(self, date1904: bool) -> Self {
        if self.date1904.is_none() {
            return Self {
                serial: self.serial,
                date1904: Some(date1904),
            };
        }
        if self.date1904 == Some(date1904) {
            return self;
        }
        let serial = if date1904 {
            self.serial - if self.serial < 60.0 { 1461.0 } else { 1462.0 }
        } else {
            self.serial
                + if self.serial < -1401.0 {
                    1461.0
                } else {
                    1462.0
                }
        };
        Self {
            serial,
            date1904: Some(date1904),
        }
    }

    /// The raw Excel serial value.
    pub fn serial(self) -> f64 {
        self.serial
    }

    /// Calendar day for a serial in 1900..=9999.
    ///
    /// Serial 60 (the fictitious 1900-02-29) and serials outside the
    /// representable range return `None`. A fractional time component is
    /// ignored for the calendar day.
    pub fn to_ymd(self) -> Option<(i32, u32, u32)> {
        let whole = self.in_system(false).serial.floor();
        if !whole.is_finite() || whole < 1.0 || whole > MAX_SERIAL as f64 {
            return None;
        }
        let whole = whole as i64;
        if whole == 60 {
            return None;
        }
        let days = if whole < 60 {
            days_from_civil(1899, 12, 31) + whole
        } else {
            days_from_civil(1899, 12, 30) + whole
        };
        let (year, month, day) = civil_from_days(days);
        if (1900..=9999).contains(&year) {
            Some((year, month, day))
        } else {
            None
        }
    }

    /// True when the serial carries a non-zero time-of-day fraction.
    pub fn has_time(self) -> bool {
        if !self.serial.is_finite() {
            return false;
        }
        (self.serial - self.serial.floor()).abs() > 1e-9
    }

    /// Calendar time rounded to the nearest second. Both the original and
    /// rounded days must have Gregorian representations.
    pub fn to_ymd_hms(self) -> Option<(i32, u32, u32, u32, u32, u32)> {
        let (year, month, day) = self.to_ymd()?;
        let whole = self.serial.floor();
        let total_seconds = ((self.serial - whole) * 86_400.0).round() as u32;
        if total_seconds == 86_400 {
            let next = Self {
                serial: whole + 1.0,
                ..self
            };
            let (year, month, day) = next.to_ymd()?;
            return Some((year, month, day, 0, 0, 0));
        }
        Some((
            year,
            month,
            day,
            total_seconds / 3600,
            (total_seconds % 3600) / 60,
            total_seconds % 60,
        ))
    }
}

pub(crate) fn is_leap(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

pub(crate) fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn validate_ymd(year: i32, month: u32, day: u32) -> Result<()> {
    if !(1900..=9999).contains(&year) {
        return Err(Error::Invalid(format!(
            "year {year} is outside the 1900 date system range 1900..=9999"
        )));
    }
    if !(1..=12).contains(&month) {
        return Err(Error::Invalid(format!("month {month} is outside 1..=12")));
    }
    let limit = days_in_month(year, month);
    if day == 0 || day > limit {
        return Err(Error::Invalid(format!(
            "{year}-{month:02}-{day:02} is not a calendar day"
        )));
    }
    Ok(())
}

fn serial_from_ymd(year: i32, month: u32, day: u32) -> i64 {
    let days = days_from_civil(year, month, day);
    if year < 1900 || (year == 1900 && month < 3) {
        days - days_from_civil(1899, 12, 31)
    } else {
        days - days_from_civil(1899, 12, 30)
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let year = i64::from(year) - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (i64::from(month) + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    (year as i32, month as u32, day as u32)
}

pub(crate) fn parse_iso_date(raw: &str) -> Option<ExcelDate> {
    let bytes = raw.as_bytes();
    let parse_digits = |range: std::ops::Range<usize>| -> Option<u32> {
        let slice = bytes.get(range)?;
        if !slice.iter().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let text = std::str::from_utf8(slice).ok()?;
        text.parse::<u32>().ok()
    };
    if bytes.len() < 10 {
        return None;
    }
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let year = parse_digits(0..4)?;
    let month = parse_digits(5..7)?;
    let day = parse_digits(8..10)?;
    let year = i32::try_from(year).ok()?;
    if bytes.len() == 10 {
        return ExcelDate::from_ymd(year, month, day).ok();
    }
    if bytes.len() == 19 {
        let separator = bytes.get(10).copied()?;
        if separator != b' ' && separator != b'T' {
            return None;
        }
        if bytes.get(13) != Some(&b':') || bytes.get(16) != Some(&b':') {
            return None;
        }
        let hour = parse_digits(11..13)?;
        let minute = parse_digits(14..16)?;
        let second = parse_digits(17..19)?;
        return ExcelDate::from_ymd_hms(year, month, day, hour, minute, second).ok();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_serials_match_the_1900_system() {
        let cases = [
            (1.0, Some((1900, 1, 1))),
            (59.0, Some((1900, 2, 28))),
            (60.0, None),
            (61.0, Some((1900, 3, 1))),
            (25_569.0, Some((1970, 1, 1))),
            (46_379.0, Some((2026, 12, 23))),
            (2_958_465.0, Some((9999, 12, 31))),
            (0.0, None),
            (2_958_466.0, None),
        ];
        for (serial, expected) in cases {
            let date = ExcelDate::from_serial(serial);
            assert!(date.is_ok(), "serial {serial} must be constructible");
            if let Ok(date) = date {
                assert_eq!(date.to_ymd(), expected, "serial {serial}");
            }
        }
    }

    #[test]
    fn ymd_and_serial_round_trip() {
        let days = [
            (1900, 1, 1),
            (1900, 2, 28),
            (1900, 3, 1),
            (2000, 2, 29),
            (2024, 2, 29),
            (2026, 12, 23),
            (9999, 12, 31),
        ];
        for (year, month, day) in days {
            let date = ExcelDate::from_ymd(year, month, day);
            assert!(date.is_ok(), "{year}-{month}-{day} must be accepted");
            if let Ok(date) = date {
                assert_eq!(date.to_ymd(), Some((year, month, day)));
                assert!(!date.has_time());
            }
        }
        assert!(ExcelDate::from_ymd(1900, 2, 29).is_err());
        assert!(ExcelDate::from_ymd(2023, 2, 29).is_err());
        assert!(ExcelDate::from_ymd(1899, 12, 31).is_err());
        assert!(ExcelDate::from_ymd(10_000, 1, 1).is_err());
        assert!(ExcelDate::from_serial(f64::NAN).is_err());
        assert!(ExcelDate::from_serial(f64::INFINITY).is_err());
    }

    #[test]
    fn datetime_keeps_date_and_fraction() {
        let date = ExcelDate::from_ymd_hms(2026, 12, 23, 12, 30, 0);
        assert!(date.is_ok());
        if let Ok(date) = date {
            assert_eq!(date.to_ymd(), Some((2026, 12, 23)));
            assert!(date.has_time());
            assert_eq!(date.to_ymd_hms(), Some((2026, 12, 23, 12, 30, 0)));
            assert!((date.serial() - 46_379.520_833_333_336).abs() < 1e-9);
        }
    }

    #[test]
    fn rounding_to_midnight_requires_a_real_calendar_day() -> Result<()> {
        assert_eq!(
            ExcelDate::from_serial(59.999_99)?.to_ymd_hms(),
            Some((1900, 2, 28, 23, 59, 59))
        );
        assert_eq!(
            ExcelDate::from_workbook_serial(59.999_999, true)?.to_ymd_hms(),
            Some((1904, 3, 1, 0, 0, 0))
        );
        for (serial, date1904) in [
            (59.999_999, false),
            (60.999_999, false),
            (2_958_465.999_999, false),
            (2_957_003.999_999, true),
        ] {
            let date = ExcelDate::from_workbook_serial(serial, date1904)?;
            assert_eq!(date.to_ymd_hms(), None, "{date:?}");
        }
        Ok(())
    }

    #[test]
    fn invalid_time_fields_and_months_are_rejected_with_precise_errors() {
        for (hour, minute, second, expected) in [
            (24, 0, 0, "time 24:00:00 is outside 00:00:00..=23:59:59"),
            (0, 60, 0, "time 00:60:00 is outside 00:00:00..=23:59:59"),
            (0, 0, 60, "time 00:00:60 is outside 00:00:00..=23:59:59"),
        ] {
            let error = ExcelDate::from_ymd_hms(2026, 12, 23, hour, minute, second)
                .expect_err("invalid time must be rejected");
            assert!(error.is_invalid());
            assert_eq!(
                error.to_string(),
                format!("invalid spreadsheet package: {expected}")
            );
        }
        let error = ExcelDate::from_ymd(2026, 13, 1).expect_err("month 13 must be rejected");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: month 13 is outside 1..=12"
        );
        let error = ExcelDate::from_ymd(2026, 0, 1).expect_err("month 0 must be rejected");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: month 0 is outside 1..=12"
        );
        assert_eq!(days_in_month(2024, 13), 0);
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2025, 2), 28);
    }

    #[test]
    fn non_finite_serials_cannot_report_time_and_fail_value_validation() {
        let nan = ExcelDate {
            serial: f64::NAN,
            date1904: Some(false),
        };
        assert!(!nan.has_time());
        assert_eq!(nan.to_ymd(), None);
        assert_eq!(nan.to_ymd_hms(), None);
        let negative = ExcelDate {
            date1904: Some(false),
            serial: f64::NEG_INFINITY,
        };
        assert!(!negative.has_time());
        let error = crate::value::CellValue::Date(ExcelDate {
            date1904: Some(false),
            serial: f64::INFINITY,
        })
        .validate()
        .expect_err("non-finite date serial must fail validation");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: date serial must be finite"
        );
    }

    #[test]
    fn civil_conversion_handles_dates_before_the_unix_epoch() {
        let (year, month, day) = civil_from_days(-719_469);
        assert!(year <= 0, "expected a year before 1 CE, got {year}");
        assert_eq!(days_from_civil(year, month, day), -719_469);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }
}
