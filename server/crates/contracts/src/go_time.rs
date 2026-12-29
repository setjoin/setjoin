//! Go's `time.Parse(time.RFC3339, value)`, with Go's exact error text.
//!
//! Go tries a fast path and, when it declines, walks the layout
//! `2006-01-02T15:04:05Z07:00` element by element. Both accept the same inputs;
//! the walk is what words the error, so it is reproduced here: a malformed
//! element reports `cannot parse "<rest>" as "<element>"`, an out-of-range one
//! `: <field> out of range`, and trailing text `: extra text: "<rest>"`.
use jiff::{SignedDuration, Timestamp};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecondsFormat {
    Secs,
    Millis,
    Micros,
    Nanos,
    AutoSi,
}

/// A Go-compatible RFC 3339 instant preserving its original UTC offset seconds,
/// including Go's accepted `±24:00`..`±24:60` offsets that `jiff::tz::Offset`
/// rejects (#220).
#[derive(Clone, Copy, Debug)]
pub struct GoTime {
    utc: Timestamp,
    offset_secs: i32,
}

impl PartialEq for GoTime {
    fn eq(&self, other: &Self) -> bool {
        self.utc == other.utc
    }
}

impl Eq for GoTime {}

impl PartialOrd for GoTime {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for GoTime {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.utc.cmp(&other.utc)
    }
}

impl GoTime {
    pub fn utc(&self) -> Timestamp {
        self.utc
    }

    pub fn signed_duration_since(&self, rhs: Self) -> SignedDuration {
        self.utc.duration_since(rhs.utc)
    }

    pub fn to_rfc3339_opts(self, secform: SecondsFormat, use_z: bool) -> String {
        format_wall_rfc3339(self.utc, self.offset_secs, secform, use_z)
    }
}

/// Parse strict RFC 3339 text into `(civil DateTime, fixed Offset, UTC Timestamp)`.
pub fn parse_rfc3339_jiff(
    raw: &str,
) -> Option<(jiff::civil::DateTime, jiff::tz::Offset, Timestamp)> {
    let parts = crate::rfc3339::parse_strict(raw)?;
    let offset = jiff::tz::Offset::from_seconds(parts.offset_secs).ok()?;
    let dt = jiff::civil::DateTime::new(
        parts.year,
        parts.month,
        parts.day,
        parts.hour,
        parts.minute,
        parts.second,
        parts.nanosecond,
    )
    .ok()?;
    let ts = offset.to_timestamp(dt).ok()?;
    Some((dt, offset, ts))
}

fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

const LAYOUT: &str = "2006-01-02T15:04:05Z07:00";

fn failure(value: &str, element: &str, rest: &str) -> String {
    format!(
        "parsing time {} as {}: cannot parse {} as {}",
        quote(value),
        quote(LAYOUT),
        quote(rest),
        quote(element)
    )
}

fn digit(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(u8::is_ascii_digit)
}

fn two_leading_digits(bytes: &[u8]) -> Option<i64> {
    let [tens, ones, ..] = *bytes else {
        return None;
    };
    (tens.is_ascii_digit() && ones.is_ascii_digit())
        .then(|| i64::from(tens - b'0') * 10 + i64::from(ones - b'0'))
}

/// Go's `getnum`: one or two digits (two when `fixed`).
fn number(s: &str, fixed: bool) -> Option<(i64, &str)> {
    let bytes = s.as_bytes();
    if let Some(value) = two_leading_digits(bytes) {
        return Some((value, &s[2..]));
    }
    (!fixed && digit(bytes, 0)).then(|| (i64::from(bytes[0] - b'0'), &s[1..]))
}

pub fn parse_rfc3339(value: &str) -> Result<GoTime, String> {
    let range = |field: &str| format!("parsing time {}: {field} out of range", quote(value));
    let mut rest = value;
    // 2006
    let b = rest.as_bytes();
    if rest.len() < 4 || !digit(b, 0) || !(1..4).all(|i| digit(b, i)) {
        return Err(failure(value, "2006", rest));
    }
    let year: i32 = rest[..4]
        .parse()
        .map_err(|_| failure(value, "2006", rest))?;
    rest = &rest[4..];
    let take = |prefix: char, element: &str, fixed: bool, rest: &mut &str| {
        let current = *rest;
        let after = match current.strip_prefix(prefix) {
            Some(after) => after,
            None => return Err(failure(value, &prefix.to_string(), current)),
        };
        match number(after, fixed) {
            Some((n, tail)) => {
                *rest = tail;
                Ok(n)
            }
            None => Err(failure(value, element, after)),
        }
    };
    let month = take('-', "01", true, &mut rest)?;
    if !(1..=12).contains(&month) {
        return Err(range("month"));
    }
    let day = take('-', "02", true, &mut rest)?;
    let hour = take('T', "15", false, &mut rest)?;
    if hour >= 24 {
        return Err(range("hour"));
    }
    let minute = take(':', "04", true, &mut rest)?;
    if minute >= 60 {
        return Err(range("minute"));
    }
    let second = take(':', "05", true, &mut rest)?;
    if second >= 60 {
        return Err(range("second"));
    }
    let mut nanos: i64 = 0;
    let b = rest.as_bytes();
    if rest.len() >= 2 && matches!(b[0], b'.' | b',') && digit(b, 1) {
        let mut n = 2;
        while digit(b, n) {
            n += 1;
        }
        let digits = &rest[1..n.min(10)];
        nanos = digits.parse::<i64>().unwrap_or(0) * 10_i64.pow((9 - digits.len()) as u32);
        rest = &rest[n..];
    }
    // Z07:00
    let offset = if let Some(after) = rest.strip_prefix('Z') {
        rest = after;
        0
    } else {
        let b = rest.as_bytes();
        if b.len() < 6 || b[3] != b':' {
            return Err(failure(value, "Z07:00", rest));
        }
        let (Some(hr), Some(mi)) = (two_leading_digits(&b[1..3]), two_leading_digits(&b[4..6]))
        else {
            return Err(failure(value, "Z07:00", rest));
        };
        if hr > 24 {
            return Err(range("time zone offset hour"));
        }
        if mi > 60 {
            return Err(range("time zone offset minute"));
        }
        let seconds = (hr * 60 + mi) * 60;
        let signed = match b[0] {
            b'+' => seconds,
            b'-' => -seconds,
            _ => return Err(failure(value, "Z07:00", rest)),
        };
        rest = &rest[6..];
        signed
    };
    if !rest.is_empty() {
        return Err(format!(
            "parsing time {}: extra text: {}",
            quote(value),
            quote(rest)
        ));
    }
    let days = jiff::civil::Date::new(year as i16, month as i8, 1)
        .map_or(0, |d| i64::from(d.days_in_month()));
    if day < 1 || day > days {
        return Err(format!("parsing time {}: day out of range", quote(value)));
    }
    let dt = jiff::civil::Date::new(year as i16, month as i8, day as i8)
        .map(|d| d.at(hour as i8, minute as i8, second as i8, nanos as i32))
        .map_err(|_| failure(value, "2006", value))?;
    // A local clock reading can exceed Timestamp::MAX while its instant still fits.
    let utc = dt
        .checked_sub(SignedDuration::from_secs(offset))
        .and_then(|utc| jiff::tz::Offset::UTC.to_timestamp(utc))
        .map_err(|_| {
            if jiff::tz::Offset::UTC.to_timestamp(dt).is_err() {
                failure(value, "2006", value)
            } else {
                range("year")
            }
        })?;
    Ok(GoTime {
        utc,
        offset_secs: offset as i32,
    })
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m, d)
}

fn format_wall_rfc3339(
    utc: Timestamp,
    offset_secs: i32,
    secform: SecondsFormat,
    use_z: bool,
) -> String {
    let raw_nanos = utc.subsec_nanosecond();
    let (floor_secs, nanos) = if raw_nanos < 0 {
        (utc.as_second() - 1, (raw_nanos + 1_000_000_000) as u32)
    } else {
        (utc.as_second(), raw_nanos as u32)
    };
    let total_secs = floor_secs.saturating_add(i64::from(offset_secs));
    let days = total_secs.div_euclid(86_400);
    let rem = total_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let mut out = if year < 0 {
        format!(
            "-{:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}",
            year.unsigned_abs()
        )
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}")
    };
    match secform {
        SecondsFormat::Secs => {}
        SecondsFormat::Millis => out.push_str(&format!(".{:03}", nanos / 1_000_000)),
        SecondsFormat::Micros => out.push_str(&format!(".{:06}", nanos / 1_000)),
        SecondsFormat::Nanos => out.push_str(&format!(".{nanos:09}")),
        SecondsFormat::AutoSi => {
            if nanos != 0 {
                let mut fraction = format!("{nanos:09}");
                while fraction.ends_with('0') {
                    fraction.pop();
                }
                out.push('.');
                out.push_str(&fraction);
            }
        }
    }
    if offset_secs == 0 && use_z {
        out.push('Z');
    } else {
        let (sign, abs) = if offset_secs < 0 {
            ('-', -offset_secs)
        } else {
            ('+', offset_secs)
        };
        out.push_str(&format!("{sign}{:02}:{:02}", abs / 3600, (abs % 3600) / 60));
    }
    out
}

/// Go's `time.Time.MarshalJSON` (RFC 3339 with trimmed fractional seconds).
pub fn format_rfc3339_nano(time: &GoTime) -> String {
    format_wall_rfc3339(time.utc, time.offset_secs, SecondsFormat::AutoSi, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digit_pairs_require_two_ascii_digits() {
        assert_eq!(two_leading_digits(b"07"), Some(7));
        assert_eq!(two_leading_digits(b"59:"), Some(59));
        for bytes in [b"".as_slice(), b"0", b"A0", b"0B", "四".as_bytes()] {
            assert_eq!(two_leading_digits(bytes), None);
        }
    }

    #[test]
    fn go_error_text_for_the_common_failures() {
        assert_eq!(
            parse_rfc3339("not-a-date").unwrap_err(),
            "parsing time \"not-a-date\" as \"2006-01-02T15:04:05Z07:00\": cannot parse \"not-a-date\" as \"2006\""
        );
        assert_eq!(
            parse_rfc3339("2026-13-01T00:00:00Z").unwrap_err(),
            "parsing time \"2026-13-01T00:00:00Z\": month out of range"
        );
        assert_eq!(
            parse_rfc3339("2026-02-30T00:00:00Z").unwrap_err(),
            "parsing time \"2026-02-30T00:00:00Z\": day out of range"
        );
        assert_eq!(
            parse_rfc3339("2026-02-03T00:00:00Zjunk").unwrap_err(),
            "parsing time \"2026-02-03T00:00:00Zjunk\": extra text: \"junk\""
        );
        assert_eq!(
            parse_rfc3339("2026-02-03T00:00:00").unwrap_err(),
            "parsing time \"2026-02-03T00:00:00\" as \"2006-01-02T15:04:05Z07:00\": cannot parse \"\" as \"Z07:00\""
        );
    }

    #[test]
    fn accepted_forms_marshal_like_go() {
        let t = parse_rfc3339("2026-02-03T04:05:06.5+00:00").unwrap();
        assert_eq!(format_rfc3339_nano(&t), "2026-02-03T04:05:06.5Z");
        let t = parse_rfc3339("2026-02-03T04:05:06+02:30").unwrap();
        assert_eq!(format_rfc3339_nano(&t), "2026-02-03T04:05:06+02:30");
    }

    #[test]
    fn accepts_go_24h_offsets_without_local_workarounds() {
        let plus24 = parse_rfc3339("2026-02-03T04:05:06+24:00").unwrap();
        let minus24 = parse_rfc3339("2026-02-01T04:05:06-24:00").unwrap();
        assert_eq!(plus24, minus24);
        assert_eq!(
            plus24
                .utc()
                .to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%Y-%m-%dT%H:%M:%S+00:00")
                .to_string(),
            "2026-02-02T04:05:06+00:00"
        );
        assert_eq!(format_rfc3339_nano(&plus24), "2026-02-03T04:05:06+24:00");
        assert_eq!(
            plus24.to_rfc3339_opts(SecondsFormat::Secs, true),
            "2026-02-03T04:05:06+24:00"
        );

        let edge = parse_rfc3339("2026-02-03T04:05:06+24:60").unwrap();
        assert_eq!(
            edge.utc()
                .to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%Y-%m-%dT%H:%M:%S+00:00")
                .to_string(),
            "2026-02-02T03:05:06+00:00"
        );
        assert_eq!(
            plus24.signed_duration_since(edge),
            SignedDuration::from_hours(1)
        );
    }

    #[test]
    fn positive_offsets_round_trip_at_the_last_representable_instant() {
        for raw in [
            "9999-12-30T23:00:00.999999999+01:00",
            "9999-12-31T22:00:00.999999999+24:00",
        ] {
            let time = parse_rfc3339(raw).unwrap();
            assert_eq!(time.utc(), Timestamp::MAX);
            assert_eq!(format_rfc3339_nano(&time), raw);
        }
        assert!(parse_rfc3339("9999-12-30T23:00:01+01:00").is_err());
        assert!(parse_rfc3339("9999-12-31T22:00:01+24:00").is_err());
    }

    #[test]
    fn boundary_offset_overflow_does_not_panic() {
        assert!(parse_rfc3339("9999-12-30T21:00:00Z").is_ok());
        assert!(parse_rfc3339("9999-12-30T21:00:00-02:00").is_err());
        assert!(parse_rfc3339("9999-12-31T23:59:59-01:00").is_err());
        assert!(parse_rfc3339("0000-01-01T00:00:00+01:00").is_ok());
        let plus = GoTime {
            utc: Timestamp::MAX,
            offset_secs: 86_400,
        };
        assert_eq!(
            plus.to_rfc3339_opts(SecondsFormat::Secs, true),
            "9999-12-31T22:00:00+24:00"
        );
        assert_eq!(
            format_rfc3339_nano(&plus),
            "9999-12-31T22:00:00.999999999+24:00"
        );
    }

    #[test]
    fn pre_1970_fractional_timestamps_format_accurately() {
        let t1 = parse_rfc3339("1969-12-31T23:59:59.25Z").unwrap();
        assert_eq!(format_rfc3339_nano(&t1), "1969-12-31T23:59:59.25Z");
        assert_eq!(
            t1.to_rfc3339_opts(SecondsFormat::Millis, true),
            "1969-12-31T23:59:59.250Z"
        );
        let t2 = parse_rfc3339("1960-01-01T00:00:00.5+02:30").unwrap();
        assert_eq!(format_rfc3339_nano(&t2), "1960-01-01T00:00:00.5+02:30");
    }
}
