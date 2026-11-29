//! Pure std strict RFC 3339 date-time parser shared across server crates.
//!
//! `jiff::fmt::temporal::DateTimeParser` accepts Temporal extensions (time zone
//! annotations `[UTC]`, omitted seconds, short/compact offsets `+05` / `+0530`,
//! sub-minute offsets `+05:30:15`, comma decimals, lowercase `t`/`z`, spaces).
//! Callers validating RFC 3339 wire inputs should use [`parse_strict`] instead.

/// Validated strict RFC 3339 date-time fields (calendar bounds already checked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrictParts {
    pub year: i16,
    pub month: i8,
    pub day: i8,
    pub hour: i8,
    pub minute: i8,
    pub second: i8,
    pub nanosecond: i32,
    pub offset_secs: i32,
}

fn parse_u8_digits(bytes: &[u8]) -> Option<u32> {
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Some(val)
}

fn is_leap_year(year: i16) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i16, month: i8) -> i8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Validate and parse a strict RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.fff...](Z|+HH:MM|-HH:MM)`).
///
/// Rejects lowercase `t`/`z`, space separators, Temporal `[Zone]` annotations,
/// missing seconds, comma decimal separators, more than 9 fractional digits,
/// out-of-range calendar fields, leap second `:60`, and sub-minute offsets.
pub fn parse_strict(raw: &str) -> Option<StrictParts> {
    let b = raw.as_bytes();
    if !raw.is_ascii() || b.len() < 20 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = i16::try_from(parse_u8_digits(&b[0..4])?).ok()?;
    let month = i8::try_from(parse_u8_digits(&b[5..7])?).ok()?;
    let day = i8::try_from(parse_u8_digits(&b[8..10])?).ok()?;
    let hour = i8::try_from(parse_u8_digits(&b[11..13])?).ok()?;
    let minute = i8::try_from(parse_u8_digits(&b[14..16])?).ok()?;
    let second = i8::try_from(parse_u8_digits(&b[17..19])?).ok()?;

    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }

    let mut at = 19;
    let mut nanosecond = 0i32;
    if b.get(at) == Some(&b'.') {
        at += 1;
        let start = at;
        let mut scale = 100_000_000i32;
        while at < b.len() && b[at].is_ascii_digit() {
            if at - start >= 9 {
                return None;
            }
            nanosecond += i32::from(b[at] - b'0') * scale;
            scale /= 10;
            at += 1;
        }
        if at == start {
            return None;
        }
    }

    let tail = &b[at..];
    let offset_secs = if tail == b"Z" {
        0
    } else if tail.len() == 6 && matches!(tail[0], b'+' | b'-') && tail[3] == b':' {
        let oh = i32::try_from(parse_u8_digits(&tail[1..3])?).ok()?;
        let om = i32::try_from(parse_u8_digits(&tail[4..6])?).ok()?;
        if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
            return None;
        }
        let mag = oh * 3600 + om * 60;
        if tail[0] == b'-' {
            -mag
        } else {
            mag
        }
    } else {
        return None;
    };

    Some(StrictParts {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanosecond,
        offset_secs,
    })
}

/// Returns `true` iff `raw` is accepted by [`parse_strict`].
pub fn is_strict(raw: &str) -> bool {
    parse_strict(raw).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_strict_rfc3339() {
        let p = parse_strict("2026-11-01T00:00:00Z").unwrap();
        assert_eq!(p.year, 2026);
        assert_eq!(p.nanosecond, 0);
        assert_eq!(p.offset_secs, 0);

        let p2 = parse_strict("2026-11-01T12:34:56.5+02:30").unwrap();
        assert_eq!(p2.nanosecond, 500_000_000);
        assert_eq!(p2.offset_secs, 2 * 3600 + 30 * 60);

        let p3 = parse_strict("2024-02-29T23:59:59.123456789-05:00").unwrap();
        assert_eq!(p3.day, 29);
        assert_eq!(p3.nanosecond, 123_456_789);
        assert_eq!(p3.offset_secs, -5 * 3600);

        assert!(is_strict("2000-02-29T00:00:00-00:00"));
    }

    #[test]
    fn rejects_temporal_and_invalid_forms() {
        for bad in [
            "",
            "2026-11-01T00:00:00Z[UTC]",
            "2026-11-01T00:00+00:00",
            "2026-11-01T00Z",
            "2026-11-01T00:00:00+05",
            "2026-11-01T00:00:00+0530",
            "2026-11-01T00:00:00+05:30:15",
            "2026-11-01T00:00:00,5Z",
            "2026-11-01T00:00:00.Z",
            "2026-11-01T00:00:00.1234567890Z",
            "2026-11-01T00:00:00z",
            "2026-11-01t00:00:00Z",
            "2026-11-01 00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-04-30T24:00:00Z",
            "2026-04-30T23:59:60Z",
            "2026-04-30T23:59:59+24:00",
            "2026-04-30T23:59:59+00:60",
        ] {
            assert_eq!(parse_strict(bad), None, "must reject {bad}");
            assert!(!is_strict(bad), "must reject {bad}");
        }
    }
}
