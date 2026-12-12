//! Compatibility timestamp parsing shared by calendar, platform and guest routes.
/// pgx encodes timestamptz in whole microseconds, rather than PostgreSQL's
/// rounding of a nine-digit timestamp string. Keep that wire boundary exact.
#[allow(clippy::result_unit_err)] // Go-compatible timestamp conversion signals only parse failure.
pub fn timestamp(value: &str) -> Result<String, ()> {
    let (secs, nanos) = parse_time_parts(value)?;
    let total_micros = secs
        .checked_mul(1_000_000)
        .and_then(|s| s.checked_add(i64::from(nanos / 1_000)))
        .ok_or(())?;
    let secs = total_micros.div_euclid(1_000_000);
    let micros = total_micros.rem_euclid(1_000_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let suffix = format!("{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}");
    if year <= 0 {
        return Ok(format!("{:04}-{suffix}+00 BC", 1 - year));
    }
    if year > 9999 {
        return Ok(format!("{year}-{suffix}+00"));
    }
    Ok(format!("{year:04}-{suffix}Z"))
}

/// Go 1.26's parseStrictRFC3339 deliberately retains its legacy Parse fallback
/// (time/format_rfc3339.go, issue 54580): one-digit hours, comma fractions and
/// zone 24/60 are accepted. Leap seconds and lowercase Z are rejected.
#[allow(clippy::result_unit_err)] // Legacy wire adapters distinguish only valid/invalid timestamps.
pub fn parse_time(value: &str) -> Result<jiff::Timestamp, ()> {
    let (secs, nanos) = parse_time_parts(value)?;
    jiff::Timestamp::new(secs, nanos).map_err(|_| ())
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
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

fn parse_time_parts(value: &str) -> Result<(i64, i32), ()> {
    if value.len() < 19
        || value.as_bytes().get(10) != Some(&b'T')
        || !value.as_bytes()[..4].iter().all(u8::is_ascii_digit)
    {
        return Err(());
    }
    let mut normalized = value.to_owned();
    if normalized.as_bytes()[11].is_ascii_digit() && normalized.as_bytes().get(12) == Some(&b':') {
        normalized.insert(11, '0');
    }
    if normalized.len() < 20
        || !normalized.as_bytes()[17..19].iter().all(u8::is_ascii_digit)
        || normalized[17..19].parse::<u8>().map_err(|_| ())? > 59
    {
        return Err(());
    }
    if normalized.as_bytes()[19] == b',' {
        normalized.replace_range(19..20, ".");
    }
    if normalized.as_bytes()[19] == b'.' {
        let mut end = 20;
        while normalized
            .as_bytes()
            .get(end)
            .is_some_and(u8::is_ascii_digit)
        {
            end += 1;
        }
        if end == 20 {
            return Err(());
        }
        if end > 29 {
            normalized.replace_range(29..end, "");
        }
    }
    let (text, offset) = if let Some(text) = normalized.strip_suffix('Z') {
        (text, 0)
    } else {
        let at = normalized
            .rfind(['+', '-'])
            .filter(|at| *at > 10)
            .ok_or(())?;
        let zone = &normalized[at..];
        let b = zone.as_bytes();
        if b.len() != 6 || b[3] != b':' || !b[1..3].iter().chain(&b[4..6]).all(u8::is_ascii_digit) {
            return Err(());
        }
        let hour = zone[1..3].parse::<i64>().map_err(|_| ())?;
        let minute = zone[4..6].parse::<i64>().map_err(|_| ())?;
        if hour > 24 || minute > 60 {
            return Err(());
        }
        (
            &normalized[..at],
            (hour * 3600 + minute * 60) * if b[0] == b'+' { 1 } else { -1 },
        )
    };
    let dt = jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S%.f", text)
        .or_else(|_| jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", text))
        .map_err(|_| ())?;
    let days = days_from_civil(
        i64::from(dt.year()),
        i64::from(dt.month()),
        i64::from(dt.day()),
    );
    let secs = days * 86_400
        + i64::from(dt.hour()) * 3600
        + i64::from(dt.minute()) * 60
        + i64::from(dt.second())
        - offset;
    Ok((secs, dt.subsec_nanosecond()))
}

/// Go's `time.Parse(time.RFC3339, raw)`: the instant, or `None` when Go refuses.
pub fn rfc3339(raw: &str) -> Option<jiff::Timestamp> {
    let b = raw.as_bytes();
    let digits = |from: usize, len: usize| -> Option<i64> {
        let part = b.get(from..from + len)?;
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0i64, |n, d| n * 10 + i64::from(d - b'0')))
    };
    let delimiters = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if b.len() < 20 || delimiters.iter().any(|(i, c)| b[*i] != *c) {
        return None;
    }
    let (year, month, day) = (digits(0, 4)?, digits(5, 2)?, digits(8, 2)?);
    let (hour, minute, second) = (digits(11, 2)?, digits(14, 2)?, digits(17, 2)?);
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut at = 19;
    let mut nanos = 0u32;
    if matches!(b[at], b'.' | b',') {
        let start = at + 1;
        let mut end = start;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
        if end == start {
            return None;
        }
        for (i, d) in b[start..end].iter().take(9).enumerate() {
            nanos += u32::from(d - b'0') * 10u32.pow(8 - i as u32);
        }
        at = end;
    }
    let offset = if b.get(at) == Some(&b'Z') && at + 1 == b.len() {
        0
    } else if b.len() == at + 6 && matches!(b[at], b'+' | b'-') && b[at + 3] == b':' {
        let (hh, mm) = (digits(at + 1, 2)?, digits(at + 4, 2)?);
        if hh > 24 || mm > 59 {
            return None;
        }
        let seconds = hh * 3600 + mm * 60;
        if b[at] == b'-' {
            -seconds
        } else {
            seconds
        }
    } else {
        return None;
    };
    let date = jiff::civil::Date::new(year as i16, month as i8, day as i8).ok()?;
    let dt = date.at(hour as i8, minute as i8, second as i8, nanos as i32);
    let local = jiff::tz::Offset::UTC.to_timestamp(dt).ok()?;
    local
        .checked_sub(jiff::SignedDuration::from_secs(offset))
        .ok()
}

/// A UTC instant as Postgres `timestamptz` text, truncated to microseconds as pgx does.
pub fn timestamptz(at: jiff::Timestamp) -> String {
    at.to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%d %H:%M:%S%.6f+00")
        .to_string()
}
