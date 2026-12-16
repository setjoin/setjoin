//! Strict timestamp parsing for calendar, platform and guest routes.
/// Store whole microseconds in PostgreSQL, truncating finer precision before binding.
#[allow(clippy::result_unit_err)] // The adapter maps parse failures to its own public errors.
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

/// Parse a complete HTTP timestamp into an instant.
#[allow(clippy::result_unit_err)] // The adapter maps parse failures to its own public errors.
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
    let p = setjoin_contracts::rfc3339::parse_strict(value).ok_or(())?;
    let days = days_from_civil(p.year.into(), p.month.into(), p.day.into());
    let seconds =
        days * 86400 + i64::from(p.hour) * 3600 + i64::from(p.minute) * 60 + i64::from(p.second)
            - i64::from(p.offset_secs);
    Ok((seconds, p.nanosecond))
}

pub fn rfc3339(raw: &str) -> Option<jiff::Timestamp> {
    parse_time(raw).ok()
}

/// A UTC instant as PostgreSQL timestamptz text, truncated to microseconds.
pub fn timestamptz(at: jiff::Timestamp) -> String {
    at.to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%d %H:%M:%S%.6f+00")
        .to_string()
}
