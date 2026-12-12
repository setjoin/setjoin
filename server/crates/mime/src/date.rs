//! Import dates use the three UTC HTTP date forms.
use std::time::UNIX_EPOCH;

/// Seconds and microseconds since the Unix epoch.
pub type Instant = (i64, u32);

pub fn parse_http_time(text: &[u8]) -> Option<Instant> {
    let date = std::str::from_utf8(text).ok()?;
    let instant = httpdate::parse_http_date(date)
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?;
    Some((
        i64::try_from(instant.as_secs()).ok()?,
        instant.subsec_micros(),
    ))
}
