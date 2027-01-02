//! LDAP sync runtime (#380): wire client, filter admission, and shared helpers.
//! Background worker engines live in `crates/worker-adapters/src/directory_sync_workers/`.
pub mod admin;
pub mod client;
pub mod filter;
pub use client::*;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Observable counts for one synchronization cycle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncResult {
    pub checked: i64,
    pub created: i64,
    pub updated: i64,
    pub disabled: i64,
    pub skipped: i64,
    pub errors: i64,
    pub duration: String,
}
impl SyncResult {
    pub fn json(&self) -> String {
        serde_json::json!({
            "checked":self.checked,"created":self.created,"updated":self.updated,
            "disabled":self.disabled,"skipped":self.skipped,"errors":self.errors,
            "duration":self.duration,
        })
        .to_string()
            + "\n"
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewRow {
    pub email: String,
    pub display_name: String,
    pub action: &'static str,
    pub reason: String,
}

/// Go `isSecretConfigKey` for the LDAP prefix (`_enc` suffix and the named keys).
pub fn is_secret_key(key: &str) -> bool {
    key.ends_with("_enc") || key == "assist.api_key"
}

/// `strconv.ParseBool`.
pub fn parse_bool(raw: &str) -> Option<bool> {
    match raw {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// `strconv.Atoi` with the error ignored: a syntax error is 0, a range error saturates.
pub fn atoi_lenient(raw: &str) -> i64 {
    let digits = raw.strip_prefix(['+', '-']).unwrap_or(raw);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    match raw.parse::<i64>() {
        Ok(n) => n,
        Err(_) if raw.starts_with('-') => i64::MIN,
        Err(_) => i64::MAX,
    }
}

/// Check the configured filter before adding a delta predicate.
pub fn admit_filter(filter: &str) -> Result<(), String> {
    if filter.is_empty() || filter::valid_sync_base(filter) {
        Ok(())
    } else {
        Err("invalid LDAP user filter".into())
    }
}

/// Go `buildSyncFilter`.
pub fn build_sync_filter(base: &str, cursor: &str) -> String {
    let base = if base.is_empty() {
        "(objectClass=person)"
    } else {
        base
    };
    if cursor.is_empty() {
        base.to_owned()
    } else {
        format!("(&{base}(modifyTimestamp>={}))", filter::escape(cursor))
    }
}

/// Go `identity.CanonicalizeAddress`: ASCII fold, trim, and the single
/// RFC 5322 address when one parses (display names stripped).
pub fn canonical_address(raw: &str) -> String {
    let folded = raw.trim().to_ascii_lowercase();
    match mailparse::addrparse(&folded) {
        Ok(list) if list.len() == 1 => match &list[0] {
            mailparse::MailAddr::Single(a) if !a.addr.is_empty() => a.addr.clone(),
            _ => folded,
        },
        _ => folded,
    }
}

/// Report subsecond units or a compact hours, minutes and seconds string.
pub fn format_duration(d: Duration) -> String {
    let ns = d.as_nanos();
    if ns == 0 {
        return "0s".into();
    }
    let frac = |value: u128, unit: u128, digits: usize| -> String {
        let whole = value / unit;
        let rest = value % unit;
        if rest == 0 {
            return whole.to_string();
        }
        let text = format!("{rest:0digits$}");
        format!("{whole}.{}", text.trim_end_matches('0'))
    };
    if ns < 1_000 {
        return format!("{ns}ns");
    }
    if ns < 1_000_000 {
        return format!("{}µs", frac(ns, 1_000, 3));
    }
    if ns < 1_000_000_000 {
        return format!("{}ms", frac(ns, 1_000_000, 6));
    }
    let seconds_part = ns % 60_000_000_000;
    let total_minutes = ns / 60_000_000_000;
    let secs = format!("{}s", frac(seconds_part, 1_000_000_000, 9));
    if total_minutes == 0 {
        return secs;
    }
    let (hours, minutes) = (total_minutes / 60, total_minutes % 60);
    if hours == 0 {
        format!("{minutes}m{secs}")
    } else {
        format!("{hours}h{minutes}m{secs}")
    }
}

/// Encode a cursor or timestamp for a PostgreSQL JSONB column.
pub fn quoted_config(value: &str) -> String {
    serde_json::Value::String(value.to_owned()).to_string()
}

/// `time.Now().UTC().Format(time.RFC3339)`.
pub fn rfc3339_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `time.Parse(time.RFC3339, raw)` as an instant (fractions and offsets allowed).
pub fn parse_rfc3339(raw: &str) -> Option<SystemTime> {
    let b = raw.as_bytes();
    let num = |from: usize, len: usize| -> Option<i64> {
        let part = b.get(from..from + len)?;
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0i64, |n, d| n * 10 + i64::from(d - b'0')))
    };
    if b.len() < 20
        || [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')]
            .iter()
            .any(|(i, c)| b[*i] != *c)
    {
        return None;
    }
    let (y, mo, d, h, mi, s) = (
        num(0, 4)?,
        num(5, 2)?,
        num(8, 2)?,
        num(11, 2)?,
        num(14, 2)?,
        num(17, 2)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let mut at = 19;
    if b[at] == b'.' {
        at += 1;
        let start = at;
        while at < b.len() && b[at].is_ascii_digit() {
            at += 1;
        }
        if at == start {
            return None;
        }
    }
    let offset = match b.get(at)? {
        b'Z' if at + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if at + 6 == b.len() && b[at + 3] == b':' => {
            let secs = num(at + 1, 2)? * 3600 + num(at + 4, 2)? * 60;
            if *sign == b'+' {
                secs
            } else {
                -secs
            }
        }
        _ => return None,
    };
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s - offset;
    if secs < 0 {
        return Some(UNIX_EPOCH);
    }
    Some(UNIX_EPOCH + Duration::from_secs(secs as u64))
}

/// A random RFC 4122 version-4 UUID text (worker instance and batch ids).
pub fn new_uuid() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("system randomness");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_cursor_is_one_literal_filter_value() {
        let base = "(uid=*)";
        assert_eq!(build_sync_filter(base, ""), base);
        assert_eq!(
            build_sync_filter(base, "20260101000000Z"),
            "(&(uid=*)(modifyTimestamp>=20260101000000Z))"
        );
        let filter = build_sync_filter(base, "a)(b=*\\\0");
        assert_eq!(filter, r"(&(uid=*)(modifyTimestamp>=a\29\28b=\2a\5c\00))");
        assert_eq!(
            filter::compile(&filter).as_deref(),
            Some(r"(&(uid=*)(modifyTimestamp>=\61\29\28\62\3d\2a\5c\00))")
        );
    }

    #[test]
    fn duration_uses_compact_units() {
        assert_eq!(format_duration(Duration::from_nanos(1_500)), "1.5µs");
        assert_eq!(format_duration(Duration::from_micros(12_345)), "12.345ms");
        assert_eq!(format_duration(Duration::from_millis(1500)), "1.5s");
        assert_eq!(format_duration(Duration::from_secs(62)), "1m2s");
        assert_eq!(format_duration(Duration::from_secs(3723)), "1h2m3s");
        assert_eq!(format_duration(Duration::ZERO), "0s");
    }

    #[test]
    fn rfc3339_round_trips() {
        let now = rfc3339_now();
        assert!(parse_rfc3339(&now).is_some(), "{now}");
        assert_eq!(
            parse_rfc3339("1970-01-02T00:00:00Z"),
            Some(UNIX_EPOCH + Duration::from_secs(86_400))
        );
        assert!(parse_rfc3339("garbage").is_none());
    }

    #[test]
    fn canonical_strips_display_names_and_folds() {
        assert_eq!(
            canonical_address("  Ann <ANN@Example.Test> "),
            "ann@example.test"
        );
        assert_eq!(canonical_address("Bare@Corp"), "bare@corp");
    }

    #[test]
    fn quoted_config_is_json() -> Result<(), serde_json::Error> {
        for stamp in ["20260101000000Z", "a\"b\\", "x\u{1}y", "中文\n"] {
            assert_eq!(
                serde_json::from_str::<String>(&quoted_config(stamp))?,
                stamp
            );
        }
        Ok(())
    }
    #[test]
    fn quoted_config_unambiguous() {
        assert_eq!(quoted_config("20260101000000Z"), "\"20260101000000Z\"");
        assert_eq!(quoted_config("a\"b\\"), "\"a\\\"b\\\\\"");
    }
}
