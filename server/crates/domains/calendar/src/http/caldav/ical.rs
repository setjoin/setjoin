//! Database-row iCalendar projection (RFC 5545), including organizer/attendees,
//! VTODO task fields, timezone local-time conversion, full DST VTIMEZONE blocks,
//! and VFREEBUSY serialization (#302).
use crate::ical_wire::{clean_rrule, escape_text as escape, fold, valid_tzid_syntax};
use jiff::Timestamp;
use serde_json::Value;

#[derive(Clone, Debug, Default)]
pub(super) struct Attendee {
    pub email: String,
    pub name: String,
    pub role: String,
    pub status: String,
    pub rsvp: bool,
}

pub(super) fn text<'a>(event: &'a Value, key: &str) -> &'a str {
    event[key].as_str().unwrap_or("")
}

fn formatted(value: &str, layout: &str) -> String {
    value
        .parse::<Timestamp>()
        .map(|t| {
            t.to_zoned(jiff::tz::TimeZone::UTC)
                .strftime(layout)
                .to_string()
        })
        .unwrap_or_else(|_| "00010101T000000Z".into())
}

fn formatted_in_zone(value: &str, name: &str, keep_zone: bool) -> Option<String> {
    if name == "UTC" || !valid_tzid_syntax(name) {
        return None;
    }
    let instant = value.parse::<Timestamp>().ok()?;
    let offset = match setjoin_calendar_format::load_location(name) {
        setjoin_calendar_format::Zone::Utc if name == "Local" => 0,
        setjoin_calendar_format::Zone::Utc => return None,
        setjoin_calendar_format::Zone::Tz(zone) => {
            let unix = instant.as_second();
            let offset = zone.find_local_time_type(unix).ok()?.ut_offset();
            // RFC 5545 section 3.3.5 assigns a repeated local time to its
            // first instant. Use UTC for the later instant unless the zone
            // anchors the master's recurrence rule.
            if !keep_zone {
                let wall = unix.checked_add(i64::from(offset))?;
                let dt = tz::UtcDateTime::from_timespec(wall, 0).ok()?;
                let matches = tz::DateTime::find(
                    dt.year(),
                    dt.month(),
                    dt.month_day(),
                    dt.hour(),
                    dt.minute(),
                    dt.second(),
                    0,
                    zone.as_ref().as_ref(),
                )
                .ok()?;
                if matches.earliest()?.local_time_type().ut_offset() != offset {
                    return None;
                }
            }
            offset
        }
    };
    let offset = jiff::tz::Offset::from_seconds(offset).ok()?;
    Some(
        instant
            .to_zoned(offset.to_time_zone())
            .strftime("%Y%m%dT%H%M%S")
            .to_string(),
    )
}

fn date(event: &Value, key: &str, layout: &str) -> String {
    formatted(text(event, key), layout)
}

fn all_day(event: &Value) -> bool {
    event["all_day"].as_bool() == Some(true)
}

fn zone_offset(name: &str, unix: i64) -> Option<i32> {
    match setjoin_calendar_format::load_location(name) {
        setjoin_calendar_format::Zone::Utc => matches!(name, "UTC" | "Local").then_some(0),
        setjoin_calendar_format::Zone::Tz(zone) => {
            zone.find_local_time_type(unix).ok().map(|t| t.ut_offset())
        }
    }
}

fn use_tzid(name: &str) -> bool {
    name != "UTC"
        && valid_tzid_syntax(name)
        && zone_offset(name, Timestamp::now().as_second()).is_some()
}

fn format_offset(seconds: i32) -> String {
    let sign = if seconds < 0 { "-" } else { "+" };
    let abs = seconds.unsigned_abs();
    format!("{sign}{:02}{:02}", abs / 3600, (abs % 3600) / 60)
}

fn weekday_ical(wd: u8) -> &'static str {
    match wd {
        0 => "SU",
        1 => "MO",
        2 => "TU",
        3 => "WE",
        4 => "TH",
        5 => "FR",
        _ => "SA",
    }
}

/// Compute the RFC 5545 `DTSTART` and `RRULE` for a POSIX `MonthWeekDay` rule.
fn mwd_dtstart_and_rrule(mwd: tz::timezone::MonthWeekDay, secs: i32) -> Option<(String, String)> {
    let month = i8::try_from(mwd.month()).ok()?;
    let week = mwd.week();
    let wd = mwd.week_day(); // 0=Sun..6=Sat
                             // Reference year 1970; find the matching weekday in `month`.
    let first = jiff::civil::Date::new(1970, month, 1).ok()?;
    let first_wd = first.weekday().to_sunday_zero_offset() as u8;
    let delta = (wd + 7 - first_wd) % 7;
    let mut day = 1 + i32::from(delta) + i32::from(week.saturating_sub(1)) * 7;
    let days_in_month = i32::from(first.days_in_month());
    while day > days_in_month {
        day -= 7;
    }
    let base_dt = jiff::civil::Date::new(1970, month, i8::try_from(day).ok()?)
        .ok()?
        .at(0, 0, 0, 0);
    let dt = base_dt
        .checked_add(jiff::SignedDuration::from_secs(i64::from(secs)))
        .ok()?;
    let byday_pos = if week >= 5 {
        "-1".to_owned()
    } else {
        week.to_string()
    };
    let rrule = format!(
        "FREQ=YEARLY;BYMONTH={month};BYDAY={byday_pos}{}",
        weekday_ical(wd)
    );
    Some((dt.strftime("%Y%m%dT%H%M%S").to_string(), rrule))
}

fn push_tz_sub(
    out: &mut String,
    kind: &str,
    dtstart: &str,
    from: i32,
    to: i32,
    rrule: Option<&str>,
    tzname: &str,
) {
    out.push_str(&format!("BEGIN:{kind}\r\nDTSTART:{dtstart}\r\n"));
    if let Some(rule) = rrule {
        out.push_str(&format!("RRULE:{rule}\r\n"));
    }
    out.push_str(&format!(
        "TZOFFSETFROM:{}\r\nTZOFFSETTO:{}\r\n",
        format_offset(from),
        format_offset(to)
    ));
    if !tzname.is_empty()
        && tzname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'_'))
    {
        out.push_str(&format!("TZNAME:{tzname}\r\n"));
    }
    out.push_str(&format!("END:{kind}\r\n"));
}

/// Generate a full RFC 5545 VTIMEZONE block for an IANA TZID, including both
/// STANDARD and DAYLIGHT sub-components when the zone observes DST (#302).
pub(super) fn timezone(name: &str) -> Option<String> {
    match setjoin_calendar_format::load_location(name) {
        setjoin_calendar_format::Zone::Utc => {
            matches!(name, "UTC" | "Local").then(|| super::stored_timezone(name, "+0000"))
        }
        setjoin_calendar_format::Zone::Tz(zone) => {
            let tz_ref = tz::TimeZone::as_ref(&zone);
            // 1. Prefer the TZif v2/v3 POSIX extra_rule (exact yearly DST rules).
            if let Some(tz::timezone::TransitionRule::Alternate(alt)) = tz_ref.extra_rule() {
                if let (
                    tz::timezone::RuleDay::MonthWeekDay(dst_mwd),
                    tz::timezone::RuleDay::MonthWeekDay(std_mwd),
                ) = (*alt.dst_start(), *alt.dst_end())
                {
                    if let (Some((dst_dt, dst_rr)), Some((std_dt, std_rr))) = (
                        mwd_dtstart_and_rrule(dst_mwd, alt.dst_start_time()),
                        mwd_dtstart_and_rrule(std_mwd, alt.dst_end_time()),
                    ) {
                        let std_t = alt.std();
                        let dst_t = alt.dst();
                        let mut out = format!("BEGIN:VTIMEZONE\r\nTZID:{name}\r\n");
                        push_tz_sub(
                            &mut out,
                            "STANDARD",
                            &std_dt,
                            dst_t.ut_offset(),
                            std_t.ut_offset(),
                            Some(&std_rr),
                            std_t.time_zone_designation(),
                        );
                        push_tz_sub(
                            &mut out,
                            "DAYLIGHT",
                            &dst_dt,
                            std_t.ut_offset(),
                            dst_t.ut_offset(),
                            Some(&dst_rr),
                            dst_t.time_zone_designation(),
                        );
                        out.push_str("END:VTIMEZONE\r\n");
                        return Some(out);
                    }
                }
            }
            // 2. Fallback: inspect explicit TZif transitions around the current epoch
            // for zones with DST transitions but no POSIX MonthWeekDay rule.
            let transitions = tz_ref.transitions();
            let types = tz_ref.local_time_types();
            let now = Timestamp::now().as_second();
            let window_start = now - 366 * 86400;
            let window_end = now + 366 * 86400;
            let mut latest_std: Option<(i64, i32, i32, &str)> = None;
            let mut latest_dst: Option<(i64, i32, i32, &str)> = None;
            for (idx, tr) in transitions.iter().enumerate() {
                let ts = tr.unix_leap_time();
                if ts < window_start || ts > window_end {
                    continue;
                }
                let Some(cur) = types.get(tr.local_time_type_index()) else {
                    continue;
                };
                let prev_off = if idx > 0 {
                    types
                        .get(transitions[idx - 1].local_time_type_index())
                        .map(|t| t.ut_offset())
                        .unwrap_or(cur.ut_offset())
                } else {
                    cur.ut_offset()
                };
                let entry = (ts, prev_off, cur.ut_offset(), cur.time_zone_designation());
                if cur.is_dst() {
                    latest_dst = Some(entry);
                } else {
                    latest_std = Some(entry);
                }
            }
            if let (Some((sts, sfrom, sto, sname)), Some((dts, dfrom, dto, dname))) =
                (latest_std, latest_dst)
            {
                let fmt_local = |ts: i64, from_off: i32| -> String {
                    let local = ts + i64::from(from_off);
                    Timestamp::from_second(local)
                        .map(|t| {
                            t.to_zoned(jiff::tz::TimeZone::UTC)
                                .strftime("%Y%m%dT%H%M%S")
                                .to_string()
                        })
                        .unwrap_or_else(|_| "19700101T000000".into())
                };
                let mut out = format!("BEGIN:VTIMEZONE\r\nTZID:{name}\r\n");
                push_tz_sub(
                    &mut out,
                    "STANDARD",
                    &fmt_local(sts, sfrom),
                    sfrom,
                    sto,
                    None,
                    sname,
                );
                push_tz_sub(
                    &mut out,
                    "DAYLIGHT",
                    &fmt_local(dts, dfrom),
                    dfrom,
                    dto,
                    None,
                    dname,
                );
                out.push_str("END:VTIMEZONE\r\n");
                return Some(out);
            }
            // 3. Fixed-offset timezone (no active DST): single STANDARD block.
            let offset = zone.find_local_time_type(now).ok()?.ut_offset();
            Some(super::stored_timezone(name, &format_offset(offset)))
        }
    }
}

fn safe_param_value(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'"') {
        return None;
    }
    if raw.bytes().any(|b| matches!(b, b':' | b';' | b',')) {
        Some(format!("\"{raw}\""))
    } else {
        Some(raw.to_owned())
    }
}

fn safe_cal_address(email: &str) -> Option<String> {
    let trimmed = email.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'<' | b'>' | b'"'))
    {
        return None;
    }
    if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"mailto:"))
    {
        Some(trimmed.to_owned())
    } else {
        Some(format!("mailto:{trimmed}"))
    }
}

fn attendee_role_param(role: &str) -> &'static str {
    match role.to_ascii_lowercase().as_str() {
        "required" | "req-participant" => "REQ-PARTICIPANT",
        "optional" | "opt-participant" => "OPT-PARTICIPANT",
        "resource" | "non-participant" => "NON-PARTICIPANT",
        "chair" => "CHAIR",
        _ => "",
    }
}

fn attendee_partstat_param(status: &str) -> &'static str {
    match status.to_ascii_lowercase().as_str() {
        "accepted" => "ACCEPTED",
        "declined" => "DECLINED",
        "tentative" => "TENTATIVE",
        "delegated" => "DELEGATED",
        _ => "NEEDS-ACTION",
    }
}

fn format_attendee(kind: &str, a: &Attendee) -> Option<String> {
    let addr = safe_cal_address(&a.email)?;
    let mut params = Vec::new();
    if let Some(cn) = safe_param_value(&a.name) {
        params.push(format!("CN={cn}"));
    }
    if kind == "ATTENDEE" {
        let role = attendee_role_param(&a.role);
        if !role.is_empty() {
            params.push(format!("ROLE={role}"));
        }
        if !a.status.is_empty() {
            params.push(format!("PARTSTAT={}", attendee_partstat_param(&a.status)));
        }
        params.push(if a.rsvp { "RSVP=TRUE" } else { "RSVP=FALSE" }.to_owned());
    }
    if params.is_empty() {
        Some(format!("{kind}:{addr}"))
    } else {
        Some(format!("{kind};{}:{addr}", params.join(";")))
    }
}

fn write_dt(
    out: &mut String,
    property: &str,
    raw: &str,
    is_all_day: bool,
    timezone: &str,
    keep_zone: bool,
) {
    if is_all_day {
        out.push_str(&format!(
            "{property};VALUE=DATE:{}\r\n",
            formatted(raw, "%Y%m%d")
        ));
    } else if let Some(local) = formatted_in_zone(raw, timezone, keep_zone) {
        out.push_str(&format!("{property};TZID={timezone}:{local}\r\n"));
    } else {
        out.push_str(&format!(
            "{property}:{}\r\n",
            formatted(raw, "%Y%m%dT%H%M%SZ")
        ));
    }
}

fn component(
    out: &mut String,
    event: &Value,
    attendees: &[Attendee],
    kind: &str,
    recurrence: Option<(&str, bool)>,
) {
    let sequence = event["sequence"].as_i64().unwrap_or(0);
    out.push_str(&format!(
        "BEGIN:{kind}\r\nDTSTAMP:{}\r\nSEQUENCE:{sequence}\r\n",
        Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y%m%dT%H%M%SZ")
    ));
    for (property, key) in [
        ("UID", "uid"),
        ("SUMMARY", "title"),
        ("DESCRIPTION", "description"),
        ("LOCATION", "location"),
    ] {
        if key == "location" && kind != "VEVENT" {
            continue;
        }
        let value = text(event, key);
        if !value.is_empty() || matches!(key, "uid" | "title") {
            out.push_str(&fold(&format!("{property}:{}", escape(value))));
            out.push_str("\r\n");
        }
    }
    let timezone = text(event, "timezone");
    if kind == "VEVENT" {
        let start = text(event, "start_at");
        let end = text(event, "end_at");
        let anchor = recurrence.is_none() && !text(event, "rrule").is_empty();
        write_dt(out, "DTSTART", start, all_day(event), timezone, anchor);
        // A timed event without DTEND is stored as a zero-length interval.
        // Explicit DTEND must be strictly later than DTSTART.
        if all_day(event) || end != start {
            write_dt(out, "DTEND", end, all_day(event), timezone, false);
        }
    } else {
        let start = date(event, "start_at", "%Y%m%dT%H%M%SZ");
        if start != "00010101T000000Z" {
            if kind == "VTODO" && (all_day(event) || !text(event, "rrule").is_empty()) {
                write_dt(
                    out,
                    "DTSTART",
                    text(event, "start_at"),
                    all_day(event),
                    timezone,
                    false,
                );
            } else {
                out.push_str(&format!("DTSTART:{start}\r\n"));
            }
        }
        if kind == "VTODO" {
            let due_raw = text(event, "due_at");
            if !due_raw.is_empty() {
                write_dt(out, "DUE", due_raw, all_day(event), timezone, false);
            }
            let completed_raw = text(event, "completed_at");
            if !completed_raw.is_empty() {
                let completed = formatted(completed_raw, "%Y%m%dT%H%M%SZ");
                if completed != "00010101T000000Z" {
                    out.push_str(&format!("COMPLETED:{completed}\r\n"));
                }
            }
            if let Some(priority) = event["priority"].as_i64().filter(|p| (0..=9).contains(p)) {
                out.push_str(&format!("PRIORITY:{priority}\r\n"));
            }
            if let Some(pct) = event["percent_complete"]
                .as_i64()
                .filter(|p| (0..=100).contains(p))
            {
                out.push_str(&format!("PERCENT-COMPLETE:{pct}\r\n"));
            }
        }
    }
    if kind != "VJOURNAL" && !text(event, "status").is_empty() {
        out.push_str(&format!(
            "STATUS:{}\r\n",
            text(event, "status").to_uppercase()
        ));
    }
    if kind == "VEVENT" && !text(event, "transp").is_empty() {
        out.push_str(&format!(
            "TRANSP:{}\r\n",
            text(event, "transp").to_uppercase()
        ));
    }
    if kind != "VJOURNAL" {
        if let Some(rule) = clean_rrule(text(event, "rrule")) {
            out.push_str(&format!("RRULE:{rule}\r\n"));
        }
    }
    if matches!(kind, "VEVENT" | "VTODO") {
        for (property, key) in [("RDATE", "rdate"), ("EXDATE", "exdate")] {
            if let Some(dates) = event[key].as_array() {
                for value in dates {
                    if let Some(value) = value.as_str() {
                        let (param, layout) = if all_day(event) {
                            (";VALUE=DATE", "%Y%m%d")
                        } else {
                            ("", "%Y%m%dT%H%M%SZ")
                        };
                        out.push_str(&format!(
                            "{property}{param}:{}\r\n",
                            formatted(value, layout)
                        ));
                    }
                }
            }
        }
    }
    if kind == "VEVENT" {
        if let Some((instant, day)) = recurrence {
            // A DATE identifies the same civil day as its backing EXDATE.
            write_dt(out, "RECURRENCE-ID", instant, day, "UTC", false);
        }
    }
    let org_email = text(event, "organizer_email");
    if !org_email.is_empty() {
        let org = Attendee {
            email: org_email.to_owned(),
            name: text(event, "organizer_name").to_owned(),
            ..Attendee::default()
        };
        if let Some(line) = format_attendee("ORGANIZER", &org) {
            out.push_str(&fold(&line));
            out.push_str("\r\n");
        }
    }
    for attendee in attendees {
        if let Some(line) = format_attendee("ATTENDEE", attendee) {
            out.push_str(&fold(&line));
            out.push_str("\r\n");
        }
    }
    out.push_str(&format!("END:{kind}\r\n"));
}

pub(super) fn render(
    event: &Value,
    attendees: &[Attendee],
    overrides: &[(Value, Vec<Attendee>)],
) -> String {
    let kind = match text(event, "component_type") {
        "VTODO" => "VTODO",
        "VJOURNAL" => "VJOURNAL",
        _ => "VEVENT",
    };
    let mut out =
        String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Mailserver//CalDAV//EN\r\n");
    let name = text(event, "timezone");
    if kind != "VJOURNAL" && !name.is_empty() && name != "UTC" {
        if let Some(zone) = timezone(name) {
            out.push_str(&zone);
        }
    }
    // RFC 5545 section 3.6.5 requires a definition for each referenced
    // TZID. A moved occurrence may use a different zone from the master.
    let mut seen = std::collections::HashSet::new();
    for (detached, _) in overrides {
        let tzid = text(detached, "timezone");
        if all_day(detached) || tzid == name || !seen.insert(tzid) || !use_tzid(tzid) {
            continue;
        }
        if let Some(zone) = timezone(tzid) {
            out.push_str(&zone);
        }
    }
    component(&mut out, event, attendees, kind, None);
    for (event_override, ov_attendees) in overrides {
        component(
            &mut out,
            event_override,
            ov_attendees,
            "VEVENT",
            Some((text(event_override, "recurrence_override"), all_day(event))),
        );
    }
    out.push_str("END:VCALENDAR\r\n");
    out
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum BusyStatus {
    Busy,
    Tentative,
    Free,
}

fn busy_time<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Timestamp, D::Error> {
    let raw = <String as serde::Deserialize>::deserialize(input)?;
    setjoin_contracts::go_time::parse_rfc3339_jiff(&raw)
        .map(|(_, _, timestamp)| timestamp)
        .ok_or_else(|| serde::de::Error::custom("invalid free/busy timestamp"))
}

#[derive(serde::Deserialize)]
pub struct BusyInterval {
    #[serde(deserialize_with = "busy_time")]
    start: Timestamp,
    #[serde(deserialize_with = "busy_time")]
    end: Timestamp,
    status: BusyStatus,
}

// DAV_FREE_BUSY requests one mailbox. A conflicting second result cannot
// establish coverage, and an unknown result must never claim free time.
pub(super) fn owner_intervals(raw: &str, mailbox: i64) -> Result<Option<Vec<BusyInterval>>, ()> {
    #[derive(serde::Deserialize)]
    #[serde(tag = "state", rename_all = "lowercase", deny_unknown_fields)]
    enum Availability {
        Known {
            #[serde(rename = "userId")]
            user_id: String,
            intervals: Vec<BusyInterval>,
        },
        Unknown {
            intervals: (),
        },
    }
    let [entry]: [Availability; 1] = serde_json::from_str(raw).map_err(|_| ())?;
    match entry {
        Availability::Known { user_id, intervals } if user_id == mailbox.to_string() => {
            // FREEBUSY periods must still increase at wire precision.
            let second = |t: Timestamp| t.as_nanosecond().div_euclid(1_000_000_000);
            if intervals
                .iter()
                .any(|iv| second(iv.start) >= second(iv.end))
            {
                return Err(());
            }
            Ok(Some(intervals))
        }
        Availability::Unknown { intervals: () } | Availability::Known { .. } => Ok(None),
    }
}

pub fn vfreebusy(intervals: &[BusyInterval]) -> String {
    let mut out = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//mailserver//NONSGML CalDAV//EN\r\nBEGIN:VFREEBUSY\r\n",
    );
    out.push_str(&format!(
        "DTSTAMP:{}\r\n",
        Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y%m%dT%H%M%SZ")
    ));
    for iv in intervals {
        let fb_type = match iv.status {
            BusyStatus::Tentative => "BUSY-TENTATIVE",
            BusyStatus::Free => continue,
            BusyStatus::Busy => "BUSY",
        };
        out.push_str(&format!(
            "FREEBUSY;FBTYPE={fb_type}:{}/{}\r\n",
            iv.start
                .to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%Y%m%dT%H%M%SZ"),
            iv.end
                .to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%Y%m%dT%H%M%SZ")
        ));
    }
    out.push_str("END:VFREEBUSY\r\nEND:VCALENDAR\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn converts_utc_to_event_timezone_wall_clock() {
        let ev = json!({
            "uid": "tz-1",
            "title": "Kathmandu",
            "start_at": "2026-12-01T09:00:00Z",
            "end_at": "2026-12-01T10:00:00Z",
            "all_day": false,
            "timezone": "Asia/Kathmandu",
            "status": "confirmed",
            "sequence": 3
        });
        let ics = render(&ev, &[], &[]);
        assert!(ics.contains("SEQUENCE:3\r\n"), "{ics}");
        assert!(
            ics.contains("DTSTART;TZID=Asia/Kathmandu:20261201T144500\r\n"),
            "{ics}"
        );
        assert!(
            ics.contains("DTEND;TZID=Asia/Kathmandu:20261201T154500\r\n"),
            "{ics}"
        );
    }

    #[test]
    fn generates_vtimezone_with_dst_transitions() {
        let tz = timezone("America/New_York").expect("America/New_York VTIMEZONE");
        assert!(tz.contains("BEGIN:STANDARD\r\n"), "{tz}");
        assert!(tz.contains("BEGIN:DAYLIGHT\r\n"), "{tz}");
        assert!(tz.contains("TZOFFSETFROM:-0400\r\n"), "{tz}");
        assert!(tz.contains("TZOFFSETTO:-0500\r\n"), "{tz}");
        assert!(tz.contains("TZOFFSETFROM:-0500\r\n"), "{tz}");
        assert!(tz.contains("TZOFFSETTO:-0400\r\n"), "{tz}");
        assert!(tz.contains("RRULE:FREQ=YEARLY;"), "{tz}");
    }

    #[test]
    fn event_recurrence_is_a_single_ascii_content_line_starting_with_freq() {
        for raw in [
            "",
            "COUNT=2",
            "COUNT=2;FREQ=DAILY;freq=WEEKLY",
            "FREQ=HOURLY;COUNT=2",
            "BYMINUTE=15;FREQ=DAILY",
            "FREQ=",
            "FREQ=DAILY;",
            "FREQ=DAILY;BY1=2",
            "FREQ=DAILY;COUNT=２",
            "COUNT=2;FREQ=DAILY\r",
            "COUNT=2;\nFREQ=DAILY",
            "FREQ=DAILY\r\nSUMMARY:injected",
        ] {
            let rendered = render(&json!({"uid": "one", "rrule": raw}), &[], &[]);
            assert!(!rendered.contains("RRULE:"), "{raw:?}");
            assert!(!rendered.contains("SUMMARY:injected"), "{raw:?}");
        }
        for (raw, expected) in [
            ("COUNT=2;FREQ=DAILY", "FREQ=DAILY;COUNT=2"),
            (
                "BYDAY=MO,WE;FREQ=WEEKLY;INTERVAL=2;COUNT=4",
                "FREQ=WEEKLY;BYDAY=MO,WE;INTERVAL=2;COUNT=4",
            ),
            (
                "freq=MONTHLY;BYDAY=+1MO,-2WE",
                "freq=MONTHLY;BYDAY=+1MO,-2WE",
            ),
        ] {
            let rendered = render(&json!({"uid": "one", "rrule": raw}), &[], &[]);
            assert_eq!(rendered.matches("RRULE:").count(), 1, "{raw:?}");
            assert!(
                rendered.contains(&format!("\r\nRRULE:{expected}\r\n")),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn recurring_task_keeps_its_local_start_across_dst() {
        let mut task = json!({
            "uid": "weekly-task", "component_type": "VTODO",
            "timezone": "America/New_York", "start_at": "2026-03-02T14:00:00Z",
            "rrule": "FREQ=WEEKLY;COUNT=3", "exdate": ["2026-03-09T13:00:00Z"]
        });
        let ics = render(&task, &[], &[]);
        let (_, todo) = ics.split_once("BEGIN:VTODO\r\n").unwrap();
        assert!(todo.contains("DTSTART;TZID=America/New_York:20260302T090000\r\n"));
        assert!(todo.contains("RRULE:FREQ=WEEKLY;COUNT=3\r\n"));
        assert!(todo.contains("EXDATE:20260309T130000Z\r\n"));

        task["start_at"] = json!("2026-11-01T06:30:00Z");
        task["exdate"] = json!([]);
        let ics = render(&task, &[], &[]);
        assert!(ics.contains("DTSTART:20261101T063000Z\r\n"));
    }

    #[test]
    fn renders_organizer_attendees_and_vtodo_fields() {
        let todo = json!({
            "uid": "todo-1",
            "component_type": "VTODO",
            "title": "Ship fix",
            "start_at": "2026-12-01T09:00:00Z",
            "due_at": "2026-12-02T12:00:00Z",
            "completed_at": "2026-12-02T11:30:00Z",
            "priority": 2,
            "percent_complete": 75,
            "status": "in-progress",
            "organizer_email": "boss@example.test",
            "organizer_name": "Boss, Name"
        });
        let attendees = vec![Attendee {
            email: "dev@example.test".into(),
            name: "Dev".into(),
            role: "required".into(),
            status: "accepted".into(),
            rsvp: true,
        }];
        let ics = render(&todo, &attendees, &[]);
        let unfolded = ics.replace("\r\n ", "");
        assert!(unfolded.contains("DUE:20261202T120000Z\r\n"), "{ics}");
        assert!(unfolded.contains("COMPLETED:20261202T113000Z\r\n"), "{ics}");
        assert!(unfolded.contains("PRIORITY:2\r\n"), "{ics}");
        assert!(unfolded.contains("PERCENT-COMPLETE:75\r\n"), "{ics}");
        assert!(
            unfolded.contains("ORGANIZER;CN=\"Boss, Name\":mailto:boss@example.test\r\n"),
            "{ics}"
        );
        assert!(
            unfolded.contains("ATTENDEE;CN=Dev;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;RSVP=TRUE:mailto:dev@example.test\r\n"),
            "{ics}"
        );
    }

    #[test]
    fn free_busy_requires_one_unambiguous_owner_result() {
        let known = r#"{"state":"known","userId":"7","intervals":[]}"#;
        let unknown = r#"{"state":"unknown","intervals":null}"#;
        let raw = format!("[{known}]");
        assert!(matches!(owner_intervals(&raw, 7), Ok(Some(v)) if v.is_empty()));
        assert!(matches!(owner_intervals(&raw, 8), Ok(None)));
        assert!(matches!(
            owner_intervals(&format!("[{unknown}]"), 7),
            Ok(None)
        ));
        for raw in [
            "[]".to_owned(),
            format!("[{known},{known}]"),
            format!("[{unknown},{known}]"),
        ] {
            assert!(owner_intervals(&raw, 7).is_err());
        }
        let mut raw = json!([{"state":"known","userId":"7","intervals":[
            {"start":"2026-12-01T08:00:00Z","end":"2026-12-01T09:00:00Z","status":"busy"},
            {"start":"2026-12-01T09:00:00Z","end":"2026-12-01T09:00:01Z","status":"busy"}
        ]}]);
        assert!(matches!(owner_intervals(&raw.to_string(), 7), Ok(Some(v)) if v.len() == 2));
        for end in [
            "2026-12-01T09:00:00.5Z",
            "2026-12-01T09:00:00Z",
            "2026-12-01T08:59:59Z",
        ] {
            raw[0]["intervals"][1]["end"] = end.into();
            assert!(owner_intervals(&raw.to_string(), 7).is_err());
        }
    }

    #[test]
    fn formats_vfreebusy_intervals() {
        let intervals: Vec<BusyInterval> = serde_json::from_value(json!([
            {"start": "2026-12-01T09:00:00Z", "end": "2026-12-01T10:00:00Z", "status": "busy"},
            {"start": "2026-12-01T11:00:00Z", "end": "2026-12-01T12:00:00Z", "status": "tentative"},
            {"start": "2026-12-01T13:00:00Z", "end": "2026-12-01T14:00:00Z", "status": "free"},
        ]))
        .expect("valid intervals");
        let ics = vfreebusy(&intervals);
        assert!(ics.contains("BEGIN:VFREEBUSY\r\n"), "{ics}");
        assert!(
            ics.contains("FREEBUSY;FBTYPE=BUSY:20261201T090000Z/20261201T100000Z\r\n"),
            "{ics}"
        );
        assert!(
            ics.contains("FREEBUSY;FBTYPE=BUSY-TENTATIVE:20261201T110000Z/20261201T120000Z\r\n"),
            "{ics}"
        );
        assert!(
            !ics.contains("130000Z"),
            "free interval should be skipped: {ics}"
        );
    }

    #[test]
    fn safe_cal_address_handles_multibyte_utf8_emails() {
        assert_eq!(
            safe_cal_address("用户@测试.com").as_deref(),
            Some("mailto:用户@测试.com")
        );
        assert_eq!(
            safe_cal_address("öööö@example.test").as_deref(),
            Some("mailto:öööö@example.test")
        );
        assert_eq!(
            safe_cal_address("MAILTO:用户@测试.com").as_deref(),
            Some("MAILTO:用户@测试.com")
        );
    }
}
