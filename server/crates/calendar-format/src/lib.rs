//! Parse iCalendar feeds for subscriptions, CalDAV and file imports.
//! Feed JSON contains only the subscription fields. Keep migration details
//! separately. Components with invalid layouts leave the affected field unset.
#![forbid(unsafe_code)]
use jiff::{civil::Date, tz::Offset, Timestamp};

pub mod ews_recurrence_canon;
pub mod recurrence_guard;

const ZERO_UNIX: i64 = -62_135_596_800;

#[derive(Default, Clone, Debug)]
pub struct Event {
    pub uid: String,
    pub title: String,
    pub description: String,
    pub location: String,
    pub start: Option<i64>,
    pub end: Option<i64>,
    pub all_day: bool,
    pub timezone: String,
    pub status: String,
    pub rrule: String,
    pub sequence: i32,
    pub component: String,
    pub migration: serde_json::Map<String, serde_json::Value>,
    pub attendees: Vec<serde_json::Value>,
    pub exdates: Vec<i64>,
    pub recurrence_id: Option<i64>,
}

fn trim_space(text: &str) -> &str {
    text.trim_matches(char::is_whitespace)
}

fn split_after_newline(data: &str) -> impl Iterator<Item = &str> {
    data.split_inclusive('\n')
}

/// `migration.extractVTIMEZONE`'s result is only attached to `VTIMEZONE`, which the
/// JSON never carries, so the shared block is not materialised.
pub fn split_components(data: &str) -> Vec<String> {
    let mut components = Vec::new();
    let mut current = String::new();
    let mut in_tz = false;
    let mut depth = 0i32;
    for line in split_after_newline(data) {
        let trimmed = trim_space(line);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("BEGIN:VTIMEZONE") {
            in_tz = true;
            continue;
        }
        if trimmed.starts_with("END:VTIMEZONE") {
            in_tz = false;
            continue;
        }
        if in_tz {
            continue;
        }
        if trimmed.starts_with("BEGIN:VCALENDAR")
            || trimmed.starts_with("END:VCALENDAR")
            || trimmed.starts_with("VERSION:")
            || trimmed.starts_with("PRODID:")
        {
            continue;
        }
        if trimmed.starts_with("BEGIN:VEVENT")
            || trimmed.starts_with("BEGIN:VTODO")
            || trimmed.starts_with("BEGIN:VJOURNAL")
        {
            depth += 1;
            if depth == 1 {
                current.clear();
            }
        }
        if depth > 0 {
            current.push_str(line);
        }
        if trimmed.starts_with("END:VEVENT")
            || trimmed.starts_with("END:VTODO")
            || trimmed.starts_with("END:VJOURNAL")
        {
            if depth == 1 && !current.is_empty() {
                components.push(current.clone());
            }
            depth -= 1;
        }
    }
    components
}

/// Return logical content lines using the same continuation handling as
/// parse_objects, including feeds with LF-only line endings.
pub fn unfold(data: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in data.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.push_str(line.trim_start_matches([' ', '\t']));
            }
        } else {
            out.push(line.to_owned());
        }
    }
    out
}

fn unescape(s: &str) -> String {
    s.replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\,", ",")
        .replace("\\;", ";")
        .replace("\\\\", "\\")
}

/// Parse the first calendar object or return its validation error.
pub fn parse_component(data: &str) -> Result<Event, &'static str> {
    Ok(parse_objects(data)?.remove(0))
}

pub fn parse_objects(data: &str) -> Result<Vec<Event>, &'static str> {
    let mut objects: Vec<Event> = Vec::new();
    let mut current: Option<Event> = None;
    let (mut in_tz, mut in_alarm) = (false, false);
    let mut in_component = false;
    for raw in unfold(data) {
        let line = trim_space(&raw);
        if line == "BEGIN:VTIMEZONE" {
            in_tz = true;
            continue;
        }
        if line == "END:VTIMEZONE" {
            in_tz = false;
            continue;
        }
        if in_tz {
            continue;
        }
        if matches!(line, "BEGIN:VEVENT" | "BEGIN:VTODO" | "BEGIN:VJOURNAL") {
            in_component = true;
            current = Some(Event {
                component: line.trim_start_matches("BEGIN:").to_owned(),
                ..Event::default()
            });
            continue;
        }
        if matches!(line, "END:VEVENT" | "END:VTODO" | "END:VJOURNAL") {
            in_component = false;
            if let Some(mut done) = current.take() {
                finalize(&mut done);
                objects.push(done);
            }
            continue;
        }
        if line == "BEGIN:VALARM" {
            in_alarm = true;
            continue;
        }
        if line == "END:VALARM" {
            in_alarm = false;
            continue;
        }
        if in_alarm {
            continue;
        }
        if !in_component {
            continue;
        }
        if let Some(event) = current.as_mut() {
            component_line(event, line);
        }
    }
    let Some(first) = objects.first() else {
        return Err("no VEVENT/VTODO/VJOURNAL component found");
    };
    if first.uid.is_empty() {
        return Err("missing UID");
    }
    Ok(objects)
}

fn finalize(event: &mut Event) {
    if event.title.is_empty() {
        event.title = "Untitled".into();
    }
    if event.status.is_empty() {
        event.status = match event.component.as_str() {
            "VTODO" => "needs-action",
            "VJOURNAL" => "draft",
            _ => "confirmed",
        }
        .into();
    }
}

fn strip<'a>(line: &'a str, prefix: &str) -> &'a str {
    line.strip_prefix(prefix).unwrap_or(line)
}

// RFC 5545 parameters can contain quoted colons and semicolons.
fn unquoted(delimiter: char) -> impl FnMut(char) -> bool {
    let mut quoted = false;
    move |ch| {
        if ch == '"' {
            quoted = !quoted;
        }
        !quoted && ch == delimiter
    }
}

fn calendar_address(value: &str) -> &str {
    match value.split_at_checked(7) {
        Some((prefix, email)) if prefix.eq_ignore_ascii_case("mailto:") => email,
        _ => value,
    }
}

fn component_line(ev: &mut Event, line: &str) {
    let upper = line.to_ascii_uppercase();
    let is = |p: &str| upper.starts_with(p);
    if is("UID:") {
        ev.uid = unescape(strip(line, "UID:"));
    } else if is("SUMMARY:") {
        ev.title = unescape(strip(line, "SUMMARY:"));
    } else if is("DESCRIPTION:") {
        ev.description = unescape(strip(line, "DESCRIPTION:"));
    } else if is("LOCATION:") {
        ev.location = unescape(strip(line, "LOCATION:"));
    } else if is("STATUS:") {
        ev.status = strip(line, "STATUS:").to_ascii_lowercase();
    } else if is("RRULE:") {
        ev.rrule = strip(line, "RRULE:").to_owned();
    } else if is("SEQUENCE:") {
        if let Some((_, value)) = line.split_once(':') {
            if let Ok(n) = value.trim().parse::<i32>() {
                ev.sequence = n;
            }
        }
    } else if is("EXDATE") {
        ev.exdates.extend(recurrence_dates(line));
    } else if is("RECURRENCE-ID") {
        ev.recurrence_id = recurrence_dates(line).into_iter().next();
    } else if is("RDATE") {
        let values = recurrence_dates(line);
        ev.migration.insert(
            "rdate".into(),
            serde_json::json!(values.iter().map(|v| rfc3339(*v)).collect::<Vec<_>>()),
        );
    } else if is("ATTENDEE:") || is("ATTENDEE;") {
        if let Some((name, value)) = line.split_once(unquoted(':')) {
            let email = calendar_address(value);
            let (mut cn, mut role, mut status, mut rsvp) = (
                String::new(),
                String::new(),
                "needs-action".to_owned(),
                true,
            );
            for param in name.split(unquoted(';')) {
                if let Some((key, value)) = param.split_once('=') {
                    match key.to_ascii_uppercase().as_str() {
                        "CN" => cn = value.to_owned(),
                        "ROLE" => {
                            role = match value.to_ascii_lowercase().as_str() {
                                "req-participant" => "required".into(),
                                "opt-participant" => "optional".into(),
                                _ => value.to_ascii_lowercase(),
                            }
                        }
                        "PARTSTAT" => status = value.to_ascii_lowercase(),
                        "RSVP" => rsvp = value.eq_ignore_ascii_case("TRUE"),
                        _ => {}
                    }
                }
            }
            ev.attendees.push(serde_json::json!({
                "email": email, "name": cn, "role": role,
                "participationStatus": status, "expectReply": rsvp
            }));
        }
    } else if is("ORGANIZER:") || is("ORGANIZER;") {
        if let Some((name, value)) = line.split_once(unquoted(':')) {
            ev.migration.insert(
                "organizer_email".into(),
                serde_json::json!(calendar_address(value)),
            );
            for param in name.split(unquoted(';')).skip(1) {
                let Some((key, val)) = param.split_once('=') else {
                    continue;
                };
                if key.eq_ignore_ascii_case("CN") {
                    ev.migration
                        .insert("organizer_name".into(), serde_json::json!(val));
                } else if key.eq_ignore_ascii_case("SENT-BY") {
                    ev.migration.insert(
                        "sent_by".into(),
                        serde_json::json!(calendar_address(val.trim_matches('"'))),
                    );
                }
            }
        }
    } else if is("PRIORITY:") || is("PERCENT-COMPLETE:") {
        if let Some((key, value)) = line.split_once(':') {
            if let Ok(n) = value.parse::<i64>() {
                ev.migration.insert(
                    if key == "PRIORITY" {
                        "priority"
                    } else {
                        "percent_complete"
                    }
                    .into(),
                    serde_json::json!(n),
                );
            }
        }
    } else if is("COMPLETED:") {
        if let Some(t) = parse_date_time(strip(line, "COMPLETED:")) {
            ev.migration
                .insert("completed_at".into(), serde_json::json!(rfc3339(t)));
        }
    } else if is("DUE") {
        let t = if is("DUE;VALUE=DATE:") {
            ev.all_day = true;
            parse_date(strip(line, "DUE;VALUE=DATE:"))
        } else if is("DUE;TZID=") {
            line.split_once(':')
                .and_then(|(name, value)| parse_in(value, &load_location(strip(name, "DUE;TZID="))))
        } else {
            parse_date_time(strip(line, "DUE:"))
        };
        if let Some(t) = t {
            ev.migration
                .insert("due_at".into(), serde_json::json!(rfc3339(t)));
        }
    } else if is("DTSTART;VALUE=DATE:") {
        ev.all_day = true;
        if let Some(t) = parse_date(strip(line, "DTSTART;VALUE=DATE:")) {
            ev.start = Some(t);
        }
    } else if is("DTSTART;TZID=") {
        if let Some((name, value)) = line.split_once(':') {
            let zone = strip(name, "DTSTART;TZID=");
            ev.timezone = zone.to_owned();
            if let Some(t) = parse_in(value, &load_location(zone)) {
                ev.start = Some(t);
            }
        }
    } else if is("DTSTART:") {
        if let Some(t) = parse_date_time(strip(line, "DTSTART:")) {
            ev.start = Some(t);
        }
    } else if is("DTEND;VALUE=DATE:") {
        ev.all_day = true;
        if let Some(t) = parse_date(strip(line, "DTEND;VALUE=DATE:")) {
            ev.end = Some(t);
        }
    } else if is("DTEND;TZID=") {
        if let Some((name, value)) = line.split_once(':') {
            if let Some(t) = parse_in(value, &load_location(strip(name, "DTEND;TZID="))) {
                ev.end = Some(t);
            }
        }
    } else if is("DTEND:") {
        if let Some(t) = parse_date_time(strip(line, "DTEND:")) {
            ev.end = Some(t);
        }
    } else if is("DUE;VALUE=DATE:") {
        ev.all_day = true;
    }
    // SEQUENCE, ORGANIZER, ATTENDEE, PRIORITY, PERCENT-COMPLETE, COMPLETED and the
    // other DUE forms stay out of subscription JSON.
}

// ---- iCalendar date and time layouts ----

struct Cursor<'a> {
    s: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn digits(&mut self, n: usize) -> Option<i64> {
        let part = self.s.get(self.at..self.at + n)?;
        if !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        self.at += n;
        Some(part.iter().fold(0i64, |a, d| a * 10 + i64::from(d - b'0')))
    }
    fn byte(&mut self, b: u8) -> Option<()> {
        (self.s.get(self.at) == Some(&b)).then(|| self.at += 1)
    }
    fn done(&self) -> bool {
        self.at == self.s.len()
    }
    /// A feed timestamp may have fractional seconds with either separator.
    fn fraction(&mut self) -> Option<()> {
        if matches!(self.s.get(self.at), Some(b'.' | b','))
            && self.s.get(self.at + 1)?.is_ascii_digit()
        {
            self.at += 1;
            while self.s.get(self.at).is_some_and(u8::is_ascii_digit) {
                self.at += 1;
            }
        }
        Some(())
    }
}

fn civil(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<i64> {
    let dt = Date::new(
        i16::try_from(y).ok()?,
        i8::try_from(mo).ok()?,
        i8::try_from(d).ok()?,
    )
    .ok()?
    .at(
        i8::try_from(h).ok()?,
        i8::try_from(mi).ok()?,
        i8::try_from(s).ok()?,
        0,
    );
    Some(Offset::UTC.to_timestamp(dt).ok()?.as_second())
}

/// `20060102` plus an optional time: `(date, h, m, s)` fields in order.
fn fields(c: &mut Cursor<'_>, with_time: bool) -> Option<i64> {
    let (y, mo, d) = (c.digits(4)?, c.digits(2)?, c.digits(2)?);
    if !with_time {
        return civil(y, mo, d, 0, 0, 0);
    }
    c.byte(b'T')?;
    let (h, mi, s) = (c.digits(2)?, c.digits(2)?, c.digits(2)?);
    civil(y, mo, d, h, mi, s)
}

fn parse_date(text: &str) -> Option<i64> {
    let mut c = Cursor {
        s: text.as_bytes(),
        at: 0,
    };
    let t = fields(&mut c, false)?;
    c.done().then_some(t)
}

fn layout_z(text: &str) -> Option<i64> {
    let mut c = Cursor {
        s: text.as_bytes(),
        at: 0,
    };
    let t = fields(&mut c, true)?;
    c.fraction()?;
    c.byte(b'Z')?;
    c.done().then_some(t)
}

fn layout_offset(text: &str) -> Option<i64> {
    let mut c = Cursor {
        s: text.as_bytes(),
        at: 0,
    };
    let t = fields(&mut c, true)?;
    c.fraction()?;
    let sign = match c.s.get(c.at)? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    c.at += 1;
    let (hh, mm) = (c.digits(2)?, c.digits(2)?);
    if hh > 24 || mm > 60 || !c.done() {
        return None;
    }
    Some(t - sign * (hh * 3600 + mm * 60))
}

fn layout_bare(text: &str) -> Option<i64> {
    let mut c = Cursor {
        s: text.as_bytes(),
        at: 0,
    };
    let t = fields(&mut c, true)?;
    c.fraction()?;
    c.done().then_some(t)
}

/// `caldav.parseDateTime`: fractional seconds are stripped first.
fn parse_date_time(value: &str) -> Option<i64> {
    let stripped = strip_fraction(value);
    layout_z(&stripped)
        .or_else(|| layout_offset(&stripped))
        .or_else(|| layout_bare(&stripped))
        .or_else(|| parse_date(&stripped))
}

fn strip_fraction(value: &str) -> String {
    match value.find('.') {
        Some(i) => {
            let rest = &value[i..];
            match rest.find(['Z', '+', '-']) {
                Some(next) => format!("{}{}", &value[..i], &rest[next..]),
                None => value[..i].to_owned(),
            }
        }
        None => value.to_owned(),
    }
}

/// `time.ParseInLocation("20060102T150405", value, loc)`.
fn parse_in(value: &str, zone: &Zone) -> Option<i64> {
    let mut c = Cursor {
        s: value.as_bytes(),
        at: 0,
    };
    let t = fields(&mut c, true)?;
    c.fraction()?;
    c.done().then(|| zone.to_utc(t))
}

// ---- `time.LoadLocation` ----

pub enum Zone {
    Utc,
    Tz(Box<tz::TimeZone>),
}

impl Zone {
    /// RFC 5545 section 3.3.5 uses the first offset for a fold and the
    /// offset before a gap. Apply it to the original wall time so a skipped
    /// 02:30 preserves its minutes instead of snapping to the transition.
    fn to_utc(&self, wall: i64) -> i64 {
        let Zone::Tz(zone) = self else { return wall };
        let Ok(dt) = tz::UtcDateTime::from_timespec(wall, 0) else {
            return wall;
        };
        let found = tz::DateTime::find(
            dt.year(),
            dt.month(),
            dt.month_day(),
            dt.hour(),
            dt.minute(),
            dt.second(),
            0,
            zone.as_ref().as_ref(),
        );
        found
            .ok()
            .and_then(|times| times.earliest())
            .and_then(|first| wall.checked_sub(i64::from(first.local_time_type().ut_offset())))
            .unwrap_or(wall)
    }
}

fn zone_roots() -> Vec<String> {
    let mut roots = vec![
        "/usr/share/zoneinfo/".to_owned(),
        "/usr/share/lib/zoneinfo/".to_owned(),
        "/usr/lib/locale/TZ/".to_owned(),
        "/etc/zoneinfo/".to_owned(),
    ];
    if let Ok(dir) = std::env::var("ZONEINFO") {
        roots.insert(0, format!("{dir}/"));
    }
    roots
}

/// `caldav.loadLocation`: an unresolvable TZID falls back to UTC.
pub fn load_location(name: &str) -> Zone {
    if name.is_empty() || name == "UTC" || name == "Local" {
        return Zone::Utc;
    }
    if name.contains("..") || name.starts_with(['/', '\\']) {
        return Zone::Utc;
    }
    for root in zone_roots() {
        if let Ok(bytes) = std::fs::read(format!("{root}{name}")) {
            if !bytes.starts_with(b"TZif") {
                continue;
            }
            return match tz::TimeZone::from_tz_data(&bytes) {
                Ok(zone) => Zone::Tz(Box::new(zone)),
                Err(_) => Zone::Utc,
            };
        }
    }
    Zone::Utc
}

// ---- split + JSON ----

/// Parse one UTF-8 feed. Invalid encoding is a document failure, so a
/// subscription update cannot replace its calendar with a partial feed.
pub fn split_and_parse(data: &[u8]) -> (Vec<Event>, usize) {
    let Ok(data) = std::str::from_utf8(data) else {
        return (Vec::new(), 1);
    };
    let mut events = Vec::new();
    let mut errors = 0;
    for component in split_components(data) {
        match parse_component(&component) {
            Ok(event) => events.push(event),
            Err(_) => errors += 1,
        }
    }
    (events, errors)
}

fn rfc3339(unix: i64) -> String {
    let ts = Timestamp::from_second(unix).unwrap_or(Timestamp::UNIX_EPOCH);
    let dt = Offset::UTC.to_datetime(ts);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

/// The subscription and migration JSON representation of calendar events.
pub fn events_to_json(events: &[Event]) -> String {
    use json_string as s;
    let items: Vec<String> = events
        .iter()
        .map(|e| {
            let mut m = format!("{{\"description\":{}", s(&e.description));
            if let Some(end) = e.end.filter(|t| *t != ZERO_UNIX) {
                m.push_str(&format!(",\"end\":{}", s(&rfc3339(end))));
            }
            m.push_str(&format!(
                ",\"isAllDay\":{},\"location\":{},\"recurrenceRule\":{}",
                e.all_day,
                s(&e.location),
                s(&e.rrule)
            ));
            if let Some(start) = e.start.filter(|t| *t != ZERO_UNIX) {
                m.push_str(&format!(",\"start\":{}", s(&rfc3339(start))));
            }
            let status = trim_space(&e.status).to_ascii_lowercase();
            if matches!(
                status.as_str(),
                "confirmed"
                    | "tentative"
                    | "cancelled"
                    | "needs-action"
                    | "in-progress"
                    | "completed"
            ) {
                m.push_str(&format!(",\"status\":{}", s(&status)));
            }
            m.push_str(&format!(
                ",\"timeZone\":{},\"title\":{},\"uid\":{}}}",
                s(if e.timezone.is_empty() {
                    "UTC"
                } else {
                    &e.timezone
                }),
                s(&e.title),
                s(&e.uid)
            ));
            m
        })
        .collect();
    format!("[{}]", items.join(","))
}

// RECURRENCE-ID and EXDATE stay out of the feed JSON.
fn recurrence_dates(line: &str) -> Vec<i64> {
    let Some((name, value)) = line.split_once(':') else {
        return vec![];
    };
    if name.to_ascii_uppercase().starts_with("RECURRENCE-ID") && value.contains(',') {
        return vec![];
    }
    let (mut form, mut timezone) = (None, None);
    for parameter in name.split(';').skip(1) {
        if let Some((key, value)) = parameter.split_once('=') {
            let value = value.trim();
            let value = if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
                &value[1..value.len() - 1]
            } else {
                value
            };
            if form.is_none() && key.trim().eq_ignore_ascii_case("VALUE") {
                form = Some(value);
            }
            if timezone.is_none() && key.trim().eq_ignore_ascii_case("TZID") {
                timezone = Some(value);
            }
        }
    }
    let date_only = form.is_some_and(|value| value.eq_ignore_ascii_case("DATE"));
    let zone = load_location(timezone.unwrap_or(""));
    value
        .split(',')
        .filter_map(|value| {
            let value = strip_fraction(value.trim());
            if date_only {
                parse_date(&value).map(|t| zone.to_utc(t))
            } else if value.ends_with('Z') {
                layout_z(&value)
            } else {
                layout_offset(&value).or_else(|| parse_in(&value, &zone))
            }
        })
        .collect()
}

use setjoin_http_wire::json_string;
/// Reject duplicate METHOD and use the first VEVENT for iTIP.
pub fn parse_itip(data: &str) -> Result<(String, Event), &'static str> {
    let (mut method, mut seen, mut inside, mut lines) = (String::new(), false, false, Vec::new());
    for line in unfold(data) {
        let line = trim_space(&line);
        if line.to_ascii_uppercase().starts_with("METHOD:") {
            if seen {
                return Err("duplicate METHOD");
            }
            seen = true;
            method = line
                .strip_prefix("METHOD:")
                .unwrap_or(line)
                .to_ascii_uppercase();
            if !matches!(method.as_str(), "REQUEST" | "REPLY" | "CANCEL" | "COUNTER") {
                return Err("unsupported METHOD");
            }
            continue;
        }
        if line == "BEGIN:VEVENT" {
            inside = true;
            lines.push(line.to_owned());
            continue;
        }
        if line == "END:VEVENT" {
            lines.push(line.to_owned());
            inside = false;
            continue;
        }
        if inside {
            lines.push(line.to_owned())
        }
    }
    if method.is_empty() || lines.is_empty() {
        return Err("missing METHOD or VEVENT");
    }
    let mut organizer = false;
    let mut sequence = false;
    let mut recurrence = false;
    for line in lines
        .iter()
        .take_while(|line| line.as_str() != "END:VEVENT")
    {
        let property = line.split([';', ':']).next().unwrap_or("");
        if property.eq_ignore_ascii_case("ORGANIZER") {
            if organizer {
                return Err("duplicate ORGANIZER");
            }
            organizer = true;
            let (params, _) = line.split_once(unquoted(':')).ok_or("invalid ORGANIZER")?;
            let mut delegated = false;
            for param in params.split(unquoted(';')).skip(1) {
                if param
                    .split('=')
                    .next()
                    .is_some_and(|k| k.trim().eq_ignore_ascii_case("SENT-BY"))
                {
                    let (key, value) = param.split_once('=').ok_or("invalid SENT-BY")?;
                    if delegated
                        || key.trim() != key
                        || !value.starts_with('"')
                        || !value.ends_with('"')
                        || !value
                            .get(1..8)
                            .is_some_and(|s| s.eq_ignore_ascii_case("mailto:"))
                        || value.len() <= 9
                    {
                        return Err("invalid SENT-BY");
                    }
                    delegated = true;
                }
            }
        } else if property.eq_ignore_ascii_case("SEQUENCE") {
            let (_, n) = line.split_once(':').ok_or("invalid SEQUENCE")?;
            if sequence
                || !n
                    .trim()
                    .parse::<i32>()
                    .is_ok_and(|v| (0..i32::MAX).contains(&v))
            {
                return Err("invalid SEQUENCE");
            }
            sequence = true;
        } else if property.eq_ignore_ascii_case("RECURRENCE-ID") {
            if recurrence || !matches!(recurrence_dates(line).as_slice(), [t] if *t != ZERO_UNIX) {
                return Err("invalid RECURRENCE-ID");
            }
            recurrence = true;
        }
    }
    Ok((method, parse_component(&lines.join("\n"))?))
}

/// Validate that an RFC 5545 RRULE uses only supported frequencies
/// (`DAILY`, `WEEKLY`, `MONTHLY`, `YEARLY`), has no duplicate `FREQ=`, and
/// contains no unsupported sub-day or Easter parts (`BYHOUR`, `BYMINUTE`,
/// `BYSECOND`, `BYEASTER`). Empty/whitespace-only input is accepted
/// (non-recurring); an optional leading case-insensitive `RRULE:` prefix is
/// stripped before parsing (a bare `RRULE:` with no `FREQ` is rejected).
pub fn validate_rrule(raw: &str) -> Result<(), String> {
    let mut trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if let Some(prefix) = trimmed.get(..6) {
        if prefix.eq_ignore_ascii_case("RRULE:") {
            trimmed = trimmed[6..].trim();
        }
    }
    let mut freq: Option<String> = None;
    for segment in trimmed.split(';') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let (key_raw, val_raw) = match segment.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (segment, ""),
        };
        let key = key_raw.to_ascii_uppercase();
        match key.as_str() {
            "FREQ" => {
                if freq.is_some() {
                    return Err("Duplicate FREQ part in RRULE".to_owned());
                }
                freq = Some(val_raw.to_ascii_uppercase());
            }
            "BYHOUR" | "BYMINUTE" | "BYSECOND" | "BYEASTER" => {
                return Err(format!(
                    "Unsupported RRULE part: {key} (only DAILY, WEEKLY, MONTHLY, YEARLY \
                     date-level rules are supported)"
                ));
            }
            _ => {}
        }
    }
    match freq.as_deref() {
        None | Some("") => Err("RRULE missing required FREQ part".to_owned()),
        Some("DAILY" | "WEEKLY" | "MONTHLY" | "YEARLY") => Ok(()),
        Some(other) => Err(format!(
            "Unsupported RRULE frequency: {other} (supported: DAILY, WEEKLY, MONTHLY, YEARLY)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{load_location, parse_in, parse_itip, rfc3339, validate_rrule};

    #[test]
    fn new_york_gap_and_fold_follow_the_wall_offset_rule() {
        let zone = load_location("America/New_York");
        // Both use the offset before the transition.
        for (wall, utc) in [
            ("20260308T023000", "2026-03-08T07:30:00Z"),
            ("20261101T013000", "2026-11-01T05:30:00Z"),
        ] {
            assert_eq!(rfc3339(parse_in(wall, &zone).unwrap()), utc);
        }
    }

    #[test]
    fn quoted_sent_by_does_not_replace_the_organizer() {
        let (_, event) = parse_itip(
            "METHOD:REQUEST\nBEGIN:VEVENT\nUID:one\nSEQUENCE:3\n\
             ORGANIZER;SENT-BY=\"mailto:writer@example.test\":MAILTO:owner@example.test\n\
             ATTENDEE;CN=\"Guest: One\":MailTo:guest@example.test\nEND:VEVENT",
        )
        .unwrap();
        assert_eq!(event.migration["organizer_email"], "owner@example.test");
        assert_eq!(event.sequence, 3);
        assert_eq!(event.migration["sent_by"], "writer@example.test");
        assert_eq!(event.attendees[0]["email"], "guest@example.test");
    }

    #[test]
    fn itip_refuses_ambiguous_authority_and_bad_revision_fields() {
        for line in [
            "SEQUENCE:2147483647",
            "SEQUENCE:-1",
            "RECURRENCE-ID:bad",
            "ORGANIZER;SENT-BY=\"mailto:a@b\";SENT-BY=\"mailto:c@d\":mailto:x@y",
        ] {
            assert!(parse_itip(&format!(
                "METHOD:CANCEL\nBEGIN:VEVENT\nUID:u\n{line}\nEND:VEVENT"
            ))
            .is_err());
        }
    }

    #[test]
    fn validate_rrule_accepts_empty_and_supported_rules() {
        assert!(validate_rrule("").is_ok());
        assert!(validate_rrule("   \t\r\n").is_ok());
        assert!(validate_rrule("FREQ=DAILY;COUNT=3").is_ok());
        assert!(validate_rrule("RRULE:FREQ=DAILY;COUNT=3").is_ok());
        assert!(validate_rrule("rrule:FREQ=DAILY;COUNT=3").is_ok());
        assert!(validate_rrule("FREQ=DAILY;UNTIL=19970905").is_ok());
        assert!(validate_rrule("FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,SU;WKST=SU;COUNT=3").is_ok());
        assert!(validate_rrule("FREQ=MONTHLY;BYDAY=3TU,-3TH;COUNT=3").is_ok());
        assert!(validate_rrule("FREQ=YEARLY;BYYEARDAY=1,-1;BYWEEKNO=20").is_ok());
        assert!(validate_rrule("freq=daily;interval=2;count=5").is_ok());
    }

    #[test]
    fn validate_rrule_rejects_missing_duplicate_or_unsupported_freq() {
        let err = validate_rrule("INTERVAL=2;COUNT=3").unwrap_err();
        assert!(err.contains("FREQ"), "unexpected error: {err}");

        for bare in ["RRULE:", "rrule:   "] {
            let err = validate_rrule(bare).unwrap_err();
            assert_eq!(err, "RRULE missing required FREQ part");
        }

        for dup in ["FREQ=HOURLY;FREQ=DAILY;COUNT=3", "FREQ=DAILY;FREQ=WEEKLY"] {
            let err = validate_rrule(dup).unwrap_err();
            assert_eq!(err, "Duplicate FREQ part in RRULE", "input: {dup}");
        }

        for freq in ["HOURLY", "MINUTELY", "SECONDLY", "hourly", "FOOBAR"] {
            let err = validate_rrule(&format!("FREQ={freq};COUNT=3")).unwrap_err();
            assert!(
                err.contains(&freq.to_ascii_uppercase()),
                "expected {freq} in error: {err}"
            );
        }
    }

    #[test]
    fn validate_rrule_rejects_unsupported_by_parts() {
        for rule in [
            "RRULE:BYHOUR=9;FREQ=DAILY",
            "rrule:BYHOUR=9;FREQ=DAILY",
            "FREQ=DAILY;\nBYHOUR=9",
            "FREQ=DAILY;\tBYHOUR=9",
        ] {
            let err = validate_rrule(rule).unwrap_err();
            assert!(
                err.contains("BYHOUR"),
                "expected BYHOUR in error for {rule}: {err}"
            );
        }

        for part in [
            "BYHOUR=9,17",
            "BYMINUTE=30",
            "BYSECOND=0",
            "BYEASTER=1",
            "byhour=12",
            "byminute=15",
            "bysecond=45",
            "byeaster=-2",
        ] {
            let err = validate_rrule(&format!("FREQ=DAILY;{part};COUNT=3")).unwrap_err();
            let key = part.split('=').next().unwrap().to_ascii_uppercase();
            assert!(err.contains(&key), "expected {key} in error: {err}");
        }
    }
}

#[cfg(test)]
mod proptest_test;
