//! Parse iCalendar feeds for subscriptions, CalDAV and file imports.
//! Feed JSON contains only the subscription fields. Keep migration details
//! separately. Invalid recurrence identities and attendee roles reject the component.
#![forbid(unsafe_code)]
use jiff::{civil::DateTime, tz::Offset, Timestamp};
use std::collections::{BTreeMap, HashMap, HashSet};

pub mod ews_recurrence_canon;
pub mod recurrence_guard;

const ZERO_UNIX: i64 = -62_135_596_800;
const INVALID_RRULE: &str = "invalid RRULE";
const MAX_RRULE_BYTES: usize = 4096;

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
    /// Explicit VEVENT TRANSP sets free_busy_status to free or busy here.
    /// An omitted value stays absent, including on detached occurrences.
    pub migration: serde_json::Map<String, serde_json::Value>,
    pub attendees: Vec<serde_json::Value>,
    pub exdates: Vec<i64>,
    pub recurrence_id: Option<i64>,
    /// Complete set of same-UID exceptions for an assembled series. An
    /// empty set is meaningful on refresh. Individually parsed components
    /// have no information about sibling VEVENTs and leave this unset.
    pub detached: Option<Vec<Event>>,
}

fn trim_space(text: &str) -> &str {
    text.trim_matches(char::is_whitespace)
}

// Match whole component markers case-insensitively without changing property values.
fn component_marker(line: &str) -> String {
    match line.split_once(':') {
        Some((key, _)) if key.eq_ignore_ascii_case("BEGIN") || key.eq_ignore_ascii_case("END") => {
            line.to_ascii_uppercase()
        }
        _ => String::new(),
    }
}

fn is_recurrence_id(line: &str) -> bool {
    line.trim()
        .split([';', ':'])
        .next()
        .is_some_and(|key| key.trim_end().eq_ignore_ascii_case("RECURRENCE-ID"))
}

fn skip_timezone_line(
    marker: &str,
    in_tz: &mut bool,
    in_component: bool,
) -> Result<bool, &'static str> {
    match marker {
        "BEGIN:VTIMEZONE" => {
            if *in_tz || in_component {
                return Err("invalid VTIMEZONE nesting");
            }
            *in_tz = true;
        }
        "END:VTIMEZONE" => {
            if !*in_tz {
                return Err("unexpected END:VTIMEZONE");
            }
            *in_tz = false;
        }
        _ if !*in_tz => return Ok(false),
        "" | "BEGIN:STANDARD" | "END:STANDARD" | "BEGIN:DAYLIGHT" | "END:DAYLIGHT" => {}
        _ => return Err("invalid VTIMEZONE nesting"),
    }
    Ok(true)
}

/// `migration.extractVTIMEZONE`'s result is only attached to `VTIMEZONE`, which the
/// JSON never carries, so the shared block is not materialised.
pub fn split_components(data: &str) -> Vec<String> {
    component_blocks(data).0
}

fn component_blocks(data: &str) -> (Vec<String>, bool) {
    let mut components = Vec::new();
    let mut current = String::new();
    let mut in_calendar = false;
    let mut in_tz = false;
    let mut misplaced_id = false;
    let mut depth = 0usize;
    let mut lines = data.split_inclusive('\n').peekable();
    let mut offset = 0;
    while let Some(first) = lines.next() {
        // Recognize markers after unfolding, but return the original wire bytes.
        let start = offset;
        offset += first.len();
        let mut logical = std::borrow::Cow::Borrowed(first.trim_end_matches(['\r', '\n']));
        while let Some(next) = lines.next_if(|s| s.starts_with([' ', '\t'])) {
            offset += next.len();
            logical
                .to_mut()
                .push_str(next[1..].trim_end_matches(['\r', '\n']));
        }
        let line = &data[start..offset];
        let trimmed = trim_space(&logical);
        if trimmed.is_empty() {
            continue;
        }
        let normalized = component_marker(trimmed);
        let marker = normalized.as_str();
        match skip_timezone_line(marker, &mut in_tz, depth != 0) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => return (components, false),
        }
        if matches!(marker, "BEGIN:VCALENDAR" | "END:VCALENDAR") {
            let opening = marker == "BEGIN:VCALENDAR";
            if depth != 0 || in_calendar == opening {
                return (components, false);
            }
            in_calendar = opening;
            continue;
        }
        if trimmed.starts_with("VERSION:") || trimmed.starts_with("PRODID:") {
            continue;
        }
        if matches!(marker, "BEGIN:VEVENT" | "BEGIN:VTODO" | "BEGIN:VJOURNAL") {
            depth += 1;
        }
        if depth > 0 {
            current.push_str(line);
        } else if is_recurrence_id(trimmed) {
            misplaced_id = true;
        }
        if matches!(marker, "END:VEVENT" | "END:VTODO" | "END:VJOURNAL") {
            if depth == 0 {
                return (components, false);
            }
            depth -= 1;
            if depth == 0 {
                components.push(std::mem::take(&mut current));
            }
        }
    }
    let complete = depth == 0 && !in_tz && !in_calendar && !misplaced_id;
    (components, complete)
}

/// Return logical content lines using the same continuation handling as
/// parse_objects, including feeds with LF-only line endings.
pub fn unfold(data: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in data.split('\n') {
        let line = line.trim_end_matches('\r');
        if let Some(continuation) = line.strip_prefix([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.push_str(continuation);
            }
        } else {
            out.push(line.to_owned());
        }
    }
    out
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n' | 'N') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(c @ ('\\' | ',' | ';')) => out.push(c),
            Some(c) => {
                out.push('\\');
                out.push(c);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Imports may parse a detached occurrence separately from its master.
pub fn parse_component(data: &str) -> Result<Event, &'static str> {
    let [event] = <[Event; 1]>::try_from(parse_object_lines(&unfold(data))?)
        .map_err(|_| "expected one calendar component")?;
    Ok(event)
}

/// Parse one CalDAV resource, preserving component order for the caller.
/// The writer calls validate_rrule on the master for detailed wire errors.
pub fn parse_objects(data: &str) -> Result<Vec<Event>, &'static str> {
    let objects = parse_object_lines(&unfold(data))?;
    let mut masters = objects.iter().filter(|event| event.recurrence_id.is_none());
    let master = masters.next().ok_or("missing series master")?;
    if masters.next().is_some() {
        return Err("ambiguous series master");
    }
    // CalDAV can preserve RDATE-only cancellations. Its locked write path
    // decides whether a live move would be hidden from subsequent GETs.
    let recurring = !master.rrule.is_empty() || master.migration.contains_key("rdate");
    let mut slots = HashSet::new();
    for event in &objects {
        if let Some(slot) = event.recurrence_id {
            if event.uid != master.uid || !recurring || !slots.insert(slot) {
                return Err("invalid or duplicate detached occurrence");
            }
        }
    }
    Ok(objects)
}

fn calendar_boundary(
    lines: &[String],
    index: usize,
    marker: &str,
    start: &mut Option<usize>,
) -> Result<(), &'static str> {
    if marker == "BEGIN:VCALENDAR" {
        if start.replace(index).is_some() {
            return Err("nested VCALENDAR");
        }
    } else {
        let begin = start.take().ok_or("unexpected END:VCALENDAR")?;
        if lines[..begin]
            .iter()
            .chain(&lines[index + 1..])
            .any(|s| !s.trim().is_empty())
        {
            return Err("content outside VCALENDAR");
        }
    }
    Ok(())
}

fn parse_object_lines(lines: &[String]) -> Result<Vec<Event>, &'static str> {
    let mut objects: Vec<Event> = Vec::new();
    let mut current: Option<Event> = None;
    let mut calendar_start = None;
    let (mut in_tz, mut in_alarm) = (false, false);
    for (index, raw) in lines.iter().enumerate() {
        let marker = component_marker(trim_space(raw));
        let line = marker.as_str();
        if skip_timezone_line(line, &mut in_tz, current.is_some())? {
            continue;
        }
        if (current.is_none() || in_alarm) && is_recurrence_id(raw) {
            return Err("misplaced RECURRENCE-ID");
        }
        if matches!(line, "BEGIN:VCALENDAR" | "END:VCALENDAR") {
            calendar_boundary(lines, index, line, &mut calendar_start)?;
            continue;
        }
        if matches!(line, "BEGIN:VEVENT" | "BEGIN:VTODO" | "BEGIN:VJOURNAL") {
            if current.is_some() {
                return Err("nested calendar component");
            }
            current = Some(Event {
                component: line.trim_start_matches("BEGIN:").to_owned(),
                ..Event::default()
            });
            continue;
        }
        if matches!(line, "END:VEVENT" | "END:VTODO" | "END:VJOURNAL") {
            let mut done = current.take().ok_or("unexpected component end")?;
            if in_alarm || line.strip_prefix("END:") != Some(done.component.as_str()) {
                return Err("mismatched component end");
            }
            if done.uid.is_empty() {
                return Err("missing UID");
            }
            finalize(&mut done)?;
            objects.push(done);
            continue;
        }
        if line == "BEGIN:VALARM" {
            if current.is_none() || in_alarm {
                return Err("invalid VALARM nesting");
            }
            in_alarm = true;
            continue;
        }
        if line == "END:VALARM" {
            if !in_alarm {
                return Err("unexpected END:VALARM");
            }
            in_alarm = false;
            continue;
        }
        if in_alarm {
            continue;
        }
        if let Some(event) = current.as_mut() {
            if !line.is_empty() {
                return Err("invalid component nesting");
            }
            component_line(event, raw)?;
        }
    }
    if current.is_some() || in_tz || calendar_start.is_some() {
        return Err("unterminated calendar component");
    }
    if objects.is_empty() {
        return Err("no VEVENT/VTODO/VJOURNAL component found");
    }
    Ok(objects)
}

fn finalize(event: &mut Event) -> Result<(), &'static str> {
    if event.recurrence_id.is_some() && !event.rrule.is_empty() {
        return Err("RRULE on detached occurrence");
    }
    if event.recurrence_id.is_some() && event.migration.contains_key("rdate") {
        return Err("RDATE on detached occurrence");
    }
    if event.recurrence_id.is_some() && !event.exdates.is_empty() {
        return Err("EXDATE on detached occurrence");
    }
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
    Ok(())
}

fn strip<'a>(line: &'a str, prefix: &str) -> &'a str {
    match line.split_at_checked(prefix.len()) {
        Some((name, value)) if name.eq_ignore_ascii_case(prefix) => value,
        _ => line,
    }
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

// RFC 6868 escapes apply after splitting parameters and removing their quotes.
fn common_name(value: &str) -> String {
    let value = unquote(value);
    let mut name = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '^' {
            name.push(ch);
            continue;
        }
        match chars.next() {
            Some('^') => name.push('^'),
            Some('\'') => name.push('"'),
            Some('n') => name.push('\n'),
            Some(other) => {
                name.push('^');
                name.push(other);
            }
            None => name.push('^'),
        }
    }
    name
}

fn component_line(ev: &mut Event, raw: &str) -> Result<(), &'static str> {
    let line = trim_space(raw);
    let upper = line.to_ascii_uppercase();
    let is = |p: &str| upper.starts_with(p);
    // RFC 5545 sections 3.1 and 3.3.11 keep trailing spaces and tabs in TEXT.
    let text = || {
        raw.split_once(unquoted(':'))
            .map(|(_, value)| unescape(value))
            .ok_or("missing TEXT value")
    };
    let property = upper.split([';', ':']).next().unwrap_or_default();
    if property.trim_end() != property {
        return Err("invalid property name");
    }
    if property == "UID" {
        if !ev.uid.is_empty() {
            return Err("duplicate UID");
        }
        let (_, value) = raw.split_once(unquoted(':')).ok_or("missing UID")?;
        ev.uid = unescape(value);
        let len = ev.uid.trim_end().len();
        if len == 0 || ev.uid.contains(char::is_control) {
            return Err("invalid UID");
        }
        ev.uid.truncate(len);
    } else if property == "SUMMARY" {
        ev.title = text()?;
    } else if property == "DESCRIPTION" {
        ev.description = text()?;
    } else if property == "LOCATION" {
        ev.location = text()?;
    } else if property == "STATUS" {
        let (_, value) = line.split_once(unquoted(':')).ok_or("invalid STATUS")?;
        if !ev.status.is_empty() || value.is_empty() {
            return Err("invalid STATUS");
        }
        ev.status = value.to_ascii_lowercase();
    } else if property == "TRANSP" && ev.component == "VEVENT" {
        // Omission lets a detached occurrence inherit the saved availability.
        if ev.migration.contains_key("free_busy_status") {
            return Err("duplicate TRANSP");
        }
        let (_, value) = upper.split_once(unquoted(':')).ok_or("invalid TRANSP")?;
        let status = match value {
            "TRANSPARENT" => "free",
            "OPAQUE" => "busy",
            _ => return Err("invalid TRANSP"),
        };
        ev.migration
            .insert("free_busy_status".into(), serde_json::json!(status));
    } else if property == "RRULE" {
        if !ev.rrule.is_empty()
            || !is("RRULE:")
            || is("RRULE:RRULE:")
            || raw.len() > "RRULE:".len() + MAX_RRULE_BYTES
        {
            return Err(INVALID_RRULE);
        }
        // Keep an explicit empty property distinguishable from an absent rule
        // so CalDAV can return the validator's missing-FREQ diagnostic.
        let value = strip(line, "RRULE:");
        ev.rrule = if value.is_empty() { line } else { value }.to_owned();
    } else if property == "SEQUENCE" {
        if let Some((_, value)) = line.split_once(unquoted(':')) {
            if let Ok(n) = value.trim().parse::<i32>() {
                ev.sequence = n;
            }
        }
    } else if property == "EXDATE" {
        ev.exdates
            .extend(recurrence_dates(line).ok_or("invalid EXDATE")?);
    } else if property == "RECURRENCE-ID" {
        if ev.recurrence_id.is_some() {
            return Err("invalid RECURRENCE-ID");
        }
        ev.recurrence_id = Some(recurrence_id(line).ok_or("invalid RECURRENCE-ID")?);
    } else if property == "RDATE" {
        let values = recurrence_dates(line).ok_or("invalid RDATE")?;
        let dates = ev
            .migration
            .entry("rdate")
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or("invalid RDATE")?;
        dates.extend(
            values
                .into_iter()
                .map(|t| serde_json::Value::String(rfc3339(t))),
        );
    } else if property == "ATTENDEE" {
        let (name, value) = line.split_once(unquoted(':')).ok_or("invalid ATTENDEE")?;
        let email = calendar_address(value);
        if email.trim().is_empty() {
            return Err("invalid ATTENDEE");
        }
        let (mut cn, mut role, mut status, mut rsvp) = ("", None, None, None);
        for param in name.split(unquoted(';')).skip(1) {
            let (key, value) = param.split_once('=').ok_or("invalid ATTENDEE parameter")?;
            match key.trim().to_ascii_uppercase().as_str() {
                "CN" => cn = value,
                "ROLE" => {
                    if role.is_some() {
                        return Err("duplicate ATTENDEE role");
                    }
                    // Chairing a meeting does not confer organizer authority.
                    role = Some(match unquote(value).to_ascii_lowercase().as_str() {
                        "req-participant" | "required" | "chair" => "required",
                        "opt-participant" | "optional" => "optional",
                        "non-participant" | "resource" => "resource",
                        _ => return Err("invalid ATTENDEE role"),
                    });
                }
                "PARTSTAT" => {
                    let token = unquote(value);
                    if status.is_some()
                        || token.is_empty()
                        || !token
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        return Err("invalid ATTENDEE PARTSTAT");
                    }
                    status = Some(token);
                }
                "RSVP" => {
                    if rsvp.is_some() {
                        return Err("duplicate ATTENDEE RSVP");
                    }
                    rsvp = Some(match unquote(value).to_ascii_uppercase().as_str() {
                        "TRUE" => true,
                        "FALSE" => false,
                        _ => return Err("invalid ATTENDEE RSVP"),
                    });
                }
                _ => {}
            }
        }
        ev.attendees.push(serde_json::json!({
            "email": email, "name": common_name(cn), "role": role.unwrap_or("required"),
            "participationStatus": status.unwrap_or("needs-action").to_ascii_lowercase(),
            "expectReply": rsvp.unwrap_or(true)
        }));
    } else if property == "ORGANIZER" {
        if ev.migration.contains_key("organizer_email") {
            return Err("duplicate ORGANIZER");
        }
        let (name, value) = line.split_once(unquoted(':')).ok_or("invalid ORGANIZER")?;
        let email = calendar_address(value);
        if email.trim().is_empty() {
            return Err("invalid ORGANIZER");
        }
        ev.migration
            .insert("organizer_email".into(), serde_json::json!(email));
        for param in name.split(unquoted(';')).skip(1) {
            let (key, val) = param.split_once('=').ok_or("invalid ORGANIZER parameter")?;
            if key.eq_ignore_ascii_case("CN") {
                ev.migration
                    .insert("organizer_name".into(), serde_json::json!(common_name(val)));
            } else if key.trim().eq_ignore_ascii_case("SENT-BY") {
                let sender = unquote(val);
                if ev.migration.contains_key("sent_by")
                    || key.trim() != key
                    || sender == val
                    || sender.contains('"')
                    || calendar_address(sender).trim().is_empty()
                {
                    return Err("invalid SENT-BY");
                }
                ev.migration.insert(
                    "sent_by".into(),
                    serde_json::json!(calendar_address(sender)),
                );
            }
        }
    } else if matches!(property, "PRIORITY" | "PERCENT-COMPLETE") {
        if let Some((_, value)) = line.split_once(unquoted(':')) {
            if let Ok(n) = value.parse::<i64>() {
                ev.migration.insert(
                    if property == "PRIORITY" {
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
        let value = strip(line, "COMPLETED:");
        if let Some(t) = parse_date_time(value).or_else(|| parse_date(value)) {
            ev.migration
                .insert("completed_at".into(), serde_json::json!(rfc3339(t)));
        }
    } else if matches!(property, "DTSTART" | "DTEND" | "DUE") {
        let (name, value) = line.split_once(unquoted(':')).ok_or("invalid endpoint")?;
        let (date_only, zone) = date_parameters(name, true).ok_or("invalid endpoint parameters")?;
        if (ev.start.is_some() || ev.end.is_some() || ev.migration.contains_key("due_at"))
            && ev.all_day != date_only
        {
            return Err("mismatched endpoint types");
        }
        let parsed = match (date_only, zone) {
            (true, Some(_)) => return Err("TZID on DATE"),
            (true, None) => parse_date(value),
            // Empty endpoint TZIDs denote UTC, with or without an explicit Z.
            (false, Some("")) => layout_z(value).or_else(|| layout_bare(value)),
            (false, Some(zone)) => layout_bare(value).and_then(wall_to_utc(zone)),
            (false, None) => parse_date_time(value),
        }
        .ok_or("invalid endpoint")?;
        ev.all_day = date_only;
        match property {
            "DTSTART" if ev.start.is_none() => {
                ev.start = Some(parsed);
                ev.timezone = canonical_tzid(zone.unwrap_or("")).to_owned();
            }
            "DTEND" if ev.end.is_none() => ev.end = Some(parsed),
            "DUE" if !ev.migration.contains_key("due_at") => {
                ev.migration
                    .insert("due_at".into(), serde_json::json!(rfc3339(parsed)));
            }
            _ => return Err("duplicate endpoint"),
        }
    }
    // SEQUENCE, ORGANIZER, ATTENDEE, PRIORITY, PERCENT-COMPLETE, COMPLETED and the
    // other DUE forms stay out of subscription JSON.
    Ok(())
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
    let dt = DateTime::new(
        i16::try_from(y).ok()?,
        i8::try_from(mo).ok()?,
        i8::try_from(d).ok()?,
        i8::try_from(h).ok()?,
        i8::try_from(mi).ok()?,
        i8::try_from(s).ok()?,
        0,
    )
    .ok()?;
    Some(Offset::UTC.to_timestamp(dt).ok()?.as_second())
}

/// `20060102` plus an optional time: `(date, h, m, s)` fields in order.
fn fields(c: &mut Cursor<'_>, with_time: bool) -> Option<i64> {
    let (y, mo, d) = (c.digits(4)?, c.digits(2)?, c.digits(2)?);
    if !with_time {
        return civil(y, mo, d, 0, 0, 0);
    }
    c.byte(b'T').or_else(|| c.byte(b't'))?;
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
    c.byte(b'Z').or_else(|| c.byte(b'z'))?;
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
    if hh >= 24 || mm >= 60 || !c.done() {
        return None;
    }
    wire_instant(t.checked_sub(sign * (hh * 3600 + mm * 60))?)
}

// Applying an offset can move a valid wall time outside the RFC 3339
// year range or Jiff's timestamp range. Never serialize it as the epoch.
fn wire_instant(unix: i64) -> Option<i64> {
    let ts = Timestamp::from_second(unix).ok()?;
    (Offset::UTC.to_datetime(ts).year() >= 0).then_some(unix)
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

// The time layouts consume fractional digits and reject any trailing junk.
fn parse_date_time(value: &str) -> Option<i64> {
    layout_z(value)
        .or_else(|| layout_offset(value))
        .or_else(|| layout_bare(value))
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

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(value)
}

/// Common Outlook names mapped to the CLDR world-default IANA zones.
/// Store the same zone used for conversion so the reducer expands future
/// occurrences in local time. Never take a fixed offset from VTIMEZONE.
fn canonical_tzid(name: &str) -> &str {
    match name {
        "Eastern Standard Time" => "America/New_York",
        "Central Standard Time" => "America/Chicago",
        "Mountain Standard Time" => "America/Denver",
        "US Mountain Standard Time" => "America/Phoenix",
        "Pacific Standard Time" => "America/Los_Angeles",
        "Alaskan Standard Time" => "America/Anchorage",
        "Hawaiian Standard Time" => "Pacific/Honolulu",
        "GMT Standard Time" => "Europe/London",
        "W. Europe Standard Time" => "Europe/Berlin",
        "Romance Standard Time" => "Europe/Paris",
        "India Standard Time" => "Asia/Kolkata",
        "China Standard Time" => "Asia/Shanghai",
        "Tokyo Standard Time" => "Asia/Tokyo",
        "AUS Eastern Standard Time" => "Australia/Sydney",
        _ => name,
    }
}

// Keep wire aliases out of load_location, which also validates raw zone
// names for other protocols. Prefer configured TZif data, then Jiff's
// platform database for both IANA names and their Outlook aliases.
fn wall_to_utc(tzid: &str) -> impl Fn(i64) -> Option<i64> {
    let name = canonical_tzid(tzid);
    wall_converter(name, load_location(name))
}

fn wall_converter(name: &str, zone: Zone) -> impl Fn(i64) -> Option<i64> {
    let fallback = if matches!(zone, Zone::Utc) && name.contains('/') {
        recurrence_guard::named_zone(name, &mut None).ok()
    } else {
        None
    };
    move |wall| {
        let utc = match &fallback {
            Some(tz) => {
                let local = Offset::UTC.to_datetime(Timestamp::from_second(wall).ok()?);
                tz.to_timestamp(local).ok()?.as_second()
            }
            None => zone.to_utc(wall),
        };
        wire_instant(utc)
    }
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
    // A truncated final exception must not clear an existing override on refresh.
    let (components, complete) = component_blocks(data);
    if !complete {
        return (Vec::new(), 1);
    }
    for component in components {
        let lines = unfold(&component);
        // A dropped or duplicate identity would turn an exception into
        // another master or remove it from the next subscription snapshot.
        let slots = lines.iter().filter(|line| is_recurrence_id(line)).count();
        match parse_object_lines(&lines) {
            Ok(objects) => {
                let Ok([event]) = <[Event; 1]>::try_from(objects) else {
                    return (Vec::new(), errors + 1);
                };
                if slots != usize::from(event.recurrence_id.is_some())
                    || (event.component == "VEVENT" && validate_rrule(&event.rrule).is_err())
                {
                    return (Vec::new(), errors + 1);
                }
                events.push(event);
            }
            Err(INVALID_RRULE) => return (Vec::new(), errors + 1),
            Err(_) if slots > 0 => return (Vec::new(), errors + 1),
            Err(_) => errors += 1,
        }
    }
    match group_series(events) {
        Ok(events) => (events, errors),
        // An orphan or ambiguous occurrence must not replace the previous
        // snapshot as a standalone event, even in an otherwise valid feed.
        Err(_) => (Vec::new(), errors + 1),
    }
}

/// Only assembled series are grouped. Component-level importers still get
/// individual events from parse_objects and parse_component.
fn group_series(events: Vec<Event>) -> Result<Vec<Event>, &'static str> {
    let mut masters = Vec::new();
    let mut detached = HashMap::<String, BTreeMap<i64, Event>>::new();
    for event in events {
        if let ("VEVENT", Some(slot)) = (event.component.as_str(), event.recurrence_id) {
            let instances = detached.entry(event.uid.clone()).or_default();
            if instances.insert(slot, event).is_some() {
                return Err("invalid or duplicate detached occurrence");
            }
        } else {
            masters.push(event);
        }
    }
    // A plain feed may repeat a non-recurring UID (last snapshot entry
    // wins). It cannot also identify the master of a recurring series.
    let mut master_uids = HashMap::new();
    for master in &mut masters {
        let is_event = master.component == "VEVENT";
        let has_rule = is_event && !master.rrule.is_empty();
        let recurring = has_rule || (is_event && master.migration.contains_key("rdate"));
        if master_uids
            .insert(master.uid.as_str(), recurring)
            .is_some_and(|prior| prior || recurring)
        {
            return Err("ambiguous series master");
        }
        if let Some(instances) = detached.get_mut(&master.uid) {
            if instances.is_empty() || !has_rule {
                return Err("ambiguous series master");
            }
            master.detached = Some(std::mem::take(instances).into_values().collect());
        } else if has_rule {
            master.detached = Some(Vec::new());
        }
    }
    if detached.values().any(|instances| !instances.is_empty()) {
        return Err("missing series master");
    }
    Ok(masters)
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

/// Project an assembled series as one row for UID-based subscription diffs.
/// Standalone migration components keep their existing flat representation.
pub fn events_to_json(events: &[Event]) -> String {
    use json_string as s;
    let items: Vec<String> = events
        .iter()
        .map(|e| {
            let mut m = format!("{{\"description\":{}", s(&e.description));
            if let Some(end) = e.end.filter(|t| *t != ZERO_UNIX) {
                m.push_str(&format!(",\"end\":{}", s(&rfc3339(end))));
            }
            if let Some(detached) = &e.detached {
                let exdates = e.exdates.iter().copied().map(rfc3339).collect::<Vec<_>>();
                m.push_str(&format!(
                    ",\"exdates\":{},\"detached\":{}",
                    serde_json::json!(exdates),
                    events_to_json(detached)
                ));
            }
            if let Some(slot) = e.recurrence_id {
                m.push_str(&format!(",\"recurrenceId\":{}", s(&rfc3339(slot))));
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

// An identity must consume one complete value. The timestamp layouts
// also allow a fractional comma, which is ambiguous in a recurrence ID.
fn recurrence_id(line: &str) -> Option<i64> {
    let (name, value) = line.split_once(unquoted(':'))?;
    if value.contains(',') {
        return None;
    }
    recurrence_parser(name)?(value.trim()).filter(|&t| t != ZERO_UNIX)
}

// Dropping a bad member can resurrect a cancelled slot or erase an RDATE.
fn recurrence_dates(line: &str) -> Option<Vec<i64>> {
    let (name, value) = line.split_once(unquoted(':'))?;
    let parse = recurrence_parser(name)?;
    value
        .split(',')
        .map(|value| parse(value.trim()).filter(|&t| t != ZERO_UNIX))
        .collect()
}

fn date_parameters(name: &str, allow_empty_tzid: bool) -> Option<(bool, Option<&str>)> {
    let (mut form, mut timezone) = (None, None);
    for parameter in name.split(unquoted(';')).skip(1) {
        let (key, value) = parameter.split_once('=')?;
        let key = key.trim();
        let value = unquote(value.trim());
        // RFC 5545 §3.2.13 changes later instances too. Event stores only one slot.
        if key.eq_ignore_ascii_case("RANGE") {
            return None;
        }
        let empty_tzid_ok = allow_empty_tzid && key.eq_ignore_ascii_case("TZID");
        if key.is_empty() || (value.is_empty() && !empty_tzid_ok) {
            return None;
        }
        if form.is_none() && key.eq_ignore_ascii_case("VALUE") {
            form = Some(value);
        }
        if timezone.is_none() && key.eq_ignore_ascii_case("TZID") {
            timezone = Some(value);
        }
    }
    let date_only = form.is_some_and(|value| value.eq_ignore_ascii_case("DATE"));
    if !date_only && form.is_some_and(|value| !value.eq_ignore_ascii_case("DATE-TIME")) {
        return None;
    }
    Some((date_only, timezone))
}

fn recurrence_parser(name: &str) -> Option<impl Fn(&str) -> Option<i64>> {
    let (date_only, timezone) = date_parameters(name, false)?;
    if date_only && timezone.is_some() {
        return None;
    }
    let has_tz = timezone.is_some();
    let to_utc = wall_to_utc(timezone.unwrap_or(""));
    Some(move |value: &str| {
        // Slot keys have whole-second precision. Truncating a fraction can
        // move or cancel a different occurrence.
        if value.split_once('.').is_some_and(|(_, fraction)| {
            fraction
                .bytes()
                .take_while(u8::is_ascii_digit)
                .any(|b| b != b'0')
        }) {
            return None;
        }
        if date_only {
            parse_date(value)
        } else if has_tz {
            layout_bare(value).and_then(&to_utc)
        } else {
            parse_date_time(value)
        }
    })
}

use setjoin_http_wire::json_string;
/// Validate every VEVENT. A REQUEST can contain one master and its
/// exceptions in either order. Transport authorization stays with SMTP.
pub fn parse_itip(data: &str) -> Result<(String, Event), &'static str> {
    let mut method = String::new();
    let mut events = Vec::new();
    let mut current = None;
    let mut calendar_start = None;
    let mut in_timezone = false;
    let lines = unfold(data);
    for (index, raw) in lines.iter().enumerate() {
        let line = trim_space(raw);
        let marker = component_marker(line);
        if skip_timezone_line(&marker, &mut in_timezone, current.is_some())? {
            continue;
        }
        if current.is_none() && is_recurrence_id(line) {
            return Err("misplaced RECURRENCE-ID");
        }
        let property = line.split([';', ':']).next().unwrap_or("");
        if property.trim_end().eq_ignore_ascii_case("METHOD") {
            if !method.is_empty() {
                return Err("duplicate METHOD");
            }
            if current.is_some() || property.trim_end() != property {
                return Err("misplaced METHOD");
            }
            let (name, value) = line.split_once(unquoted(':')).ok_or("invalid METHOD")?;
            for param in name.split(unquoted(';')).skip(1) {
                let (key, _) = param.split_once('=').ok_or("invalid METHOD parameter")?;
                if key.is_empty() {
                    return Err("invalid METHOD parameter");
                }
            }
            method = value.to_ascii_uppercase();
            if !matches!(method.as_str(), "REQUEST" | "REPLY" | "CANCEL" | "COUNTER") {
                return Err("unsupported METHOD");
            }
            continue;
        }
        match marker.as_str() {
            marker @ ("BEGIN:VCALENDAR" | "END:VCALENDAR") => {
                calendar_boundary(&lines, index, marker, &mut calendar_start)?;
            }
            "BEGIN:VEVENT" => {
                if current.replace(index + 1).is_some() {
                    return Err("nested VEVENT");
                }
            }
            "END:VEVENT" => {
                let start = current.take().ok_or("unexpected END:VEVENT")?;
                events.push(parse_itip_event(&lines[start..index])?);
            }
            marker if current.is_none() && !marker.is_empty() => {
                return Err("invalid iTIP component");
            }
            _ => {}
        }
    }
    if calendar_start.is_some() {
        return Err("unterminated VCALENDAR");
    }
    if in_timezone {
        return Err("unterminated VTIMEZONE");
    }
    if method.is_empty() || current.is_some() || events.is_empty() {
        return Err("missing METHOD or VEVENT");
    }
    if events.len() > 1 {
        if method != "REQUEST" {
            return Err("unsupported multi-event METHOD");
        }
        events = group_series(events)?;
        if events.len() != 1 {
            return Err("multiple iTIP series");
        }
    }
    let event = events.pop().ok_or("missing VEVENT")?;
    for instance in event.detached.iter().flatten() {
        for field in ["organizer_email", "sent_by"] {
            if instance.migration.get(field) != event.migration.get(field) {
                return Err("inconsistent iTIP sender");
            }
        }
    }
    Ok((method, event))
}

fn parse_itip_event(lines: &[String]) -> Result<Event, &'static str> {
    let mut event = Event {
        component: "VEVENT".into(),
        ..Event::default()
    };
    let mut alarm = false;
    let mut sequence = false;
    for raw in lines {
        let line = trim_space(raw);
        match component_marker(line).as_str() {
            "BEGIN:VALARM" if !alarm => {
                alarm = true;
                continue;
            }
            "END:VALARM" if alarm => {
                alarm = false;
                continue;
            }
            marker if !marker.is_empty() => {
                return Err("invalid VEVENT nesting");
            }
            _ if alarm && is_recurrence_id(line) => return Err("misplaced RECURRENCE-ID"),
            _ if alarm => continue,
            _ => {}
        }
        let property = line.split([';', ':']).next().unwrap_or("");
        if property.eq_ignore_ascii_case("ORGANIZER") {
            let (params, _) = line.split_once(unquoted(':')).ok_or("invalid ORGANIZER")?;
            for param in params.split(unquoted(';')).skip(1) {
                let (key, value) = param.split_once('=').ok_or("invalid ORGANIZER parameter")?;
                if key.eq_ignore_ascii_case("SENT-BY")
                    && !unquote(value)
                        .get(..7)
                        .is_some_and(|s| s.eq_ignore_ascii_case("mailto:"))
                {
                    return Err("invalid SENT-BY");
                }
            }
        } else if property.eq_ignore_ascii_case("SEQUENCE") {
            let (_, n) = line.split_once(unquoted(':')).ok_or("invalid SEQUENCE")?;
            if sequence
                || !n
                    .trim()
                    .parse::<i32>()
                    .is_ok_and(|v| (0..i32::MAX).contains(&v))
            {
                return Err("invalid SEQUENCE");
            }
            sequence = true;
        }
        component_line(&mut event, raw)?;
    }
    if alarm {
        return Err("unterminated VALARM");
    }
    if event.uid.is_empty() {
        return Err("missing UID");
    }
    finalize(&mut event)?;
    validate_rrule(&event.rrule).map_err(|_| INVALID_RRULE)?;
    Ok(event)
}

/// Check date-level wire rules without expanding the series. COUNT and
/// INTERVAL are positive signed 32-bit integers. COUNT and UNTIL may both
/// be absent. Blank input means no recurrence. An optional case-insensitive
/// RRULE: prefix must be followed by a rule with one supported FREQ.
pub fn validate_rrule(raw: &str) -> Result<(), String> {
    if raw.len() > MAX_RRULE_BYTES {
        return Err("RRULE exceeds 4096 bytes".to_owned());
    }
    if raw.trim().is_empty() {
        return Ok(());
    }
    if !raw.is_ascii() {
        return Err("Non-ASCII RRULE".to_owned());
    }
    let upper = raw.to_ascii_uppercase();
    let body = upper.strip_prefix("RRULE:").unwrap_or(&upper);
    if body.trim().is_empty() {
        return Err("RRULE missing required FREQ part".to_owned());
    }
    let mut fields = HashMap::new();
    for segment in body.split(';') {
        let (key, value) = segment.split_once('=').ok_or("Malformed RRULE part")?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(format!("Invalid RRULE part: {}", key.trim()));
        }
        if fields.insert(key, value).is_some() {
            return Err(format!("Duplicate {key} part in RRULE"));
        }
        let valid = match key {
            "FREQ" => true,
            "COUNT" | "INTERVAL" => {
                value.bytes().all(|b| b.is_ascii_digit())
                    && value.parse::<i32>().is_ok_and(|n| n > 0)
            }
            "UNTIL" => {
                let end = match value.len() {
                    8 => parse_date(value),
                    15 => layout_bare(value),
                    16 => layout_z(value),
                    _ => None,
                };
                end.is_some() && !value.starts_with("0000")
            }
            "WKST" => is_weekday(value),
            "BYDAY" | "BYMONTHDAY" | "BYYEARDAY" | "BYWEEKNO" | "BYMONTH" | "BYSETPOS" => {
                value.split(',').all(|item| valid_selector(key, item))
            }
            _ => return Err(format!("Unsupported RRULE part: {key}")),
        };
        if !valid {
            return Err(format!("Invalid RRULE {key}"));
        }
    }
    if fields.contains_key("COUNT") && fields.contains_key("UNTIL") {
        return Err("RRULE cannot contain both COUNT and UNTIL".to_owned());
    }
    let freq = fields.get("FREQ").copied().unwrap_or_default();
    if freq.is_empty() {
        return Err("RRULE missing required FREQ part".to_owned());
    }
    if !matches!(freq, "DAILY" | "WEEKLY" | "MONTHLY" | "YEARLY") {
        return Err(format!(
            "Unsupported RRULE frequency: {freq} (supported: DAILY, WEEKLY, MONTHLY, YEARLY)"
        ));
    }
    // RFC 5545 §3.3.10 constrains combinations regardless of part order.
    if freq == "WEEKLY" && fields.contains_key("BYMONTHDAY") {
        return Err("Invalid RRULE BYMONTHDAY".to_owned());
    }
    if freq != "YEARLY" && (fields.contains_key("BYYEARDAY") || fields.contains_key("BYWEEKNO")) {
        return Err("RRULE BYYEARDAY and BYWEEKNO require YEARLY".to_owned());
    }
    if (matches!(freq, "DAILY" | "WEEKLY") || fields.contains_key("BYWEEKNO"))
        && fields
            .get("BYDAY")
            .is_some_and(|days| days.split(',').any(|day| day.len() > 2))
    {
        return Err("Invalid RRULE ordinal BYDAY".to_owned());
    }
    if fields.contains_key("BYSETPOS")
        && !fields
            .keys()
            .any(|&key| key.starts_with("BY") && key != "BYSETPOS")
    {
        return Err("RRULE BYSETPOS requires another BY part".to_owned());
    }
    Ok(())
}

fn is_weekday(value: &str) -> bool {
    matches!(value, "MO" | "TU" | "WE" | "TH" | "FR" | "SA" | "SU")
}

fn valid_selector(key: &str, item: &str) -> bool {
    let (number, max): (&str, i16) = match key {
        "BYDAY" => {
            let Some((ordinal, day)) = item.split_at_checked(item.len().saturating_sub(2)) else {
                return false;
            };
            if ordinal.is_empty() {
                return is_weekday(day);
            }
            if !is_weekday(day) {
                return false;
            }
            (ordinal, 53)
        }
        "BYMONTH" => {
            return item.len() <= 2
                && item.bytes().all(|b| b.is_ascii_digit())
                && matches!(item.parse::<u8>(), Ok(1..=12));
        }
        "BYMONTHDAY" => (item, 31),
        "BYWEEKNO" => (item, 53),
        "BYYEARDAY" | "BYSETPOS" => (item, 366),
        _ => return false,
    };
    let width = if max > 99 { 3 } else { 2 };
    number.strip_prefix(['+', '-']).unwrap_or(number).len() <= width
        && number
            .parse::<i16>()
            .is_ok_and(|n| n != 0 && (-max..=max).contains(&n))
}

#[cfg(test)]
mod tests {
    use super::{
        events_to_json, layout_bare, parse_component, parse_itip, parse_objects, rfc3339,
        split_and_parse, split_components, unfold, validate_rrule, wall_to_utc,
    };

    const MASTER: &str = "BEGIN:VEVENT\nUID:weekly\nSEQUENCE:1\n\
        ORGANIZER:mailto:owner@example.test\nDTSTART;TZID=Eastern Standard Time:20260302T090000\n\
        DTEND;TZID=\"Eastern Standard Time\":20260302T100000\nRRULE:FREQ=WEEKLY;COUNT=4\n\
        EXDATE;TZID=Eastern Standard Time:20260316T090000\nEND:VEVENT\n";
    const MOVED: &str = "BEGIN:VEVENT\nUID:weekly\nSEQUENCE:2\n\
        ORGANIZER:mailto:owner@example.test\nRECURRENCE-ID;TZID=\"Eastern Standard Time\":20260309T090000\n\
        DTSTART;TZID=Eastern Standard Time:20260309T110000\n\
        DTEND;TZID=Eastern Standard Time:20260309T120000\nEND:VEVENT\n";

    #[test]
    fn attendee_roles_default_and_map_to_stored_participants() {
        for (params, expected) in [
            ("", "required"),
            (";CN=\"Guest: One; Two\"", "required"),
            (";ROLE=REQ-PARTICIPANT", "required"),
            (";role=\"Opt-Participant\"", "optional"),
            (";ROLE=NON-PARTICIPANT", "resource"),
            (";ROLE=CHAIR", "required"),
            (";ROLE=required", "required"),
            (";ROLE=optional", "optional"),
            (";ROLE=resource", "resource"),
        ] {
            let body = format!(
                "BEGIN:VEVENT\nUID:u\nATTENDEE{params}:mailto:guest@example.test\nEND:VEVENT"
            );
            let events = parse_objects(&body).unwrap();
            let attendee = &events[0].attendees[0];
            assert_eq!(attendee["email"], "guest@example.test");
            assert_eq!(attendee["role"], expected, "{params}");
            let (_, request) = parse_itip(&format!("METHOD:REQUEST\n{body}")).unwrap();
            assert_eq!(request.attendees, events[0].attendees);
            let (feed, errors) = split_and_parse(body.as_bytes());
            assert_eq!(errors, 0);
            assert_eq!(feed[0].attendees, request.attendees);
            assert_eq!(parse_component(&body).unwrap().attendees, request.attendees);
        }
    }

    #[test]
    fn attendee_requires_an_address_after_mailto() {
        for line in [
            "ATTENDEE:",
            "ATTENDEE:mailto:",
            "ATTENDEE;RSVP=TRUE:MaIl\r\n To: ",
        ] {
            let moved = MOVED.replace("END:VEVENT", &format!("{line}\nEND:VEVENT"));
            assert_eq!(parse_component(&moved).unwrap_err(), "invalid ATTENDEE");
            assert!(parse_itip(&format!("METHOD:REPLY\n{moved}")).is_err());
            let series = format!("{MASTER}{moved}");
            assert!(parse_objects(&series).is_err());
            let (events, errors) = split_and_parse(series.as_bytes());
            assert!(events.is_empty());
            assert_eq!(errors, 1);
        }
    }

    #[test]
    fn attendee_reply_parameters_preserve_defaults_and_explicit_values() {
        let body = "BEGIN:VEVENT\r\nUID:u\r\n\
            ATTENDEE;RSVP=FALSE;PARTSTAT=ACCEPTED:mailto:a@example.test\r\n\
            ATTENDEE:mailto:b@example.test\r\n\
            ATTENDEE;rsvp=\"Tr\r\n ue\";partstat=\"X-Away\":mailto:c@example.test\r\n\
            END:VEVENT";
        let events = parse_objects(body).unwrap();
        let (_, request) = parse_itip(&format!("METHOD:REQUEST\r\n{body}")).unwrap();
        assert_eq!(request.attendees.len(), 3);
        assert_eq!(events[0].attendees, request.attendees);
        for (index, reply, status) in [
            (0, false, "accepted"),
            (1, true, "needs-action"),
            (2, true, "x-away"),
        ] {
            assert_eq!(request.attendees[index]["expectReply"], reply);
            assert_eq!(request.attendees[index]["participationStatus"], status);
        }
    }

    #[test]
    fn attendee_reply_parameters_reject_malformed_or_repeated_values() {
        for params in [
            "RSVP=",
            "RSVP=YES",
            "RSVP=TRUE;rsvp=FALSE",
            "RSVP=FALSE;RSVP=FALSE",
            "PARTSTAT=\"\"",
            "PARTSTAT=ACCEPTED,DECLINED",
            "PARTSTAT=DECLINED;part\r\n\tstat=ACCEPTED",
        ] {
            let body = format!(
                "BEGIN:VEVENT\nUID:u\nATTENDEE;{params}:mailto:guest@example.test\nEND:VEVENT"
            );
            assert!(parse_component(&body).is_err(), "{params}");
            assert!(parse_objects(&body).is_err(), "{params}");
            assert!(
                parse_itip(&format!("METHOD:REPLY\n{body}")).is_err(),
                "{params}"
            );
            let (feed, errors) = split_and_parse(body.as_bytes());
            assert!(feed.is_empty(), "{params}");
            assert_eq!(errors, 1, "{params}");
        }
    }

    #[test]
    fn attendee_roles_reject_invalid_or_ambiguous_values() {
        for params in [
            "ROLE",
            "ROLE=",
            "ROLE=UNKNOWN",
            "ROLE=ORGANIZER",
            "ROLE=REQ-\r\n  PARTICIPANT",
            "ROLE=REQ-PARTICIPANT;role=OPT-PARTICIPANT",
            "ROLE=OPT-PARTICIPANT; ROLE=UNKNOWN",
        ] {
            let body = format!(
                "BEGIN:VEVENT\nUID:u\nATTENDEE;{params}:mailto:guest@example.test\nEND:VEVENT"
            );
            assert!(parse_objects(&body).is_err(), "{params}");
            assert!(parse_component(&body).is_err(), "{params}");
            assert!(
                parse_itip(&format!("METHOD:REQUEST\n{body}")).is_err(),
                "{params}"
            );
            let (feed, errors) = split_and_parse(body.as_bytes());
            assert!(feed.is_empty(), "{params}");
            assert_eq!(errors, 1, "{params}");
        }
    }

    #[test]
    fn a_bad_exception_role_invalidates_the_request_and_feed() {
        let bad = MOVED.replace(
            "END:VEVENT",
            "ATTENDEE;ROLE=UNKNOWN:mailto:guest@example.test\nEND:VEVENT",
        );
        let series = format!("{MASTER}{bad}");
        assert_eq!(
            parse_itip(&format!("METHOD:REQUEST\n{series}")).unwrap_err(),
            "invalid ATTENDEE role"
        );
        let (events, errors) = split_and_parse(series.as_bytes());
        assert!(events.is_empty());
        assert_eq!(errors, 1);
    }

    #[test]
    fn unfolding_removes_only_the_first_space_or_tab() {
        let body = "BEGIN:VEVENT\r\nUID:u\r\nSUMMARY:Team\r\n  meeting\r\n\
            DESCRIPTION:One\n\t\tTwo\n \tThree\nLOCATION:A\r\n   \r\n B\r\nEND:VEVENT\r\n";
        assert_eq!(unfold("SUMMARY:A\r\n \t  B\n\t C"), ["SUMMARY:A\t  B C"]);
        let (events, errors) = split_and_parse(body.as_bytes());
        assert_eq!(errors, 0);
        assert_eq!(events[0].title, "Team meeting");
        assert_eq!(events[0].description, "One\tTwo\tThree");
        assert_eq!(events[0].location, "A  B");
    }

    #[test]
    fn feed_recognizes_folded_markers_and_rejects_truncated_exceptions() {
        let moved = MOVED
            .replace("BEGIN:VEVENT", "begi\r\n n:vevent")
            .replace("END:VEVENT", "end:ve\r\n\tvent")
            .replace("UID:weekly", "UID:weekly\r\nSUMMARY:茶\r\n  📅");
        let body = format!("{MASTER}{moved}");
        assert_eq!(split_components(&body), [MASTER, moved.as_str()]);
        let (events, errors) = split_and_parse(body.as_bytes());
        assert_eq!(errors, 0);
        assert_eq!(events.len(), 1);
        let detached = events[0].detached.as_ref().unwrap();
        assert_eq!(detached.len(), 1);
        assert_eq!(detached[0].title, "茶 📅");
        let (_, request) = parse_itip(&format!("METHOD:REQUEST\n{body}")).unwrap();
        assert_eq!(request.detached.unwrap()[0].title, "茶 📅");

        let truncated = format!("{MASTER}{}", MOVED.trim_end_matches("END:VEVENT\n"));
        let (events, errors) = split_and_parse(truncated.as_bytes());
        assert!(events.is_empty());
        assert_eq!(errors, 1);
    }

    #[test]
    fn subscription_requires_balanced_calendar_wrappers_before_refresh() {
        let opening = "begin:vcal\r\n endar\r\n";
        let closing = "END:VCALENDAR\r\n";
        let complete = format!("{opening}{MASTER}{MOVED}{closing}");
        let (events, errors) = split_and_parse(complete.as_bytes());
        assert_eq!(errors, 0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].detached.as_ref().map(Vec::len), Some(1));
        for body in [
            format!("{opening}{MASTER}"),
            format!("{MASTER}{closing}"),
            format!("{opening}{complete}{closing}"),
            format!("{opening}BEGIN:VEVENT\nUID:u\n{closing}END:VEVENT\n"),
        ] {
            let (events, errors) = split_and_parse(body.as_bytes());
            assert!(events.is_empty(), "{body}");
            assert_eq!(errors, 1);
        }
    }

    #[test]
    fn folded_utf8_preserves_text_at_the_octet_boundary() {
        // Eight property bytes, 63 ASCII bytes and a four-byte scalar.
        let prefix = "x".repeat(63);
        let body = format!(
            "BEGIN:VEVENT\r\nUID:茶\r\nSUMMARY:{prefix}📅\r\n\t 東\r\n 京\r\nEND:VEVENT\r\n"
        );
        let objects = parse_objects(&body).unwrap();
        let (_, invitation) = parse_itip(&format!("METHOD:REQUEST\r\n{body}")).unwrap();
        let (feed, errors) = split_and_parse(body.as_bytes());
        assert_eq!(errors, 0);
        for event in [&objects[0], &invitation, &feed[0]] {
            assert_eq!(event.title, format!("{prefix}📅 東京"));
        }

        // The feed must be valid UTF-8 before unfolding, even after a valid event.
        let mut bytes = body.into_bytes();
        bytes.extend_from_slice(b"BEGIN:VEVENT\nUID:b\nSUMMARY:\xc3\r\n \xa9\nEND:VEVENT\n");
        let (feed, errors) = split_and_parse(&bytes);
        assert!(feed.is_empty());
        assert_eq!(errors, 1);
    }

    #[test]
    fn folded_text_decodes_each_escape_once() {
        let body = concat!(
            "BEGIN:VEVENT\r\nUID:a\\\\name\r\n",
            "SUMMARY:one\\\r\n\t\\next\\Ntwo\\nthree\r\n",
            "DESCRIPTION:\\\\room\\, A\\; B\r\nEND:VEVENT\r\n",
        );
        let (feed, errors) = split_and_parse(body.as_bytes());
        assert_eq!(errors, 0);
        let rows: serde_json::Value = serde_json::from_str(&events_to_json(&feed)).unwrap();
        assert_eq!(rows[0]["uid"], "a\\name");
        assert_eq!(rows[0]["title"], "one\\next\ntwo\nthree");
        assert_eq!(rows[0]["description"], "\\room, A; B");
        assert!(parse_component("BEGIN:VEVENT\nUID:a\\Nname\nEND:VEVENT").is_err());
    }

    #[test]
    fn parameterized_text_and_status_use_the_unquoted_separator() {
        let body = "BEGIN:VEVENT\r\nUID:u\r\nsummary;LANGUAGE=en:Team\\, A\r\n\
            DESCRIPTION;ALTREP=\"cid:part@example.test\":Notes: one\r\n  \r\n\
            LOCATION;LANGUAGE=en:Room\\; A\r\nSTATUS;X-NOTE=\"a:b\":CANCELLED\r\nEND:VEVENT";
        let objects = parse_objects(body).unwrap();
        let (_, invite) = parse_itip(&format!("METHOD:CANCEL\r\n{body}")).unwrap();
        for event in [&objects[0], &invite] {
            assert_eq!(event.title, "Team, A");
            assert_eq!(event.description, "Notes: one ");
            assert_eq!(event.location, "Room; A");
            assert_eq!(event.status, "cancelled");
        }
    }

    #[test]
    fn final_fold_preserves_calendar_text_whitespace() {
        // CalDAV unfolds before parsing. Both representations have the same TEXT.
        let folded = concat!(
            "SUMMARY:Team\r\n   \r\n",
            "DESCRIPTION:One\\,two\r\n\t\t\r\n  \r\n",
            "LOCATION:Room: A\r\n \r\n\t \r\n",
        );
        let plain = "SUMMARY:Team  \r\nDESCRIPTION:One\\,two\t \r\nLOCATION:Room: A \r\n";
        for fields in [folded, plain] {
            let body = format!(
                "BEGIN:VEVENT\r\nUID:fold \r\nSEQUENCE:3 \r\n\
                 DTSTART:20270101T090000Z\r\n{fields}END:VEVENT\r\n"
            );
            let imported = parse_component(&body).unwrap();
            let objects = parse_objects(&body).unwrap();
            let (_, invitation) = parse_itip(&format!("METHOD:REQUEST\r\n{body}")).unwrap();
            let (feed, errors) = split_and_parse(body.as_bytes());
            assert_eq!(errors, 0);
            assert_eq!(objects.len(), 1);
            assert_eq!(feed.len(), 1);
            for event in [&imported, &objects[0], &invitation, &feed[0]] {
                assert_eq!(event.uid, "fold");
                assert_eq!(event.sequence, 3);
                assert_eq!(event.title, "Team  ");
                assert_eq!(event.description, "One,two\t ");
                assert_eq!(event.location, "Room: A ");
            }
            let json: serde_json::Value = serde_json::from_str(&events_to_json(&feed)).unwrap();
            assert_eq!(json[0]["title"], "Team  ");
            assert_eq!(json[0]["description"], "One,two\t ");
            assert_eq!(json[0]["location"], "Room: A ");
        }
    }

    #[test]
    fn component_import_keeps_detached_identity_and_isolates_bad_neighbors() {
        let data = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:Case-1\r\n\
            RECURRENCE-ID:20260302T100000+0100\r\nDTSTART:20260302T130000Z\r\n\
            SUMMARY:Moved\r\n  event\r\nEND:VEVENT\r\n\
            BEGIN:VEVENT\r\nUID:bad\r\nRECURRENCE-ID:bad\r\nEND:VEVENT\r\nEND:VCALENDAR";
        let blocks = split_components(data);
        assert_eq!(blocks.len(), 2);
        let moved = parse_component(&blocks[0]).unwrap();
        assert_eq!(
            parse_component(&blocks[1]).unwrap_err(),
            "invalid RECURRENCE-ID"
        );
        assert!(moved.detached.is_none());
        let rows: serde_json::Value = serde_json::from_str(&events_to_json(&[moved])).unwrap();
        assert_eq!(rows[0]["uid"], "Case-1");
        assert_eq!(rows[0]["title"], "Moved event");
        assert_eq!(rows[0]["recurrenceId"], "2026-03-02T09:00:00Z");
        assert_eq!(rows[0]["start"], "2026-03-02T13:00:00Z");
        assert!(rows[0].get("detached").is_none());
    }

    #[test]
    fn uid_controls_cannot_be_trimmed_to_match_a_series() {
        for suffix in ["\u{000b}", "\r\n \t", "\u{0085} "] {
            let moved = MOVED.replace("UID:weekly", &format!("UID:weekly{suffix}"));
            assert_eq!(parse_component(&moved).unwrap_err(), "invalid UID");
            let body = format!("{MASTER}{moved}");
            assert_eq!(parse_objects(&body).unwrap_err(), "invalid UID");
            assert_eq!(
                parse_itip(&format!("METHOD:REQUEST\n{body}")).unwrap_err(),
                "invalid UID"
            );
            let (events, errors) = split_and_parse(body.as_bytes());
            assert!(events.is_empty());
            assert_eq!(errors, 1);
        }
    }

    #[test]
    fn detached_import_cannot_define_its_own_recurrence() {
        for (field, error) in [
            ("RRULE:FREQ=DAILY;COUNT=2", "RRULE on detached occurrence"),
            ("RDATE:20260310T150000Z", "RDATE on detached occurrence"),
            ("EXDATE:20260310T150000Z", "EXDATE on detached occurrence"),
        ] {
            for moved in [
                MOVED.replace("RECURRENCE-ID", &format!("{field}\nRECURRENCE-ID")),
                MOVED.replace("END:VEVENT", &format!("{field}\nEND:VEVENT")),
            ] {
                assert_eq!(parse_component(&moved).unwrap_err(), error);
                let body = format!("{MASTER}{moved}");
                assert_eq!(parse_objects(&body).unwrap_err(), error);
                assert_eq!(
                    parse_itip(&format!("METHOD:REQUEST\n{body}")).unwrap_err(),
                    error
                );
                let (events, errors) = split_and_parse(body.as_bytes());
                assert!(events.is_empty());
                assert_eq!(errors, 1);
            }
        }
    }

    #[test]
    fn nested_component_cannot_supply_the_uid_of_an_exception() {
        let moved = MOVED.replace(
            "UID:weekly",
            "begin:vfree\r\n busy\nUID:weekly\nEND:VFREEBUSY",
        );
        assert_eq!(
            parse_component(&moved).unwrap_err(),
            "invalid component nesting"
        );
        let series = format!("{MASTER}{moved}");
        assert!(parse_objects(&series).is_err());
        assert!(parse_itip(&format!("METHOD:REQUEST\n{series}")).is_err());
        let (events, errors) = split_and_parse(series.as_bytes());
        assert!(events.is_empty());
        assert_eq!(errors, 1);
    }

    #[test]
    fn caldav_requires_one_master_and_distinct_original_instants() {
        let master = "BEGIN:VEVENT\nUID:u\nRRULE:FREQ=DAILY;COUNT=3\nEND:VEVENT\n";
        let moved = "BEGIN:VEVENT\nUID:u\nRECURRENCE-ID:20260302T090000Z\nEND:VEVENT\n";
        let next = moved.replace("20260302", "20260303");
        let events = parse_objects(&format!("{moved}{master}{next}")).unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[1].recurrence_id, None);
        assert!(events.iter().all(|event| event.detached.is_none()));
        assert_eq!(
            events[0].recurrence_id,
            parse_component(moved).unwrap().recurrence_id
        );

        let same_slot = moved.replace("090000Z", "100000+0100");
        let duplicate = format!("{master}{moved}{same_slot}");
        assert!(parse_itip(&format!("METHOD:REQUEST\n{duplicate}")).is_err());
        let (events, errors) = split_and_parse(duplicate.as_bytes());
        assert!(events.is_empty());
        assert_eq!(errors, 1);
        for body in [
            moved.to_owned(),
            format!("{master}{master}"),
            duplicate,
            format!("{master}{}", moved.replace("UID:u", "UID:other")),
            format!(
                "{master}{}",
                moved.replace("UID:u", "UID:u\nRRULE:FREQ=DAILY")
            ),
            format!(
                "{master}{}",
                moved.replace("UID:u", "UID:u\nRDATE:20260303T090000Z")
            ),
            format!("{master}{}", moved.replace("END:VEVENT", "")),
            format!("BEGIN:VEVENT\nUID:u\nEND:VEVENT\n{moved}"),
        ] {
            assert!(parse_objects(&body).is_err(), "{body}");
        }
    }

    #[test]
    fn caldav_cannot_join_components_from_separate_calendars() {
        let open = "BEGIN:VCALENDAR\n";
        let close = "END:VCALENDAR\n";
        let wrapped = format!("{open}{MASTER}{MOVED}{close}");
        assert_eq!(parse_objects(&wrapped).unwrap().len(), 2);
        for body in [
            format!("{open}{MASTER}{close}{open}{MOVED}{close}"),
            format!("{open}{MASTER}{close}{MOVED}"),
            format!("{MOVED}{open}{MASTER}{close}"),
            format!("{open}{MASTER}"),
        ] {
            assert!(parse_objects(&body).is_err(), "{body}");
        }
    }

    #[test]
    fn caldav_rdate_only_series_keep_detached_moves_and_cancellations() {
        for kind in ["VEVENT", "VTODO"] {
            let master = format!(
                "BEGIN:{kind}\nUID:series\nDTSTART:20260301T090000Z\n\
                RDATE:20260302T090000Z,20260303T090000Z\nEND:{kind}\n"
            );
            let moved = format!(
                "BEGIN:{kind}\nUID:series\nRECURRENCE-ID:20260302T100000+0100\n\
                DTSTART:20260302T130000Z\nEND:{kind}\n"
            );
            let cancel = format!(
                "BEGIN:{kind}\nUID:series\nRECURRENCE-ID:20260303T090000Z\n\
                STATUS:CANCELLED\nEND:{kind}\n"
            );
            let events = parse_objects(&format!("{moved}{master}{cancel}")).unwrap();
            assert_eq!(events.len(), 3);
            assert_eq!(
                rfc3339(events[0].recurrence_id.unwrap()),
                "2026-03-02T09:00:00Z"
            );
            assert_eq!(rfc3339(events[0].start.unwrap()), "2026-03-02T13:00:00Z");
            assert_eq!(
                events[1].migration["rdate"],
                serde_json::json!(["2026-03-02T09:00:00Z", "2026-03-03T09:00:00Z"])
            );
            assert!(events[1].rrule.is_empty());
            assert_eq!(events[2].status, "cancelled");
            assert_eq!(
                parse_component(&cancel).unwrap().recurrence_id,
                events[2].recurrence_id
            );
        }
    }

    #[test]
    fn repeated_rdates_keep_all_slots_but_cannot_recur_on_a_detached_request() {
        let dates = "RDATE:20260302T090000Z,20260303T090000Z\nrdate:20260304T090000Z";
        let body = format!("BEGIN:VEVENT\nUID:u\n{dates}\nEND:VEVENT\n");
        let objects = parse_objects(&body).unwrap();
        assert_eq!(
            objects[0].migration["rdate"],
            serde_json::json!([
                "2026-03-02T09:00:00Z",
                "2026-03-03T09:00:00Z",
                "2026-03-04T09:00:00Z"
            ])
        );
        let moved = MOVED.replace("END:VEVENT", &format!("{dates}\nEND:VEVENT"));
        assert_eq!(
            parse_itip(&format!("METHOD:REQUEST\n{moved}")).unwrap_err(),
            "RDATE on detached occurrence"
        );
    }

    #[test]
    fn invalid_identity_and_partial_date_lists_cannot_turn_into_masters() {
        for fields in [
            "UID:",
            "UID:u\nuid:v",
            "UID:u\\nignored",
            "UID:u\nRECURRENCE-ID",
            "UID:u\nRECURRENCE-ID :bad",
            "UID:u\nRECURRENCE-ID;VALUE=UNKNOWN:20260302T090000Z",
            "UID:u\nRECURRENCE-ID;VALUE=DATE:20260302T090000Z",
            "UID:u\nRECURRENCE-ID;TZID=:20260302T090000",
            "UID:u\nRECURRENCE-ID;TZID=America/New_York:20260302T090000Z",
            "UID:u\nEXDATE;VALUE=DATE;TZID=America/New_York:20260302",
            "UID:u\nRDATE;TZID=America/New_York:20260302T090000,20260303T090000+0100",
            "UID:u\nEXDATE:20260302T090000Z,bad",
            "UID:u\nEXDATE:20260302T090000.invalidZ",
            "UID:u\nEXDATE:20260302T090000Z,20260303T090000.001Z",
            "UID:u\nRDATE:20260302T090000.5+0100",
            "UID:u\nRDATE:bad,20260302T090000Z",
            "UID:u\nRDATE:00010101T000000Z",
            "UID:u\nRDATE:20260302T090000Z,",
            "UID:u\nBEGIN:VALARM\nRECURRENCE-ID:bad",
        ] {
            let body = format!("BEGIN:VEVENT\n{fields}\nEND:VEVENT\n");
            assert!(parse_component(&body).is_err(), "{fields}");
            assert!(parse_objects(&body).is_err(), "{fields}");
            assert!(
                parse_itip(&format!("METHOD:REQUEST\n{body}")).is_err(),
                "{fields}"
            );
            let (feed, errors) = split_and_parse(body.as_bytes());
            assert!(feed.is_empty(), "{fields}");
            assert_eq!(errors, 1, "{fields}");
        }
    }

    #[test]
    fn task_due_dates_use_the_zone_in_either_parameter_order() {
        for params in [
            "VALUE=DATE-TIME;TZID=\"Eastern Standard Time\"",
            "TZID=America/New_York;VALUE=DATE-TIME",
        ] {
            for (wall, expected) in [
                ("20260308T023000", "2026-03-08T07:30:00Z"),
                ("20261101T013000", "2026-11-01T05:30:00Z"),
            ] {
                let body = format!("BEGIN:VTODO\nUID:u\ndue;{params}:{wall}\nEND:VTODO");
                let task = parse_component(&body).unwrap();
                assert_eq!(task.migration["due_at"], expected, "{params}");
                assert!(!task.all_day);
            }
        }
    }

    #[test]
    fn mixed_case_priority_does_not_overwrite_task_progress() {
        let body = "BEGIN:VTODO\nUID:u\nPERCENT-COMPLETE:75\nPriority:2\nEND:VTODO";
        let task = parse_component(body).unwrap();
        assert_eq!(task.migration["priority"], 2);
        assert_eq!(task.migration["percent_complete"], 75);
    }

    #[test]
    fn endpoints_require_consistent_date_types_in_either_order() {
        for fields in [
            "DTSTART:20260308",
            "DTSTART;VALUE=DATE-TIME:20260308",
            "DTSTART;VALUE=DATE:20260308\nDTEND:20260309T000000Z",
            "DTEND;VALUE=DATE:20260309\nDTSTART:20260308T000000Z",
        ] {
            let body = format!("BEGIN:VEVENT\nUID:u\n{fields}\nEND:VEVENT");
            assert!(parse_objects(&body).is_err(), "{fields}");
            assert!(parse_itip(&format!("METHOD:REQUEST\n{body}")).is_err());
        }
        let task = parse_component(
            "BEGIN:VTODO\nUID:u\nDUE;VALUE=DATE:20260309\nDTSTART;VALUE=DATE:20260308\nEND:VTODO",
        )
        .unwrap();
        assert!(task.all_day);
        assert_eq!(task.migration["due_at"], "2026-03-09T00:00:00Z");
        for fields in [
            "DUE;VALUE=DATE:20260309\nDTSTART:20260308T000000Z",
            "DUE:20260309T000000Z\nDUE:20260310T000000Z",
            "DUE;VALUE=DATE:20260229",
        ] {
            assert!(parse_component(&format!("BEGIN:VTODO\nUID:u\n{fields}\nEND:VTODO")).is_err());
        }
    }

    #[test]
    fn endpoint_allows_empty_tzid_as_utc_while_recurrence_rejects_it() {
        let body = "BEGIN:VEVENT\nUID:empty-tz\nDTSTART:20261202T110000Z\n\
            DTEND;TZID=;VALUE=DATE-TIME:20261202T120000\nEND:VEVENT\n";
        let events = parse_objects(body).expect("empty endpoint TZID resolves as UTC");
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].end.map(rfc3339).as_deref(),
            Some("2026-12-02T12:00:00Z")
        );
        let bad = "BEGIN:VEVENT\nUID:empty-tz\nRECURRENCE-ID;TZID=:20261202T120000\nEND:VEVENT\n";
        assert!(parse_objects(bad).is_err());
    }

    #[test]
    fn empty_endpoint_zones_accept_explicit_utc_and_fractional_seconds() {
        let body = "BEGIN:VEVENT\nUID:u\nDTSTART;TZID=\"\":20260308t023000.125z\n\
            DTEND;VALUE=DATE-TIME;TZID=:20260308T033000Z\nEND:VEVENT\n";
        let objects = parse_objects(body).unwrap();
        let (_, invite) = parse_itip(&format!("METHOD:REQUEST\n{body}")).unwrap();
        let (feed, errors) = split_and_parse(body.as_bytes());
        assert_eq!(errors, 0);
        for event in [&objects[0], &invite, &feed[0]] {
            assert_eq!(rfc3339(event.start.unwrap()), "2026-03-08T02:30:00Z");
            assert_eq!(rfc3339(event.end.unwrap()), "2026-03-08T03:30:00Z");
        }
        let rows: serde_json::Value = serde_json::from_str(&events_to_json(&feed)).unwrap();
        assert_eq!(rows[0]["timeZone"], "UTC");
    }

    #[test]
    fn offset_conversion_must_leave_a_serializable_instant() {
        let last = jiff::tz::Offset::UTC.to_datetime(jiff::Timestamp::MAX);
        let wall = last.strftime("%Y%m%dT%H%M%S");
        let valid = format!("BEGIN:VEVENT\nUID:u\nDTSTART:{wall}+0000\nEND:VEVENT");
        let event = parse_component(&valid).unwrap();
        assert_eq!(event.start, Some(jiff::Timestamp::MAX.as_second()));
        for field in [
            format!("DTSTART:{wall}-0001"),
            format!("DTSTART;TZID=America/New_York:{wall}"),
            format!("RDATE:{wall}-0100"),
            "DTSTART:00000101T000000+0100".to_owned(),
        ] {
            let body = format!("BEGIN:VEVENT\nUID:u\n{field}\nEND:VEVENT");
            assert!(parse_component(&body).is_err(), "{field}");
            let (events, errors) = split_and_parse(body.as_bytes());
            assert!(events.is_empty(), "{field}");
            assert_eq!(errors, 1, "{field}");
        }
    }

    #[test]
    fn malformed_or_duplicate_endpoints_cannot_silently_change_a_move() {
        for field in [
            "DTSTART:20260309T110000.badZ",
            "DTEND:20260229T120000Z",
            "DTEND;TZID=:20260309T120000Zjunk",
            "DTSTART:20260309T110000Z\ndtstart:20260310T110000Z",
            "DTEND:20260309T120000Z\ndtend:20260310T120000Z",
        ] {
            let moved = format!(
                "BEGIN:VEVENT\nUID:weekly\nORGANIZER:mailto:owner@example.test\n\
                RECURRENCE-ID:20260309T130000Z\n{field}\nEND:VEVENT\n"
            );
            let body = format!("{MASTER}{moved}");
            assert!(parse_component(&moved).is_err(), "{field}");
            assert!(parse_objects(&body).is_err(), "{field}");
            assert!(parse_itip(&format!("METHOD:REQUEST\n{body}")).is_err());
            let (events, errors) = split_and_parse(body.as_bytes());
            assert!(events.is_empty(), "{field}");
            assert_eq!(errors, 1);
        }
    }

    #[test]
    fn outlook_request_preserves_eastern_wall_time_and_moved_slot_in_either_order() {
        let zone = "BEGIN:VTIMEZONE\nTZID:Eastern Standard Time\n\
            BEGIN:STANDARD\nDTSTART:20071104T020000\nTZOFFSETFROM:-0400\nTZOFFSETTO:-0500\n\
            RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\nEND:STANDARD\n\
            BEGIN:DAYLIGHT\nDTSTART:20070311T020000\nTZOFFSETFROM:-0500\nTZOFFSETTO:-0400\n\
            RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\nEND:DAYLIGHT\nEND:VTIMEZONE\n";
        for body in [format!("{MASTER}{MOVED}"), format!("{MOVED}{MASTER}")] {
            let (method, master) = parse_itip(&format!(
                "BEGIN:VCALENDAR\nVERSION:2.0\nMETHOD:REQUEST\n{zone}{body}END:VCALENDAR"
            ))
            .unwrap();
            assert_eq!(method, "REQUEST");
            assert_eq!(master.timezone, "America/New_York");
            assert_eq!(master.rrule, "FREQ=WEEKLY;COUNT=4");
            assert_eq!(rfc3339(master.start.unwrap()), "2026-03-02T14:00:00Z");
            assert_eq!(rfc3339(master.end.unwrap()), "2026-03-02T15:00:00Z");
            let detached = master.detached.unwrap();
            assert_eq!(detached.len(), 1);
            let moved = &detached[0];
            assert_eq!(moved.uid, master.uid);
            assert_eq!(moved.sequence, 2);
            assert_eq!(
                rfc3339(moved.recurrence_id.unwrap()),
                "2026-03-09T13:00:00Z"
            );
            assert_eq!(rfc3339(moved.start.unwrap()), "2026-03-09T15:00:00Z");
        }
    }

    #[test]
    fn detached_dst_moves_resolve_each_endpoint_and_original_slot_independently() {
        for (prior, slot, moved, end, original_utc, moved_utc, end_utc) in [
            (
                "20260307T023000",
                "20260308T023000",
                "20260308T040000",
                "20260308T043000",
                "2026-03-08T07:30:00Z",
                "2026-03-08T08:00:00Z",
                "2026-03-08T08:30:00Z",
            ),
            (
                "20261031T013000",
                "20261101T013000",
                "20261101T014500",
                "20261101T021500",
                "2026-11-01T05:30:00Z",
                "2026-11-01T05:45:00Z",
                "2026-11-01T07:15:00Z",
            ),
        ] {
            let body = format!(
                "BEGIN:VEVENT\r\nUID:dst\r\n\
                 RECURRENCE-ID;TZID=\"Eastern Standard Time\":{slot}\r\n\
                 DTSTART;VALUE=DATE-TIME;tzid=\"Eastern Standard Time\":{moved}\r\n\
                 dtend;tzid=Eastern Standard Time;VALUE=DATE-TIME:{end}\r\nEND:VEVENT\r\n\
                 BEGIN:VEVENT\r\nUID:dst\r\nDTSTART;TZID=Eastern Standard Time:{prior}\r\n\
                 RRULE:FREQ=DAILY;COUNT=2\r\nEXDATE;TZID=Eastern Standard Time:{slot}\r\n\
                 END:VEVENT\r\n"
            );
            let objects = parse_objects(&body).unwrap();
            let (_, master) = parse_itip(&format!("METHOD:REQUEST\r\n{body}")).unwrap();
            let exceptions = master.detached.as_ref().unwrap();
            assert_eq!(objects.len(), 2);
            assert_eq!(exceptions.len(), 1);
            for event in [&objects[0], &exceptions[0]] {
                assert_eq!(event.timezone, "America/New_York");
                assert_eq!(rfc3339(event.recurrence_id.unwrap()), original_utc);
                assert_eq!(master.exdates, [event.recurrence_id.unwrap()]);
                assert_eq!(rfc3339(event.start.unwrap()), moved_utc);
                assert_eq!(rfc3339(event.end.unwrap()), end_utc);
            }
        }
    }

    #[test]
    fn detached_transparency_preserves_omission_and_ignores_alarms() {
        let master = MASTER.replace("END:VEVENT", "TRANSP:TRANSPARENT\nEND:VEVENT");
        for (line, expected) in [
            ("transp:opAQUE\n", Some("busy")),
            ("TRANSP:trans\r\n\tparent\n", Some("free")),
            ("", None),
        ] {
            let moved = MOVED.replace(
                "END:VEVENT",
                &format!("{line}BEGIN:VALARM\nTRANSP:OPAQUE\nEND:VALARM\nEND:VEVENT"),
            );
            let body = format!("{moved}{master}");
            let objects = parse_objects(&body).unwrap();
            let (_, series) = parse_itip(&format!("METHOD:REQUEST\n{body}")).unwrap();
            let (feed, errors) = split_and_parse(body.as_bytes());
            assert_eq!(errors, 0);
            for (parent, child) in [
                (&objects[1], &objects[0]),
                (&series, &series.detached.as_ref().unwrap()[0]),
                (&feed[0], &feed[0].detached.as_ref().unwrap()[0]),
            ] {
                assert_eq!(parent.migration["free_busy_status"], "free");
                assert_eq!(
                    child.migration.get("free_busy_status"),
                    expected.map(serde_json::Value::from).as_ref()
                );
            }
        }
    }

    #[test]
    fn detached_invalid_transparency_rejects_the_series() {
        for line in [
            "TRANSP:",
            "TRANSP:BUSY",
            "TRANSP:OPAQUE\ntransp:transparent",
        ] {
            let moved = MOVED.replace("END:VEVENT", &format!("{line}\nEND:VEVENT"));
            let body = format!("{MASTER}{moved}");
            assert!(parse_objects(&body).is_err(), "{line}");
            assert!(parse_itip(&format!("METHOD:REQUEST\n{body}")).is_err());
            let (events, errors) = split_and_parse(body.as_bytes());
            assert!(events.is_empty());
            assert_eq!(errors, 1);
        }
    }

    #[test]
    fn itip_checks_each_exception_before_returning_the_series() {
        for bad in [
            MOVED.replace("weekly", "other"),
            MOVED.replace("owner@", "other@"),
            MOVED.replace("SEQUENCE:2", "SEQUENCE:2\nSEQUENCE:3"),
            MOVED.replace("SEQUENCE:2", "SEQUENCE:-1"),
            MOVED.replace("SEQUENCE:2", "ORGANIZER:mailto:other@example.test"),
            MOVED.replace("20260309T090000", "bad"),
            MOVED.replace("20260309T090000", "20260309T250000"),
            MOVED.replace("END:VEVENT", ""),
            format!("{MOVED}{MOVED}"),
            MASTER.to_owned(),
        ] {
            assert!(parse_itip(&format!("METHOD:REQUEST\n{MASTER}{bad}")).is_err());
        }
    }

    #[test]
    fn recurrence_id_requires_one_complete_instant_in_caldav_itip_and_feeds() {
        let master = "BEGIN:VEVENT\nUID:u\nRRULE:FREQ=DAILY;COUNT=2\nEND:VEVENT\n";
        for id in [
            "",
            "20260229T120000Z",
            "00010101T000000Z",
            "20260228T120000Z,20260301T120000Z",
            "bad,20260228T120000Z",
            "20260228T120000Z,bad",
            "20260228T120000Z,",
            "20260228T120000,5Z",
            "20260228T120000.5Z",
            "20260228T120000.badZ",
            "20260228T120000+2400",
            "20260228T120000-0060",
            "20260228T120000Z\nRECURRENCE-ID:20260301T120000Z",
        ] {
            let exception = format!("BEGIN:VEVENT\nUID:u\nRECURRENCE-ID:{id}\nEND:VEVENT\n");
            assert_eq!(
                parse_component(&exception).unwrap_err(),
                "invalid RECURRENCE-ID",
                "{id:?}"
            );
            let body = format!("{master}{exception}");
            assert_eq!(
                parse_objects(&body).unwrap_err(),
                "invalid RECURRENCE-ID",
                "{id:?}"
            );
            assert_eq!(
                parse_itip(&format!("METHOD:REQUEST\n{body}")).unwrap_err(),
                "invalid RECURRENCE-ID",
                "{id:?}"
            );
            let (events, errors) = split_and_parse(body.as_bytes());
            assert!(events.is_empty(), "{id:?}");
            assert_eq!(errors, 1, "{id:?}");
        }
    }

    #[test]
    fn misplaced_recurrence_id_cannot_turn_a_cancellation_into_a_series_cancel() {
        let event = "BEGIN:VEVENT\nUID:u\nSTATUS:CANCELLED\nEND:VEVENT\n";
        let id = "recurre\r\n nce-id;VALUE=DATE-TIME:20260302T090000.000Z\n";
        let valid = event.replace("END:VEVENT", &format!("{id}END:VEVENT"));
        let (_, cancel) = parse_itip(&format!("METHOD:CANCEL\n{valid}")).unwrap();
        assert_eq!(
            cancel.recurrence_id.map(rfc3339).as_deref(),
            Some("2026-03-02T09:00:00Z")
        );
        let alarm = format!("BEGIN:VALARM\n{id}END:VALARM\nEND:VEVENT");
        for body in [
            format!("{id}{event}"),
            format!("{event}{id}"),
            event.replace("END:VEVENT", &alarm),
        ] {
            assert_eq!(
                parse_itip(&format!("METHOD:CANCEL\n{body}")).unwrap_err(),
                "misplaced RECURRENCE-ID"
            );
            assert_eq!(
                parse_component(&body).unwrap_err(),
                "misplaced RECURRENCE-ID"
            );
            let (events, errors) = split_and_parse(body.as_bytes());
            assert!(events.is_empty());
            assert_eq!(errors, 1);
        }
    }

    #[test]
    fn ranged_cancellations_cannot_become_single_occurrences() {
        let master = "BEGIN:VEVENT\nUID:u\nDTSTART:20260301T090000Z\n\
            RRULE:FREQ=DAILY;COUNT=3\nEND:VEVENT\n";
        let single = "BEGIN:VEVENT\nUID:u\nRECURRENCE-ID;X-NOTE=\"a;b:c\":20260302T090000Z\n\
            STATUS:CANCELLED\nEND:VEVENT\n";
        assert!(parse_objects(&format!("{master}{single}")).is_ok());
        let cancel = single.replace(":20260302", ";ra\r\n\tNge=THISANDFUTURE:20260302");
        let series = format!("{master}{cancel}");
        assert!(parse_component(&cancel).is_err());
        assert!(parse_objects(&series).is_err());
        assert_eq!(
            parse_itip(&format!("METHOD:CANCEL\n{cancel}")).unwrap_err(),
            "invalid RECURRENCE-ID"
        );
        let (events, errors) = split_and_parse(series.as_bytes());
        assert!(events.is_empty());
        assert_eq!(errors, 1);
    }

    #[test]
    fn parameterized_method_and_status_cannot_hide_conflicting_cancellations() {
        let method = "method;X-NOTE=\"a:b\":CANCEL";
        let event = "BEGIN:VEVENT\nUID:u\nEND:VEVENT";
        let (parsed, _) = parse_itip(&format!("{method}\n{event}")).unwrap();
        assert_eq!(parsed, "CANCEL");
        for bad in ["METHOD;X:CANCEL", "METHOD;=x:REQUEST", "METHOD :REQUEST"] {
            assert!(parse_itip(&format!("{bad}\n{event}")).is_err());
        }
        for methods in [
            format!("METHOD:REQUEST\n{method}"),
            format!("{method}\nMETHOD:REQUEST"),
        ] {
            assert_eq!(
                parse_itip(&format!("{methods}\n{event}")).unwrap_err(),
                "duplicate METHOD"
            );
        }
        for fields in [
            method,
            "STATUS:CANCELLED\nstatus;X-NOTE=a:CONFIRMED",
            "STATUS;X-NOTE=a:CANCELLED\nstatus:CONFIRMED",
            "STATUS:",
        ] {
            let body = format!("METHOD:REQUEST\nBEGIN:VEVENT\nUID:u\n{fields}\nEND:VEVENT");
            assert!(parse_itip(&body).is_err(), "{fields}");
        }
    }

    #[test]
    fn itip_method_and_event_must_belong_to_the_same_calendar() {
        let event = "BEGIN:VEVENT\nUID:u\nEND:VEVENT\n";
        let method = "METHOD:CANCEL\n";
        let open = "BEGIN:VCALENDAR\n";
        let close = "END:VCALENDAR\n";
        assert!(parse_itip(&format!("{method}{event}")).is_ok());
        assert!(parse_itip(&format!("\n{open}{method}{event}{close}\n")).is_ok());
        for body in [
            format!("{open}{method}{close}{open}{event}{close}"),
            format!("{method}{open}{event}{close}"),
            format!("{open}{method}{close}{event}"),
            format!("{open}{method}{event}"),
            format!("{method}{event}{close}"),
            format!("{open}{method}{open}{event}{close}{close}"),
            format!("{open}BEGIN:VTODO\n{method}END:VTODO\n{event}{close}"),
        ] {
            assert!(parse_itip(&body).is_err(), "{body}");
        }
    }

    #[test]
    fn timezone_cannot_hide_a_calendar_boundary_or_detached_event() {
        let wrapped = |contents: &str| {
            format!(
                "BEGIN:VCALENDAR\nMETHOD:REQUEST\n{MASTER}BEGIN:VTIMEZONE\n\
                 {contents}END:VTIMEZONE\nEND:VCALENDAR\n"
            )
        };
        let valid = wrapped("BEGIN:STANDARD\nDTSTART:20071104T020000\nEND:STANDARD\n");
        assert!(parse_component(&valid).is_ok());
        assert!(parse_itip(&valid).is_ok());
        assert_eq!(split_and_parse(valid.as_bytes()).1, 0);
        for hidden in ["end:vcal\r\n endar\nBEGIN:VCALENDAR\n", MOVED] {
            let body = wrapped(hidden);
            assert!(parse_component(&body).is_err());
            assert!(parse_objects(&body).is_err());
            assert!(parse_itip(&body).is_err());
            let (events, errors) = split_and_parse(body.as_bytes());
            assert!(events.is_empty());
            assert_eq!(errors, 1);
        }
    }

    #[test]
    fn itip_ignores_timezone_contents_when_selecting_method_and_events() {
        let zone = "BEGIN:VTIMEZONE\nBEGIN:STANDARD\nMETHOD:CANCEL\nEND:STANDARD\nEND:VTIMEZONE\n";
        let event = "BEGIN:VEVENT\nUID:actual\nEND:VEVENT\n";
        assert_eq!(
            parse_itip(&format!("{zone}{event}")).unwrap_err(),
            "missing METHOD or VEVENT"
        );
        let (method, parsed) = parse_itip(&format!("METHOD:REQUEST\n{zone}{event}")).unwrap();
        assert_eq!(method, "REQUEST");
        assert_eq!(parsed.uid, "actual");
        assert!(parse_itip(&format!("METHOD:REQUEST\n{event}BEGIN:VTIMEZONE")).is_err());
    }

    #[test]
    fn subscription_projects_one_master_with_exclusions_and_original_slots() {
        for body in [format!("{MASTER}{MOVED}"), format!("{MOVED}{MASTER}")] {
            let (events, errors) = split_and_parse(body.as_bytes());
            assert_eq!(errors, 0);
            let rows: Vec<serde_json::Value> =
                serde_json::from_str(&events_to_json(&events)).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["start"], "2026-03-02T14:00:00Z");
            assert_eq!(rows[0]["recurrenceRule"], "FREQ=WEEKLY;COUNT=4");
            assert_eq!(rows[0]["exdates"][0], "2026-03-16T13:00:00Z");
            let moved = &rows[0]["detached"][0];
            assert_eq!(moved["recurrenceId"], "2026-03-09T13:00:00Z");
            assert_eq!(moved["start"], "2026-03-09T15:00:00Z");
        }
        let (events, errors) = split_and_parse(MASTER.as_bytes());
        assert_eq!(errors, 0);
        let rows: serde_json::Value = serde_json::from_str(&events_to_json(&events)).unwrap();
        assert_eq!(rows[0]["exdates"][0], "2026-03-16T13:00:00Z");
        assert_eq!(rows[0]["detached"], serde_json::json!([]));
    }

    #[test]
    fn subscription_preserves_non_increasing_move_endpoints_for_reducer_validation() {
        for (wall, utc) in [
            ("20260309T100000", "2026-03-09T14:00:00Z"),
            ("20260309T110000", "2026-03-09T15:00:00Z"),
        ] {
            let moved = MOVED.replace("20260309T120000", wall);
            let (events, errors) = split_and_parse(format!("{MASTER}{moved}").as_bytes());
            assert_eq!(errors, 0);
            assert_eq!(events.len(), 1);
            let rows: serde_json::Value = serde_json::from_str(&events_to_json(&events)).unwrap();
            let change = &rows[0]["detached"][0];
            assert_eq!(change["recurrenceId"], "2026-03-09T13:00:00Z");
            assert_eq!(change["start"], "2026-03-09T15:00:00Z");
            assert_eq!(change["end"], utc);
        }
    }

    #[test]
    fn subscription_rejects_duplicate_masters_with_rdates_even_without_a_rule() {
        let plain = "BEGIN:VEVENT\nUID:u\nDTSTART:20260301T090000Z\nEND:VEVENT\n";
        let recurring = plain.replace("END:VEVENT", "RDATE:20260302T090000Z\nEND:VEVENT");
        for body in [
            format!("{plain}{recurring}"),
            format!("{recurring}{plain}"),
            format!("{recurring}{recurring}"),
        ] {
            let (events, errors) = split_and_parse(body.as_bytes());
            assert!(events.is_empty(), "{body}");
            assert_eq!(errors, 1);
        }
        let (events, errors) = split_and_parse(format!("{plain}{plain}").as_bytes());
        assert_eq!(errors, 0);
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn subscription_refuses_ambiguous_or_orphaned_occurrences() {
        for body in [
            MOVED.to_owned(),
            format!("{MASTER}{MASTER}"),
            format!("{MASTER}BEGIN:VEVENT\nUID:weekly\nEND:VEVENT\n"),
            format!("BEGIN:VEVENT\nUID:weekly\nEND:VEVENT\n{MASTER}"),
            format!("{MASTER}{}", MOVED.replace("UID:weekly\n", "")),
            format!("{MASTER}{MOVED}{MOVED}"),
            format!("{MASTER}{MOVED}{MASTER}"),
            format!("{MASTER}{MOVED}").replace("20260309T090000", "invalid"),
            format!("{MASTER}{MOVED}").replace("RECURRENCE-ID;", "RECURRENCE-ID ;"),
        ] {
            let (events, errors) = split_and_parse(body.as_bytes());
            assert!(events.is_empty());
            assert!(errors > 0);
        }
    }

    #[test]
    fn iana_and_outlook_endpoints_share_dst_offsets() {
        // Simulate a host without TZif files even when the test host has them.
        let convert = super::wall_converter("America/New_York", super::Zone::Utc);
        let fold = layout_bare("20261101T013000").and_then(convert).unwrap();
        assert_eq!(rfc3339(fold), "2026-11-01T05:30:00Z");

        let body = "METHOD:REQUEST\nBEGIN:VEVENT\nUID:dst\n\
            DTSTART;TZID=America/New_York:20261101T013000\n\
            DTEND;TZID=Eastern Standard Time:20261101T023000\nEND:VEVENT";
        let (_, event) = parse_itip(body).unwrap();
        assert_eq!(rfc3339(event.start.unwrap()), "2026-11-01T05:30:00Z");
        assert_eq!(rfc3339(event.end.unwrap()), "2026-11-01T07:30:00Z");
    }

    #[test]
    fn new_york_gap_and_fold_follow_the_wall_offset_rule() {
        let to_utc = wall_to_utc("America/New_York");
        // Both use the offset before the transition.
        for (wall, utc) in [
            ("20260308T023000", "2026-03-08T07:30:00Z"),
            ("20261101T013000", "2026-11-01T05:30:00Z"),
        ] {
            assert_eq!(rfc3339(layout_bare(wall).and_then(&to_utc).unwrap()), utc);
        }
    }

    #[test]
    fn quoted_calendar_names_keep_the_display_text_only() {
        // RFC 5545 sections 3.1.1 and 3.2.2. The quotes delimit the parameter.
        for (wire, display) in [
            ("Alex", "Alex"),
            ("\"Alex\"", "Alex"),
            ("\"\"", ""),
            ("\" Lee, A: QA; 東京 \"", " Lee, A: QA; 東京 "),
            ("\"Lee, ^\r\n 'Alex^': QA; A^^B\"", "Lee, \"Alex\": QA; A^B"),
            ("Alex^nLee^^n^x^", "Alex\nLee^n^x^"),
        ] {
            let component = format!(
                "BEGIN:VEVENT\r\nUID:meeting\r\nORGANIZER;CN={wire}:mailto:owner@example.test\r\n\
                 ATTENDEE;cn={wire};ROLE=OPT-PARTICIPANT:mailto:guest@example.test\r\n\
                 END:VEVENT\r\n"
            );
            let imported = parse_component(&component).unwrap();
            let (_, invitation) = parse_itip(&format!("METHOD:REQUEST\r\n{component}")).unwrap();
            for event in [imported, invitation] {
                assert_eq!(event.migration["organizer_name"], display, "{wire}");
                assert_eq!(event.attendees[0]["name"], display, "{wire}");
                assert_eq!(event.attendees[0]["role"], "optional");
            }
        }
    }

    #[test]
    fn organizer_and_delegate_must_come_from_one_unambiguous_property() {
        let delegated = "ORGANIZER;CN=Owner;SENT-BY=\"mailto:writer@example.test\"";
        let component = |fields: &str| format!("BEGIN:VEVENT\nUID:u\n{fields}\nEND:VEVENT");
        let owner = format!("{delegated}:mailto:owner@example.test");
        let event = parse_component(&component(&owner)).unwrap();
        assert_eq!(event.migration["organizer_email"], "owner@example.test");
        assert_eq!(event.migration["sent_by"], "writer@example.test");
        for fields in [
            format!("{owner}\norga\r\n nizer:mailto:other@example.test"),
            format!("{delegated};sent-by=\"mailto:other@example.test\":mailto:owner@example.test"),
            format!("{delegated}:mailto:"),
            "ORGANIZER;SENT-BY=\"mailto:\":mailto:owner@example.test".to_owned(),
        ] {
            let body = component(&fields);
            assert!(parse_component(&body).is_err(), "{fields}");
            assert!(parse_objects(&body).is_err(), "{fields}");
            assert!(parse_itip(&format!("METHOD:REQUEST\n{body}")).is_err());
            let (events, errors) = split_and_parse(body.as_bytes());
            assert!(events.is_empty());
            assert_eq!(errors, 1);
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
    fn itip_keeps_parameterized_revisions_and_mixed_case_cancellations() {
        let (method, event) = parse_itip(
            "method:cancel\nBEGIN:VEVENT\nUID:u\nsequence;X-NOTE=\"a:b\":7\n\
             status:cancelled\nEND:VEVENT\n",
        )
        .unwrap();
        assert_eq!(method, "CANCEL");
        assert_eq!(event.sequence, 7);
        assert_eq!(event.status, "cancelled");
        assert!(parse_itip(
            "METHOD:CANCEL\nBEGIN:VEVENT\nUID:u\nSEQUENCE;X-NOTE=x:7\nSEQUENCE:8\nEND:VEVENT"
        )
        .is_err());
    }

    #[test]
    fn itip_refuses_ambiguous_authority_and_bad_revision_fields() {
        for line in [
            "SEQUENCE:2147483647",
            "SEQUENCE:-1",
            "RECURRENCE-ID:bad",
            "ORGANIZER;SENT-BY=\"mailto:a@b\";SENT-BY=\"mailto:c@d\":mailto:x@y",
            "ORGANIZER;SENT-BY=\"mailto:a@b\",\"mailto:c@d\":mailto:x@y",
            "ORGANIZER;SENT-BY=\"mailto:a@b\"\"\":mailto:x@y",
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
    fn rrule_selectors_must_be_valid_together() {
        for rule in [
            "BYMONTHDAY=1;FREQ=WEEKLY",
            "FREQ=MONTHLY;BYYEARDAY=1",
            "FREQ=DAILY;BYWEEKNO=3",
            "FREQ=DAILY;BYDAY=MO,-1FR",
            "byday=+1mo;freq=weekly",
            "FREQ=YEARLY;BYDAY=2TU;BYWEEKNO=4",
            "FREQ=MONTHLY;BYSETPOS=1;COUNT=2",
        ] {
            assert!(validate_rrule(rule).is_err(), "{rule}");
        }
        assert!(validate_rrule("FREQ=YEARLY;BYWEEKNO=4;BYDAY=TU;BYSETPOS=1").is_ok());
        assert!(validate_rrule("FREQ=YEARLY;BYMONTH=3;BYDAY=2TU").is_ok());
    }

    #[test]
    fn validate_rrule_checks_wire_bounds_without_expansion() {
        for rule in [
            "FREQ=DAILY",
            "COUNT=2147483647;FREQ=DAILY;INTERVAL=2147483647",
            "FREQ=WEEKLY;UNTIL=20280229",
            "FREQ=MONTHLY;UNTIL=20280229T235959",
            "rrule:until=20280229t235959z;freq=yearly",
        ] {
            assert!(validate_rrule(rule).is_ok(), "{rule}");
        }
        for part in [
            "",
            "COUNT",
            "COUNT=",
            "COUNT=0",
            "COUNT=+1",
            "COUNT=２",
            "COUNT=2147483648",
            "COUNT=1;count=2",
            "COUNT=1;UNTIL=20280229",
            "INTERVAL=-1",
            "INTERVAL=0",
            "INTERVAL=1;interval=2",
            "INTERVAL=2147483648",
            "UNTIL=20260229",
            "UNTIL=20260308T240000Z",
            "UNTIL=20260308T023000.0Z",
            "UNTIL=20260308T023000Z;until=20260309",
            "BYDAY=54MO",
            "BYDAY=MO,",
            "BYMONTH=13",
            "BYMONTHDAY=-32",
            "BYYEARDAY=0",
            "BYWEEKNO=54",
            "BYSETPOS=367",
            "WKST=XX",
        ] {
            let rule = format!("FREQ=YEARLY;{part}");
            assert!(validate_rrule(&rule).is_err(), "{rule}");
        }
        let mut full = "FREQ=DAILY;COUNT=".to_owned();
        full.push_str(&"0".repeat(4095 - full.len()));
        full.push('1');
        assert!(validate_rrule(&full).is_ok());
        full.push('0');
        assert!(validate_rrule(&full).is_err());
    }

    #[test]
    fn folded_rrule_limit_counts_the_value_for_every_property_case() {
        let prefix = "FREQ=DAILY;COUNT=";
        let full = format!("{prefix}{}1", "0".repeat(4095 - prefix.len()));
        for name in ["RRULE", "rrule", "RrUlE"] {
            let at_limit = format!("BEGIN:VEVENT\nUID:u\n{name}:{full}\nEND:VEVENT\n");
            let (_, event) = parse_itip(&format!("METHOD:REQUEST\n{at_limit}")).unwrap();
            assert_eq!(event.rrule, full);
            for suffix in ["0", " "] {
                let body = at_limit.replace("\nEND:", &format!("\r\n {suffix}\nEND:"));
                assert_eq!(
                    parse_itip(&format!("METHOD:REQUEST\n{body}")).unwrap_err(),
                    "invalid RRULE"
                );
                let (feed, errors) = split_and_parse(format!("{MASTER}{body}").as_bytes());
                assert!(feed.is_empty());
                assert_eq!(errors, 1);
            }
        }
    }

    #[test]
    fn malformed_rrule_bounds_cannot_hide_in_folded_or_repeated_properties() {
        for rule in [
            "RRULE:",
            "RRULE:FREQ=DAILY;COU\r\n NT=0",
            "RRULE:FREQ=DAILY;COUNT=2;\r\n\tuntil=20260302",
            "RRULE:FREQ=DAILY;INTERVAL=214748364\r\n 8",
        ] {
            let body = format!("BEGIN:VEVENT\r\nUID:u\r\n{rule}\r\nEND:VEVENT\r\n");
            // CalDAV passes a parsed master's rule to the public validator.
            let objects = parse_objects(&body).unwrap();
            assert!(validate_rrule(&objects[0].rrule).is_err(), "{rule:?}");
            assert_eq!(
                parse_itip(&format!("METHOD:REQUEST\r\n{body}")).unwrap_err(),
                "invalid RRULE"
            );
            let (feed, errors) = split_and_parse(format!("{MASTER}{body}").as_bytes());
            assert!(feed.is_empty());
            assert_eq!(errors, 1);
        }
        for rule in [
            "RRULE:FREQ=DAILY;COUNT=0\r\nrrule:FREQ=DAILY;COUNT=1",
            "RRULE:rrule:FREQ=DAILY",
        ] {
            let body = format!("BEGIN:VEVENT\r\nUID:u\r\n{rule}\r\nEND:VEVENT\r\n");
            assert_eq!(parse_objects(&body).unwrap_err(), "invalid RRULE");
            assert!(parse_itip(&format!("METHOD:REQUEST\r\n{body}")).is_err());
            let (feed, errors) = split_and_parse(format!("{MASTER}{body}").as_bytes());
            assert!(feed.is_empty());
            assert_eq!(errors, 1);
        }
        let moved = MOVED.replace("END:VEVENT", "RRULE:FREQ=DAILY\nEND:VEVENT");
        assert_eq!(
            parse_itip(&format!("METHOD:REQUEST\n{moved}")).unwrap_err(),
            "RRULE on detached occurrence"
        );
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
