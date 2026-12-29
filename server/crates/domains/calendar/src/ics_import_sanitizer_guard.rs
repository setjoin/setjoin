//! Read-only preflight for one UTF-8 VCALENDAR upload before lossy projection.
//! Supply the authenticated actor and current server-side ACL independently of
//! the target. Recheck authority at commit. Admission neither schedules alarms
//! nor authorizes delivery, remote fetches or unbounded recurrence expansion.
//!
//! This import profile supports VEVENT with local DISPLAY/AUDIO alarms and
//! finite, date-level rules with explicit COUNT. Wire line breaks delimit
//! properties or folds. Embedded DESCRIPTION breaks use escaped TEXT.
//! Strict event decoding, UID reconciliation and occurrence-specific checks
//! still apply to the same bytes after admission.
#![forbid(unsafe_code)]

use crate::ical_alarm_cap_guard::MAX_ALARMS_PER_EVENT;
use crate::ical_uid_dedup::{MAX_COMPONENTS, MAX_UID_BYTES};
pub use crate::ics_organizer_guard::CalendarScope;
use crate::invite_flood_guard::MAX_RAW_ATTENDEES;
use crate::recurrence_dst::MAX_OCCURRENCES;
use Denial::*;

pub const MAX_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_EVENTS: usize = MAX_COMPONENTS;
pub const MAX_ATTENDEES: usize = MAX_RAW_ATTENDEES;
pub const MAX_ALARMS: usize = 1_024;
pub const MAX_RRULES: usize = 512;
pub const MAX_TOTAL_OCCURRENCES: usize = 10_000;
const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_CONTENT_LINES: usize = 100_000;
const MAX_URL_BYTES: usize = 2_048;
const MAX_RULE_BYTES: usize = 4_096;

/// Verified effective grant for this principal, never supplied by the upload.
#[derive(Clone, Copy)]
pub struct WriteAcl {
    pub scope: CalendarScope,
    pub actor_id: i64,
    pub can_write: bool,
}

/// Count every wire occurrence, including repeated attendees.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub events: usize,
    pub attendees: usize,
    pub alarms: usize,
    pub rrules: usize,
    /// One per standalone event, or the full COUNT including DTSTART.
    pub occurrences: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Unauthorized,
    TooManyBytes,
    LineTooLong,
    TooManyLines,
    InvalidCalendar,
    InvalidText,
    InvalidAddress,
    UnsafeUrl,
    InvalidRule,
    TooManyEvents,
    TooManyAttendees,
    TooManyAlarms,
    TooManyRules,
    TooManyOccurrences,
    Capacity,
}

/// Deny foreign, absent and read-only grants identically before inspecting bytes.
pub fn admit(
    actor_id: i64,
    target: CalendarScope,
    acl: WriteAcl,
    input: &[u8],
) -> Result<Counts, Denial> {
    if actor_id <= 0
        || target.tenant_id <= 0
        || target.calendar_id <= 0
        || acl.actor_id != actor_id
        || acl.scope != target
        || !acl.can_write
    {
        return Err(Unauthorized);
    }
    if input.len() > MAX_BYTES {
        return Err(TooManyBytes);
    }
    let text = std::str::from_utf8(input).map_err(|_| InvalidText)?;
    let mut scan = Scan::default();
    let mut line = String::new();
    line.try_reserve_exact(input.len().min(MAX_LINE_BYTES))
        .map_err(|_| Capacity)?;
    for physical in text.split_inclusive('\n') {
        let part = match physical.strip_suffix('\n') {
            Some(s) => s.strip_suffix('\r').unwrap_or(s),
            None => physical,
        };
        if part.is_empty() || part.contains('\r') {
            return Err(InvalidCalendar);
        }
        // RFC 5545 §3.1 removes exactly one SP or HTAB after the line break.
        let fragment = if let Some(rest) = part.strip_prefix([' ', '\t']) {
            if line.is_empty() || rest.is_empty() {
                return Err(InvalidCalendar);
            }
            rest
        } else {
            if !line.is_empty() {
                scan.consume(&line)?;
                line.clear();
            }
            part
        };
        if line
            .len()
            .checked_add(fragment.len())
            .is_none_or(|n| n > MAX_LINE_BYTES)
        {
            return Err(LineTooLong);
        }
        line.push_str(fragment);
    }
    scan.consume(&line)?;
    if scan.component != Component::Done || scan.counts.events == 0 {
        return Err(InvalidCalendar);
    }
    Ok(scan.counts)
}

fn charge(total: &mut usize, amount: usize, cap: usize, denial: Denial) -> Result<(), Denial> {
    *total = total
        .checked_add(amount)
        .filter(|&n| n <= cap)
        .ok_or(denial)?;
    Ok(())
}

#[derive(Default, Eq, PartialEq)]
enum Component {
    #[default]
    Start,
    Calendar,
    Event,
    Alarm(AlarmState),
    Done,
}

#[derive(Default, Eq, PartialEq)]
struct AlarmState {
    action: Option<AlarmAction>,
    trigger: bool,
    description: bool,
}

#[derive(Eq, PartialEq)]
enum AlarmAction {
    Display,
    Audio,
}

impl AlarmState {
    fn complete(&self) -> bool {
        self.trigger
            && match self.action {
                Some(AlarmAction::Display) => self.description,
                Some(AlarmAction::Audio) => !self.description,
                None => false,
            }
    }

    fn property(&mut self, name: &str, value: &str) -> Result<(), Denial> {
        match name {
            "ACTION" if self.action.is_none() => {
                self.action = Some(if value.eq_ignore_ascii_case("DISPLAY") {
                    AlarmAction::Display
                } else if value.eq_ignore_ascii_case("AUDIO") {
                    AlarmAction::Audio
                } else {
                    return Err(InvalidCalendar);
                });
            }
            "TRIGGER" if !self.trigger && !value.trim().is_empty() => self.trigger = true,
            "DESCRIPTION" if !self.description && !value.trim().is_empty() => {
                self.description = true
            }
            _ => return Err(InvalidCalendar),
        }
        Ok(())
    }
}

#[derive(Default)]
struct EventState {
    uid: bool,
    organizer: bool,
    alarms: usize,
    count: Option<usize>,
}

#[derive(Default)]
struct Scan {
    lines: usize,
    component: Component,
    event: EventState,
    counts: Counts,
}

impl Scan {
    fn consume(&mut self, line: &str) -> Result<(), Denial> {
        charge(&mut self.lines, 1, MAX_CONTENT_LINES, TooManyLines)?;
        let (head, value) = line.split_once(unquoted(':')).ok_or(InvalidCalendar)?;
        let (name, params) = head
            .split_once(';')
            .map_or((head, None), |(n, p)| (n, Some(p)));
        if name.len() > 32 || !token(name) {
            return Err(InvalidCalendar);
        }
        let name = name.to_ascii_uppercase();
        check_text(head, false)?;
        check_text(value, name == "DESCRIPTION")?;
        if let Some(params) = params {
            check_params(&name, params)?;
        }
        match name.as_str() {
            "BEGIN" | "END" => self.boundary(&name, value),
            _ => self.property(&name, value),
        }
    }

    fn boundary(&mut self, name: &str, value: &str) -> Result<(), Denial> {
        use Component::*;
        self.component = match (&self.component, name) {
            (Start, "BEGIN") if value.eq_ignore_ascii_case("VCALENDAR") => Calendar,
            (Calendar, "BEGIN") if value.eq_ignore_ascii_case("VEVENT") => {
                charge(&mut self.counts.events, 1, MAX_EVENTS, TooManyEvents)?;
                self.event = EventState::default();
                Event
            }
            (Event, "BEGIN") if value.eq_ignore_ascii_case("VALARM") => {
                charge(
                    &mut self.event.alarms,
                    1,
                    MAX_ALARMS_PER_EVENT,
                    TooManyAlarms,
                )?;
                charge(&mut self.counts.alarms, 1, MAX_ALARMS, TooManyAlarms)?;
                Alarm(AlarmState::default())
            }
            (Alarm(state), "END") if value.eq_ignore_ascii_case("VALARM") && state.complete() => {
                Event
            }
            (Event, "END") if value.eq_ignore_ascii_case("VEVENT") && self.event.uid => {
                charge(
                    &mut self.counts.occurrences,
                    self.event.count.unwrap_or(1),
                    MAX_TOTAL_OCCURRENCES,
                    TooManyOccurrences,
                )?;
                Calendar
            }
            (Calendar, "END") if value.eq_ignore_ascii_case("VCALENDAR") => Done,
            _ => return Err(InvalidCalendar),
        };
        Ok(())
    }

    fn property(&mut self, name: &str, value: &str) -> Result<(), Denial> {
        use Component::*;
        match (&mut self.component, name) {
            (Alarm(state), _) => return state.property(name, value),
            (Calendar, "VERSION") if value == "2.0" => {}
            (Calendar, "PRODID" | "CALSCALE" | "X-WR-CALNAME" | "X-WR-TIMEZONE") => {}
            (Event, "UID")
                if !self.event.uid
                    && !value.is_empty()
                    && value.len() <= MAX_UID_BYTES
                    && value.trim() == value =>
            {
                self.event.uid = true
            }
            (Event, "ORGANIZER") if !self.event.organizer => {
                check_address(value)?;
                self.event.organizer = true;
            }
            (Event, "ATTENDEE") => {
                charge(
                    &mut self.counts.attendees,
                    1,
                    MAX_ATTENDEES,
                    TooManyAttendees,
                )?;
                check_address(value)?;
            }
            (Event, "RRULE") => {
                charge(&mut self.counts.rrules, 1, MAX_RRULES, TooManyRules)?;
                if self.event.count.is_some() {
                    return Err(InvalidRule);
                }
                self.event.count = Some(rule_count(value)?);
            }
            (Event, "ATTACH" | "URL") => check_url(value)?,
            (
                Event,
                "SUMMARY" | "DESCRIPTION" | "LOCATION" | "DTSTART" | "DTEND" | "DURATION"
                | "DTSTAMP" | "CREATED" | "LAST-MODIFIED" | "RECURRENCE-ID" | "SEQUENCE" | "STATUS"
                | "TRANSP" | "CLASS" | "PRIORITY" | "CATEGORIES" | "COMMENT",
            ) => {}
            // No other components, recurrence sources, alarm repeats or active extensions.
            _ => return Err(InvalidCalendar),
        }
        Ok(())
    }
}

fn check_text(text: &str, description: bool) -> Result<(), Denial> {
    if text.chars().any(|c| {
        (c.is_control() && !(description && matches!(c, '\t' | '\r' | '\n')))
            || matches!(
                c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                    | '\u{e0000}'..='\u{e007f}'
            )
    }) || (!description
        && ["\\n", "\\N", "\\r", "\\R"]
            .iter()
            .any(|s| text.contains(*s)))
    {
        return Err(InvalidText);
    }
    Ok(())
}

// Quoted parameter values may include both colon and semicolon.
fn unquoted(delimiter: char) -> impl FnMut(char) -> bool {
    let mut quoted = false;
    move |c| {
        if c == '"' {
            quoted = !quoted;
        }
        !quoted && c == delimiter
    }
}

fn token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn check_params(name: &str, params: &str) -> Result<(), Denial> {
    let mut seen = [""; 8];
    for (i, param) in params.split(unquoted(';')).enumerate() {
        let (key, raw) = param.split_once('=').ok_or(InvalidCalendar)?;
        if key.len() > 16 || !token(key) || seen.iter().any(|k| k.eq_ignore_ascii_case(key)) {
            return Err(InvalidCalendar);
        }
        *seen.get_mut(i).ok_or(InvalidCalendar)? = key;
        let val = if let Some(rest) = raw.strip_prefix('"') {
            rest.strip_suffix('"').ok_or(InvalidCalendar)?
        } else {
            raw
        };
        if val.is_empty() || val.contains(['"', '\\']) || val.contains("^n") || val.contains("^N") {
            return Err(InvalidCalendar);
        }
        let allowed = match (name, key.to_ascii_uppercase().as_str()) {
            ("ATTENDEE" | "ORGANIZER", "CN") => true,
            ("ATTENDEE", "ROLE" | "PARTSTAT" | "RSVP" | "CUTYPE") => token(val),
            ("SUMMARY" | "DESCRIPTION" | "LOCATION", "LANGUAGE") => token(val),
            ("DTSTART" | "DTEND" | "RECURRENCE-ID", "TZID") => {
                crate::ical_wire::valid_tzid_syntax(val)
                    && val.split('/').all(|part| !matches!(part, "" | "." | ".."))
            }
            ("DTSTART" | "DTEND" | "RECURRENCE-ID", "VALUE") => {
                val.eq_ignore_ascii_case("DATE") || val.eq_ignore_ascii_case("DATE-TIME")
            }
            ("ATTACH" | "URL", "VALUE") => val.eq_ignore_ascii_case("URI"),
            ("ATTACH", "FMTTYPE") => val
                .split_once('/')
                .is_some_and(|(a, b)| token(a) && token(b)),
            ("TRIGGER", "RELATED") => {
                val.eq_ignore_ascii_case("START") || val.eq_ignore_ascii_case("END")
            }
            ("TRIGGER", "VALUE") => {
                val.eq_ignore_ascii_case("DATE-TIME") || val.eq_ignore_ascii_case("DURATION")
            }
            _ => false,
        };
        if !allowed {
            return Err(InvalidCalendar);
        }
    }
    Ok(())
}

// Check the original labels before any normalization. Host rejects malformed
// A-labels and identifies noncanonical IPv4 (including hex and short forms).
fn dns_name(name: &str) -> bool {
    setjoin_http_wire::input::domain(name).is_ok()
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

fn check_address(value: &str) -> Result<(), Denial> {
    let (scheme, address) = value.split_once(':').ok_or(InvalidAddress)?;
    let (local, domain) = address.split_once('@').ok_or(InvalidAddress)?;
    if !scheme.eq_ignore_ascii_case("mailto")
        || address.len() > 254
        || local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+-'".contains(&b))
        })
        || !dns_name(domain)
    {
        return Err(InvalidAddress);
    }
    Ok(())
}

// Inert HTTPS references only. A fetcher must separately validate and pin
// public DNS answers on every hop, including redirects.
fn check_url(value: &str) -> Result<(), Denial> {
    if value.len() > MAX_URL_BYTES
        || !value.bytes().all(|b| b.is_ascii_graphic())
        || value.contains('\\')
    {
        return Err(UnsafeUrl);
    }
    let (scheme, rest) = value.split_once("://").ok_or(UnsafeUrl)?;
    let authority = rest.split(['/', '?', '#']).next().ok_or(UnsafeUrl)?;
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    if !scheme.eq_ignore_ascii_case("https") || !dns_name(host) {
        return Err(UnsafeUrl);
    }
    // Inspect percent escapes for hidden controls only. Always parse the
    // original reference so decoding cannot change authority boundaries.
    if value.contains('%') {
        let decoded = setjoin_http_wire::query::decode_query_component(value).ok_or(UnsafeUrl)?;
        check_text(&decoded, false).map_err(|_| UnsafeUrl)?;
    }
    let url = url::Url::parse(value).map_err(|_| UnsafeUrl)?;
    let normalized = url.host_str().ok_or(UnsafeUrl)?;
    if !normalized.eq_ignore_ascii_case(host)
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
        || normalized.ends_with(".internal")
        || normalized.ends_with(".lan")
        || normalized.ends_with(".home")
        || normalized.ends_with(".arpa")
    {
        return Err(UnsafeUrl);
    }
    Ok(())
}

fn positive(s: &str, max: usize) -> Result<usize, Denial> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidRule);
    }
    s.parse::<usize>()
        .ok()
        .filter(|n| (1..=max).contains(n))
        .ok_or(InvalidRule)
}

fn weekday(s: &str) -> bool {
    matches!(s, "MO" | "TU" | "WE" | "TH" | "FR" | "SA" | "SU")
}

// Require a finite COUNT independent of the eventual query window. This
// subset has no sub-day selectors, cross-products or alternative end bounds.
fn rule_count(value: &str) -> Result<usize, Denial> {
    if value.len() > MAX_RULE_BYTES || value.contains(':') {
        return Err(InvalidRule);
    }
    let ordered = crate::ical_wire::clean_rrule(value).ok_or(InvalidRule)?;
    let mut rule = String::new();
    rule.try_reserve_exact(ordered.len())
        .map_err(|_| Capacity)?;
    rule.push_str(&ordered);
    rule.make_ascii_uppercase();
    let mut parts = rule.split(';');
    let freq = parts
        .next()
        .and_then(|s| s.strip_prefix("FREQ="))
        .ok_or(InvalidRule)?;
    if !matches!(freq, "DAILY" | "WEEKLY" | "MONTHLY" | "YEARLY") {
        return Err(InvalidRule);
    }
    let mut count = None;
    let mut interval = None;
    let mut byday = false;
    let mut wkst = false;
    for part in parts {
        let (key, val) = part.split_once('=').ok_or(InvalidRule)?;
        match key {
            "COUNT" if count.is_none() => count = Some(positive(val, MAX_OCCURRENCES)?),
            "INTERVAL" if interval.is_none() => interval = Some(positive(val, 366)?),
            "WKST" if !wkst && weekday(val) => wkst = true,
            "BYDAY" if !byday && val.len() <= 20 && val.split(',').all(weekday) => byday = true,
            _ => return Err(InvalidRule),
        }
    }
    count.ok_or(InvalidRule)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: CalendarScope = CalendarScope {
        tenant_id: 1,
        calendar_id: 2,
    };
    const ACL: WriteAcl = WriteAcl {
        scope: TARGET,
        actor_id: 3,
        can_write: true,
    };
    const ALARM: &str =
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nDESCRIPTION:Soon\r\nEND:VALARM\r\n";

    fn calendar(events: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//EN\r\n{events}END:VCALENDAR\r\n"
        )
    }

    fn event(lines: &str) -> String {
        format!("BEGIN:VEVENT\r\nUID:one\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270102T120000Z\r\n{lines}END:VEVENT\r\n")
    }

    fn scan(events: &str) -> Result<Counts, Denial> {
        admit(3, TARGET, ACL, calendar(events).as_bytes())
    }

    fn one(line: &str) -> Result<Counts, Denial> {
        scan(&event(&format!("{line}\r\n")))
    }

    #[test]
    fn access_precedes_length_and_decoding() {
        let oversized = vec![0xff; MAX_BYTES + 1];
        for grant in [
            WriteAcl {
                can_write: false,
                ..ACL
            },
            WriteAcl { actor_id: 4, ..ACL },
            WriteAcl {
                scope: CalendarScope {
                    tenant_id: 4,
                    ..TARGET
                },
                ..ACL
            },
            WriteAcl {
                scope: CalendarScope {
                    calendar_id: 4,
                    ..TARGET
                },
                ..ACL
            },
        ] {
            assert_eq!(admit(3, TARGET, grant, &oversized), Err(Unauthorized));
        }
        for scope in [
            CalendarScope {
                tenant_id: 0,
                ..TARGET
            },
            CalendarScope {
                calendar_id: -1,
                ..TARGET
            },
        ] {
            assert_eq!(
                admit(3, scope, WriteAcl { scope, ..ACL }, b""),
                Err(Unauthorized)
            );
        }
        assert_eq!(
            admit(0, TARGET, WriteAcl { actor_id: 0, ..ACL }, b""),
            Err(Unauthorized)
        );
        assert_eq!(admit(3, TARGET, ACL, &oversized), Err(TooManyBytes));
        assert_eq!(admit(3, TARGET, ACL, &[0xff]), Err(InvalidText));
    }

    #[test]
    fn unfolds_before_recognition_and_charges_every_component() {
        let lines = concat!(
            "SUMMARY:Meeting\r\nDESCRIPTION;LANGUAGE=en:one\tcolumn\\nline\\rthree\r\n",
            "ATTeN\r\n DEE;CN=\"Name: A; B\";ROLE=CHAIR:mailto:User@example.org\r\n",
            "ATTENDEE:MAILTO:user@EXAMPLE.ORG\r\n",
            "rRuLe:frEq=weekly;byday=MO,WE;INTERVAL=2;wkst=SU;coU\r\n\tnt=5\r\n",
            "URL:HTTPS://Calendar.Example.org:443/a%20path\r\n",
            "ATTACH;FMTTYPE=application/pdf;VALUE=URI:https://files.example.org/a.pdf\r\n",
        );
        let events = event(&format!("{lines}{ALARM}")) + &event("");
        assert_eq!(
            scan(&events),
            Ok(Counts {
                events: 2,
                attendees: 2,
                alarms: 1,
                rrules: 1,
                occurrences: 6,
            })
        );
    }

    #[test]
    fn organizer_is_singleton_per_event() {
        let first = "ORGANIZER:mailto:first@example.test";
        let second = "organizer;CN=Second:mailto:second@example.test";
        for duplicate in [first, second] {
            assert_eq!(
                one(&format!("{first}\r\n{duplicate}")),
                Err(InvalidCalendar)
            );
        }
        let a = event(&format!("{first}\r\n"));
        let b = event(&format!("{second}\r\n")).replace("UID:one", "UID:two");
        assert_eq!(scan(&(a + &b)).map(|counts| counts.events), Ok(2));
    }

    #[test]
    fn rejects_incomplete_or_ambiguous_framing() {
        for raw in [
            "",
            " BEGIN:VCALENDAR",
            "BEGIN:VCALENDAR\nEND:VCALENDAR",
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:one\nEND:VEVENT",
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:one\nEND:VCALENDAR",
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:one\rURL:bad\nEND:VEVENT\nEND:VCALENDAR",
        ] {
            assert!(admit(3, TARGET, ACL, raw.as_bytes()).is_err());
        }
        for line in [
            "BEGIN:VEVENT",
            "END:VCALENDAR",
            "BEGIN:VALARM\r\nEND:VEVENT",
            "BEGIN;X=A:VALARM",
            "BEGIN:VTODO",
            "UID:two",
            "SUMMARY",
            "ATTENDEE;CN=\"open:mailto:a@example.org",
            "URL;VALUE=URI;value=URI:https://example.org",
            "DESCRIPTION;ALTREP=\"file:///example\":hidden",
            "ATTACH;ENCODING=BASE64;VALUE=BINARY:YQ==",
        ] {
            assert!(one(line).is_err());
        }
        let valid = calendar(&event(""));
        assert!(admit(3, TARGET, ACL, valid.repeat(2).as_bytes()).is_err());
    }

    #[test]
    fn only_description_can_contain_multiline_text() {
        assert_eq!(check_text("one\tcolumn\r\nanother", true), Ok(()));
        for c in ['\t', '\r', '\n'] {
            assert_eq!(check_text(&format!("a{c}b"), false), Err(InvalidText));
        }
        for c in [
            '\0',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2067}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            for field in ["SUMMARY", "DESCRIPTION", "LOCATION"] {
                assert_eq!(one(&format!("{field}:a{c}b")), Err(InvalidText));
            }
            assert_eq!(
                one(&format!("ATTENDEE;CN=\"a{c}b\":mailto:a@example.org")),
                Err(InvalidText)
            );
        }
        for line in [
            "SUMMARY:line\\nother",
            "LOCATION:line\\Rother",
            "ATTENDEE;CN=a^nb:mailto:a@example.org",
            "ATTENDEE:mailto:a\tb@example.org",
        ] {
            assert!(one(line).is_err());
        }
    }

    #[test]
    fn links_are_inert_and_denials_never_echo_input() {
        for url in [
            "javascript:secret",
            "file:///secret",
            "data:text/plain,secret",
            "http://example.org",
            "//example.org",
            "https://localhost",
            "https://a.localhost",
            "https://metadata.google.internal",
            "https://local.lan",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://169.254.169.254/",
            "https://127.1",
            "https://2130706433",
            "https://0x7f.0x0.0x0.0x1",
            "https://0177.0.0.1",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]",
            "https://[fc00::1]",
            "https://%31%32%37.0.0.1",
            "https://xn--a.org",
            "https://example.org:8443",
            "https://user@example.org/",
            "https://example.org\\@other.org",
            "https://example.org./",
            "https://example.org/%0D%0A",
            "https://example.org/%E2%80%AE",
            "https://example.org/%zz",
            "https:///example.org",
        ] {
            for key in ["uRl", "AT\r\n TACH;VALUE=URI"] {
                assert_eq!(one(&format!("{key}:{url}")), Err(UnsafeUrl));
            }
        }
        assert_eq!(one("URL:java\r\n\tscript:secret"), Err(UnsafeUrl));
        assert_eq!(format!("{:?}", one("URL:file:///secret")), "Err(UnsafeUrl)");
        for address in [
            "a@0x7f.1",
            "a@xn--a.org",
            "a@example.org,b@example.org",
            "a@example.org?to=x",
        ] {
            assert_eq!(
                one(&format!("ATTENDEE:mailto:{address}")),
                Err(InvalidAddress)
            );
        }
    }

    #[test]
    fn recurrence_charges_count_even_when_frequency_is_last() {
        let counts = one("RRULE:COUNT=2;FREQ=DAILY").unwrap();
        assert_eq!(counts.rrules, 1);
        assert_eq!(counts.occurrences, 2);
        for line in [
            "RRULE:RRULE:FREQ=DAILY;COUNT=2",
            "RRULE:COUNT=2;FREQ=DAILY;COUNT=3",
        ] {
            assert_eq!(one(line), Err(InvalidRule));
        }
    }

    #[test]
    fn recurrence_must_be_finite_and_date_level() {
        for rule in [
            "FREQ=SECONDLY;COUNT=1",
            "freq=miNutely;COUNT=1",
            "FREQ=HOURLY;INTERVAL=48;COUNT=2",
            "FREQ=SEC\r\n ONDLY;COUNT=1",
            "FREQ=DAILY",
            "FREQ=DAILY;COUNT=0",
            "FREQ=DAILY;COUNT=1;FREQ=YEARLY",
            "FREQ=DAILY;COUNT=1;COUNT=2",
            "FREQ=DAILY;COUNT=1;BYSECOND=1",
            "FREQ=DAILY;INTERVAL=0;COUNT=1",
            "FREQ=DAILY;COUNT=18446744073709551616",
            "FREQ=DAILY;COUNT=2;UNTIL=99990101",
            "FREQ=WEEKLY;BYDAY=MO,;COUNT=5",
            "FREQ=YEARLY;COUNT=2\r\nRRULE:FREQ=DAILY;COUNT=1",
        ] {
            assert_eq!(one(&format!("RRULE:{rule}")), Err(InvalidRule));
        }
        assert!(one("RDATE:20270103T120000Z").is_err());
        assert!(one(&format!("RRULE:FREQ=DAILY;COUNT={MAX_OCCURRENCES}")).is_ok());
        assert_eq!(
            one(&format!("RRULE:FREQ=DAILY;COUNT={}", MAX_OCCURRENCES + 1)),
            Err(InvalidRule)
        );
        assert_eq!(
            scan(&event("RRULE:FREQ=DAILY;COUNT=4000\r\n").repeat(3)),
            Err(TooManyOccurrences)
        );
    }

    #[test]
    fn counts_are_inclusive_across_the_whole_file() {
        for (component, cap, denial) in [
            (event(""), MAX_EVENTS, TooManyEvents),
            (
                event("ATTENDEE:mailto:a@example.org\r\n"),
                MAX_ATTENDEES,
                TooManyAttendees,
            ),
            (
                event("RRULE:FREQ=MONTHLY;COUNT=2\r\n"),
                MAX_RRULES,
                TooManyRules,
            ),
            (event(ALARM), MAX_ALARMS, TooManyAlarms),
        ] {
            let mut events = component.repeat(cap);
            assert!(scan(&events).is_ok());
            events.push_str(&component);
            assert_eq!(scan(&events), Err(denial));
        }
        assert!(scan(&event(&ALARM.repeat(MAX_ALARMS_PER_EVENT))).is_ok());
        assert_eq!(
            scan(&event(&ALARM.repeat(MAX_ALARMS_PER_EVENT + 1))),
            Err(TooManyAlarms)
        );
        assert!(scan(&event(
            &ALARM.replace("TRIGGER:", "REPEAT:999999\r\nTRIGGER:")
        ))
        .is_err());
    }

    #[test]
    fn require_complete_local_alarms() {
        assert!(one("BEGIN:VALARM\nTRIGGER:-PT1M\nACTION:AUDIO\nEND:VALARM").is_ok());
        for change in [
            ALARM.replace("ACTION:DISPLAY", "ACTION:EMAIL"),
            ALARM.replace("TRIGGER:-PT5M\r\n", ""),
            ALARM.replace("DESCRIPTION:Soon\r\n", ""),
            ALARM.replace("TRIGGER:", "TRIGGER:-PT1M\r\nTRIGGER:"),
            ALARM.replace("TRIGGER:", "ATTACH:file:///secret\r\nTRIGGER:"),
        ] {
            assert_eq!(scan(&event(&change)), Err(InvalidCalendar));
        }
    }

    #[test]
    fn raw_limit_includes_framing_and_fold_bytes() {
        let filler = format!("COMMENT:{}\r\n", "x".repeat(60_000));
        let prefix = "DESCRIPTION:a\r\n ";
        let remaining = MAX_BYTES - calendar(&event("")).len() - prefix.len() - 2;
        let mut lines = filler.repeat(remaining / filler.len());
        lines.push_str(prefix);
        lines.push_str(&"x".repeat(remaining % filler.len()));
        lines.push_str("\r\n");
        let mut raw = calendar(&event(&lines));
        assert_eq!(raw.len(), MAX_BYTES);
        assert!(admit(3, TARGET, ACL, raw.as_bytes()).is_ok());
        raw.push('\n');
        assert_eq!(admit(3, TARGET, ACL, raw.as_bytes()), Err(TooManyBytes));
    }

    #[test]
    fn folded_line_limit_counts_utf8_bytes() {
        let prefix = "DESCRIPTION:";
        let full = format!(
            "{prefix}{}",
            "é".repeat((MAX_LINE_BYTES - prefix.len()) / 2)
        );
        assert!(one(&full).is_ok());
        assert_eq!(one(&format!("{full}\r\n x")), Err(LineTooLong));
    }
}
