//! Read-only preflight for a decoded text/calendar invitation. Only counts
//! leave the scanner. It neither authenticates mail nor authorizes scheduling.
//!
//! This profile accepts direct organizer REQUEST and CANCEL messages, local
//! DISPLAY reminders and finite date-level recurrences. Delegation, replies,
//! remote resources and other components require separate handling. Apply
//! calendar semantics (dates, UID/revision, recipients) to the same bytes
//! before any import. Never use this as permission to expand or fire alarms.
#![forbid(unsafe_code)]

use crate::header_folding_abuse_guard::{validate_unfolded_value, MAX_FIELD_BYTES, MAX_LINE_BYTES};
use Error::*;

/// Positive inclusive limits for the entire attachment. Values above
/// [Policy::MAX] are configuration errors, even for tiny inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Transfer-decoded octets including CRLF and folding whitespace.
    pub max_bytes: usize,
    /// Physical lines, including each continuation.
    pub max_lines: usize,
    /// Unfolded octets per property. Each physical line also has a 998-byte cap.
    pub max_line_bytes: usize,
    pub max_attendees: usize,
    pub max_alarms: usize,
    pub max_rrules: usize,
    /// Sum of COUNT, charging one for every non-recurring event.
    pub max_occurrences: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_bytes: 1 << 20,
        max_lines: 16_384,
        max_line_bytes: MAX_FIELD_BYTES,
        max_attendees: 2_048,
        max_alarms: 8,
        max_rrules: 32,
        max_occurrences: 10_000,
    };

    fn validate(self) -> Result<(), Error> {
        let max = Self::MAX;
        for (limit, ceiling) in [
            (self.max_bytes, max.max_bytes),
            (self.max_lines, max.max_lines),
            (self.max_line_bytes, max.max_line_bytes),
            (self.max_attendees, max.max_attendees),
            (self.max_alarms, max.max_alarms),
            (self.max_rrules, max.max_rrules),
            (self.max_occurrences, max.max_occurrences),
        ] {
            if !(1..=ceiling).contains(&limit) {
                return Err(InvalidPolicy);
            }
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_bytes: 256 << 10,
            max_lines: 4096,
            max_line_bytes: 8192,
            max_attendees: 500,
            max_alarms: 4,
            max_rrules: 1,
            max_occurrences: 1000,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub bytes: usize,
    pub lines: usize,
    pub events: usize,
    /// Count each property, including repeated mailboxes.
    pub attendees: usize,
    pub alarms: usize,
    pub rrules: usize,
    pub occurrences: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    ByteLimit,
    LineLimit,
    LineTooLong,
    AttendeeLimit,
    AlarmLimit,
    RuleLimit,
    OccurrenceLimit,
    InvalidMediaType,
    InvalidMethod,
    InvalidAddress,
    OrganizerMismatch,
    InvalidFraming,
    InvalidFold,
    InvalidText,
    InvalidCalendar,
    InvalidAlarm,
    InvalidRule,
    UnsafeAttachment,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "calendar invitation rejected ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Supply the unique unfolded Content-Type field value and an independently
/// authenticated bare sender mailbox. Reject duplicate headers upstream.
/// Pass the full transfer-decoded payload before trimming or newline repair.
pub fn inspect(
    body: &[u8],
    content_type: &[u8],
    authenticated_sender: &str,
    policy: Policy,
) -> Result<Report, Error> {
    policy.validate()?;
    if body.len() > policy.max_bytes {
        return Err(ByteLimit);
    }
    mailbox(authenticated_sender)?;
    let method = mime_method(content_type, body)?;
    let text = std::str::from_utf8(body).map_err(|_| InvalidText)?;
    let mut scan = Scan {
        policy,
        sender: authenticated_sender,
        method,
        component: Component::Start,
        version_seen: false,
        method_seen: false,
        event: Event::default(),
        report: Report {
            bytes: body.len(),
            ..Report::default()
        },
    };
    let mut line = String::new();
    line.try_reserve_exact(body.len().min(policy.max_line_bytes))
        .map_err(|_| Allocation)?;
    for wire in text.split_inclusive('\n') {
        charge(&mut scan.report.lines, 1, policy.max_lines, LineLimit)?;
        let physical = wire.strip_suffix("\r\n").ok_or(InvalidFraming)?;
        if physical.is_empty() || physical.contains('\r') {
            return Err(InvalidFraming);
        }
        if physical.len() > MAX_LINE_BYTES {
            return Err(LineTooLong);
        }
        // RFC 5545 removes exactly one SP or HTAB. A field indented
        // inside a value is ambiguous to readers that trim before parsing.
        let fragment = if let Some(rest) = physical.strip_prefix([' ', '\t']) {
            // A split property name still goes through normal dispatch.
            let splitting_name = line.len() <= 32 && token(&line);
            if line.is_empty()
                || rest.trim().is_empty()
                || (!splitting_name && hidden_field(&line, rest))
            {
                return Err(InvalidFold);
            }
            rest
        } else {
            if !line.is_empty() {
                scan.consume(&mut line)?;
                line.clear();
            }
            physical
        };
        if line
            .len()
            .checked_add(fragment.len())
            .is_none_or(|n| n > policy.max_line_bytes)
        {
            return Err(LineTooLong);
        }
        line.push_str(fragment);
    }
    scan.consume(&mut line)?;
    if !matches!(scan.component, Component::Done) {
        return Err(InvalidCalendar);
    }
    Ok(scan.report)
}

fn mime_method(field: &[u8], body: &[u8]) -> Result<&'static str, Error> {
    if field.len() > crate::attachment_filename_guard::MAX_HEADER_BYTES || field.contains(&b'\\') {
        return Err(InvalidMediaType);
    }
    // parse_media_type checks duplicate keys and assembles RFC 2231 once.
    let (kind, params) = crate::parse_media_type(field).map_err(|_| InvalidMediaType)?;
    for value in params.values() {
        let text = std::str::from_utf8(value).map_err(|_| InvalidMediaType)?;
        validate_unfolded_value(text).map_err(|_| InvalidMediaType)?;
    }
    if kind != b"text/calendar"
        || params
            .get(b"component".as_slice())
            .is_some_and(|v| !v.eq_ignore_ascii_case(b"VEVENT"))
    {
        return Err(InvalidMediaType);
    }
    if let Some(charset) = params.get(b"charset".as_slice()) {
        if !(charset.eq_ignore_ascii_case(b"utf-8")
            || (charset.eq_ignore_ascii_case(b"us-ascii") && body.is_ascii()))
        {
            return Err(InvalidMediaType);
        }
    }
    let method = params.get(b"method".as_slice()).ok_or(InvalidMethod)?;
    ["REQUEST", "CANCEL"]
        .into_iter()
        .find(|m| method.eq_ignore_ascii_case(m.as_bytes()))
        .ok_or(InvalidMethod)
}

fn charge(total: &mut usize, amount: usize, cap: usize, error: Error) -> Result<(), Error> {
    *total = total
        .checked_add(amount)
        .filter(|&n| n <= cap)
        .ok_or(error)?;
    Ok(())
}

fn token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn hidden_field(line: &str, rest: &str) -> bool {
    let Some((head, value)) = rest.split_once(':') else {
        return false;
    };
    let name = head.split_once(';').map_or(head, |(key, _)| key).trim();
    if !token(name) {
        return false;
    }
    if [
        "BEGIN",
        "END",
        "METHOD",
        "ATTACH",
        "ORGANIZER",
        "ATTENDEE",
        "RRULE",
        "URL",
        "ACTION",
        "TRIGGER",
        "Subject",
        "Bcc",
        "Cc",
        "From",
    ]
    .iter()
    .any(|key| name.eq_ignore_ascii_case(key))
    {
        return true;
    }
    // Folds in parameters or the scheme can look like a new field
    // ("PARTICIPANT:mailto:..." or "To:..."). In an address property
    // the strict mailto parser checks the entire reassembled value.
    let outside_quotes = line.bytes().filter(|&b| b == b'"').count() % 2 == 0;
    let address = outside_quotes
        && ["ATTENDEE", "ORGANIZER"].iter().any(|key| {
            line.get(..key.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(key))
        });
    let before_scheme = value
        .get(..7)
        .is_some_and(|v| v.eq_ignore_ascii_case("mailto:"))
        && !value.contains('"')
        && value.get(7..).is_some_and(|v| !v.contains(':'));
    let mut suffix = head.bytes().rev().chain(line.bytes().rev());
    let in_scheme = !value.contains(['"', ':'])
        && b":mailto"
            .iter()
            .rev()
            .all(|b| suffix.next().is_some_and(|v| v.eq_ignore_ascii_case(b)));
    !(address && (before_scheme || in_scheme))
}

// Bare ASCII dot-atoms and DNS labels only. No URI escapes, headers,
// address lists, IP literals, IDNA conversion or display-name extraction.
fn mailbox(s: &str) -> Result<(), Error> {
    if s.len() > 254 {
        return Err(InvalidAddress);
    }
    let (local, domain) = s.split_once('@').ok_or(InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+-'".contains(&b))
        })
        || !domain.contains('.')
        || !domain.ends_with(|c: char| c.is_ascii_alphabetic())
        || !domain.split('.').all(|label| {
            label.len() <= 63
                && token(label)
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !label
                    .get(..4)
                    .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
        })
    {
        return Err(InvalidAddress);
    }
    Ok(())
}

fn mailto(value: &str) -> Result<&str, Error> {
    let (scheme, address) = value.split_once(':').ok_or(InvalidAddress)?;
    if !scheme.eq_ignore_ascii_case("mailto") {
        return Err(InvalidAddress);
    }
    mailbox(address)?;
    Ok(address)
}

// Parameter strings may contain both ';' and ':' inside quotes.
fn unquoted(delimiter: char) -> impl FnMut(char) -> bool {
    let mut quoted = false;
    move |c| {
        if c == '"' {
            quoted = !quoted;
        }
        !quoted && c == delimiter
    }
}

fn parameters<'a>(name: &str, params: impl Iterator<Item = &'a str>) -> Result<(), Error> {
    let mut seen = [""; 8];
    for (index, param) in params.enumerate() {
        let (key, raw) = param.split_once('=').ok_or(InvalidCalendar)?;
        if !token(key) || seen.iter().any(|k| k.eq_ignore_ascii_case(key)) {
            return Err(InvalidCalendar);
        }
        *seen.get_mut(index).ok_or(InvalidCalendar)? = key;
        let val = if let Some(rest) = raw.strip_prefix('"') {
            rest.strip_suffix('"').ok_or(InvalidCalendar)?
        } else {
            if raw.contains(',') {
                return Err(InvalidCalendar);
            }
            raw
        };
        if val.trim().is_empty() || val.contains(['"', '\\', '^']) {
            return Err(InvalidCalendar);
        }
        let is = |s: &str| key.eq_ignore_ascii_case(s);
        let allowed = match name {
            "ORGANIZER" | "ATTENDEE" if is("CN") => true,
            "ATTENDEE" if is("ROLE") || is("PARTSTAT") || is("RSVP") || is("CUTYPE") => token(val),
            "SUMMARY" | "DESCRIPTION" | "LOCATION" if is("LANGUAGE") => token(val),
            "DTSTART" | "DTEND" | "RECURRENCE-ID" if is("VALUE") => {
                val.eq_ignore_ascii_case("DATE") || val.eq_ignore_ascii_case("DATE-TIME")
            }
            "DTSTART" | "DTEND" | "RECURRENCE-ID" if is("TZID") => val.split('/').all(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
            }),
            "TRIGGER" if is("RELATED") => {
                val.eq_ignore_ascii_case("START") || val.eq_ignore_ascii_case("END")
            }
            "TRIGGER" if is("VALUE") => val.eq_ignore_ascii_case("DURATION"),
            // In particular, never let SENT-BY, EMAIL or an alternative
            // representation replace a checked identity or supply a URI.
            _ => false,
        };
        if !allowed {
            return Err(InvalidCalendar);
        }
    }
    Ok(())
}

enum Component {
    Start,
    Calendar,
    Event,
    Alarm {
        action: bool,
        trigger: bool,
        description: bool,
    },
    Done,
}

#[derive(Default)]
struct Event {
    uid: bool,
    organizer: bool,
    attendee: bool,
    count: Option<usize>,
}

struct Scan<'a> {
    policy: Policy,
    sender: &'a str,
    method: &'static str,
    component: Component,
    version_seen: bool,
    method_seen: bool,
    event: Event,
    report: Report,
}

impl Scan<'_> {
    fn consume(&mut self, line: &mut str) -> Result<(), Error> {
        validate_unfolded_value(line).map_err(|_| InvalidText)?;
        if line.contains('\t') {
            return Err(InvalidText);
        }
        // Normalize only the property name in the reusable scratch buffer.
        let end = line.find([';', ':']).ok_or(InvalidCalendar)?;
        let (name, tail) = line.split_at_mut_checked(end).ok_or(InvalidCalendar)?;
        name.make_ascii_uppercase();
        if matches!(&*name, "ATTACH" | "URL") {
            return Err(UnsafeAttachment);
        }
        let (head, value) = tail.split_once(unquoted(':')).ok_or(InvalidCalendar)?;
        parameters(name, head.split(unquoted(';')).skip(1))?;
        if value.trim().is_empty() {
            return Err(InvalidCalendar);
        }
        if ["\\r", "\\R"].iter().any(|s| value.contains(s))
            || (name != "DESCRIPTION" && ["\\n", "\\N"].iter().any(|s| value.contains(s)))
        {
            return Err(InvalidText);
        }
        match &*name {
            "BEGIN" | "END" => self.boundary(name == "BEGIN", value),
            "METHOD" => {
                if !matches!(self.component, Component::Calendar)
                    || self.method_seen
                    || !self.method.eq_ignore_ascii_case(value)
                {
                    return Err(InvalidMethod);
                }
                self.method_seen = true;
                Ok(())
            }
            _ => self.property(name, value),
        }
    }

    fn boundary(&mut self, begin: bool, value: &str) -> Result<(), Error> {
        use Component::*;
        let is = |s: &str| value.eq_ignore_ascii_case(s);
        self.component = match (&self.component, begin) {
            (Start, true) if is("VCALENDAR") => Calendar,
            (Calendar, true) if is("VEVENT") && self.version_seen && self.method_seen => {
                charge(
                    &mut self.report.events,
                    1,
                    self.policy.max_occurrences,
                    OccurrenceLimit,
                )?;
                self.event = Default::default();
                Event
            }
            (Event, true) if is("VALARM") => {
                charge(
                    &mut self.report.alarms,
                    1,
                    self.policy.max_alarms,
                    AlarmLimit,
                )?;
                Alarm {
                    action: false,
                    trigger: false,
                    description: false,
                }
            }
            (
                Alarm {
                    action: true,
                    trigger: true,
                    description: true,
                },
                false,
            ) if is("VALARM") => Event,
            (Alarm { .. }, _) => return Err(InvalidAlarm),
            (Event, false)
                if is("VEVENT")
                    && self.event.uid
                    && self.event.organizer
                    && self.event.attendee =>
            {
                charge(
                    &mut self.report.occurrences,
                    self.event.count.unwrap_or(1),
                    self.policy.max_occurrences,
                    OccurrenceLimit,
                )?;
                Calendar
            }
            (Calendar, false) if is("VCALENDAR") && self.report.events > 0 => Done,
            _ => return Err(InvalidCalendar),
        };
        Ok(())
    }

    fn property(&mut self, name: &str, value: &str) -> Result<(), Error> {
        match &mut self.component {
            Component::Calendar if self.report.events == 0 => match name {
                "VERSION" if !self.version_seen && value == "2.0" => self.version_seen = true,
                "PRODID" | "CALSCALE" => {}
                _ => return Err(InvalidCalendar),
            },
            Component::Event => match name {
                "UID" if !self.event.uid && value.trim() == value => self.event.uid = true,
                "ORGANIZER" if !self.event.organizer => {
                    // Compare both the ASCII local part and domain case-insensitively.
                    if !mailto(value)?.eq_ignore_ascii_case(self.sender) {
                        return Err(OrganizerMismatch);
                    }
                    self.event.organizer = true;
                }
                "ATTENDEE" => {
                    charge(
                        &mut self.report.attendees,
                        1,
                        self.policy.max_attendees,
                        AttendeeLimit,
                    )?;
                    mailto(value)?;
                    self.event.attendee = true;
                }
                "RRULE" => {
                    charge(
                        &mut self.report.rrules,
                        1,
                        self.policy.max_rrules,
                        RuleLimit,
                    )?;
                    if self.event.count.is_some() {
                        return Err(InvalidRule);
                    }
                    self.event.count = Some(rule_count(value)?);
                }
                "SUMMARY" | "DESCRIPTION" | "LOCATION" | "DTSTART" | "DTEND" | "DURATION"
                | "DTSTAMP" | "CREATED" | "LAST-MODIFIED" | "RECURRENCE-ID" | "SEQUENCE"
                | "STATUS" | "TRANSP" | "CLASS" | "PRIORITY" | "CATEGORIES" | "COMMENT" => {}
                _ => return Err(InvalidCalendar),
            },
            Component::Alarm {
                action,
                trigger,
                description,
            } => match name {
                "ACTION" if !*action && value.eq_ignore_ascii_case("DISPLAY") => *action = true,
                "TRIGGER" if !*trigger && relative_trigger(value) => *trigger = true,
                "DESCRIPTION" if !*description => *description = true,
                // No REPEAT/DURATION, external actions or nested alarms.
                _ => return Err(InvalidAlarm),
            },
            _ => return Err(InvalidCalendar),
        }
        Ok(())
    }
}

fn decimal(s: &str) -> Option<usize> {
    if s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse().ok()
    } else {
        None
    }
}

// One relative unit, at most 30 days from the event.
fn relative_trigger(value: &str) -> bool {
    let duration = value.strip_prefix(['-', '+']).unwrap_or(value);
    for (prefix, suffix, max) in [
        ("P", 'D', 30),
        ("PT", 'H', 720),
        ("PT", 'M', 43_200),
        ("PT", 'S', 2_592_000),
    ] {
        if duration
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
            .and_then(decimal)
            .is_some_and(|n| n <= max)
        {
            return true;
        }
    }
    false
}

// Charge the declared bound without expanding. Reject unbounded rules,
// sub-day frequencies, cross-products and secondary recurrence sources.
fn rule_count(value: &str) -> Result<usize, Error> {
    let mut parts = value.split(';');
    let freq = parts.next().ok_or(InvalidRule)?;
    if !["FREQ=DAILY", "FREQ=WEEKLY", "FREQ=MONTHLY", "FREQ=YEARLY"]
        .iter()
        .any(|f| freq.eq_ignore_ascii_case(f))
    {
        return Err(InvalidRule);
    }
    let mut count = None;
    let mut interval = false;
    let mut byday = false;
    for part in parts {
        let (key, val) = part.split_once('=').ok_or(InvalidRule)?;
        if key.eq_ignore_ascii_case("COUNT") && count.is_none() {
            count = Some(decimal(val).filter(|&n| n > 0).ok_or(InvalidRule)?);
        } else if key.eq_ignore_ascii_case("INTERVAL")
            && !interval
            && decimal(val).is_some_and(|n| (1..=366).contains(&n))
        {
            interval = true;
        } else if key.eq_ignore_ascii_case("BYDAY")
            && !byday
            && val.len() <= 20
            && val.split(',').all(|d| {
                ["MO", "TU", "WE", "TH", "FR", "SA", "SU"]
                    .iter()
                    .any(|w| d.eq_ignore_ascii_case(w))
            })
        {
            byday = true;
        } else {
            return Err(InvalidRule);
        }
    }
    count.ok_or(InvalidRule)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const TYPE: &[u8] = b"Text/Calendar;\tcharset=utf-8; method=\"Request\"";
    const SENDER: &str = "Host+Meet@example.test";
    const ORGANIZER: &str = "ORGANIZER;CN=\"Host: One; Two\":MAILTO:host+meet@EXAMPLE.TEST\r\n";
    const ATTENDEE: &str = "ATTENDEE;ROLE=REQ-PARTICIPANT:mailto:guest@example.test\r\n";
    const ALARM: &str = "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Reminder\r\nEND:VALARM\r\n";
    const RULE: &str = "RRULE:FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,FR;COUNT=3\r\n";

    fn event(extra: &str) -> String {
        format!("BEGIN:VEVENT\r\nUID:slot\r\nDTSTAMP:20261201T100000Z\r\nDTSTART:20261228T100000Z\r\n{ORGANIZER}{ATTENDEE}{extra}END:VEVENT\r\n")
    }

    fn calendar(events: &str) -> String {
        format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nMETHOD:REQUEST\r\n{events}END:VCALENDAR\r\n")
    }

    fn check(body: &str, policy: Policy) -> Result<Report, Error> {
        inspect(body.as_bytes(), TYPE, SENDER, policy)
    }

    fn with_extra(extra: &str) -> Result<Report, Error> {
        check(&calendar(&event(extra)), Policy::default())
    }

    #[test]
    fn folds_before_dispatch_and_counts_physical_lines() {
        let body = calendar(&event(&format!(
            "SUMMARY:Meet\r\n ing 東京\r\nDESCRIPTION:a\\nb\r\n{RULE}{ALARM}"
        )))
        .replace("REQUEST", "reQ\r\n\tueST")
        .replace("host+meet", "host+\r\n meet")
        .replace("ATTENDEE", "att\r\n\tendee")
        .replace("COUNT=3", "COU\r\n NT=3");
        assert_eq!(
            check(&body, Policy::default()),
            Ok(Report {
                bytes: body.len(),
                lines: body.lines().count(),
                events: 1,
                attendees: 1,
                alarms: 1,
                rrules: 1,
                occurrences: 3,
            })
        );
    }

    #[test]
    fn folds_at_any_byte_in_ascii_addresses_and_rules() {
        for property in [
            "ORGANIZER:MaIlTo:host+meet@example.test",
            ATTENDEE.trim_end(),
            RULE.trim_end(),
        ] {
            let body = calendar(&event(RULE))
                .replace(ORGANIZER, "ORGANIZER:MaIlTo:host+meet@example.test\r\n");
            for split in 1..property.len() {
                let mut folded = property.to_owned();
                folded.insert_str(split, "\r\n ");
                let report = check(&body.replace(property, &folded), Policy::default()).unwrap();
                assert_eq!((report.attendees, report.occurrences), (1, 3));
            }
        }
    }

    #[test]
    fn rejects_invalid_policy_before_inspection() {
        for bad in [0, usize::MAX] {
            let max = Policy::MAX;
            for p in [
                Policy {
                    max_bytes: bad,
                    ..max
                },
                Policy {
                    max_lines: bad,
                    ..max
                },
                Policy {
                    max_line_bytes: bad,
                    ..max
                },
                Policy {
                    max_attendees: bad,
                    ..max
                },
                Policy {
                    max_alarms: bad,
                    ..max
                },
                Policy {
                    max_rrules: bad,
                    ..max
                },
                Policy {
                    max_occurrences: bad,
                    ..max
                },
            ] {
                assert_eq!(inspect(b"", b"", "", p), Err(InvalidPolicy));
            }
        }
    }

    #[test]
    fn byte_and_line_limits_include_continuations() {
        let text = "é".repeat(40);
        let body = calendar(&event(&format!("SUMMARY:{text}\r\n {text}\r\n")));
        let exact = Policy {
            max_bytes: body.len(),
            max_line_bytes: "SUMMARY:".len() + 2 * text.len(),
            max_lines: body.lines().count(),
            ..Policy::MAX
        };
        assert!(check(&body, exact).is_ok());
        assert_eq!(
            check(
                &body,
                Policy {
                    max_bytes: body.len() - 1,
                    ..exact
                }
            ),
            Err(ByteLimit)
        );
        assert_eq!(
            check(
                &body,
                Policy {
                    max_lines: exact.max_lines - 1,
                    ..exact
                }
            ),
            Err(LineLimit)
        );
        assert_eq!(
            check(
                &body,
                Policy {
                    max_line_bytes: exact.max_line_bytes - 1,
                    ..exact
                }
            ),
            Err(LineTooLong)
        );
        let physical = "x".repeat(MAX_LINE_BYTES - "SUMMARY:".len());
        assert!(with_extra(&format!("SUMMARY:{physical}\r\n")).is_ok());
        assert_eq!(
            with_extra(&format!("SUMMARY:{physical}x\r\n")),
            Err(LineTooLong)
        );
    }

    #[test]
    fn charges_every_event_rule_alarm_and_duplicate_attendee() {
        let one = event(&format!("{ATTENDEE}{RULE}{ALARM}"));
        let body = calendar(&format!("{one}{}", one.replace("UID:slot", "UID:second")));
        let exact = Policy {
            max_attendees: 4,
            max_alarms: 2,
            max_rrules: 2,
            max_occurrences: 6,
            ..Policy::MAX
        };
        let report = check(&body, exact).unwrap();
        assert_eq!(
            (
                report.events,
                report.attendees,
                report.alarms,
                report.rrules,
                report.occurrences
            ),
            (2, 4, 2, 2, 6)
        );
        assert_eq!(
            check(
                &body,
                Policy {
                    max_attendees: 3,
                    ..exact
                }
            ),
            Err(AttendeeLimit)
        );
        assert_eq!(
            check(
                &body,
                Policy {
                    max_alarms: 1,
                    ..exact
                }
            ),
            Err(AlarmLimit)
        );
        assert_eq!(
            check(
                &body,
                Policy {
                    max_rrules: 1,
                    ..exact
                }
            ),
            Err(RuleLimit)
        );
        assert_eq!(
            check(
                &body,
                Policy {
                    max_occurrences: 5,
                    ..exact
                }
            ),
            Err(OccurrenceLimit)
        );
    }

    #[test]
    fn framing_is_strict_even_after_an_otherwise_complete_event() {
        let body = calendar(&event(""));
        for broken in [
            body.replace("\r\n", "\n"),
            body.replace("\r\n", "\r"),
            body.trim_end().to_string(),
            body.replace("UID:", "UID:\r"),
            format!(" {body}"),
            format!("{body}\r\n"),
            format!("{body}{body}"),
            format!("{body}SUMMARY:hidden\r\n"),
            body.replace("END:VCALENDAR\r\n", ""),
            body.replace("BEGIN:VEVENT", "BEGIN:VTODO"),
            body.replace("END:VEVENT", "END:VALARM"),
            body.replace(ATTENDEE, ""),
            body.replace(ORGANIZER, ""),
            body.replace("VERSION:2.0\r\n", ""),
            body.replace("UID:slot\r\n", ""),
        ] {
            assert!(check(&broken, Policy::default()).is_err());
        }
        for fragment in [
            " ",
            "\t",
            " \t  ",
            " ATTENDEE:mailto:x@example.test",
            "\t BEGIN:VALARM",
            " Bcc: hidden",
            " ATTACH;VALUE=URI:file:x",
            " METHOD :CANCEL",
        ] {
            assert_eq!(
                with_extra(&format!("SUMMARY:x\r\n{fragment}\r\n")),
                Err(InvalidFold)
            );
        }
        assert!(with_extra("SUMMARY:x\r\nBcc: hidden\r\n").is_err());
        assert_eq!(
            with_extra("ATTENDEE;CN=guest\r\n ATTENDEE:mailto:other@example.test\r\n"),
            Err(InvalidFold)
        );
        assert!(with_extra("SUMMARY:x\\nORGANIZER:other\r\n").is_err());
        assert_eq!(
            inspect(b"\xff", TYPE, SENDER, Policy::MAX),
            Err(InvalidText)
        );
    }

    #[test]
    fn single_line_controls_and_invisibles_are_refused() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2067}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ]) {
            assert!(with_extra(&format!("SUMMARY:before\r\n after{c}x\r\n")).is_err());
            assert!(
                with_extra(&format!("ATTENDEE;CN=\"A{c}B\":mailto:a@example.test\r\n")).is_err()
            );
        }
    }

    #[test]
    fn method_must_be_unique_and_match_the_mime_declaration() {
        let body = calendar(&event(""));
        for field in [
            "text/plain; method=REQUEST",
            "text/calendar",
            "text/calendar;method=REPLY",
            "text/calendar;method=CANCEL",
            "text/calendar;method=REQUEST;METHOD=REQUEST",
            "text/calendar;method=REQUEST;method*=utf-8''CANCEL",
            "text/calendar;method*=utf-8''%3D%3FUTF-8%3FQ%3FREQUEST%3F%3D",
            "text/calendar;method=REQUEST;component=VTODO",
            "text/calendar;method=REQUEST;charset=utf-16",
            "text/calendar;method=REQUEST;name*=utf-8''a%E2%80%AE",
            "text/calendar;method=REQUEST\r\nX: injected",
        ] {
            assert!(inspect(body.as_bytes(), field.as_bytes(), SENDER, Policy::MAX).is_err());
        }
        for method in [
            "",
            "METHOD:PUBLISH\r\n",
            "METHOD:REQUEST\r\nmethod:request\r\n",
            "METHOD:REQUEST\r\nMeThOd:CANCEL\r\n",
            "METHOD;X=Y:REQUEST\r\n",
        ] {
            assert!(check(&body.replace("METHOD:REQUEST\r\n", method), Policy::MAX).is_err());
        }
        assert_eq!(with_extra("METHOD:REQUEST\r\n"), Err(InvalidMethod));
        assert!(inspect(
            body.replace("REQUEST", "CANCEL").as_bytes(),
            b"text/calendar;method=cancel",
            SENDER,
            Policy::MAX
        )
        .is_ok());
    }

    #[test]
    fn binds_every_organizer_to_one_bare_authenticated_sender() {
        let body = calendar(&event(""));
        assert_eq!(
            inspect(body.as_bytes(), TYPE, "other@example.test", Policy::MAX),
            Err(OrganizerMismatch)
        );
        for sender in [
            "",
            "a..b@example.test",
            "<a@example.test>",
            "a@-example.test",
            "a@a..test",
            "a@b.test.",
            "a@127.1",
            "a@b.test\r\n",
            "a@b.test,c@d.test",
        ] {
            assert_eq!(
                inspect(body.as_bytes(), TYPE, sender, Policy::MAX),
                Err(InvalidAddress)
            );
        }
        for org in [
            "ORGANIZER:mailto:other@example.test",
            "ORGANIZER;CN=Host+Meet@example.test:mailto:other@example.test",
            "ORGANIZER;SENT-BY=\"mailto:other@example.test\":mailto:host+meet@example.test",
            "ORGANIZER;EMAIL=other@example.test:mailto:host+meet@example.test",
            "ORGANIZER;CN=A;cn=B:mailto:host+meet@example.test",
            "ORGANIZER;CN=\"open:mailto:host+meet@example.test",
            "ORGANIZER:mailto:host+meet@example.test?bcc=x@example.test",
            "ORGANIZER:host+meet@example.test",
        ] {
            let second = event("").replace(ORGANIZER, &format!("{org}\r\n"));
            assert!(check(&calendar(&format!("{}{second}", event(""))), Policy::MAX).is_err());
        }
        assert!(with_extra(ORGANIZER).is_err());
        for address in [
            "",
            "a@b.test,c@d.test",
            "a%0A@b.test",
            "a@b.test?x",
            "a@b.test#frag",
        ] {
            assert!(with_extra(&format!("ATTENDEE:mailto:{address}\r\n")).is_err());
        }
    }

    #[test]
    fn no_attachment_scheme_binary_encoding_or_active_extension_is_admitted() {
        for field in [
            "ATTACH:file:///example",
            "attAch:javascript:alert(1)",
            "aTT\r\n ACH;VALUE=URI:https://example.test/file",
            "ATTACH;ENCODING=BASE64;VALUE=BINARY:AAAA",
            "ATTACH:data:text/plain,test",
            "URL:http://example.test",
        ] {
            assert_eq!(with_extra(&format!("{field}\r\n")), Err(UnsafeAttachment));
        }
        assert!(with_extra("DESCRIPTION;ALTREP=\"file:example\":text\r\n").is_err());
        assert!(with_extra("X-ALT-DESC:content\r\n").is_err());
    }

    #[test]
    fn only_complete_single_display_alarms() {
        for bad in [
            ALARM.replace("DISPLAY", "EMAIL"),
            ALARM.replace("DISPLAY", "AUDIO"),
            ALARM.replace("ACTION", "BEGIN:VALARM\r\nACTION"),
            ALARM.replace("ACTION", "REPEAT:9999999\r\nDURATION:PT1S\r\nACTION"),
            ALARM.replace("ACTION", "ACTION:DISPLAY\r\nACTION"),
            ALARM.replace("-PT15M", "-P31D"),
            ALARM.replace("-PT15M", "-PT99999999999999999999999S"),
            ALARM.replace("DESCRIPTION:Reminder\r\n", ""),
            ALARM.replace("END:VALARM\r\n", ""),
            ALARM.replace("DESCRIPTION", "ATTACH:file:example\r\nDESCRIPTION"),
        ] {
            assert!(with_extra(&bad).is_err());
        }
        assert_eq!(
            with_extra(&ALARM.repeat(Policy::default().max_alarms + 1)),
            Err(AlarmLimit)
        );
    }

    #[test]
    fn rules_are_finite_and_cannot_bypass_the_occurrence_budget() {
        for rule in [
            "FREQ=DAILY",
            "FREQ=DAILY;COUNT=0",
            "FREQ=DAILY;COUNT=+1",
            "FREQ=SECONDLY;COUNT=2",
            "FREQ=DAILY;COUNT=2;count=1",
            "FREQ=DAILY;COUNT=1;INTERVAL=0",
            "FREQ=DAILY;COUNT=1;BYSECOND=1,2",
            "FREQ=DAILY;COUNT=99999999999999999999999",
            "FREQ=DAILY;COUNT=1;UNTIL=20261231",
        ] {
            assert_eq!(with_extra(&format!("RRULE:{rule}\r\n")), Err(InvalidRule));
        }
        assert_eq!(
            with_extra("RRULE:FREQ=DAILY;COUNT=1001\r\n"),
            Err(OccurrenceLimit)
        );
        assert_eq!(
            check(&calendar(&event(&RULE.repeat(2))), Policy::MAX),
            Err(InvalidRule)
        );
        assert!(with_extra("RDATE:20261229\r\n").is_err());
    }

    #[test]
    fn reports_and_errors_retain_no_invitation_text() {
        let body = calendar(&event("SUMMARY:private-subject\r\n"));
        let report = check(&body, Policy::MAX).unwrap();
        let error =
            inspect(body.as_bytes(), TYPE, "private@example.test", Policy::MAX).unwrap_err();
        let diagnostic = format!("{report:?} {error:?} {error}");
        for marker in [
            "@",
            "Host",
            "guest",
            "example.test",
            "private",
            "slot",
            "subject",
        ] {
            assert!(!diagnostic.contains(marker));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0713_1c50_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_bytes_and_untrusted_property_fragments_are_bounded(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
            fragment in ".{0,128}",
        ) {
            let _ = inspect(&bytes, TYPE, SENDER, Policy::MAX);
            let body = calendar(&event(&format!("SUMMARY:{fragment}\r\n")));
            let _ = inspect(body.as_bytes(), &bytes, SENDER, Policy::MAX);
            if let Ok(report) = check(&body, Policy::MAX) {
                prop_assert_eq!(report.bytes, body.len());
                prop_assert_eq!(report.lines, body.lines().count());
                prop_assert!(report.attendees >= report.events);
                prop_assert!(report.occurrences >= report.events);
                prop_assert!(report.occurrences <= Policy::MAX.max_occurrences);
            }
        }
    }
}
