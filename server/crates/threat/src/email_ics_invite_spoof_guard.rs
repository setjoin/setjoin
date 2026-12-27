//! Offline screening of one complete, transfer-decoded UTF-8 text/calendar part.
//! Pass the authenticated transport mailbox, never a message header. Screen
//! before trimming, unescaping or selecting events. Reject incomplete decoding.
//!
//! Supports one VCALENDAR containing VEVENTs and non-repeating DISPLAY/AUDIO
//! alarms. Recurrences require COUNT and DAILY, WEEKLY, MONTHLY or YEARLY
//! frequency, with optional INTERVAL from 1 to 366. Other components and
//! recurrence forms fail closed. URL and ATTACH require public HTTP(S) targets
//! on default ports under the same policy as decoded QR links.
//! A pass neither validates the full scheduling semantics nor authorizes a
//! fetch. Check resolved addresses and redirects separately at connection time.
#![forbid(unsafe_code)]

use crate::qr_phish_redirect_guard as targets;

pub const MAX_BYTES: usize = 1 << 20;
pub const MAX_LINES: usize = 16_384;
pub const MAX_ATTENDEES: usize = 1_024;
pub const MAX_RECURRENCE_COUNT: usize = 1_000;

/// Trusted, positive, inclusive limits for the entire part. Count physical
/// lines (including continuations), every attendee and the sum of RRULE counts.
#[derive(Clone, Copy)]
pub struct Policy {
    pub require_organizer_match: bool,
    pub max_bytes: usize,
    pub max_lines: usize,
    pub max_attendees: usize,
    pub max_recurrence_count: usize,
}

/// Internal diagnostics contain no calendar content or parser errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidSender,
    ByteLimit,
    LineLimit,
    AttendeeLimit,
    Capacity,
    MalformedCalendar,
    UnsafeCharacter,
    InvalidOrganizer,
    OrganizerMismatch,
    InvalidAttendee,
    UnsafeUri,
    UnsafeRecurrence,
    UnsafeAlarm,
}

/// With matching enabled, every event must carry exactly one matching
/// ORGANIZER. Disabling matching leaves all other checks in effect.
pub fn inspect(
    bytes: &[u8],
    authenticated_sender: Option<&str>,
    policy: Policy,
) -> Result<(), Denial> {
    if !(1..=MAX_BYTES).contains(&policy.max_bytes)
        || !(1..=MAX_LINES).contains(&policy.max_lines)
        || !(1..=MAX_ATTENDEES).contains(&policy.max_attendees)
        || !(1..=MAX_RECURRENCE_COUNT).contains(&policy.max_recurrence_count)
    {
        return Err(Denial::InvalidPolicy);
    }
    if bytes.len() > policy.max_bytes {
        return Err(Denial::ByteLimit);
    }
    if authenticated_sender.is_some_and(|s| !mailbox(s))
        || (policy.require_organizer_match && authenticated_sender.is_none())
    {
        return Err(Denial::InvalidSender);
    }
    let mut scan = Scan {
        sender: authenticated_sender.filter(|_| policy.require_organizer_match),
        attendees_left: policy.max_attendees,
        occurrences_left: policy.max_recurrence_count,
        component: Component::Start,
        saw_event: false,
        organizer: false,
        rule: false,
        action: false,
    };

    // Unfold bytes before checking UTF-8, even for a fold inside a code point.
    // The scratch line can never grow larger than the complete input.
    let mut line = Vec::new();
    line.try_reserve(bytes.len())
        .map_err(|_| Denial::Capacity)?;
    let mut left = policy.max_lines;
    for raw in bytes.split_inclusive(|&b| b == b'\n') {
        left = left.checked_sub(1).ok_or(Denial::LineLimit)?;
        let part = raw
            .strip_suffix(b"\r\n")
            .or_else(|| raw.strip_suffix(b"\n"))
            .unwrap_or(raw);
        match part {
            [] => return Err(Denial::MalformedCalendar),
            [b' ' | b'\t', tail @ ..] => {
                if line.is_empty() || tail.is_empty() {
                    return Err(Denial::MalformedCalendar);
                }
                line.extend_from_slice(tail);
            }
            _ => {
                if !line.is_empty() {
                    scan.line(&line)?;
                    line.clear();
                }
                line.extend_from_slice(part);
            }
        }
    }
    scan.line(&line)?;
    if scan.component != Component::Done {
        return Err(Denial::MalformedCalendar);
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffd}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

// Restrict both sides to the same unescaped ASCII addr-spec subset. In
// particular, reject mailto query fields, percent escapes and address lists.
fn mailbox(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!$&'*+-=_~".contains(&b))
        })
        && domain.contains('.')
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && canonical_domain(domain)
}

// HTTPS uses the special host parser. Require a DNS name even for a legacy
// numeric spelling that also passes the ASCII label grammar.
fn canonical_domain(domain: &str) -> bool {
    let Ok(mut url) = reqwest::Url::parse("https://invalid.invalid/") else {
        return false;
    };
    url.set_host(Some(domain)).is_ok()
        && url
            .domain()
            .is_some_and(|name| name.eq_ignore_ascii_case(domain))
}

fn mailto(value: &str) -> Option<&str> {
    let (scheme, address) = value.split_once(':')?;
    (scheme.eq_ignore_ascii_case("mailto") && mailbox(address)).then_some(address)
}

fn token(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn unquoted(delimiter: char) -> impl FnMut(char) -> bool {
    let mut quoted = false;
    move |c| {
        if c == '"' {
            quoted = !quoted;
        }
        !quoted && c == delimiter
    }
}

// A quoted CN or SENT-BY may itself contain ':' and ';'. Only the actual
// content value is the organizer. Never decode a second representation.
fn property(line: &str) -> Result<(&str, &str), Denial> {
    let (head, value) = line
        .split_once(unquoted(':'))
        .ok_or(Denial::MalformedCalendar)?;
    let mut pieces = head.split(unquoted(';'));
    let name = pieces
        .next()
        .filter(|s| token(s))
        .ok_or(Denial::MalformedCalendar)?;
    let mut typed = false;
    let mut sent_by = false;
    for param in pieces {
        let (key, raw) = param.split_once('=').ok_or(Denial::MalformedCalendar)?;
        let arg = raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(raw);
        if !token(key)
            || arg.is_empty()
            || arg.contains('"')
            || key.eq_ignore_ascii_case("ENCODING")
            || key.eq_ignore_ascii_case("CHARSET")
            || ["BEGIN", "END", "RRULE", "ACTION"]
                .iter()
                .any(|s| name.eq_ignore_ascii_case(s))
        {
            return Err(Denial::MalformedCalendar);
        }
        if key.eq_ignore_ascii_case("SENT-BY") {
            if sent_by || !raw.starts_with('"') || mailto(arg).is_none() {
                return Err(Denial::MalformedCalendar);
            }
            sent_by = true;
        } else if key.eq_ignore_ascii_case("VALUE") {
            if typed
                || ((name.eq_ignore_ascii_case("URL") || name.eq_ignore_ascii_case("ATTACH"))
                    && !arg.eq_ignore_ascii_case("URI"))
                || ((name.eq_ignore_ascii_case("ORGANIZER")
                    || name.eq_ignore_ascii_case("ATTENDEE"))
                    && !arg.eq_ignore_ascii_case("CAL-ADDRESS"))
            {
                return Err(Denial::MalformedCalendar);
            }
            typed = true;
        }
    }
    Ok((name, value))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Component {
    Start,
    Calendar,
    Event,
    Alarm,
    Done,
}

struct Scan<'a> {
    sender: Option<&'a str>,
    attendees_left: usize,
    occurrences_left: usize,
    component: Component,
    saw_event: bool,
    organizer: bool,
    rule: bool,
    action: bool,
}

impl Scan<'_> {
    fn line(&mut self, bytes: &[u8]) -> Result<(), Denial> {
        let line = std::str::from_utf8(bytes).map_err(|_| Denial::MalformedCalendar)?;
        if line.chars().any(forbidden) {
            return Err(Denial::UnsafeCharacter);
        }
        let (name, value) = property(line)?;
        if name.eq_ignore_ascii_case("BEGIN") || name.eq_ignore_ascii_case("END") {
            return self.transition(name.eq_ignore_ascii_case("BEGIN"), value);
        }
        if matches!(self.component, Component::Start | Component::Done) {
            return Err(Denial::MalformedCalendar);
        }
        if name.eq_ignore_ascii_case("ORGANIZER") {
            if self.component != Component::Event || self.organizer {
                return Err(Denial::InvalidOrganizer);
            }
            let address = mailto(value).ok_or(Denial::InvalidOrganizer)?;
            // Compare as if both local parts and domains were lowercased.
            if self
                .sender
                .is_some_and(|s| !s.eq_ignore_ascii_case(address))
            {
                return Err(Denial::OrganizerMismatch);
            }
            self.organizer = true;
        } else if name.eq_ignore_ascii_case("ATTENDEE") {
            self.attendees_left = self
                .attendees_left
                .checked_sub(1)
                .ok_or(Denial::AttendeeLimit)?;
            if self.component != Component::Event || mailto(value).is_none() {
                return Err(Denial::InvalidAttendee);
            }
        } else if name.eq_ignore_ascii_case("URL") || name.eq_ignore_ascii_case("ATTACH") {
            inspect_uri(value)?;
        } else if name.eq_ignore_ascii_case("RRULE") {
            if self.component != Component::Event || self.rule {
                return Err(Denial::UnsafeRecurrence);
            }
            self.occurrences_left = self
                .occurrences_left
                .checked_sub(recurrence(value)?)
                .ok_or(Denial::UnsafeRecurrence)?;
            self.rule = true;
        } else if name.eq_ignore_ascii_case("RDATE") || name.eq_ignore_ascii_case("EXRULE") {
            return Err(Denial::UnsafeRecurrence);
        } else if name.eq_ignore_ascii_case("ACTION") {
            if self.component != Component::Alarm
                || self.action
                || !(value.eq_ignore_ascii_case("DISPLAY") || value.eq_ignore_ascii_case("AUDIO"))
            {
                return Err(Denial::UnsafeAlarm);
            }
            self.action = true;
        } else if name.eq_ignore_ascii_case("REPEAT") {
            return Err(Denial::UnsafeAlarm);
        }
        Ok(())
    }

    fn transition(&mut self, begin: bool, name: &str) -> Result<(), Denial> {
        use Component::*;
        self.component = match (self.component, begin) {
            (Start, true) if name.eq_ignore_ascii_case("VCALENDAR") => Calendar,
            (Calendar, true) if name.eq_ignore_ascii_case("VEVENT") => {
                self.organizer = false;
                self.rule = false;
                Event
            }
            (Event, true) if name.eq_ignore_ascii_case("VALARM") => {
                self.action = false;
                Alarm
            }
            (Alarm, false) if name.eq_ignore_ascii_case("VALARM") => {
                if !self.action {
                    return Err(Denial::UnsafeAlarm);
                }
                Event
            }
            (Event, false) if name.eq_ignore_ascii_case("VEVENT") => {
                if self.sender.is_some() && !self.organizer {
                    return Err(Denial::InvalidOrganizer);
                }
                self.saw_event = true;
                Calendar
            }
            (Calendar, false) if name.eq_ignore_ascii_case("VCALENDAR") && self.saw_event => Done,
            _ => return Err(Denial::MalformedCalendar),
        };
        Ok(())
    }
}

// The QR guard uses reqwest's url::Host::parse semantics, checks original
// IPv4 spelling and classifies IPs after to_canonical(). It also checks
// percent-escaped controls and invisibles.
fn inspect_uri(value: &str) -> Result<(), Denial> {
    let limits = targets::DecodePolicy {
        max_qr_codes: 1,
        max_decoded_bytes: targets::MAX_PAYLOAD_BYTES,
        max_payload_bytes: targets::MAX_PAYLOAD_BYTES,
    };
    targets::inspect_message(limits, &[value.as_bytes()]).map_err(|error| match error {
        targets::Denial::AtCapacity => Denial::Capacity,
        _ => Denial::UnsafeUri,
    })
}

// Only date-level schedules with an explicit finite count. UNTIL alone
// gives no expansion bound, and BY* products can be huge even with COUNT=1.
fn recurrence(rule: &str) -> Result<usize, Denial> {
    let mut frequency = false;
    let mut interval = false;
    let mut count = None;
    for part in rule.split(';') {
        let (key, value) = part.split_once('=').ok_or(Denial::UnsafeRecurrence)?;
        if key.eq_ignore_ascii_case("FREQ") && !frequency {
            if !["DAILY", "WEEKLY", "MONTHLY", "YEARLY"]
                .iter()
                .any(|s| value.eq_ignore_ascii_case(s))
            {
                return Err(Denial::UnsafeRecurrence);
            }
            frequency = true;
        } else if key.eq_ignore_ascii_case("COUNT") && count.is_none() {
            count = Some(positive(value)?);
        } else if key.eq_ignore_ascii_case("INTERVAL") && !interval && positive(value)? <= 366 {
            interval = true;
        } else {
            return Err(Denial::UnsafeRecurrence);
        }
    }
    count.filter(|_| frequency).ok_or(Denial::UnsafeRecurrence)
}

fn positive(raw: &str) -> Result<usize, Denial> {
    if raw.len() > 10 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Denial::UnsafeRecurrence);
    }
    raw.parse()
        .ok()
        .filter(|n| *n > 0)
        .ok_or(Denial::UnsafeRecurrence)
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        require_organizer_match: true,
        max_bytes: MAX_BYTES,
        max_lines: MAX_LINES,
        max_attendees: MAX_ATTENDEES,
        max_recurrence_count: MAX_RECURRENCE_COUNT,
    };
    const SENDER: &str = "Owner+tag@example.org";
    const OWNER: &str = "ORGANIZER:mailto:owner+TAG@EXAMPLE.ORG";
    const GUEST: &str = "ATTENDEE;ROLE=REQ-PARTICIPANT:mailto:guest@example.org";

    fn calendar(fields: &str) -> String {
        format!("BEGIN:VCALENDAR\nBEGIN:VEVENT\n{fields}\nEND:VEVENT\nEND:VCALENDAR\n")
    }

    fn check(extra: &str) -> Result<(), Denial> {
        let part = calendar(&format!("{OWNER}\n{extra}"));
        inspect(part.as_bytes(), Some(SENDER), POLICY)
    }

    #[test]
    fn unfolds_before_parsing_names_values_and_quoted_parameters() {
        let part = concat!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\n",
            "OrGaNi\r\n ZER;CN=\"Group: A; B\":MailTo:own\r\n\tER+tag@EXAMPLE.org\r\n",
            "ATTENDEE;CN=\"A, B\":mailto:guest@example.org\r\n",
            "SUMMARY:Meeting\\, today\r\nURL:HTTPS://example.com/a%20b\r\n",
            "ATTACH;VALUE=URI;FMTTYPE=application/pdf:https://example.com/report\r\n",
            "RRULE:count=10;interval=2;freq=weekly\r\n",
            "BEGIN:VALARM\r\nTRIGGER:-PT5M\r\nACTION:DISPLAY\r\n",
            "DESCRIPTION:Reminder\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        assert_eq!(inspect(part.as_bytes(), Some(SENDER), POLICY), Ok(()));
        assert_eq!(check("SUMMARY:议程"), Ok(()));
        let folded = b"BEGIN:VCALENDAR\nBEGIN:VEVENT\nORGANIZER:mailto:owner+tag@example.org\n\
            SUMMARY:\xe8\n \xae\xae\nEND:VEVENT\nEND:VCALENDAR";
        assert_eq!(inspect(folded, Some(SENDER), POLICY), Ok(()));
    }

    #[test]
    fn binds_each_event_to_authenticated_mailbox_only() {
        let spoof =
            calendar("ORGANIZER;SENT-BY=\"mailto:owner+tag@example.org\":mailto:other@example.org");
        assert_eq!(
            inspect(spoof.as_bytes(), Some(SENDER), POLICY),
            Err(Denial::OrganizerMismatch)
        );
        let relaxed = Policy {
            require_organizer_match: false,
            ..POLICY
        };
        assert_eq!(inspect(spoof.as_bytes(), None, relaxed), Ok(()));
        assert_eq!(
            inspect(calendar("URL:file:///x").as_bytes(), None, relaxed),
            Err(Denial::UnsafeUri)
        );
        assert_eq!(check(OWNER), Err(Denial::InvalidOrganizer));
        assert_eq!(
            check("END:VEVENT\nBEGIN:VEVENT\nSUMMARY:no owner"),
            Err(Denial::InvalidOrganizer)
        );
        assert_eq!(
            check("END:VEVENT\nBEGIN:VEVENT\nORGANIZER:mailto:other@example.org"),
            Err(Denial::OrganizerMismatch)
        );
        for sender in [
            None,
            Some(""),
            Some("Name <owner@example.org>"),
            Some("a@b@c.org"),
            Some("a..b@example.org"),
            Some("a@-example.org"),
            Some("a@1.0x08"),
            Some("a@127.0.0.1"),
            Some("a@example.org\n"),
        ] {
            assert_eq!(
                inspect(spoof.as_bytes(), sender, POLICY),
                Err(Denial::InvalidSender)
            );
        }
        for address in [
            "",
            SENDER,
            "mailto:",
            "mailto:owner%2Btag@example.org",
            "mailto:a@example.org?cc=b@example.org",
            "mailto:a@example.org,b@example.org",
            "mailto:a@exam ple.org",
            "mailto:a@b.org.",
        ] {
            let part = calendar(&format!("ORGANIZER:{address}"));
            assert_eq!(
                inspect(part.as_bytes(), None, relaxed),
                Err(Denial::InvalidOrganizer)
            );
            assert_eq!(
                check(&format!("ATTENDEE:{address}")),
                Err(Denial::InvalidAttendee)
            );
        }
    }

    #[test]
    fn rejects_unsafe_targets_including_folded_schemes_and_mapped_ips() {
        for name in ["urL", "AtTaCh;X-NAME=\"a:b;c\""] {
            for target in [
                "java\n script:alert(1)",
                "DaTa:text/plain,x",
                "file:///x",
                "smb://example.com/x",
                "//example.com/x",
                "https://example.com@evil.org",
                "http://localhost",
                "http://sub.LOCALHOST",
                "http://metadata.google.internal",
                "http://169.254.169.254",
                "http://168.63.129.16",
                "http://127.1",
                "http://10.0.0.1",
                "http://192.0.2.1",
                "http://0x08080808",
                "http://134744072",
                "http://008.008.008.008",
                "http://[::1]",
                "http://[::ffff:a9fe:a9fe]",
                "http://[fc00::1]",
                "http://[2001:db8::1]",
                "https://example.org/%E2%80%AE",
            ] {
                assert_eq!(check(&format!("{name}:{target}")), Err(Denial::UnsafeUri));
            }
        }
        assert_eq!(check("URL:https://8.8.8.8/"), Ok(()));
        assert_eq!(check("ATTACH:http://[2606:4700:4700::1111]/"), Ok(()));
        assert!(check("ATTACH;VALUE=BINARY;ENCODING=BASE64:eA==").is_err());
        assert!(check("ATTACH;VALUE=BINARY:https://example.org").is_err());
    }

    #[test]
    fn requires_a_single_bounded_date_level_rule_per_event() {
        for rule in [
            "FREQ=DAILY",
            "COUNT=3",
            "FREQ=YEARLY;UNTIL=99990101",
            "FREQ=MONTHLY;COUNT=1;UNTIL=99990101",
            "FREQ=SECONDLY;COUNT=1",
            "freq=minu\n\ttely;count=1",
            "FREQ=DAILY;COUNT=+1",
            "FREQ=DAILY;COUNT=0",
            "FREQ=DAILY;COUNT=18446744073709551616",
            "FREQ=DAILY;COUNT=2;count=1",
            "FREQ=DAILY;COUNT=1;FREQ=YEARLY",
            "FREQ=DAILY;INTERVAL=0;COUNT=1",
            "FREQ=DAILY;COUNT=1;BYSECOND=1,2",
            "FREQ=DAILY;COUNT=1\nRRULE:FREQ=DAILY;COUNT=1",
        ] {
            assert_eq!(
                check(&format!("rRuLe:{rule}")),
                Err(Denial::UnsafeRecurrence)
            );
        }
        let rule = format!("RRULE:FREQ=DAILY;COUNT={MAX_RECURRENCE_COUNT}");
        assert_eq!(check(&rule), Ok(()));
        assert_eq!(check(&format!("{rule}0")), Err(Denial::UnsafeRecurrence));
        let small = Policy {
            max_recurrence_count: 2,
            ..POLICY
        };
        for (count, expected) in [(2, Ok(())), (3, Err(Denial::UnsafeRecurrence))] {
            let part = calendar(&format!("{OWNER}\nRRULE:FREQ=DAILY;COUNT={count}"));
            assert_eq!(inspect(part.as_bytes(), Some(SENDER), small), expected);
        }
        assert_eq!(
            check(&format!(
                "{rule}\nEND:VEVENT\nBEGIN:VEVENT\n{OWNER}\nRRULE:FREQ=YEARLY;COUNT=1"
            )),
            Err(Denial::UnsafeRecurrence)
        );
    }

    #[test]
    fn alarm_actions_are_local_and_allowlisted() {
        for action in [
            "ACTION:PrOcEdUrE",
            "acTION:E\n MAIL",
            "ACTION:X-RUN",
            "ACTION:DISPLAY\nACTION:AUDIO",
            "ACTION:DISPLAY\nREPEAT:5000",
            "TRIGGER:-PT1M",
        ] {
            assert_eq!(
                check(&format!("BEGIN:VALARM\n{action}\nEND:VALARM")),
                Err(Denial::UnsafeAlarm)
            );
        }
        assert_eq!(
            check("BEGIN:VALARM\nACTION:AUDIO\nATTACH:file:///x\nEND:VALARM"),
            Err(Denial::UnsafeUri)
        );
        assert_eq!(
            check("BEGIN:VALARM\nACTION:AUDIO\nEND:VALARM\nBEGIN:VALARM\nEND:VALARM"),
            Err(Denial::UnsafeAlarm)
        );
        assert_eq!(check("ACTION:DISPLAY"), Err(Denial::UnsafeAlarm));
    }

    #[test]
    fn budgets_are_inclusive_and_cover_folds_and_duplicate_attendees() {
        let part = calendar(&format!("{OWNER}\n{GUEST}\nSUMMARY:a\n b"));
        let exact = Policy {
            max_bytes: part.len(),
            max_lines: 8,
            max_attendees: 1,
            ..POLICY
        };
        assert_eq!(inspect(part.as_bytes(), Some(SENDER), exact), Ok(()));
        for (policy, denial) in [
            (
                Policy {
                    max_bytes: part.len() - 1,
                    ..exact
                },
                Denial::ByteLimit,
            ),
            (
                Policy {
                    max_lines: 7,
                    ..exact
                },
                Denial::LineLimit,
            ),
        ] {
            assert_eq!(inspect(part.as_bytes(), Some(SENDER), policy), Err(denial));
        }
        let repeated = calendar(&format!(
            "{OWNER}\n{GUEST}\nEND:VEVENT\nBEGIN:VEVENT\n{OWNER}\n{GUEST}"
        ));
        assert_eq!(
            inspect(
                repeated.as_bytes(),
                Some(SENDER),
                Policy {
                    max_attendees: 1,
                    ..POLICY
                }
            ),
            Err(Denial::AttendeeLimit)
        );
        for n in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_bytes: n,
                    ..POLICY
                },
                Policy {
                    max_lines: n,
                    ..POLICY
                },
                Policy {
                    max_attendees: n,
                    ..POLICY
                },
                Policy {
                    max_recurrence_count: n,
                    ..POLICY
                },
            ] {
                assert_eq!(
                    inspect(part.as_bytes(), Some(SENDER), policy),
                    Err(Denial::InvalidPolicy)
                );
            }
        }
    }

    #[test]
    fn refuses_ambiguous_structure_and_invalid_encoding() {
        for part in [
            "",
            "BEGIN:VCALENDAR\nEND:VCALENDAR",
            " BEGIN:VCALENDAR",
            "BEGIN:VCALENDAR\nBEGIN:VEVENT",
            "BEGIN:VCALENDAR\n\nEND:VCALENDAR",
        ] {
            assert_eq!(
                inspect(part.as_bytes(), Some(SENDER), POLICY),
                Err(Denial::MalformedCalendar)
            );
        }
        for field in [
            "BEGIN:VEVENT",
            "END:VALARM",
            "BEGIN:VTODO",
            "URL :file:///x",
            "URL;X=\"unterminated:file:///x",
            "ORGANIZER;SENT-BY=\"mailto:a@example.org\";sent-by=\"mailto:b@example.org\":mailto:c@example.org",
            "item.URL:file:///x",
            "RRULE;:FREQ=DAILY",
            "END:VEVENT\nEND:VCALENDAR\nSUMMARY:trailing",
        ] {
            assert_eq!(check(field), Err(Denial::MalformedCalendar));
        }
        assert_eq!(
            inspect(b"\xff", Some(SENDER), POLICY),
            Err(Denial::MalformedCalendar)
        );
    }

    #[test]
    fn rejects_hidden_characters_including_in_opaque_fields() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(
                check(&format!("SUMMARY:a{c}b")),
                Err(Denial::UnsafeCharacter)
            );
            assert_eq!(
                check(&format!("ATTENDEE;CN=\"x{c}\":mailto:a@example.org")),
                Err(Denial::UnsafeCharacter)
            );
        }
    }

    #[test]
    fn diagnostics_are_fixed_and_content_free() {
        let part = calendar(&format!(
            "SUMMARY:private meeting\n{GUEST}\nORGANIZER:mailto:other@example.org"
        ));
        assert_eq!(
            format!("{:?}", inspect(part.as_bytes(), Some(SENDER), POLICY)),
            "Err(OrganizerMismatch)"
        );
    }
}
