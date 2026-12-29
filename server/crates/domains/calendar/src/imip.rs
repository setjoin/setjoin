//! iMIP egress shared by JMAP CalendarEvent and confirmed Agent Access invitations.
//! Approve the sender for the verified actor before storing a message. Only the
//! filtered envelope is submitted on the request credential after upload succeeds.
use crate::booking_mail::{self, BookingMailObjectStore, BoxFuture};
use crate::ical_wire::{
    clean_rrule, named_invite_zone, param_value, strip_header_ctrl, MailAttendee,
};
use jiff::{
    civil::DateTime as CivilDateTime,
    tz::{Offset, TimeZone},
    SignedDuration, Timestamp,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// One serialized iMIP message.
pub struct Imip {
    pub message_id: String,
    pub from: String,
    pub recipients: Vec<String>,
    pub mime: String,
}

/// The methods that may send iMIP in a request.
pub const METHODS: &[&str] = &[
    "CalendarEvent/counter",
    "CalendarEvent/sendUpdate",
    "CalendarEvent/set",
    "CalendarEvent/setOccurrence",
];

/// Drop and log excess iMIP messages after the per-request limit.
pub const MAX_MESSAGES_PER_REQUEST: usize = 100;
pub const MAX_MIME_BYTES: usize = 10 * 1024 * 1024;
const MAX_RECIPIENTS: usize = 500;
const MAX_ADDRESS_BYTES: usize = 320;

/// Emit the MIME headers in this order.
const HEADERS: [&str; 7] = [
    "From",
    "To",
    "Subject",
    "Date",
    "Message-ID",
    "MIME-Version",
    "Content-Type",
];

/// An RFC 5322 dot-atom addr-spec: ASCII atext atoms, a dotted LDH domain,
/// local part at most 64 and the whole at most 320 bytes. No quoted local
/// parts, comments, whitespace, controls or `<>,;"`.
pub(crate) fn addr_spec(value: &str) -> bool {
    const SPECIAL: &str = "!#$%&'*+-/=?^_`{|}~";
    if value.len() > MAX_ADDRESS_BYTES {
        return false;
    }
    let Some((local, domain)) = value.rsplit_once('@') else {
        return false;
    };
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || SPECIAL.contains(ch))
        });
    let domain_ok = !domain.is_empty()
        && domain.len() <= 255
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        });
    local_ok && domain_ok
}

/// Message-level checks that need no database; `Err` names the refused part.
fn well_formed(mail: &Imip) -> Result<(), &'static str> {
    if mail.message_id.is_empty()
        || mail.message_id.len() > 255
        || !mail.message_id.chars().all(|ch| ch.is_ascii_graphic())
    {
        return Err("message id");
    }
    if !addr_spec(&mail.from) {
        return Err("sender");
    }
    if mail.recipients.is_empty() || mail.recipients.len() > MAX_RECIPIENTS {
        return Err("recipient count");
    }
    if mail.mime.len() > MAX_MIME_BYTES {
        return Err("size");
    }
    let Some((head, _)) = mail.mime.split_once("\r\n\r\n") else {
        return Err("header block");
    };
    let lines: Vec<&str> = head.split("\r\n").take(HEADERS.len() + 1).collect();
    if lines.len() != HEADERS.len() {
        return Err("header block");
    }
    for (line, name) in lines.iter().zip(HEADERS) {
        if line.chars().any(char::is_control) {
            return Err("header block");
        }
        if line
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(": "))
            .is_none()
        {
            return Err("header block");
        }
    }
    let from = lines[0].strip_prefix("From: ").unwrap_or_default();
    let Some((display, address)) = from.rsplit_once('<') else {
        return Err("From header");
    };
    if address != format!("{}>", mail.from) || display.contains(['<', '>']) {
        return Err("From header");
    }
    Ok(())
}

/// Request-only queue. Implementations bind the verified actor when constructed.
/// The separate booking worker queue must never grant authority to iMIP senders.
pub trait RequestMailQueue: Send + Sync {
    fn sender_allowed<'a>(&'a self, from: &'a str) -> BoxFuture<'a, Result<bool, &'static str>>;
    fn enqueue<'a>(
        &'a self,
        message_id: &'a str,
        from: &'a str,
        recipients: &'a [String],
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), &'static str>>;
}

impl Imip {
    pub fn invite(payload: &str) -> Option<Self> {
        build_invite_mime(payload).ok()?
    }

    pub fn counter(payload: &str) -> Option<Self> {
        build_counter_mime(payload).ok()
    }

    /// Report each rejected recipient without disclosing the address.
    pub async fn deliver(
        &self,
        store: &dyn BookingMailObjectStore,
        queue: &dyn RequestMailQueue,
        mut invalid_recipient: impl FnMut(),
    ) -> Result<(), &'static str> {
        well_formed(self)?;
        let mut recipients = Vec::with_capacity(self.recipients.len());
        for recipient in &self.recipients {
            if addr_spec(recipient) {
                recipients.push(recipient.clone());
            } else {
                invalid_recipient();
            }
        }
        if recipients.is_empty() {
            return Err("no valid recipients");
        }
        if !queue.sender_allowed(&self.from).await? {
            return Err("sender not allowed");
        }
        let key = format!("imip/{}.eml", booking_mail::sha256_hex(&self.mime));
        booking_mail::put(store, &key, &self.mime)
            .await
            .map_err(|_| "store failed")?;
        queue
            .enqueue(&self.message_id, &self.from, &recipients, &key)
            .await
    }
}

// ---- iMIP MIME construction (caldav/imip.go + calendar.go + calendar_a3.go) ----

fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + serde::Deserialize<'de>,
{
    Ok(<Option<T> as serde::Deserialize>::deserialize(d)?.unwrap_or_default())
}

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct InvitePayload {
    #[serde(rename = "type", deserialize_with = "null_default")]
    kind: String,
    #[serde(deserialize_with = "null_default")]
    method: String,
    #[serde(deserialize_with = "null_default")]
    uid: String,
    #[serde(deserialize_with = "null_default")]
    title: String,
    #[serde(deserialize_with = "null_default")]
    description: String,
    #[serde(deserialize_with = "null_default")]
    location: String,
    #[serde(deserialize_with = "null_default")]
    start: String,
    #[serde(deserialize_with = "null_default")]
    end: String,
    #[serde(deserialize_with = "null_default")]
    all_day: bool,
    #[serde(deserialize_with = "null_default")]
    timezone: String,
    #[serde(deserialize_with = "null_default")]
    rrule: String,
    #[serde(deserialize_with = "null_default")]
    recurrence_id: String,
    #[serde(deserialize_with = "null_default")]
    sequence: i64,
    #[serde(deserialize_with = "null_default")]
    status: String,
    #[serde(deserialize_with = "null_default")]
    sent_by: String,
    #[serde(deserialize_with = "null_default")]
    organizer_email: String,
    #[serde(deserialize_with = "null_default")]
    organizer_name: String,
    #[serde(deserialize_with = "null_default")]
    attendees: Vec<PayloadAttendee>,
}

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct PayloadAttendee {
    #[serde(deserialize_with = "null_default")]
    email: String,
    #[serde(deserialize_with = "null_default")]
    name: String,
    #[serde(deserialize_with = "null_default")]
    role: String,
    #[serde(deserialize_with = "null_default")]
    participation_status: String,
    #[serde(deserialize_with = "null_default")]
    expect_reply: bool,
    #[serde(deserialize_with = "null_default")]
    delegated_from: String,
}

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct CounterPayload {
    #[serde(deserialize_with = "null_default")]
    uid: String,
    #[serde(deserialize_with = "null_default")]
    title: String,
    #[serde(deserialize_with = "null_default")]
    description: String,
    #[serde(deserialize_with = "null_default")]
    location: String,
    #[serde(deserialize_with = "null_default")]
    start: String,
    #[serde(deserialize_with = "null_default")]
    end: String,
    #[serde(deserialize_with = "null_default")]
    all_day: bool,
    #[serde(deserialize_with = "null_default")]
    timezone: String,
    #[serde(deserialize_with = "null_default")]
    sequence: i64,
    #[serde(deserialize_with = "null_default")]
    organizer_email: String,
    #[serde(deserialize_with = "null_default")]
    organizer_name: String,
    #[serde(deserialize_with = "null_default")]
    attendee_email: String,
    #[serde(deserialize_with = "null_default")]
    attendee_name: String,
}

fn build_invite_mime(payload: &str) -> Result<Option<Imip>, &'static str> {
    let mut p: InvitePayload =
        serde_json::from_str(payload).map_err(|_| "invalid invite payload")?;
    if !p.kind.is_empty() || p.attendees.is_empty() {
        return Ok(None);
    }
    let parse_dt = |raw: &str| -> Option<(CivilDateTime, Timestamp)> {
        let (dt, _, ts) = setjoin_contracts::go_time::parse_rfc3339_jiff(raw)?;
        Some((dt, ts))
    };
    let start = parse_dt(&p.start).ok_or("invalid start")?;
    let end = parse_dt(&p.end).ok_or("invalid end")?;
    let recurrence_id = if p.recurrence_id.is_empty() {
        None
    } else {
        Some(parse_dt(&p.recurrence_id).ok_or("invalid recurrenceId")?)
    };
    let method = if p.method.eq_ignore_ascii_case("CANCEL") {
        "CANCEL"
    } else if p.method.is_empty() || p.method.eq_ignore_ascii_case("REQUEST") {
        "REQUEST"
    } else {
        return Err("invalid invite method");
    };

    let shared = !p.sent_by.is_empty() && !p.sent_by.eq_ignore_ascii_case(&p.organizer_email);
    let from = if shared {
        &p.sent_by
    } else {
        &p.organizer_email
    };
    let mut recipients = Vec::new();
    for att in &p.attendees {
        if !att.email.is_empty() && !att.email.eq_ignore_ascii_case(&p.organizer_email) {
            recipients.push(att.email.clone());
        }
    }
    if recipients.is_empty() {
        return Ok(None);
    }
    if !addr_spec(&p.organizer_email) {
        return Err("invalid organizer");
    }
    // Keep rejected addresses in the envelope for deliver's rejection accounting.
    p.attendees.retain(|att| addr_spec(&att.email));

    let mime = render_imip_mime(RenderParams {
        method,
        uid: &p.uid,
        title: &p.title,
        description: &p.description,
        location: &p.location,
        start,
        end,
        all_day: p.all_day,
        timezone: &p.timezone,
        rrule: &p.rrule,
        recurrence_id,
        sequence: p.sequence,
        status: &p.status,
        organizer_email: &p.organizer_email,
        organizer_name: &p.organizer_name,
        attendees: &p.attendees,
        from_email: from,
        from_name: if shared { from } else { &p.organizer_name },
    })?;

    Ok(Some(Imip {
        message_id: p.uid,
        from: from.to_owned(),
        recipients,
        mime,
    }))
}

fn build_counter_mime(payload: &str) -> Result<Imip, &'static str> {
    let p: CounterPayload = serde_json::from_str(payload).map_err(|_| "invalid counter payload")?;
    if p.organizer_email.is_empty() || p.attendee_email.is_empty() {
        return Err("counter payload missing organizer or attendee");
    }
    let parse_dt = |raw: &str| -> Option<(CivilDateTime, Timestamp)> {
        let (dt, _, ts) = setjoin_contracts::go_time::parse_rfc3339_jiff(raw)?;
        Some((dt, ts))
    };
    let start = parse_dt(&p.start).ok_or("invalid start")?;
    let end = parse_dt(&p.end).ok_or("invalid end")?;

    let att = [PayloadAttendee {
        email: p.attendee_email.clone(),
        name: p.attendee_name.clone(),
        role: "attendee".to_owned(),
        participation_status: String::new(),
        expect_reply: false,
        delegated_from: String::new(),
    }];
    let mime = render_imip_mime(RenderParams {
        method: "COUNTER",
        uid: &p.uid,
        title: &p.title,
        description: &p.description,
        location: &p.location,
        start,
        end,
        all_day: p.all_day,
        timezone: &p.timezone,
        rrule: "",
        recurrence_id: None,
        sequence: p.sequence,
        status: "",
        organizer_email: &p.organizer_email,
        organizer_name: &p.organizer_name,
        attendees: &att,
        from_email: &p.attendee_email,
        from_name: &p.attendee_name,
    })?;

    Ok(Imip {
        message_id: p.uid,
        from: p.attendee_email,
        recipients: vec![p.organizer_email],
        mime,
    })
}

struct RenderParams<'a> {
    method: &'a str,
    uid: &'a str,
    title: &'a str,
    description: &'a str,
    location: &'a str,
    start: (CivilDateTime, Timestamp),
    end: (CivilDateTime, Timestamp),
    all_day: bool,
    timezone: &'a str,
    rrule: &'a str,
    recurrence_id: Option<(CivilDateTime, Timestamp)>,
    sequence: i64,
    status: &'a str,
    organizer_email: &'a str,
    organizer_name: &'a str,
    attendees: &'a [PayloadAttendee],
    from_email: &'a str,
    from_name: &'a str,
}

/// RFC 5322 sections 3.2 and 3.4. Keep simple phrases readable and quote
/// names whose punctuation, spacing or encoded words would change on import.
pub(super) fn mime_display_name(name: &str) -> String {
    const SPECIALS: &str = "()<>[]:;@\\,.\"";
    let name = strip_header_ctrl(name);
    if name.is_empty()
        || name.split(' ').all(|word| {
            !word.is_empty()
                && !word.starts_with("=?")
                && !word.chars().any(|ch| SPECIALS.contains(ch))
        })
    {
        return name;
    }
    let mut quoted = String::with_capacity(name.len() + 2);
    quoted.push('"');
    for ch in name.chars() {
        if matches!(ch, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(ch);
    }
    quoted.push('"');
    quoted
}

pub(super) fn validate_invite_fields(
    sequence: i64,
    status: &str,
    all_day: bool,
    start: (CivilDateTime, Timestamp),
    end: (CivilDateTime, Timestamp),
) -> Result<(), &'static str> {
    if !(0..=i64::from(i32::MAX)).contains(&sequence) {
        return Err("invalid sequence");
    }
    if !status.is_empty()
        && !["tentative", "confirmed", "cancelled"]
            .iter()
            .any(|allowed| status.eq_ignore_ascii_case(allowed))
    {
        return Err("invalid event status");
    }
    // A timed instant omits DTEND. Explicit ends must increase at wire precision.
    let second = |t: Timestamp| t.as_nanosecond().div_euclid(1_000_000_000);
    let valid = if all_day {
        start.0.date() < end.0.date()
    } else {
        start.1 == end.1 || second(start.1) < second(end.1)
    };
    if !valid {
        return Err("invalid event interval");
    }
    Ok(())
}

fn render_imip_mime(mut p: RenderParams<'_>) -> Result<String, &'static str> {
    validate_invite_fields(p.sequence, p.status, p.all_day, p.start, p.end)?;
    let now = Timestamp::now();
    let nanos = i64::try_from(now.as_nanosecond()).unwrap_or(0);
    let mut boundary = String::from("mailserver-imip-");
    let _ = write!(&mut boundary, "{nanos}");

    let safe_from_name = mime_display_name(p.from_name);
    let safe_from_email = strip_header_ctrl(p.from_email);
    let safe_title = strip_header_ctrl(p.title);
    let label = match p.method {
        "REQUEST" => "Invitation",
        "CANCEL" => "Cancellation",
        "COUNTER" => "Counter Proposal",
        _ => "Notification",
    };

    let zone = named_invite_zone(p.timezone, p.all_day);
    if !p.all_day {
        if zone.is_none() {
            p.timezone = "UTC";
        }
        let utc = TimeZone::UTC;
        let local = zone.as_ref().unwrap_or(&utc);
        p.start.0 = local.to_datetime(p.start.1);
        p.end.0 = local.to_datetime(p.end.1);
    }

    let mut text = String::new();
    let _ = writeln!(&mut text, "{label}: {safe_title}");
    text.push_str("When: ");
    push_human_time(&mut text, p.start, p.all_day, p.timezone);
    if !p.all_day {
        text.push_str(" - ");
        push_human_time(&mut text, p.end, p.all_day, p.timezone);
    }
    text.push('\n');
    if !p.location.is_empty() {
        let _ = writeln!(&mut text, "Where: {}", p.location);
    }
    if !p.organizer_email.is_empty() {
        let _ = writeln!(
            &mut text,
            "Organizer: {} <{}>",
            p.organizer_name, p.organizer_email
        );
    }
    if !p.attendees.is_empty() {
        text.push_str("Attendees:\n");
        for att in p.attendees {
            let _ = writeln!(
                &mut text,
                "  - {} <{}> ({})",
                att.name, att.email, att.participation_status
            );
        }
    }
    if !p.description.is_empty() {
        let _ = writeln!(&mut text, "\n{}", p.description);
    }

    let ical = build_itip_calendar(&p, zone.as_ref(), now)
        .map_err(|_| "invalid timezone transition range")?;

    let mut to_addrs = Vec::new();
    if p.method == "COUNTER" && !p.organizer_email.eq_ignore_ascii_case(p.from_email) {
        let mut entry = mime_display_name(p.organizer_name);
        entry.push_str(" <");
        entry.push_str(&strip_header_ctrl(p.organizer_email));
        entry.push('>');
        to_addrs.push(entry);
    }
    for att in p.attendees {
        // Use the same recipients as the envelope. A writer may also be
        // an attendee and must remain in To even when they are the sender.
        if p.method != "COUNTER"
            && !att.email.is_empty()
            && !att.email.eq_ignore_ascii_case(p.organizer_email)
        {
            let mut entry = mime_display_name(&att.name);
            entry.push_str(" <");
            entry.push_str(&strip_header_ctrl(&att.email));
            entry.push('>');
            to_addrs.push(entry);
        }
    }
    if to_addrs.is_empty() {
        to_addrs.push(safe_from_email.clone());
    }

    let mut date_str = String::new();
    push_rfc1123z(&mut date_str, now);

    let mut mail = String::new();
    let _ = write!(
        &mut mail,
        "From: {safe_from_name} <{safe_from_email}>\r\n\
         To: {}\r\n\
         Subject: {label}: {safe_title}\r\n\
         Date: {date_str}\r\n\
         Message-ID: <{nanos}@mailserver>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/alternative; boundary={boundary}\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         {text}\r\n\
         --{boundary}\r\n\
         Content-Type: text/calendar; method={}; component=VEVENT; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\
         \r\n\
         {ical}\r\n\
         --{boundary}--\r\n",
        to_addrs.join(", "),
        p.method,
    );
    Ok(mail)
}

fn ical_offset(offset: Offset) -> String {
    let seconds = offset.seconds();
    let sign = if seconds < 0 { '-' } else { '+' };
    let n = seconds.unsigned_abs();
    let mut value = format!("{sign}{:02}{:02}", n / 3600, n / 60 % 60);
    if !n.is_multiple_of(60) {
        let _ = write!(value, "{:02}", n % 60);
    }
    value
}

// Only compress annual onsets when the ordinal weekday and wall time match
// every sampled year, including years with a fifth weekday.
fn annual_onset(dates: &[CivilDateTime], through: i16) -> Option<String> {
    let first = *dates.first()?;
    if dates.len() < 28
        || dates.last()?.year() < through - 1
        || dates
            .windows(2)
            .any(|pair| pair[1].year() != pair[0].year() + 1)
    {
        return None;
    }
    let ordinal = (first.day() - 1) / 7 + 1;
    let weekday = first.weekday();
    let nth = [ordinal, -1].into_iter().find(|&n| {
        dates.iter().all(|date| {
            date.month() == first.month()
                && date.time() == first.time()
                && date.nth_weekday_of_month(n, weekday).ok() == Some(*date)
        })
    })?;
    let day = ["SU", "MO", "TU", "WE", "TH", "FR", "SA"][weekday.to_sunday_zero_offset() as usize];
    Some(format!(
        "FREQ=YEARLY;BYMONTH={};BYDAY={nth}{day}",
        first.month()
    ))
}

pub(super) fn push_vtimezone(
    out: &mut String,
    tzid: &str,
    zone: &TimeZone,
    start: Timestamp,
    end: Timestamp,
    recurring: bool,
) -> Result<(), jiff::Error> {
    // Include the observance in effect at DTSTART. Scan at most a century
    // ahead regardless of COUNT/UNTIL. Irregular changes use explicit RDATEs.
    let since = start.saturating_sub(SignedDuration::from_hours(366 * 24))?;
    let horizon = start.saturating_add(SignedDuration::from_hours(36_525 * 24))?;
    let through = if recurring { horizon } else { end.min(horizon) };
    out.push_str("BEGIN:VTIMEZONE\r\n");
    push_folded(out, "TZID:", tzid);
    let mut onsets = BTreeMap::<_, Vec<CivilDateTime>>::new();
    let initial = zone.to_offset(since);
    let mut from = initial;
    let mut has_initial = false;
    for t in zone
        .following(since)
        .take_while(|t| t.timestamp() <= through)
    {
        let to = t.offset();
        if from != to {
            // RFC 5545 section 3.6.5 expresses the onset in the pre-transition offset.
            onsets
                .entry((t.dst().is_dst(), from, to))
                .or_default()
                .push(from.to_datetime(t.timestamp()));
            has_initial |= t.timestamp() <= start;
            from = to;
        }
    }
    if !has_initial {
        onsets.insert((false, initial, initial), vec![initial.to_datetime(since)]);
    }
    for ((daylight, from, to), dates) in onsets {
        let kind = if daylight { "DAYLIGHT" } else { "STANDARD" };
        let _ = write!(out, "BEGIN:{kind}\r\nDTSTART:");
        push_ical_local(out, dates[0]);
        let _ = write!(
            out,
            "\r\nTZOFFSETFROM:{}\r\nTZOFFSETTO:{}\r\n",
            ical_offset(from),
            ical_offset(to)
        );
        if let Some(rule) = annual_onset(&dates, zone.to_datetime(through).year()) {
            push_folded(out, "RRULE:", &rule);
        } else {
            for &date in &dates[1..] {
                out.push_str("RDATE:");
                push_ical_local(out, date);
                out.push_str("\r\n");
            }
        }
        let _ = write!(out, "END:{kind}\r\n");
    }
    out.push_str("END:VTIMEZONE\r\n");
    Ok(())
}

fn build_itip_calendar(
    p: &RenderParams<'_>,
    zone: Option<&TimeZone>,
    now: Timestamp,
) -> Result<String, jiff::Error> {
    let mut cal = String::new();
    let _ = write!(
        &mut cal,
        "BEGIN:VCALENDAR\r\n\
         VERSION:2.0\r\n\
         METHOD:{}\r\n\
         PRODID:-//Mailserver//iMIP//EN\r\n",
        p.method,
    );
    let rule = clean_rrule(p.rrule);
    if let Some(zone) = zone.filter(|_| !p.all_day) {
        push_vtimezone(
            &mut cal,
            p.timezone,
            zone,
            p.start.1,
            p.end.1,
            rule.is_some(),
        )?;
    }
    cal.push_str("BEGIN:VEVENT\r\nDTSTAMP:");
    push_ical_utc(&mut cal, now);
    cal.push_str("\r\n");
    let _ = write!(&mut cal, "SEQUENCE:{}\r\n", p.sequence);
    push_folded(&mut cal, "UID:", &escape_ical_text(p.uid));
    push_folded(&mut cal, "SUMMARY:", &escape_ical_text(p.title));
    if !p.description.is_empty() {
        push_folded(&mut cal, "DESCRIPTION:", &escape_ical_text(p.description));
    }
    if !p.location.is_empty() {
        push_folded(&mut cal, "LOCATION:", &escape_ical_text(p.location));
    }

    if p.all_day {
        cal.push_str("DTSTART;VALUE=DATE:");
        push_ical_date(&mut cal, p.start.0);
        cal.push_str("\r\nDTEND;VALUE=DATE:");
        push_ical_date(&mut cal, p.end.0);
        cal.push_str("\r\n");
    } else if let Some(zone) = zone {
        let safe_tz = param_value(p.timezone);
        let anchor = rule.is_some() && p.recurrence_id.is_none();
        for (property, (wall, instant), keep_zone) in
            [("DTSTART", p.start, anchor), ("DTEND", p.end, false)]
        {
            if property == "DTEND" && p.start.1 == p.end.1 {
                continue;
            }
            cal.push_str(property);
            // RFC 5545 clients resolve a repeated wall time to its first instant.
            if keep_zone || zone.to_ambiguous_timestamp(wall).compatible()? == instant {
                cal.push_str(";TZID=");
                cal.push_str(&safe_tz);
                cal.push(':');
                push_ical_local(&mut cal, wall);
            } else {
                cal.push(':');
                push_ical_utc(&mut cal, instant);
            }
            cal.push_str("\r\n");
        }
    } else {
        cal.push_str("DTSTART:");
        push_ical_utc(&mut cal, p.start.1);
        if p.start.1 != p.end.1 {
            cal.push_str("\r\nDTEND:");
            push_ical_utc(&mut cal, p.end.1);
        }
        cal.push_str("\r\n");
    }

    if !p.status.is_empty() {
        let _ = write!(&mut cal, "STATUS:{}\r\n", p.status.to_ascii_uppercase());
    }
    if let Some(rule) = rule {
        push_folded(&mut cal, "RRULE:", &rule);
    }
    if let Some(rec_id) = p.recurrence_id {
        if p.all_day {
            cal.push_str("RECURRENCE-ID;VALUE=DATE:");
            push_ical_date(&mut cal, rec_id.0);
        } else {
            cal.push_str("RECURRENCE-ID:");
            push_ical_utc(&mut cal, rec_id.1);
        }
        cal.push_str("\r\n");
    }

    let org = PayloadAttendee {
        email: p.organizer_email.to_owned(),
        name: p.organizer_name.to_owned(),
        role: "organizer".to_owned(),
        delegated_from: if p.method != "COUNTER"
            && !p.from_email.eq_ignore_ascii_case(p.organizer_email)
        {
            p.from_email.to_owned()
        } else {
            String::new()
        },
        ..Default::default()
    };
    if let Some(line) = build_attendee_line("ORGANIZER", &org) {
        cal.push_str(&line);
        cal.push_str("\r\n");
    }
    for att in p.attendees {
        if let Some(line) = build_attendee_line("ATTENDEE", att) {
            cal.push_str(&line);
            cal.push_str("\r\n");
        }
    }
    cal.push_str("END:VEVENT\r\nEND:VCALENDAR\r\n");
    Ok(cal)
}

fn escape_ical_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\r' | '\0' => {}
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

fn push_folded(out: &mut String, prefix: &str, value: &str) {
    let mut full = String::with_capacity(prefix.len() + value.len());
    full.push_str(prefix);
    full.push_str(value);

    let mut line_bytes = 0usize;
    for ch in full.chars() {
        let len = ch.len_utf8();
        if line_bytes + len > 75 && line_bytes > 0 {
            out.push_str("\r\n ");
            line_bytes = 1;
        }
        out.push(ch);
        line_bytes += len;
    }
    out.push_str("\r\n");
}

fn build_attendee_line(prop: &str, att: &PayloadAttendee) -> Option<String> {
    MailAttendee {
        email: &att.email,
        name: &att.name,
        role: &att.role,
        status: &att.participation_status,
        rsvp: att.expect_reply,
        delegated_from: &att.delegated_from,
    }
    .line(prop)
}

fn push_rfc1123z(out: &mut String, ts: Timestamp) {
    let t = ts.to_zoned(jiff::tz::TimeZone::UTC);
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let day = DAYS[t.weekday().to_sunday_zero_offset() as usize];
    let month = MONTHS[(t.month() - 1) as usize];
    let _ = write!(
        out,
        "{day}, {:02} {month} {:04} {:02}:{:02}:{:02} +0000",
        t.day(),
        t.year(),
        t.hour(),
        t.minute(),
        t.second()
    );
}

fn push_ical_date(out: &mut String, t: CivilDateTime) {
    let _ = write!(out, "{:04}{:02}{:02}", t.year(), t.month(), t.day());
}

fn push_ical_local(out: &mut String, t: CivilDateTime) {
    let _ = write!(
        out,
        "{:04}{:02}{:02}T{:02}{:02}{:02}",
        t.year(),
        t.month(),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
}

fn push_ical_utc(out: &mut String, ts: Timestamp) {
    let t = ts.to_zoned(jiff::tz::TimeZone::UTC);
    let _ = write!(
        out,
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        t.year(),
        t.month(),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
}

fn push_human_time(out: &mut String, (t, _): (CivilDateTime, Timestamp), all_day: bool, tz: &str) {
    const DAYS: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let day = DAYS[t.weekday().to_sunday_zero_offset() as usize];
    let month = MONTHS[(t.month() - 1) as usize];
    let _ = write!(out, "{day}, {month} {}, {}", t.day(), t.year());
    if all_day {
        return;
    }
    let hour = t.hour();
    let ampm = if hour >= 12 { "PM" } else { "AM" };
    let h12 = match hour % 12 {
        0 => 12,
        h => h,
    };
    let _ = write!(out, " at {h12}:{:02} {ampm}", t.minute());
    if !tz.is_empty() && tz != "UTC" {
        let _ = write!(out, " ({tz})");
    } else {
        out.push_str(" UTC");
    }
}

#[cfg(test)]
pub(crate) fn head(from_name: &str, from: &str) -> String {
    format!(
        "From: {from_name} <{from}>\r\nTo: B <b@y.test>\r\nSubject: Invitation: x\r\n\
         Date: Sat, 14 Nov 2026 10:00:00 +0000\r\nMessage-ID: <1@mailserver>\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b--\r\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ical_wire::param_value_quoted;

    fn mail(from: &str, mime: String) -> Imip {
        Imip {
            message_id: "uid-1".into(),
            from: from.into(),
            recipients: vec!["b@y.test".into()],
            mime,
        }
    }

    #[test]
    fn egress_fields_are_exact() {
        assert_eq!(
            well_formed(&mail("a@x.test", head("A", "a@x.test"))),
            Ok(())
        );
        assert_eq!(well_formed(&mail("a@x.test", head("", "a@x.test"))), Ok(()));
        let spoofed = [
            head("A", "ceo@x.test"),
            head("A", "a@x.test.evil.org"),
            head("A <a@x.test>", "ceo@x.test"),
            head("A", "a@x.test").replacen("From: ", "From : ", 1),
        ];
        for mime in spoofed {
            assert!(
                well_formed(&mail("a@x.test", mime.clone())).is_err(),
                "{mime:?}"
            );
        }
        let injected = head("A", "a@x.test").replacen("To: ", "Bcc: e@z.test\r\nTo: ", 1);
        assert_eq!(
            well_formed(&mail("a@x.test", injected)),
            Err("header block")
        );
        let doubled = head("A", "a@x.test").replacen("To: ", "From: e@z.test\r\nTo: ", 1);
        assert_eq!(well_formed(&mail("a@x.test", doubled)), Err("header block"));
        let lf = head("A", "a@x.test").replace("\r\n", "\n");
        assert_eq!(well_formed(&mail("a@x.test", lf)), Err("header block"));
        let tab = head("A", "a@x.test").replacen("Subject: ", "Subject: \t", 1);
        assert_eq!(well_formed(&mail("a@x.test", tab)), Err("header block"));
        for bad in [
            "a b@x.test",
            "<a@x.test>",
            "b@y.test>",
            "a@x.test,b@y.test",
            "a;b@x.test",
            "\"a\"@x.test",
            "josé@y.test",
            "a@x..test",
            "a@-x.test",
            "a\u{7}@x.test",
            "a@x.test\r\nBcc: e@z.test",
            "",
            "@x.test",
            "a@",
        ] {
            assert!(!addr_spec(bad), "{bad:?}");
            assert_eq!(
                well_formed(&mail(bad, head("A", bad))),
                Err("sender"),
                "{bad:?}"
            );
        }
        assert!(addr_spec(&format!("{}@x.test", "a".repeat(64))));
        assert!(!addr_spec(&format!("{}@x.test", "a".repeat(65))));
        assert!(!addr_spec(&format!("a@{}.test", "x".repeat(320))));
        let mut id = mail("a@x.test", head("A", "a@x.test"));
        id.message_id = "u\nBcc: e@z.test".into();
        assert_eq!(well_formed(&id), Err("message id"));
        let mut none = mail("a@x.test", head("A", "a@x.test"));
        none.recipients.clear();
        assert_eq!(well_formed(&none), Err("recipient count"));
        let mut flood = mail("a@x.test", head("A", "a@x.test"));
        flood.recipients = vec!["b@y.test".into(); MAX_RECIPIENTS + 1];
        assert_eq!(well_formed(&flood), Err("recipient count"));
        let large = format!("{}{}", head("A", "a@x.test"), "x".repeat(MAX_MIME_BYTES));
        assert_eq!(well_formed(&mail("a@x.test", large)), Err("size"));
    }
    #[test]
    fn build_invite_mime_formats_request_and_cancel_with_recurrence_id() {
        let payload = r#"{
            "method":"CANCEL",
            "uid":"evt-1@setjoin.test",
            "title":"Weekly Sync\r\nBcc: evil@example.com",
            "description":"Notes; line1, line2",
            "location":"Room A",
            "start":"2026-11-22T10:00:00Z",
            "end":"2026-11-22T11:00:00Z",
            "recurrenceId":"2026-11-22T10:00:00-05:00",
            "rrule":"FREQ=WEEKLY;COUNT=3",
            "sequence":2,
            "status":"cancelled",
            "organizerEmail":"org@setjoin.test",
            "organizerName":"Org User",
            "attendees":[{"email":"guest@setjoin.test","name":"Guest, Team","role":"required","participationStatus":"accepted","expectReply":true}]
        }"#;
        let built = build_invite_mime(payload).unwrap().unwrap();
        assert_eq!(built.from, "org@setjoin.test");
        assert_eq!(built.recipients, vec!["guest@setjoin.test"]);
        assert!(built.mime.contains("METHOD:CANCEL\r\n"));
        assert!(built
            .mime
            .contains("Subject: Cancellation: Weekly SyncBcc: evil@example.com\r\n"));
        assert!(built.mime.contains("RECURRENCE-ID:20261122T150000Z\r\n"));
        assert!(built.mime.contains("RRULE:FREQ=WEEKLY;COUNT=3\r\n"));
        assert!(built
            .mime
            .contains("DESCRIPTION:Notes\\; line1\\, line2\r\n"));
        assert!(built.mime.contains("ATTENDEE;CN=\"Guest, Team\";ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;RSVP=TRUE:mailto:guest@setjoin.test\r\n"));
    }

    #[test]
    fn invite_rejects_reply_methods_and_invalid_revision_fields() {
        let mut event = serde_json::json!({
            "uid":"one", "method":"request", "sequence":i32::MAX, "status":"CONFIRMED",
            "start":"2026-12-02T10:00:00Z", "end":"2026-12-02T11:00:00Z",
            "organizerEmail":"host@example.test", "attendees":[{"email":"guest@example.test"}]
        });
        let mail = Imip::invite(&event.to_string()).unwrap();
        assert!(mail.mime.contains("METHOD:REQUEST\r\n"));
        assert!(mail.mime.contains("SEQUENCE:2147483647\r\n"));
        for method in ["REPLY", "counter", "REQUEST "] {
            event["method"] = method.into();
            assert!(matches!(
                build_invite_mime(&event.to_string()),
                Err("invalid invite method")
            ));
        }
        event["method"] = "REQUEST".into();
        for sequence in [-1, i64::from(i32::MAX) + 1] {
            event["sequence"] = sequence.into();
            assert!(matches!(
                build_invite_mime(&event.to_string()),
                Err("invalid sequence")
            ));
        }
        event["sequence"] = 0.into();
        event["status"] = "confirmed\r\nSTATUS:CANCELLED".into();
        assert!(matches!(
            build_invite_mime(&event.to_string()),
            Err("invalid event status")
        ));
    }

    #[test]
    fn invitations_require_increasing_endpoints_at_calendar_precision() {
        for (all_day, start, end) in [
            (false, "2026-12-02T10:00:00Z", "2026-12-02T11:00:00+02:00"),
            (false, "2026-12-02T10:00:00.1Z", "2026-12-02T10:00:00.9Z"),
            (true, "2026-12-02T00:00:00+08:00", "2026-12-02T23:00:00Z"),
        ] {
            let payload = serde_json::json!({
                "uid":"slot", "start":start, "end":end, "allDay":all_day,
                "organizerEmail":"host@example.test", "attendeeEmail":"guest@example.test",
                "attendees":[{"email":"guest@example.test"}]
            })
            .to_string();
            assert!(matches!(
                build_invite_mime(&payload),
                Err("invalid event interval")
            ));
            assert!(matches!(
                build_counter_mime(&payload),
                Err("invalid event interval")
            ));
            assert!(
                matches!(booking_mail::invite(&payload), Err(e) if e == "invalid event interval")
            );
        }
    }

    #[test]
    fn timed_instant_omits_dtend_in_utc_and_named_zones() {
        for zone in ["UTC", "Asia/Shanghai"] {
            let payload = serde_json::json!({
                "uid":"instant", "timezone":zone,
                "start":"2026-12-02T10:00:00Z", "end":"2026-12-02T18:00:00+08:00",
                "organizerEmail":"host@example.test", "attendees":[{"email":"guest@example.test"}]
            })
            .to_string();
            for mime in [
                Imip::invite(&payload).unwrap().mime,
                booking_mail::invite(&payload).unwrap().unwrap().mime,
            ] {
                let (_, event) = mime.split_once("BEGIN:VEVENT\r\n").unwrap();
                assert!(event.contains("\r\nDTSTART"));
                assert!(!event.contains("\r\nDTEND"));
            }
        }
    }

    #[test]
    fn all_day_cancel_preserves_the_original_civil_date() {
        let payload = r#"{
            "method":"CANCEL","uid":"all-day","allDay":true,"timezone":"Asia/Shanghai",
            "start":"2026-12-22T00:00:00+08:00","end":"2026-12-23T00:00:00+08:00",
            "recurrenceId":"2026-12-21T00:00:00+08:00",
            "organizerEmail":"host@example.test","attendees":[{"email":"guest@example.test"}]
        }"#;
        let mail = Imip::invite(payload).unwrap();
        assert!(mail.mime.contains("METHOD:CANCEL\r\n"));
        assert!(mail.mime.contains(concat!(
            "DTSTART;VALUE=DATE:20261222\r\nDTEND;VALUE=DATE:20261223\r\n",
            "RECURRENCE-ID;VALUE=DATE:20261221\r\n"
        )));
        assert!(!mail.mime.contains("RECURRENCE-ID:"));
        assert!(!mail.mime.contains("VTIMEZONE"));
    }

    #[test]
    fn detached_invite_disambiguates_both_sides_of_the_fall_fold() {
        let mut event = serde_json::json!({
            "uid":"fold", "timezone":"America/New_York",
            "recurrenceId":"2026-11-01T05:00:00Z",
            "start":"2026-11-01T05:15:00Z", "end":"2026-11-01T06:45:00Z",
            "organizerEmail":"host@example.test", "attendees":[{"email":"guest@example.test"}]
        });
        for (start, expected) in [
            (
                "2026-11-01T05:15:00Z",
                "DTSTART;TZID=America/New_York:20261101T011500",
            ),
            ("2026-11-01T06:15:00Z", "DTSTART:20261101T061500Z"),
        ] {
            event["start"] = start.into();
            let mail = Imip::invite(&event.to_string()).unwrap();
            assert!(mail.mime.contains(&format!(
                "{expected}\r\nDTEND:20261101T064500Z\r\nRECURRENCE-ID:20261101T050000Z\r\n"
            )));
        }
    }

    #[test]
    fn recurring_invite_defines_new_york_across_both_dst_changes() {
        let payload = r#"{
            "uid":"weekly","timezone":"America/New_York","rrule":"FREQ=WEEKLY;COUNT=40",
            "start":"2026-03-02T14:00:00Z","end":"2026-03-02T15:00:00Z",
            "organizerEmail":"host@example.test","attendees":[{"email":"guest@example.test"}]
        }"#;
        let mail = Imip::invite(payload).unwrap();
        let (_, calendar) = mail.mime.split_once("BEGIN:VCALENDAR\r\n").unwrap();
        assert_eq!(calendar.matches("BEGIN:VTIMEZONE").count(), 1);
        let (header, event) = calendar.split_once("BEGIN:VEVENT\r\n").unwrap();
        let definition = &header[header.find("BEGIN:VTIMEZONE").unwrap()..];
        assert!(definition.ends_with("END:VTIMEZONE\r\n"));
        assert!(definition.contains("RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n"));
        assert!(definition.contains("RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n"));
        assert!(event.contains(concat!(
            "DTSTART;TZID=America/New_York:20260302T090000\r\n",
            "DTEND;TZID=America/New_York:20260302T100000\r\n",
            "RRULE:FREQ=WEEKLY;COUNT=40\r\n"
        )));

        // Resolve the wire definition alone, without consulting the IANA catalog.
        let start = "2026-03-01T00:00:00Z".parse().unwrap();
        let end = "2026-12-01T00:00:00Z".parse().unwrap();
        let zone = crate::vtimezone_validator::validate_vtimezone(definition, start..end).unwrap();
        assert_eq!(zone.tzid(), "America/New_York");
        let changes = zone.transitions();
        assert_eq!(changes.len(), 2);
        assert_eq!(
            changes[0].at,
            "2026-03-08T07:00:00Z".parse::<Timestamp>().unwrap()
        );
        assert_eq!(changes[0].to.seconds(), -4 * 3600);
        assert_eq!(
            changes[1].at,
            "2026-11-01T06:00:00Z".parse::<Timestamp>().unwrap()
        );
        assert_eq!(changes[1].to.seconds(), -5 * 3600);
    }

    #[test]
    fn timezone_keeps_explicit_dates_when_dst_rules_change() {
        // US daylight saving began in April in 2006 and March in 2007.
        let payload = r#"{
            "uid":"historical","timezone":"America/New_York","rrule":"FREQ=MONTHLY;COUNT=18",
            "start":"2006-03-01T14:00:00Z","end":"2006-03-01T15:00:00Z",
            "organizerEmail":"host@example.test","attendees":[{"email":"guest@example.test"}]
        }"#;
        let mail = Imip::invite(payload).unwrap();
        assert!(mail.mime.contains("RDATE:20060402T020000\r\n"));
        assert!(mail.mime.contains("RDATE:20070311T020000\r\n"));
    }

    #[test]
    fn build_counter_mime_targets_organizer_and_omits_role_for_attendee() {
        let payload = r#"{
            "uid":"evt-2@setjoin.test",
            "title":"Design Review",
            "start":"2026-11-23T14:00:00Z",
            "end":"2026-11-23T15:00:00Z",
            "sequence":1,
            "organizerEmail":"org@setjoin.test",
            "organizerName":"Org",
            "attendeeEmail":"att@setjoin.test",
            "attendeeName":"Att"
        }"#;
        let built = build_counter_mime(payload).unwrap();
        assert_eq!(built.from, "att@setjoin.test");
        assert_eq!(built.recipients, vec!["org@setjoin.test"]);
        assert!(built.mime.contains("METHOD:COUNTER\r\n"));
        assert!(built
            .mime
            .contains("Subject: Counter Proposal: Design Review\r\n"));
        assert!(built.mime.contains("DTSTART:20261123T140000Z\r\n"));
        assert!(built
            .mime
            .contains("ATTENDEE;CN=Att:mailto:att@setjoin.test\r\n"));
    }

    #[test]
    fn counter_import_preserves_both_names_from_the_parsed_request() {
        let (_, event) = setjoin_calendar_format::parse_itip(concat!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\n",
            "UID:review@example.test\r\nDTSTART:20261123T140000Z\r\nDTEND:20261123T150000Z\r\n",
            "ORGANIZER;CN=\"Chan, Dana\":mailto:host@example.test\r\n",
            "ATTENDEE;CN=\"Lee, Alex\":mailto:guest@example.test\r\n",
            "END:VEVENT\r\nEND:VCALENDAR\r\n"
        ))
        .unwrap();
        let counter = serde_json::json!({
            "uid": event.uid,
            "start": "2026-11-23T15:00:00Z", "end": "2026-11-23T16:00:00Z",
            "organizerEmail": event.migration["organizer_email"],
            "organizerName": event.migration["organizer_name"],
            "attendeeEmail": event.attendees[0]["email"],
            "attendeeName": event.attendees[0]["name"]
        });
        let mail = Imip::counter(&counter.to_string()).unwrap();
        assert_eq!(mail.from, "guest@example.test");
        assert_eq!(mail.recipients, ["host@example.test"]);
        assert_eq!(well_formed(&mail), Ok(()));
        let imported = setjoin_mime::ImportFields::parse(mail.mime.as_bytes());
        assert_eq!(imported.from_addr, b"guest@example.test");
        assert_eq!(imported.from_name, b"Lee, Alex");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&imported.to_json).unwrap(),
            serde_json::json!([{"email": "host@example.test", "name": "Chan, Dana"}])
        );
    }

    #[test]
    fn invite_import_keeps_display_names_and_mailbox_boundaries() {
        // RFC 5322 sections 3.2.4 and 3.4. Only commas outside a quoted
        // display name separate mailboxes. Quoted pairs preserve literals.
        let mut event = serde_json::json!({
            "uid": "team", "start": "2026-11-23T14:00:00Z", "end": "2026-11-23T15:00:00Z",
            "organizerEmail": "host@example.test", "organizerName": "Chan,\r\n Dana\0",
            "attendees": [
                {"email": "a@example.test", "name": "Lee, \"Alex\"\\QA\r\n\0"},
                {"email": "b@example.test", "name": " 東京  QA "},
                {"email": "c@example.test", "name": "=?UTF-8?Q?Alex?="},
                {"email": "d@example.test", "name": "Sam Lee"},
                {"email": "e@example.test", "name": ""}
            ]
        });
        let mail = Imip::invite(&event.to_string()).unwrap();
        assert_eq!(well_formed(&mail), Ok(()));
        assert!(mail.mime.starts_with(concat!(
            "From: \"Chan, Dana\" <host@example.test>\r\n",
            r#"To: "Lee, \"Alex\"\\QA" <a@example.test>, "#
        )));
        let imported = setjoin_mime::ImportFields::parse(mail.mime.as_bytes());
        assert_eq!(imported.from_addr, b"host@example.test");
        assert_eq!(imported.from_name, b"Chan, Dana");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&imported.to_json).unwrap(),
            serde_json::json!([
                {"email": "a@example.test", "name": "Lee, \"Alex\"\\QA"},
                {"email": "b@example.test", "name": " 東京  QA "},
                {"email": "c@example.test", "name": "=?UTF-8?Q?Alex?="},
                {"email": "d@example.test", "name": "Sam Lee"},
                {"email": "e@example.test"}
            ])
        );

        event["organizerName"] = "Dana <other@example.test>".into();
        let angled = Imip::invite(&event.to_string()).unwrap();
        assert_eq!(well_formed(&angled), Err("From header"));
    }

    #[test]
    fn calendar_parameters_quote_delimiters_and_always_quote_sent_by() {
        // RFC 5545 sections 3.1.1 and 3.2.18, with the established mail
        // behavior of dropping embedded quotes and doubling quoted backslashes.
        for (input, conditional, forced) in [
            ("", "\"\"", "\"\""),
            ("\r\n\t\0\u{1f}\u{7f}", "\"\"", "\"\""),
            ("周\r\n会", "周会", "\"周会\""),
            (r"A\B", r"A\B", r#""A\\B""#),
            ("a\"b", "\"ab\"", "\"ab\""),
            ("A,B", "\"A,B\"", "\"A,B\""),
            ("A;B", "\"A;B\"", "\"A;B\""),
            ("A:B", "\"A:B\"", "\"A:B\""),
            (
                "mailto:desk@example.test",
                "\"mailto:desk@example.test\"",
                "\"mailto:desk@example.test\"",
            ),
        ] {
            assert_eq!(param_value(input), conditional, "{input:?}");
            assert_eq!(param_value_quoted(input), forced, "{input:?}");
        }
        let invalid_delegate = PayloadAttendee {
            email: "desk@example.test".into(),
            delegated_from: "invalid;CN=evil@example.test".into(),
            ..Default::default()
        };
        assert_eq!(
            build_attendee_line("ORGANIZER", &invalid_delegate).as_deref(),
            Some("ORGANIZER:mailto:desk@example.test")
        );
    }

    #[test]
    fn booking_and_imip_keep_distinct_text_folds_and_identical_mail_parameters() {
        // The first 74 octets leave no room for a three-byte character.
        // Booking fits another 75 content bytes, iMIP counts the leading space.
        let first = "a".repeat(66);
        let second = "b".repeat(72);
        let payload = serde_json::json!({
            "uid": "meeting",
            "title": format!("{first}周{second}\r\n"),
            "allDay": true,
            "start": "2025-03-04T00:00:00Z",
            "end": "2025-03-05T00:00:00Z",
            "organizerEmail": "host@example.test",
            "organizerName": "Lee",
            "attendees": [
                {"email": "guest@example.test", "name": "周\\会;\r\nCN=other",
                 "role": "required", "participationStatus": "accepted", "expectReply": true},
                {"email": "no-cn@example.test", "name": "bad\"name"},
                {"email": "invalid;CN=bad@example.test"}
            ]
        })
        .to_string();
        let booking = booking_mail::invite(&payload).unwrap().unwrap();
        let imip = build_invite_mime(&payload).unwrap().unwrap();
        for (mime, folded) in [
            (&booking.mime, format!("周{second}\r\n \\r\\n")),
            (&imip.mime, format!("周{}\r\n b\\n", "b".repeat(71))),
        ] {
            let (_, calendar) = mime
                .split_once(concat!(
                    "Content-Type: text/calendar; method=REQUEST; component=VEVENT; charset=utf-8\r\n",
                    "Content-Transfer-Encoding: 8bit\r\n\r\n"
                ))
                .unwrap();
            let (_, tail) = calendar.split_once("\r\nSEQUENCE:0\r\n").unwrap();
            let (tail, _) = tail.split_once("\r\n--mailserver-imip-").unwrap();
            let expected = format!("UID:meeting\r\nSUMMARY:{first}\r\n {folded}\r\n")
                + concat!(
                    "DTSTART;VALUE=DATE:20250304\r\nDTEND;VALUE=DATE:20250305\r\n",
                    "ORGANIZER;CN=Lee:mailto:host@example.test\r\n",
                    "ATTENDEE;CN=\"周\\\\会;CN=other\";ROLE=REQ-PARTICIPANT;",
                    "PARTSTAT=ACCEPTED;RSVP=TRUE:mailto:guest@example.test\r\n",
                    "ATTENDEE:mailto:no-cn@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
                );
            assert_eq!(tail, expected);
        }
    }

    #[test]
    fn rrule_and_param_value_reject_crafted_inputs() {
        assert_eq!(
            clean_rrule("FREQ=DAILY;COUNT=2").as_deref(),
            Some("FREQ=DAILY;COUNT=2")
        );
        assert_eq!(
            clean_rrule("COUNT=2;FREQ=DAILY").as_deref(),
            Some("FREQ=DAILY;COUNT=2")
        );
        assert_eq!(clean_rrule("FREQ=DAILY;BAD=a;b"), None);
        assert_eq!(param_value("a\\b;c"), "\"a\\\\b;c\"");
    }

    #[test]
    fn invite_emits_one_freq_first_rule_only_for_supported_single_line_input() {
        let render = |rule: &str| {
            let event = serde_json::json!({
                "uid":"series", "rrule":rule,
                "start":"2026-03-02T14:00:00Z", "end":"2026-03-02T15:00:00Z",
                "organizerEmail":"host@example.test", "attendees":[{"email":"guest@example.test"}]
            });
            Imip::invite(&event.to_string()).unwrap().mime
        };
        for (raw, expected) in [
            ("COUNT=2;FREQ=DAILY", "FREQ=DAILY;COUNT=2"),
            (
                "BYDAY=MO,WE;FREQ=WEEKLY;INTERVAL=2;COUNT=4",
                "FREQ=WEEKLY;BYDAY=MO,WE;INTERVAL=2;COUNT=4",
            ),
            ("rrule:COUNT=2;freq=monthly", "freq=monthly;COUNT=2"),
        ] {
            let mime = render(raw);
            assert_eq!(mime.matches("RRULE:").count(), 1, "{raw:?}");
            assert!(
                mime.contains(&format!("\r\nRRULE:{expected}\r\n")),
                "{raw:?}"
            );
        }
        let days = "BYYEARDAY=1,10,20,30,40,50,60,70,80,90,100,110,120,130,140,150,160";
        let mime = render(&format!("{days};FREQ=YEARLY;COUNT=20"));
        let (_, tail) = mime.split_once("\r\nRRULE:").unwrap();
        let (rule, _) = tail.split_once("\r\nORGANIZER:").unwrap();
        assert!(rule.contains("\r\n "));
        assert_eq!(
            rule.replace("\r\n ", ""),
            format!("FREQ=YEARLY;{days};COUNT=20")
        );
        for raw in [
            "COUNT=2",
            "FREQ=DAILY;COUNT=2;freq=DAILY",
            "COUNT=2;FREQ=SECONDLY",
            "FREQ=WEEKLY;BYHOUR=9",
            "COUNT=2;FREQ=DAILY\r",
            "COUNT=2;\nFREQ=DAILY",
            "FREQ=DAILY\r\nSUMMARY:injected",
        ] {
            let mime = render(raw);
            assert!(!mime.contains("RRULE:"), "{raw:?}");
            assert!(!mime.contains("SUMMARY:injected"), "{raw:?}");
        }
    }

    #[test]
    fn build_invite_and_counter_accept_explicit_json_null_fields() {
        let invite = r#"{
            "type": null,
            "method": "REQUEST",
            "uid": "evt-null@setjoin.test",
            "title": "Optional Attendee Sync",
            "description": null,
            "location": null,
            "start": "2026-11-25T10:00:00Z",
            "end": "2026-11-25T11:00:00Z",
            "allDay": null,
            "timezone": null,
            "rrule": null,
            "recurrenceId": null,
            "sequence": null,
            "status": null,
            "organizerEmail": "org@setjoin.test",
            "organizerName": null,
            "attendees": [{
                "email": "opt@setjoin.test",
                "name": null,
                "role": "optional",
                "participationStatus": "needs-action",
                "expectReply": null,
                "delegatedFrom": null
            }]
        }"#;
        let built = build_invite_mime(invite).unwrap().unwrap();
        assert_eq!(built.recipients, vec!["opt@setjoin.test"]);
        assert!(built.mime.contains("ROLE=OPT-PARTICIPANT"));

        let counter = r#"{
            "uid": "evt-null@setjoin.test",
            "title": "Counter",
            "description": null,
            "location": null,
            "start": "2026-11-25T12:00:00Z",
            "end": "2026-11-25T13:00:00Z",
            "allDay": null,
            "timezone": null,
            "sequence": null,
            "organizerEmail": "org@setjoin.test",
            "organizerName": null,
            "attendeeEmail": "opt@setjoin.test",
            "attendeeName": null
        }"#;
        let built = build_counter_mime(counter).unwrap();
        assert_eq!(built.recipients, vec!["org@setjoin.test"]);
    }

    #[test]
    fn shared_writer_in_roster_and_unknown_zone_use_envelope_and_utc() {
        for zone in ["", "UTC", "No/SuchZone"] {
            let event = serde_json::json!({
                "uid":"clock","start":"2026-03-09T09:00:00-04:00","end":"2026-03-09T10:00:00-04:00",
                "timezone":zone,"organizerEmail":"Owner@example.test","sentBy":"writer@example.test",
                "attendees":[{"email":"owner@example.test"},{"email":"WRITER@example.test","name":"Writer"}]
            });
            let mail = Imip::invite(&event.to_string()).unwrap();
            assert_eq!(mail.recipients, ["WRITER@example.test"]);
            assert!(mail.mime.contains("To: Writer <WRITER@example.test>\r\n"));
            assert!(mail.mime.contains("at 1:00 PM UTC"));
            assert!(mail.mime.contains("at 2:00 PM UTC"));
            assert!(mail.mime.contains("DTSTART:20260309T130000Z"));
            assert!(!mail.mime.contains("No/SuchZone"));
            assert!(!mail.mime.contains("VTIMEZONE"));
        }
    }

    #[test]
    fn shared_invites_require_a_valid_organizer_even_with_a_valid_writer() {
        for method in ["REQUEST", "CANCEL"] {
            for organizer in ["", "missing-domain", "two@@example.test"] {
                let event = serde_json::json!({
                    "uid":"shared", "method":method, "sentBy":"writer@example.test",
                    "start":"2026-12-02T10:00:00Z", "end":"2026-12-02T11:00:00Z",
                    "organizerEmail":organizer, "attendees":[{"email":"guest@example.test"}]
                });
                assert!(matches!(
                    build_invite_mime(&event.to_string()),
                    Err("invalid organizer")
                ));
            }
        }
    }

    #[test]
    fn shared_invite_keeps_the_organizer_and_converts_both_instants() {
        let mut event = serde_json::json!({
            "uid":"occurrence","title":"Sync","timezone":"America/New_York",
            "organizerEmail":"owner@example.test","sentBy":"writer@example.test",
            "attendees":[{"email":"guest@example.test"}],"sequence":3
        });
        for (day, hour, end) in [("02", "14", "15"), ("09", "13", "14")] {
            event["start"] = format!("2026-03-{day}T{hour}:00:00Z").into();
            event["end"] = format!("2026-03-{day}T{end}:00:00Z").into();
            let mail = Imip::invite(&event.to_string()).unwrap();
            assert_eq!(mail.from, "writer@example.test");
            assert!(mail.mime.contains(
                "ORGANIZER;SENT-BY=\"mailto:writer@example.test\":mailto:owner@example.test"
            ));
            assert!(mail
                .mime
                .contains(&format!("DTSTART;TZID=America/New_York:202603{day}T090000")));
            assert!(mail
                .mime
                .contains(&format!("DTEND;TZID=America/New_York:202603{day}T100000")));
            assert!(mail.mime.contains("at 9:00 AM (America/New_York)"));
        }
    }

    #[test]
    fn timed_recurrence_id_is_utc_and_all_day_recurrence_id_is_a_date() {
        let now: Timestamp = "2025-02-27T12:30:00Z".parse().unwrap();
        let start = (
            "2025-03-04T09:20:35".parse().unwrap(),
            "2025-03-04T01:20:35Z".parse().unwrap(),
        );
        let end = (
            "2025-03-04T10:21:16".parse().unwrap(),
            "2025-03-04T02:21:16Z".parse().unwrap(),
        );
        let mut input = RenderParams {
            method: "REQUEST",
            uid: "q1",
            title: "Planning",
            description: "",
            location: "",
            start,
            end,
            all_day: false,
            timezone: "Asia/Shanghai",
            rrule: "",
            recurrence_id: Some(start),
            sequence: 1,
            status: "",
            organizer_email: "host@example.test",
            organizer_name: "",
            attendees: &[],
            from_email: "host@example.test",
            from_name: "",
        };
        let zone = TimeZone::get(input.timezone).unwrap();
        let local = build_itip_calendar(&input, Some(&zone), now).unwrap();
        assert!(local.contains("BEGIN:VTIMEZONE\r\nTZID:Asia/Shanghai\r\nBEGIN:STANDARD\r\n"));
        assert!(local.contains("TZOFFSETFROM:+0800\r\nTZOFFSETTO:+0800\r\n"));
        assert!(!local.contains("BEGIN:DAYLIGHT"));
        assert!(local.contains("DTSTAMP:20250227T123000Z\r\n"));
        assert!(local.contains("DTSTART;TZID=Asia/Shanghai:20250304T092035\r\nDTEND;TZID=Asia/Shanghai:20250304T102116\r\nRECURRENCE-ID:20250304T012035Z\r\n"));
        let utc = build_itip_calendar(&input, None, now).unwrap();
        assert!(utc.contains("DTSTART:20250304T012035Z\r\nDTEND:20250304T022116Z\r\n"));
        input.all_day = true;
        input.end = (
            "2025-03-05T00:00:00".parse().unwrap(),
            "2025-03-04T16:00:00Z".parse().unwrap(),
        );
        let entire = build_itip_calendar(&input, Some(&zone), now).unwrap();
        assert!(entire.contains("DTSTART;VALUE=DATE:20250304\r\nDTEND;VALUE=DATE:20250305\r\n"));
        assert!(entire.contains("RECURRENCE-ID;VALUE=DATE:20250304\r\n"));
        assert!(!entire.contains("VTIMEZONE"));
        assert!(!entire.contains("TZID="));
    }

    #[test]
    fn invitation_roles_and_delegation_have_distinct_parameters() {
        let mut attendee = PayloadAttendee {
            email: "room@example.test".into(),
            delegated_from: "assistant@example.test".into(),
            ..Default::default()
        };
        assert_eq!(
            build_attendee_line("ORGANIZER", &attendee).as_deref(),
            Some("ORGANIZER;SENT-BY=\"mailto:assistant@example.test\":mailto:room@example.test")
        );
        for (role, status, wire) in [
            ("chair", "declined", "CHAIR;PARTSTAT=DECLINED"),
            (
                "optional",
                "tentative",
                "OPT-PARTICIPANT;PARTSTAT=TENTATIVE",
            ),
            ("resource", "new", "NON-PARTICIPANT;PARTSTAT=NEEDS-ACTION"),
        ] {
            attendee.role = role.into();
            attendee.participation_status = status.into();
            assert_eq!(
                build_attendee_line("ATTENDEE", &attendee).unwrap(),
                format!("ATTENDEE;ROLE={wire}:mailto:room@example.test")
            );
        }
        assert_eq!(param_value_quoted("Desk\\West\""), r#""Desk\\West""#);
    }

    #[test]
    fn imip_distinguishes_no_recipient_from_an_invalid_event() {
        let mut event = serde_json::json!({"start":"2025-03-04T00:00:00Z","end":"2025-03-05T00:00:00Z",
            "allDay":true,"organizerEmail":"lee@example.test","attendees":[{"email":"lee@example.test"}]});
        assert!(build_invite_mime(&event.to_string()).unwrap().is_none());
        event["attendees"] = serde_json::json!([{"email":"team@example.test"}]);
        let message = Imip::invite(&event.to_string()).unwrap();
        assert!(message.mime.contains("When: Tuesday, March 4, 2025\n"));
        assert!(message
            .mime
            .contains("DTSTART;VALUE=DATE:20250304\r\nDTEND;VALUE=DATE:20250305\r\n"));
        event["type"] = serde_json::json!("other");
        assert!(Imip::invite(&event.to_string()).is_none());
        event["type"] = serde_json::json!("");
        event["start"] = serde_json::json!("bad");
        assert!(matches!(
            build_invite_mime(&event.to_string()),
            Err("invalid start")
        ));
        let counter = r#"{"uid":"q2","start":"2025-03-04T10:00:00Z","end":"2025-03-04T11:00:00Z","organizerEmail":"org@example.test","attendeeEmail":"guest@example.test"}"#;
        let proposed = Imip::counter(counter).unwrap();
        assert_eq!(proposed.recipients, ["org@example.test"]);
        assert!(proposed.mime.contains("METHOD:COUNTER\r\n"));
    }
}
