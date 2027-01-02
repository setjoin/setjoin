//! Booking mail, iMIP and the common retry policy for content-addressed EML uploads.
use crate::ical_wire::{
    escape_text, fold, named_invite_zone, param_value, strip_header_ctrl as strip_header,
    MailAttendee,
};
use setjoin_contracts::go_time;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Narrow object-store port for content-addressed EML blobs.
pub trait BookingMailObjectStore: Send + Sync {
    fn put<'a>(
        &'a self,
        key: &'a str,
        body: &'a [u8],
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
}

/// Narrow queue port for inserting outbound booking/iMIP messages.
pub trait BookingMailQueue: Send + Sync {
    fn enqueue_outbound<'a>(
        &'a self,
        message: &'a str,
        from: &'a str,
        to: &'a [String],
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
}

/// 32 random bytes, base64url without padding, and the SHA-256 hex Go stores.
pub fn token() -> Option<(String, String)> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).ok()?;
    let token = URL_SAFE_NO_PAD.encode(bytes);
    let hash = sha256_hex(&token);
    Some((token, hash))
}

pub fn sha256_hex(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

static LAST_MESSAGE: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Go's `nextSystemMessageID`: nanoseconds, strictly increasing within the process.
fn next_message_id() -> i64 {
    use std::sync::atomic::Ordering;
    loop {
        let now = i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap_or(0);
        let last = LAST_MESSAGE.load(Ordering::Relaxed);
        let next = if now <= last { last + 1 } else { now };
        if LAST_MESSAGE
            .compare_exchange(last, next, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
        {
            return next;
        }
    }
}

fn normalize_header(value: &str) -> String {
    value
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', " ")
}

fn normalize_crlf(value: &str) -> String {
    value
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n")
}

/// Go's `mime.QEncoding.Encode("utf-8", s)`: unchanged when printable ASCII,
/// otherwise encoded words of at most 75 bytes joined by CRLF + space.
fn q_encode(value: &str) -> String {
    if !value
        .bytes()
        .any(|b| !(b' '..=b'~').contains(&b) && b != b'\t')
    {
        return value.to_owned();
    }
    const MAX_CONTENT: usize = 75 - 10 - 2;
    let mut out = String::from("=?utf-8?q?");
    let mut current = 0usize;
    for ch in value.chars() {
        let mut buf = [0u8; 4];
        let bytes = ch.encode_utf8(&mut buf).as_bytes();
        let plain = bytes.len() == 1
            && bytes[0] >= b' '
            && bytes[0] <= b'~'
            && !matches!(bytes[0], b'=' | b'?' | b'_');
        let width = if plain { 1 } else { 3 * bytes.len() };
        if current + width > MAX_CONTENT {
            out.push_str("?=\r\n =?utf-8?q?");
            current = 0;
        }
        for &b in bytes {
            match b {
                b' ' => out.push('_'),
                b'!'..=b'~' if !matches!(b, b'=' | b'?' | b'_') => out.push(b as char),
                _ => out.push_str(&format!("={b:02X}")),
            }
        }
        current += width;
    }
    out.push_str("?=");
    out
}

/// `net/mail.Address.String()` for an empty display name.
fn address_string(address: &str) -> String {
    let (local, domain) = match address.rfind('@') {
        Some(at) => (&address[..at], &address[at + 1..]),
        None => (address, ""),
    };
    let atext = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c);
    let chars: Vec<char> = local.chars().collect();
    let plain = chars.iter().enumerate().all(|(i, &c)| {
        atext(c) || (c == '.' && i > 0 && chars[i - 1] != '.' && i < chars.len() - 1)
    });
    let local = if plain && !local.is_empty() {
        local.to_owned()
    } else {
        let mut quoted = String::from("\"");
        for c in local.chars() {
            if c == '"' || c == '\\' {
                quoted.push('\\');
            }
            quoted.push(c);
        }
        quoted.push('"');
        quoted
    };
    format!("<{local}@{domain}>")
}

/// Go's `validateSystemMailInput` address half: it must parse and round-trip.
pub fn valid_address(value: &str) -> bool {
    if value.contains(['\r', '\n']) {
        return false;
    }
    // Go's parser refuses dot-atom locals with a leading, trailing or doubled dot.
    if let Some((local, _)) = value.rsplit_once('@') {
        if !local.starts_with('"')
            && (local.starts_with('.') || local.ends_with('.') || local.contains(".."))
        {
            return false;
        }
    }
    match mailparse::addrparse(value) {
        Ok(list) if list.len() == 1 => {
            matches!(&list[0], mailparse::MailAddr::Single(a) if a.addr == value)
        }
        _ => false,
    }
}

/// `notify.BuildSystemMIME`: `None` is Go's empty result for invalid input.
pub fn system_mime(
    from: &str,
    to: &str,
    subject: &str,
    body: &str,
    prefix: &str,
) -> Option<(String, String)> {
    if !valid_address(from) || !valid_address(to) {
        return None;
    }
    let domain = from.split_once('@').map_or("", |(_, d)| d);
    let message = format!("<{prefix}{}@{domain}>", next_message_id());
    let subject = q_encode(&normalize_header(subject));
    let body = setjoin_mime::quoted_printable(&(normalize_crlf(body) + "\r\n"));
    Some((
        format!(
            "From: {}\r\nTo: {}\r\nSubject: {subject}\r\nMessage-ID: {message}\r\nDate: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{body}",
            address_string(from),
            address_string(to),
            jiff::Timestamp::now()
                .to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%a, %d %b %Y %H:%M:%S +0000"),
        ),
        message,
    ))
}

/// Content-addressed object, then one queue row. Never stores an empty MIME or
/// queues an empty message id (#205).
pub async fn enqueue(
    store: Option<&dyn BookingMailObjectStore>,
    worker: &dyn BookingMailQueue,
    key_prefix: &str,
    mime: &str,
    message: &str,
    from: &str,
    to: &str,
) -> Result<(), String> {
    if mime.is_empty() || message.is_empty() {
        return Err("empty system MIME".into());
    }
    let Some(store) = store else { return Ok(()) };
    let key = format!("{key_prefix}{}.eml", sha256_hex(mime));
    put(store, &key, mime).await?;
    worker
        .enqueue_outbound(message, from, &[to.to_owned()], &key)
        .await
}

/// MinIO's retry cadence on transient storage errors, as the guest delivery keeps.
pub(crate) async fn put(
    store: &dyn BookingMailObjectStore,
    key: &str,
    mime: &str,
) -> Result<(), String> {
    let mut last = String::new();
    for attempt in 0..10 {
        match store.put(key, mime.as_bytes(), "message/rfc822").await {
            Ok(()) => return Ok(()),
            Err(error) => {
                let transient = [
                    "HTTP 408", "HTTP 429", "HTTP 500", "HTTP 502", "HTTP 503", "HTTP 504",
                ]
                .iter()
                .any(|code| error.contains(code));
                last = error;
                if !transient {
                    break;
                }
                let bound = (200_000_000u64 << attempt.min(9)).min(1_000_000_000);
                let mut random = [0; 8];
                let _ = getrandom::getrandom(&mut random);
                let fraction = u64::from_ne_bytes(random) >> 11;
                let delay = bound - ((u128::from(fraction) * u128::from(bound)) >> 53) as u64;
                tokio::time::sleep(std::time::Duration::from_nanos(delay)).await;
            }
        }
    }
    Err(format!("store blob: {last}"))
}

pub async fn verification(
    store: Option<&dyn BookingMailObjectStore>,
    worker: &dyn BookingMailQueue,
    public_base: &str,
    owner: &str,
    booker: &str,
    title: &str,
    token: &str,
) {
    let link = format!("{public_base}/book/confirm?token={token}");
    let body = format!(
        "Please confirm your booking for {}.\n\nClick to confirm (valid for 24 hours):\n{link}\n\nIf you didn't request this, ignore this email.\n",
        go_quote(title)
    );
    let Some((mime, message)) = system_mime(
        owner,
        booker,
        &format!("Confirm your booking: {title}"),
        &body,
        "booking-",
    ) else {
        return;
    };
    let _ = enqueue(
        store,
        worker,
        "booking/verify/",
        &mime,
        &message,
        owner,
        booker,
    )
    .await;
}

pub async fn owner_notice(
    store: Option<&dyn BookingMailObjectStore>,
    worker: &dyn BookingMailQueue,
    owner: &str,
    booker: &str,
    title: &str,
    slot_start: &str,
) {
    let body = format!(
        "{booker} just booked \"{title}\" with you.\n\nWhen: {slot_start}\n\nA calendar invite has been sent separately.\n"
    );
    let Some((mime, message)) = system_mime(
        owner,
        owner,
        &format!("New booking: {title}"),
        &body,
        "booking-",
    ) else {
        return;
    };
    let _ = enqueue(
        store,
        worker,
        "booking/notify/",
        &mime,
        &message,
        owner,
        owner,
    )
    .await;
}

/// Go's `%q` for a string: a double-quoted Go string literal.
fn go_quote(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---- the iMIP invitation (`jmap.buildInviteMIME` + `caldav.BuildIMip`) ----

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct Attendee {
    email: Option<String>,
    name: Option<String>,
    role: Option<String>,
    #[serde(rename = "participationStatus")]
    status: Option<String>,
    #[serde(rename = "expectReply")]
    rsvp: Option<bool>,
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct Payload {
    uid: Option<String>,
    title: Option<String>,
    description: Option<String>,
    location: Option<String>,
    start: Option<String>,
    end: Option<String>,
    #[serde(rename = "allDay")]
    all_day: Option<bool>,
    timezone: Option<String>,
    status: Option<String>,
    sequence: Option<i64>,
    rrule: Option<String>,
    #[serde(rename = "organizerEmail")]
    organizer_email: Option<String>,
    #[serde(rename = "organizerName")]
    organizer_name: Option<String>,
    attendees: Option<Vec<Attendee>>,
}

/// What the invitation needs to leave the building.
pub struct Invite {
    pub mime: String,
    pub key: String,
    pub recipients: Vec<String>,
    pub uid: String,
    pub organizer: String,
}

fn attendee_line(kind: &str, a: &Attendee) -> Option<String> {
    MailAttendee {
        email: a.email.as_deref().unwrap_or_default(),
        name: a.name.as_deref().unwrap_or_default(),
        role: a.role.as_deref().unwrap_or_default(),
        status: a.status.as_deref().unwrap_or_default(),
        rsvp: a.rsvp.unwrap_or(false),
        delegated_from: "",
    }
    .line(kind)
}

fn describe(time: &jiff::civil::DateTime, all_day: bool, tz: &str) -> String {
    if all_day {
        return time.strftime("%A, %B %-d, %Y").to_string();
    }
    let base = time.strftime("%A, %B %-d, %Y at %-I:%M %p").to_string();
    if !tz.is_empty() && tz != "UTC" {
        format!("{base} ({tz})")
    } else {
        format!("{base} UTC")
    }
}

/// `jmap.buildInviteMIME` for a reducer-produced REQUEST payload. `Ok(None)` is
/// "nothing to send" (no attendees); `Err` is Go's logged-and-skipped failure.
pub fn invite(payload: &str) -> Result<Option<Invite>, String> {
    let p: Payload = serde_json::from_str(payload).map_err(|e| e.to_string())?;
    let attendees = p.attendees.unwrap_or_default();
    if attendees.is_empty() {
        return Ok(None);
    }
    let all_day = p.all_day.unwrap_or(false);
    let tzid = p.timezone.as_deref().unwrap_or_default();
    let zone = named_invite_zone(tzid, all_day);
    let tz = if zone.is_some() { tzid } else { "UTC" };
    let local = zone.unwrap_or(jiff::tz::TimeZone::UTC);
    let parse = |value: &Option<String>| {
        let (dt, _, ts) = go_time::parse_rfc3339_jiff(value.as_deref().unwrap_or(""))
            .ok_or_else(|| "parse time: invalid RFC 3339".to_owned())?;
        let wall = if all_day { dt } else { local.to_datetime(ts) };
        Ok::<_, String>((wall, ts))
    };
    let (start_dt, start) = parse(&p.start)?;
    let (end_dt, end) = parse(&p.end)?;
    crate::imip::validate_invite_fields(
        p.sequence.unwrap_or(0),
        p.status.as_deref().unwrap_or_default(),
        all_day,
        (start_dt, start),
        (end_dt, end),
    )?;
    let uid = p.uid.clone().unwrap_or_default();
    let title = p.title.clone().unwrap_or_default();
    let description = p.description.clone().unwrap_or_default();
    let location = p.location.clone().unwrap_or_default();
    let organizer_email = p.organizer_email.clone().unwrap_or_default();
    let organizer_name = p.organizer_name.clone().unwrap_or_default();
    let organizer = Attendee {
        email: Some(organizer_email.clone()),
        name: Some(organizer_name.clone()),
        role: Some("organizer".into()),
        ..Default::default()
    };
    let nanos = i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap_or(0);
    let boundary = format!("mailserver-imip-{nanos}");
    let safe_name = crate::imip::mime_display_name(&organizer_name);
    let safe_email = strip_header(&organizer_email);
    let safe_title = strip_header(&title);

    let when = |wall, instant| {
        let mut label = describe(&wall, all_day, tz);
        if !all_day
            && matches!(
                local.to_ambiguous_timestamp(wall).offset(),
                jiff::tz::AmbiguousOffset::Fold { .. }
            )
        {
            label += &format!(" (UTC{})", local.to_offset(instant));
        }
        label
    };
    let mut text = format!("Invitation: {safe_title}\nWhen: {}", when(start_dt, start));
    if !all_day {
        text += &format!(" - {}", when(end_dt, end));
    }
    text.push('\n');
    if !location.is_empty() {
        text += &format!("Where: {location}\n");
    }
    if !organizer_email.is_empty() {
        text += &format!("Organizer: {organizer_name} <{organizer_email}>\n");
    }
    text += "Attendees:\n";
    for a in &attendees {
        text += &format!(
            "  - {} <{}> ({})\n",
            a.name.clone().unwrap_or_default(),
            a.email.clone().unwrap_or_default(),
            a.status.clone().unwrap_or_default()
        );
    }
    if !description.is_empty() {
        text += &format!("\n{description}\n");
    }

    let mut calendar = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nPRODID:-//Mailserver//iMIP//EN\r\n",
    );
    if tz != "UTC" {
        crate::imip::push_vtimezone(&mut calendar, tz, &local, start, end, false)
            .map_err(|e| e.to_string())?;
    }
    calendar += "BEGIN:VEVENT\r\n";
    calendar += &format!(
        "DTSTAMP:{}\r\n",
        jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y%m%dT%H%M%SZ")
    );
    calendar += &format!("SEQUENCE:{}\r\n", p.sequence.unwrap_or(0));
    calendar += &(fold(&format!("UID:{}", escape_text(&uid))) + "\r\n");
    calendar += &(fold(&format!("SUMMARY:{}", escape_text(&title))) + "\r\n");
    if !description.is_empty() {
        calendar += &(fold(&format!("DESCRIPTION:{}", escape_text(&description))) + "\r\n");
    }
    if !location.is_empty() {
        calendar += &(fold(&format!("LOCATION:{}", escape_text(&location))) + "\r\n");
    }
    if all_day {
        calendar += &format!("DTSTART;VALUE=DATE:{}\r\n", start_dt.strftime("%Y%m%d"));
        calendar += &format!("DTEND;VALUE=DATE:{}\r\n", end_dt.strftime("%Y%m%d"));
    } else {
        for (property, wall, instant) in [("DTSTART", start_dt, start), ("DTEND", end_dt, end)] {
            if property == "DTEND" && start == end {
                continue;
            }
            // RFC 5545 resolves a repeated local time to its first instant.
            if tz != "UTC" && local.to_timestamp(wall).ok() == Some(instant) {
                calendar += &format!(
                    "{property};TZID={}:{}\r\n",
                    param_value(tz),
                    wall.strftime("%Y%m%dT%H%M%S")
                );
            } else {
                let utc = jiff::tz::TimeZone::UTC.to_datetime(instant);
                calendar += &format!("{property}:{}\r\n", utc.strftime("%Y%m%dT%H%M%SZ"));
            }
        }
    }
    if let Some(status) = p.status.as_deref().filter(|s| !s.is_empty()) {
        calendar += &format!("STATUS:{}\r\n", status.to_uppercase());
    }
    let _ = p.rrule;
    if !organizer_email.is_empty() {
        if let Some(line) = attendee_line("ORGANIZER", &organizer) {
            calendar += &(line + "\r\n");
        }
    }
    for a in &attendees {
        if let Some(line) = attendee_line("ATTENDEE", a) {
            calendar += &(line + "\r\n");
        }
    }
    calendar += "END:VEVENT\r\nEND:VCALENDAR\r\n";

    let mut to = Vec::new();
    let mut recipients = Vec::new();
    for a in &attendees {
        let email = a.email.clone().unwrap_or_default();
        if !email.eq_ignore_ascii_case(&organizer_email) {
            to.push(format!(
                "{} <{}>",
                crate::imip::mime_display_name(a.name.as_deref().unwrap_or_default()),
                strip_header(&email)
            ));
            recipients.push(email);
        }
    }
    if to.is_empty() {
        to.push(strip_header(&organizer_email));
    }
    let mime = format!(
        "From: {safe_name} <{safe_email}>\r\nTo: {}\r\nSubject: Invitation: {safe_title}\r\nDate: {}\r\nMessage-ID: <{nanos}@mailserver>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary={boundary}\r\n\r\n--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n--{boundary}\r\nContent-Type: text/calendar; method=REQUEST; component=VEVENT; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{calendar}\r\n--{boundary}--\r\n",
        to.join(", "),
        jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%a, %d %b %Y %H:%M:%S +0000"),
    );
    let key = format!("imip/{}.eml", sha256_hex(&mime));
    Ok(Some(Invite {
        mime,
        key,
        recipients,
        uid,
        organizer: organizer_email,
    }))
}

/// `serializeAndEnqueueInvite`: best effort, one object and one queue row.
pub async fn send_invite(
    store: Option<&dyn BookingMailObjectStore>,
    worker: &dyn BookingMailQueue,
    payload: &str,
) {
    let Some(store) = store else { return };
    let Ok(Some(invite)) = invite(payload) else {
        return;
    };
    if invite.recipients.is_empty()
        || !crate::imip::addr_spec(&invite.organizer)
        || invite
            .recipients
            .iter()
            .any(|to| !crate::imip::addr_spec(to))
    {
        return;
    }
    if put(store, &invite.key, &invite.mime).await.is_err() {
        return;
    }
    let _ = worker
        .enqueue_outbound(
            &invite.uid,
            &invite.organizer,
            &invite.recipients,
            &invite.key,
        )
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_address_rejects_unparseable_and_accepts_valid() {
        assert!(valid_address("booker@example.org"));
        assert!(valid_address("ada+tag@sub.example.org"));
        assert!(!valid_address("Ada <ada@example.org>"));
        assert!(!valid_address("a..b@x.test"));
        assert!(!valid_address(""));
        assert!(!valid_address("not-an-address"));
    }

    #[test]
    fn system_mime_returns_none_for_unparseable_recipient() {
        assert!(system_mime(
            "owner@example.org",
            "a..b@x.test",
            "Confirm",
            "body",
            "booking-",
        )
        .is_none());
        let ok = system_mime(
            "owner@example.org",
            "booker@example.org",
            "Confirm",
            "body",
            "booking-",
        );
        assert!(ok.is_some());
        let (mime, msg_id) = ok.unwrap();
        assert!(!mime.is_empty());
        assert!(!msg_id.is_empty());
    }

    #[test]
    fn booking_headers_keep_encoded_words_intact_and_quote_local_parts() {
        let chinese = "周".repeat(7);
        assert_eq!(
            q_encode(&format!("{chinese}日_=?")),
            format!(
                "=?utf-8?q?{}?=\r\n =?utf-8?q?=E6=97=A5=5F=3D=3F?=",
                "=E5=91=A8".repeat(7)
            )
        );
        for (input, expected) in [
            ("sales.team@example.test", "<sales.team@example.test>"),
            (
                "sales..team@example.test",
                r#"<"sales..team"@example.test>"#,
            ),
            (r#"A"B\C@example.test"#, r#"<"A\"B\\C"@example.test>"#),
            ("@example.test", r#"<""@example.test>"#),
        ] {
            assert_eq!(address_string(input), expected);
        }
        assert_eq!(
            go_quote("\"\\\u{7}\u{8}\u{c}\n\r\t\u{b}\u{1f}\u{7f}周"),
            r#""\"\\\a\b\f\n\r\t\v\x1f\x7f周""#
        );
    }

    #[test]
    fn booking_invite_retains_local_dates_and_excludes_the_organizer() {
        let mut event = serde_json::json!({
            "uid":"team-day","title":"Team day","allDay":true,
            "description":"Lunch, then demo","location":"Desk; 1",
            "organizerEmail":"host@example.test","organizerName":"Lee",
            "start":"2025-03-04T00:00:00+08:00","end":"2025-03-05T00:00:00+08:00",
            "timezone":"UTC","status":"confirmed","sequence":3,
            "attendees":[{"email":"host@example.test"},{"email":"desk@example.test",
            "role":"resource","participationStatus":"tentative","expectReply":true}]
        });
        let message = invite(&event.to_string()).unwrap().unwrap();
        assert_eq!(message.uid, "team-day");
        assert_eq!(message.organizer, "host@example.test");
        assert_eq!(message.recipients, ["desk@example.test"]);
        assert_eq!(
            message.key,
            format!("imip/{:x}.eml", Sha256::digest(message.mime.as_bytes()))
        );
        let unfolded = message.mime.replace("\r\n ", "");
        for expected in [
            "When: Tuesday, March 4, 2025\nWhere: Desk; 1\n",
            "DTSTART;VALUE=DATE:20250304\r\nDTEND;VALUE=DATE:20250305\r\n",
            "SEQUENCE:3\r\nUID:team-day\r\n",
            "DESCRIPTION:Lunch\\, then demo\r\nLOCATION:Desk\\; 1\r\n",
            "STATUS:CONFIRMED\r\nORGANIZER;CN=Lee:mailto:host@example.test\r\n",
            "ATTENDEE;ROLE=NON-PARTICIPANT;PARTSTAT=TENTATIVE;RSVP=TRUE:mailto:desk@example.test\r\n",
        ] {
            assert!(unfolded.contains(expected), "missing {expected:?}");
        }
        // Neither UTC conversion nor the page's zone may move an all-day date.
        event["timezone"] = "America/New_York".into();
        let named = invite(&event.to_string()).unwrap().unwrap();
        assert!(named.mime.contains("When: Tuesday, March 4, 2025\n"));
        assert!(named
            .mime
            .contains("DTSTART;VALUE=DATE:20250304\r\nDTEND;VALUE=DATE:20250305\r\n"));
        assert!(!named.mime.contains("TZID"));
        event["attendees"] = serde_json::json!([{"email":"host@example.test"}]);
        let alone = invite(&event.to_string()).unwrap().unwrap();
        assert!(alone.recipients.is_empty());
        assert!(alone.mime.contains("\r\nTo: host@example.test\r\n"));
        event["attendees"] = serde_json::json!([
            {"email":"host@EXAMPLE.test"}, {"email":"desk@example.test","name":"Desk"}
        ]);
        let mixed = invite(&event.to_string()).unwrap().unwrap();
        assert_eq!(mixed.recipients, ["desk@example.test"]);
        assert!(mixed.mime.contains("\r\nTo: Desk <desk@example.test>\r\n"));
        event["attendees"] = serde_json::json!([]);
        assert!(invite(&event.to_string()).unwrap().is_none());
    }

    #[test]
    fn booking_rejects_invalid_sequence_and_multiline_status() {
        let mut event = serde_json::json!({
            "uid":"slot", "start":"2026-12-02T10:00:00Z", "end":"2026-12-02T11:00:00Z",
            "organizerEmail":"host@example.test", "attendees":[{"email":"guest@example.test"}]
        });
        for sequence in [-1, i64::from(i32::MAX) + 1] {
            event["sequence"] = sequence.into();
            assert!(matches!(invite(&event.to_string()), Err(e) if e == "invalid sequence"));
        }
        event["sequence"] = 0.into();
        event["status"] = "confirmed\r\nSTATUS:CANCELLED".into();
        assert!(matches!(invite(&event.to_string()), Err(e) if e == "invalid event status"));
    }

    #[test]
    fn booking_import_keeps_organizer_and_attendee_names_in_one_mailbox_each() {
        let event = serde_json::json!({
            "uid": "slot", "start": "2026-11-23T14:00:00Z", "end": "2026-11-23T15:00:00Z",
            "organizerEmail": "host@example.test", "organizerName": "Chan, Dana",
            "attendees": [{"email": "guest@example.test", "name": "Lee, \"Alex\""}]
        });
        let mail = invite(&event.to_string()).unwrap().unwrap();
        let imported = setjoin_mime::ImportFields::parse(mail.mime.as_bytes());
        assert_eq!(imported.from_addr, b"host@example.test");
        assert_eq!(imported.from_name, b"Chan, Dana");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&imported.to_json).unwrap(),
            event["attendees"]
        );
    }

    #[test]
    fn booking_preserves_both_instants_in_the_repeated_hour() {
        let mut event = serde_json::json!({
            "uid": "slot", "timezone": "America/New_York",
            "start": "2026-11-01T05:45:00Z", "end": "2026-11-01T06:15:00Z",
            "organizerEmail": "host@example.test", "attendees": [{"email": "guest@example.test"}]
        });
        let mail = invite(&event.to_string()).unwrap().unwrap();
        let (header, _) = mail.mime.split_once("BEGIN:VEVENT\r\n").unwrap();
        let definition = &header[header.find("BEGIN:VTIMEZONE").unwrap()..];
        let start = "2026-11-01T05:45:00Z".parse().unwrap();
        let end = "2026-11-01T06:15:00Z".parse().unwrap();
        let zone = crate::vtimezone_validator::validate_vtimezone(definition, start..end).unwrap();
        assert_eq!(zone.tzid(), "America/New_York");
        assert_eq!(zone.transitions().len(), 1);
        assert_eq!(zone.transitions()[0].from.seconds(), -4 * 3600);
        assert_eq!(zone.transitions()[0].to.seconds(), -5 * 3600);
        assert!(mail.mime.contains(concat!(
            "DTSTART;TZID=America/New_York:20261101T014500\r\n",
            "DTEND:20261101T061500Z\r\n"
        )));
        assert!(mail.mime.contains("1:45 AM (America/New_York) (UTC-04"));
        assert!(mail.mime.contains("1:15 AM (America/New_York) (UTC-05"));

        event["start"] = "2026-11-01T06:00:00Z".into();
        let later = invite(&event.to_string()).unwrap().unwrap();
        assert!(later
            .mime
            .contains("DTSTART:20261101T060000Z\r\nDTEND:20261101T061500Z\r\n"));
    }

    #[test]
    fn booking_projects_both_instants_into_the_page_zone_for_text_and_calendar() {
        for (start, end, when, local_start, local_end) in [
            // The spring gap falls between these two instants, one hour apart.
            (
                "2026-03-08T12:00:00+05:30",
                "2026-03-08T13:00:00+05:30",
                concat!(
                    "Sunday, March 8, 2026 at 1:30 AM (America/New_York) - ",
                    "Sunday, March 8, 2026 at 3:30 AM (America/New_York)"
                ),
                "20260308T013000",
                "20260308T033000",
            ),
            // UTC reducer output spans midnight on the page's calendar.
            (
                "2026-03-09T03:45:00Z",
                "2026-03-09T04:15:00Z",
                concat!(
                    "Sunday, March 8, 2026 at 11:45 PM (America/New_York) - ",
                    "Monday, March 9, 2026 at 12:15 AM (America/New_York)"
                ),
                "20260308T234500",
                "20260309T001500",
            ),
            // Already-local offsets on either side of the fall change apply once.
            (
                "2026-11-01T00:30:00-04:00",
                "2026-11-01T02:30:00-05:00",
                concat!(
                    "Sunday, November 1, 2026 at 12:30 AM (America/New_York) - ",
                    "Sunday, November 1, 2026 at 2:30 AM (America/New_York)"
                ),
                "20261101T003000",
                "20261101T023000",
            ),
        ] {
            let event = serde_json::json!({
                "uid":"slot", "timezone":"America/New_York", "start":start, "end":end,
                "organizerEmail":"host@example.test", "attendees":[{"email":"guest@example.test"}]
            });
            let mail = invite(&event.to_string()).unwrap().unwrap();
            assert!(mail.mime.contains(&format!("When: {when}\n")), "{start}");
            assert!(mail.mime.contains(&format!(
                "DTSTART;TZID=America/New_York:{local_start}\r\nDTEND;TZID=America/New_York:{local_end}\r\n"
            )), "{start}");
        }
    }

    #[test]
    fn booking_unknown_zone_uses_utc_for_text_and_calendar() {
        let mut event = serde_json::json!({
            "timezone":"Example/NoSuchZone","start":"2025-03-04T09:30:00+08:00",
            "end":"2025-03-04T10:30:00+08:00","attendees":[
                {"email":"a@example.test","role":"chair","participationStatus":"declined"},
                {"email":"b@example.test","role":"optional","participationStatus":"invited"},
                {"email":"c@example.test","role":"required","participationStatus":"accepted"}]
        });
        for zone in ["", "UTC", "Bad;Zone", "Example/NoSuchZone"] {
            event["timezone"] = zone.into();
            let m = invite(&event.to_string()).unwrap().unwrap();
            assert!(
                m.mime.contains(concat!(
                    "When: Tuesday, March 4, 2025 at 1:30 AM UTC - ",
                    "Tuesday, March 4, 2025 at 2:30 AM UTC\n"
                )),
                "{zone}"
            );
            assert!(m
                .mime
                .contains("DTSTART:20250304T013000Z\r\nDTEND:20250304T023000Z\r\n"));
            assert!(!m.mime.contains("TZID"));
            assert!(!m.mime.contains("Example/NoSuchZone"));
            assert!(!m.mime.contains("Bad;Zone"));
        }
        let m = invite(&event.to_string()).unwrap().unwrap();
        for (role, status, user) in [
            ("CHAIR", "DECLINED", "a"),
            ("OPT-PARTICIPANT", "NEEDS-ACTION", "b"),
            ("REQ-PARTICIPANT", "ACCEPTED", "c"),
        ] {
            assert!(m.mime.contains(&format!(
                "ATTENDEE;ROLE={role};PARTSTAT={status}:mailto:{user}@example.test\r\n"
            )));
        }
        event["end"] = serde_json::json!("not a time");
        assert!(
            matches!(invite(&event.to_string()), Err(e) if e == "parse time: invalid RFC 3339")
        );
    }
}
