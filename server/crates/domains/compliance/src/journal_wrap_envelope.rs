//! Confidential P1 routing report for the journal mailbox only. Follow the
//! multipart wire format in setjoin-mime's journal_envelope. X-MS-Journal-Report
//! is an empty marker. Blind deliveries belong in the text part, never in
//! outer address headers. The second part holds the exact P2 message.
//!
//! Use trusted transport data for rule evaluation and mark the outgoing copy
//! as already journaled. Neither the marker nor a successful parse proves origin.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};

pub const MAX_RECIPIENTS: usize = 1_000;
pub const MAX_ORIGINAL_BYTES: usize = 150 << 20;
pub const MAX_METADATA_BYTES: usize = 256 << 10;
pub const MAX_HEADER_BYTES: usize = 64 << 10;
const MAX_FRAMING_BYTES: usize = 1024;
const TEXT_PART: &str =
    "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n";
const MESSAGE_PART: &str = concat!(
    "Content-Type: message/rfc822\r\n",
    "Content-Transfer-Encoding: binary\r\n",
    "Content-Disposition: attachment; filename=\"original.eml\"\r\n\r\n",
);

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Recipient<'a> {
    To(&'a str),
    Cc(&'a str),
    Bcc(&'a str),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Expansion<'a> {
    pub list: &'a str,
    pub member: &'a str,
}

/// Supply bare ASCII SMTP mailboxes with DNS domains. Preserve order and
/// duplicates, including every expanded blind recipient as Bcc. Record list
/// provenance in expanded. Each recipient and expansion counts toward the cap.
#[derive(Clone, Eq, PartialEq)]
pub struct JournalEnvelope<'a> {
    /// P1 MAIL FROM, independent of From and Return-Path in the attachment.
    pub sender: &'a str,
    /// Internet message ID, with or without angle brackets.
    pub message_id: &'a str,
    pub recipients: Vec<Recipient<'a>>,
    pub expanded: Vec<Expansion<'a>>,
    pub on_behalf_of: Option<&'a str>,
    /// UTC seconds since 1970 through the end of year 9999.
    pub timestamp_unix: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalError {
    AlreadyJournaled,
    /// Untrusted marker conflict. Fail the operation, never silently skip it.
    UnexpectedJournalHeader,
    InvalidHeaders,
    InvalidField,
    RecipientCount,
    MessageSize,
    MetadataSize,
    BoundaryCollision,
    MalformedReport,
}

use JournalError::*;

fn check_size(size: usize) -> Result<(), JournalError> {
    if !(1..=MAX_ORIGINAL_BYTES).contains(&size) {
        return Err(MessageSize);
    }
    Ok(())
}

// Examine only top-level field names. Do not unfold, decode or search the body.
fn check_original(original: &[u8]) -> Result<(), JournalError> {
    check_size(original.len())?;
    let head = original.get(..MAX_HEADER_BYTES).unwrap_or(original);
    let mut seen_field = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r\n").ok_or(InvalidHeaders)?;
        if line.is_empty() {
            return if seen_field {
                Ok(())
            } else {
                Err(InvalidHeaders)
            };
        }
        if line.len() > 998 || line.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
            return Err(InvalidHeaders);
        }
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            if !seen_field {
                return Err(InvalidHeaders);
            }
            continue;
        }
        let end = line.iter().position(|&b| b == b':').ok_or(InvalidHeaders)?;
        let name = line.get(..end).ok_or(InvalidHeaders)?;
        if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
            return Err(InvalidHeaders);
        }
        if name.eq_ignore_ascii_case(b"X-MS-Journal-Report") {
            return Err(UnexpectedJournalHeader);
        }
        seen_field = true;
    }
    Err(InvalidHeaders)
}

fn dot_atom(value: &str) -> bool {
    value.split('.').all(|atom| {
        !atom.is_empty()
            && atom
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
    })
}

// SMTP quoted-pairs may escape printable ASCII only. Retain the original quoting.
fn quoted_local(local: &str) -> bool {
    let Some(inner) = local.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
        return false;
    };
    let mut escaped = false;
    for b in inner.bytes() {
        if !(32..=126).contains(&b) || (b == b'"' && !escaped) {
            return false;
        }
        escaped = !escaped && b == b'\\';
    }
    !inner.is_empty() && !escaped
}

fn local_part(value: &str) -> Result<&str, JournalError> {
    let (local, domain) = value.rsplit_once('@').ok_or(InvalidField)?;
    if domain.len() > 253
        || domain.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(InvalidField);
    }
    Ok(local)
}

fn mailbox(value: &str) -> Result<(), JournalError> {
    if value.len() > 254 {
        return Err(InvalidField);
    }
    let local = local_part(value)?;
    if local.len() > 64 || !(dot_atom(local) || quoted_local(local)) {
        return Err(InvalidField);
    }
    Ok(())
}

fn metadata(envelope: &JournalEnvelope<'_>) -> Result<String, JournalError> {
    let count = envelope
        .recipients
        .len()
        .checked_add(envelope.expanded.len())
        .ok_or(RecipientCount)?;
    if !(1..=MAX_RECIPIENTS).contains(&count) {
        return Err(RecipientCount);
    }
    mailbox(envelope.sender)?;
    let id = envelope.message_id;
    if id.len() > 512 {
        return Err(InvalidField);
    }
    let bare = id
        .strip_prefix('<')
        .and_then(|v| v.strip_suffix('>'))
        .unwrap_or(id);
    if !dot_atom(local_part(bare)?) {
        return Err(InvalidField);
    }
    let mut text = format!(
        "Sender: {}\r\nMessage-Id: {id}\r\nRecipients:",
        envelope.sender
    );
    for &recipient in &envelope.recipients {
        let (prefix, path) = match recipient {
            Recipient::To(a) => ("\r\nTo: ", a),
            Recipient::Cc(a) => ("\r\nCc: ", a),
            Recipient::Bcc(a) => ("\r\nBcc: ", a),
        };
        mailbox(path)?;
        text.push_str(prefix);
        text.push_str(path);
    }
    if envelope.expanded.is_empty() {
        text.push_str("\r\nExpanded:");
    }
    for &Expansion { list, member } in &envelope.expanded {
        if !(1..=256).contains(&list.len())
            || list.trim() != list
            || list.contains(char::is_control)
            || list.contains(['\u{2028}', '\u{2029}'])
        {
            return Err(InvalidField);
        }
        mailbox(member)?;
        text.push_str("\r\nExpanded: ");
        text.push_str(list);
        text.push('\t');
        text.push_str(member);
        if text.len() > MAX_METADATA_BYTES {
            return Err(MetadataSize);
        }
    }
    text.push_str("\r\nOn-Behalf-Of:");
    if let Some(delegate) = envelope.on_behalf_of {
        mailbox(delegate)?;
        text.push(' ');
        text.push_str(delegate);
    }
    text.push_str(&format!("\r\nTimestamp: {}", envelope.timestamp_unix));
    if text.len() > MAX_METADATA_BYTES {
        return Err(MetadataSize);
    }
    Ok(text)
}

// Match the UTC Date generated from the report timestamp. Restrict the
// calendar walk to one Gregorian cycle and the four-digit RFC 5322 range.
fn date(seconds: u64) -> Result<String, JournalError> {
    if seconds >= 253_402_300_800 {
        return Err(InvalidField);
    }
    let days = seconds / 86_400;
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"]
        .get((days % 7) as usize)
        .ok_or(InvalidField)?;
    let mut day = days % 146_097;
    let first = (days / 146_097)
        .checked_mul(400)
        .and_then(|years| years.checked_add(1970))
        .ok_or(InvalidField)?;
    for year in first..=9999 {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        if let Some(rest) = day.checked_sub(if leap { 366 } else { 365 }) {
            day = rest;
            continue;
        }
        for (month, length) in [
            ("Jan", 31),
            ("Feb", if leap { 29 } else { 28 }),
            ("Mar", 31),
            ("Apr", 30),
            ("May", 31),
            ("Jun", 30),
            ("Jul", 31),
            ("Aug", 31),
            ("Sep", 30),
            ("Oct", 31),
            ("Nov", 30),
            ("Dec", 31),
        ] {
            if let Some(rest) = day.checked_sub(length) {
                day = rest;
                continue;
            }
            return Ok(format!(
                "{weekday}, {:02} {month} {year} {:02}:{:02}:{:02} +0000",
                day.checked_add(1).ok_or(InvalidField)?,
                seconds / 3600 % 24,
                seconds / 60 % 60,
                seconds % 60
            ));
        }
        break;
    }
    Err(InvalidField)
}

fn boundary(text: &str, original: &[u8]) -> Result<String, JournalError> {
    let mut hash = Sha256::new();
    hash.update(b"setjoin-journal-boundary-v1\0");
    for part in [text.as_bytes(), original] {
        hash.update(
            u64::try_from(part.len())
                .map_err(|_| MessageSize)?
                .to_be_bytes(),
        );
        hash.update(part);
    }
    let digest = format!("{:x}", hash.finalize());
    let stem = format!("_setjoin-{}-", digest.get(..32).ok_or(BoundaryCollision)?);
    select_boundary(&stem, text, original)
}

// Check the ten candidate suffixes in one pass over both parts.
fn select_boundary(stem: &str, text: &str, original: &[u8]) -> Result<String, JournalError> {
    let mut used = [false; 10];
    for part in [text.as_bytes(), original] {
        for tail in part.split(|&b| b == b'=').skip(1) {
            if let Some(digit) = tail.strip_prefix(stem.as_bytes()).and_then(|s| s.first()) {
                if let Some(slot) = digit
                    .checked_sub(b'0')
                    .and_then(|i| used.get_mut(usize::from(i)))
                {
                    *slot = true;
                }
            }
        }
    }
    let suffix = used
        .iter()
        .position(|&taken| !taken)
        .ok_or(BoundaryCollision)?;
    Ok(format!("={stem}{suffix}"))
}

fn headers(date: &str, token: &str) -> String {
    format!(
        "From: Setjoin Journal <journal@setjoin.invalid>\r\nDate: {date}\r\n\
         Subject: Journal Report\r\nX-MS-Journal-Report:\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"{token}\"\r\n\
         Content-Transfer-Encoding: binary"
    )
}

/// Pass journal_rule::Message::already_journaled from trusted transport state.
/// The journal destination must support binary MIME. Never deliver a report to
/// the original recipients.
pub fn build_journal_envelope(
    envelope: &JournalEnvelope<'_>,
    original: &[u8],
    already_journaled: bool,
) -> Result<Vec<u8>, JournalError> {
    if already_journaled {
        return Err(AlreadyJournaled);
    }
    check_original(original)?;
    let date = date(envelope.timestamp_unix)?;
    let text = metadata(envelope)?;
    let token = boundary(&text, original)?;
    let outer = headers(&date, &token);
    let prefix =
        format!("{outer}\r\n\r\n--{token}\r\n{TEXT_PART}{text}\r\n--{token}\r\n{MESSAGE_PART}");
    // This CRLF belongs to the delimiter even when P2 ends in CRLF (RFC 2046).
    let closing = format!("\r\n--{token}--\r\n");
    let size = prefix
        .len()
        .checked_add(original.len())
        .and_then(|n| n.checked_add(closing.len()))
        .ok_or(MessageSize)?;
    let mut report = Vec::new();
    report.try_reserve_exact(size).map_err(|_| MessageSize)?;
    report.extend_from_slice(prefix.as_bytes());
    report.extend_from_slice(original);
    report.extend_from_slice(closing.as_bytes());
    Ok(report)
}

fn parse_metadata(text: &str) -> Result<JournalEnvelope<'_>, JournalError> {
    let mut lines = text.lines();
    let sender = lines
        .next()
        .and_then(|v| v.strip_prefix("Sender: "))
        .ok_or(MalformedReport)?;
    let message_id = lines
        .next()
        .and_then(|v| v.strip_prefix("Message-Id: "))
        .ok_or(MalformedReport)?;
    if lines.next() != Some("Recipients:") {
        return Err(MalformedReport);
    }
    let timestamp_unix = lines
        .next_back()
        .and_then(|v| v.strip_prefix("Timestamp: "))
        .and_then(|v| v.parse().ok())
        .ok_or(MalformedReport)?;
    let on_behalf_of = match lines.next_back().ok_or(MalformedReport)? {
        "On-Behalf-Of:" => None,
        line => Some(line.strip_prefix("On-Behalf-Of: ").ok_or(MalformedReport)?),
    };
    let mut recipients = Vec::new();
    let mut expanded = Vec::new();
    for line in lines {
        if line == "Expanded:" {
            continue;
        }
        if recipients
            .len()
            .checked_add(expanded.len())
            .ok_or(RecipientCount)?
            >= MAX_RECIPIENTS
        {
            return Err(RecipientCount);
        }
        let (name, value) = line.split_once(": ").ok_or(MalformedReport)?;
        match name {
            "To" => recipients.push(Recipient::To(value)),
            "Cc" => recipients.push(Recipient::Cc(value)),
            "Bcc" => recipients.push(Recipient::Bcc(value)),
            "Expanded" => {
                let (list, member) = value.split_once('\t').ok_or(MalformedReport)?;
                expanded.push(Expansion { list, member });
            }
            _ => return Err(MalformedReport),
        }
    }
    let envelope = JournalEnvelope {
        sender,
        message_id,
        recipients,
        expanded,
        on_behalf_of,
        timestamp_unix,
    };
    // Enforce ordering, the empty expansion sentinel and all writer limits.
    if metadata(&envelope)? != text {
        return Err(MalformedReport);
    }
    Ok(envelope)
}

fn split_bounded<'a>(
    bytes: &'a [u8],
    separator: &[u8],
    limit: usize,
) -> Result<(&'a [u8], &'a [u8]), JournalError> {
    if separator.is_empty() {
        return Err(MalformedReport);
    }
    let end = limit.checked_add(separator.len()).ok_or(MalformedReport)?;
    let at = bytes
        .get(..end)
        .unwrap_or(bytes)
        .windows(separator.len())
        .position(|w| w == separator)
        .ok_or(MalformedReport)?;
    let (left, right) = bytes.split_at_checked(at).ok_or(MalformedReport)?;
    Ok((left, right.strip_prefix(separator).ok_or(MalformedReport)?))
}

/// Read only canonical reports, borrowing the exact embedded P2 bytes. Reject
/// extra headers, parts, nested reports, mismatched boundaries and epilogues.
pub fn parse_journal_envelope(report: &[u8]) -> Result<(JournalEnvelope<'_>, &[u8]), JournalError> {
    if report.len() > MAX_ORIGINAL_BYTES + MAX_METADATA_BYTES + MAX_FRAMING_BYTES {
        return Err(MessageSize);
    }
    let (outer, body) = split_bounded(report, b"\r\n\r\n", MAX_FRAMING_BYTES)?;
    let (opening, body) = split_bounded(body, b"\r\n", 72)?;
    let token = opening
        .strip_prefix(b"--")
        .and_then(|s| std::str::from_utf8(s).ok())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(MalformedReport)?;
    let body = body
        .strip_prefix(TEXT_PART.as_bytes())
        .and_then(|s| s.strip_suffix(format!("\r\n--{token}--\r\n").as_bytes()))
        .ok_or(MalformedReport)?;
    let separator = format!("\r\n--{token}\r\n{MESSAGE_PART}");
    let (text, original) = split_bounded(body, separator.as_bytes(), MAX_METADATA_BYTES)?;
    let text = std::str::from_utf8(text).map_err(|_| MalformedReport)?;
    let envelope = parse_metadata(text)?;
    if outer != headers(&date(envelope.timestamp_unix)?, token).as_bytes() {
        return Err(MalformedReport);
    }
    check_original(original)?;
    if boundary(text, original)? != token {
        return Err(MalformedReport);
    }
    Ok((envelope, original))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGINAL: &[u8] = b"From: Other <a@example.test>\r\n\r\nraw\0\xff\nend";
    const BLIND: &str = "Blind@example.test";

    fn sample<'a>() -> JournalEnvelope<'a> {
        JournalEnvelope {
            sender: "Bounce+42@example.test",
            message_id: "<p1@example.test>",
            recipients: vec![Recipient::Bcc(BLIND)],
            expanded: vec![Expansion {
                list: "list",
                member: BLIND,
            }],
            on_behalf_of: None,
            timestamp_unix: 0,
        }
    }

    #[test]
    fn blind_expansion_matches_the_smtp_mime_fixture() -> Result<(), JournalError> {
        let report = build_journal_envelope(&sample(), ORIGINAL, false)?;
        let (outer, body) = split_bounded(&report, b"\r\n\r\n", MAX_FRAMING_BYTES)?;
        let outer = std::str::from_utf8(outer).unwrap();
        assert!(outer.contains("Date: Thu, 01 Jan 1970 00:00:00 +0000\r\n"));
        assert_eq!(outer.matches("X-MS-Journal-Report:\r\n").count(), 1);
        assert!(!outer.contains("example.test"));
        assert!(!outer.contains("Bcc:"));
        // Known boundary from setjoin_mime::journal_envelope for this fixture.
        let token = "=_setjoin-662188dc80504e73b0eca8894eaa1ea1-0";
        assert!(outer.contains(&format!("boundary=\"{token}\"")));
        let prefix = format!(
            "--{token}\r\n{TEXT_PART}Sender: Bounce+42@example.test\r\n\
             Message-Id: <p1@example.test>\r\nRecipients:\r\nBcc: Blind@example.test\r\n\
             Expanded: list\tBlind@example.test\r\nOn-Behalf-Of:\r\nTimestamp: 0\r\n\
             --{token}\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: binary\r\n\
             Content-Disposition: attachment; filename=\"original.eml\"\r\n\r\n"
        );
        let raw = body
            .strip_prefix(prefix.as_bytes())
            .unwrap()
            .strip_suffix(format!("\r\n--{token}--\r\n").as_bytes())
            .unwrap();
        assert_eq!(raw, ORIGINAL);
        let (p1, p2) = parse_journal_envelope(&report)?;
        assert!(p1 == sample());
        assert!(std::ptr::eq(p2, raw));
        Ok(())
    }

    #[test]
    fn transport_roles_order_and_original_endings_survive() -> Result<(), JournalError> {
        let mut envelope = sample();
        envelope.recipients.extend([
            Recipient::To("list@example.test"),
            Recipient::Cc("other@example.test"),
            Recipient::Bcc(BLIND),
            Recipient::Bcc(r#""Last, First"@example.test"#),
            Recipient::Bcc(r#""A\"@B"@example.test"#),
        ]);
        envelope.on_behalf_of = Some("delegate@example.test");
        envelope.expanded.push(Expansion {
            list: "another: list",
            member: BLIND,
        });
        envelope.timestamp_unix = 951_782_400;
        assert_eq!(
            date(envelope.timestamp_unix)?,
            "Tue, 29 Feb 2000 00:00:00 +0000"
        );
        assert_eq!(date(253_402_300_799)?, "Fri, 31 Dec 9999 23:59:59 +0000");
        for ending in ["", "\r", "\n", "\r\n", "\r\n\r\n"] {
            let raw = format!(
                "To: author@example.test\r\nSubject: memo\r\n\tcontinued\r\n\r\n\
                X-MS-Journal-Report:\r\nBcc: forged@example.test{ending}"
            );
            let report = build_journal_envelope(&envelope, raw.as_bytes(), false)?;
            let (parsed, original) = parse_journal_envelope(&report)?;
            assert!(parsed == envelope);
            assert_eq!(original, raw.as_bytes());
        }
        Ok(())
    }

    #[test]
    fn trusted_loop_state_and_untrusted_markers_are_distinct() -> Result<(), JournalError> {
        let wrap = |raw: &[u8], trusted| build_journal_envelope(&sample(), raw, trusted);
        assert_eq!(wrap(ORIGINAL, true), Err(AlreadyJournaled));
        let report = wrap(ORIGINAL, false)?;
        assert_eq!(wrap(&report, false), Err(UnexpectedJournalHeader));
        let forged = b"Subject: test\r\nx-mS-jOURNAL-report:\r\n folded\r\n\r\n";
        assert_eq!(wrap(forged, false), Err(UnexpectedJournalHeader));
        for broken in [
            " X-MS-Journal-Report:\r\n\r\n",
            "X-MS-Journal-Report : yes\r\n\r\n",
            "Subject: no separator\r\n",
            "Subject: bare\n\n",
            "X: a\rb\r\n\r\n",
            "X: \0hidden\r\n\r\n",
            "Missing colon\r\n\r\n",
        ] {
            assert_eq!(wrap(broken.as_bytes(), false), Err(InvalidHeaders));
        }
        Ok(())
    }

    #[test]
    fn no_metadata_slot_allows_header_injection() {
        for control in ["\r", "\n", "\r\nBcc: ", "\r\n\r\n", "\t", "\0", "\u{2028}"] {
            let bad = format!("x{control}a@example.test");
            for slot in 0..8 {
                let mut envelope = sample();
                match slot {
                    0 => envelope.sender = &bad,
                    1 => envelope.message_id = &bad,
                    2 => envelope.recipients = vec![Recipient::To(&bad)],
                    3 => envelope.recipients = vec![Recipient::Cc(&bad)],
                    4 => envelope.recipients = vec![Recipient::Bcc(&bad)],
                    5 => envelope.expanded[0].list = &bad,
                    6 => envelope.expanded[0].member = &bad,
                    _ => envelope.on_behalf_of = Some(&bad),
                }
                assert_eq!(
                    build_journal_envelope(&envelope, ORIGINAL, false),
                    Err(InvalidField)
                );
            }
        }
        for path in [
            "",
            "a",
            "a@b,c@d",
            "a..b@d",
            "a@-b",
            "a@b.",
            "a@b@c",
            "Name <a@b>",
            "\"\"@b",
            r#""a\"@b"#,
            r#""a"b"@c"#,
            "\"a\r\nBcc: b\"@c",
        ] {
            assert_eq!(mailbox(path), Err(InvalidField));
        }
        assert_eq!(
            mailbox(&format!("{}@example.test", "a".repeat(65))),
            Err(InvalidField)
        );
        assert_eq!(date(253_402_300_800), Err(InvalidField));
        assert_eq!(date(u64::MAX), Err(InvalidField));
    }

    #[test]
    fn reject_partial_extra_or_changed_parts_and_fields() -> Result<(), JournalError> {
        let raw = b"From: a@example.test\r\n\r\nbody";
        let report = build_journal_envelope(&sample(), raw, false)?;
        let text = std::str::from_utf8(&report).unwrap();
        for end in 0..report.len() {
            assert!(parse_journal_envelope(&report[..end]).is_err());
        }
        let token = boundary(&metadata(&sample())?, raw)?;
        for bad in [
            text.replace("X-MS-Journal-Report:\r\n", ""),
            text.replace("MIME-Version:", "X-MS-Journal-Report:\r\nMIME-Version:"),
            text.replace("multipart/mixed", "multipart/alternative"),
            text.replace("message/rfc822", "text/plain"),
            text.replace("Bcc: ", "Bcc: \0"),
            text.replace("Recipients:", "Recipients:\r\nSender: a@example.test"),
            text.replace("Timestamp: 0", "Timestamp: 00"),
            text.replace("Blind@", "Other@"),
            text.replace("body", "modified"),
            text.replace("body", &format!("body\r\n--{token}\r\n{MESSAGE_PART}extra")),
            format!("{text}trailing"),
        ] {
            assert!(parse_journal_envelope(bad.as_bytes()).is_err());
        }
        Ok(())
    }

    #[test]
    fn delimiters_never_collide_with_either_part() {
        assert_eq!(
            select_boundary("_test-", "list=_test-0", b"\r\n--=_test-1--"),
            Ok("=_test-2".to_owned())
        );
        let all: String = (0..10).map(|n| format!("--=_test-{n}\r\n")).collect();
        assert_eq!(
            select_boundary("_test-", "", all.as_bytes()),
            Err(BoundaryCollision)
        );
    }

    #[test]
    fn enforce_combined_count_and_size_budgets() -> Result<(), JournalError> {
        assert_eq!(check_original(b""), Err(MessageSize));
        assert_eq!(check_size(MAX_ORIGINAL_BYTES), Ok(()));
        assert_eq!(check_size(MAX_ORIGINAL_BYTES + 1), Err(MessageSize));
        let line = format!("X: {}\r\n", "a".repeat(995));
        assert_eq!(check_original(format!("{line}\r\n").as_bytes()), Ok(()));
        assert_eq!(
            check_original(format!("Y{line}\r\n").as_bytes()),
            Err(InvalidHeaders)
        );
        assert_eq!(
            check_original(format!("{}\r\n", line.repeat(66)).as_bytes()),
            Err(InvalidHeaders)
        );
        let mut envelope = sample();
        envelope.expanded.clear();
        envelope.recipients.clear();
        assert_eq!(metadata(&envelope), Err(RecipientCount));
        envelope.recipients = vec![Recipient::Bcc(BLIND); MAX_RECIPIENTS];
        let report = build_journal_envelope(&envelope, ORIGINAL, false)?;
        assert!(parse_journal_envelope(&report)?.0 == envelope);
        envelope.expanded.push(Expansion {
            list: "team",
            member: BLIND,
        });
        assert_eq!(metadata(&envelope), Err(RecipientCount));
        envelope.recipients.clear();
        let list = "a".repeat(256);
        envelope.expanded = vec![
            Expansion {
                list: &list,
                member: BLIND
            };
            MAX_RECIPIENTS
        ];
        assert_eq!(metadata(&envelope), Err(MetadataSize));
        Ok(())
    }
}
