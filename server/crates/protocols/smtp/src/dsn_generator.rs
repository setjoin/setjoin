//! Offline RFC 3464 reports for ASCII SMTP envelopes. The caller selects the
//! recipients requiring notification and supplies the original envelope sender.
//! The generated DATA is ready for the transport's normal dot stuffing.
#![forbid(unsafe_code)]

use jiff::{fmt::rfc2822, tz::TimeZone, Timestamp};
use sha2::{Digest, Sha256};

const MAX_LINE: usize = 998;
const MAX_HEADER_BYTES: usize = 4096;
const DIAGNOSTIC_PREFIX: &str = "Diagnostic-Code: smtp; ";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Failed,
    Delayed,
    Delivered,
    Relayed,
    Expanded,
}

impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Delayed => "delayed",
            Self::Delivered => "delivered",
            Self::Relayed => "relayed",
            Self::Expanded => "expanded",
        }
    }

    fn accepts(self, status: &str) -> bool {
        let mut parts = status.split('.');
        let class = parts.next();
        let valid_class = match self {
            // A temporary failure can become final after retries expire.
            Self::Failed => matches!(class, Some("4" | "5")),
            Self::Delayed => class == Some("4"),
            Self::Delivered | Self::Relayed | Self::Expanded => class == Some("2"),
        };
        let valid_number = |s: &str| {
            (1..=3).contains(&s.len())
                && (s.len() == 1 || !s.starts_with('0'))
                && s.bytes().all(|b| b.is_ascii_digit())
        };
        valid_class
            && parts.next().is_some_and(valid_number)
            && parts.next().is_some_and(valid_number)
            && parts.next().is_none()
    }
}

#[derive(Clone, Copy)]
pub struct Recipient<'a> {
    pub final_recipient: &'a str,
    pub action: Action,
    /// Enhanced status code, e.g. 5.1.1.
    pub status: &'a str,
    pub remote_mta: Option<&'a str>,
    /// Single-line SMTP reply, without the diagnostic type prefix.
    pub diagnostic: Option<&'a str>,
}

pub struct DsnRequest<'a> {
    /// Bare MAIL FROM mailbox (ASCII dot-atom and DNS domain). A null
    /// reverse-path suppresses the report with DsnError::NullSender.
    pub original_sender: &'a str,
    pub reporting_mta: &'a str,
    pub date: Timestamp,
    /// One to 1000 recipients from the same original envelope.
    pub recipients: &'a [Recipient<'a>],
    /// Raw message, or an empty slice to omit the optional header part.
    /// CRLF and LF delimit physical lines. Excerpted fields accept printable
    /// ASCII and horizontal tabs, including space- or tab-prefixed folds.
    /// At most 4096 bytes of complete Date, From, To, Cc, Subject and
    /// Message-ID fields are returned, only with a confirmed blank line.
    pub original_message: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsnError {
    NullSender,
    InvalidMailbox,
    InvalidMta,
    InvalidDate,
    InvalidRecipientCount,
    InvalidStatus,
    InvalidDiagnostic,
    InvalidHeaders,
}

/// The reverse-path is invariant. Never add a Return-Path header to DATA.
pub struct Dsn {
    rcpt_to: String,
    message: Vec<u8>,
}

impl Dsn {
    pub const fn reverse_path(&self) -> &'static str {
        "<>"
    }

    /// The outbound SMTP transport supplies the angle brackets itself.
    pub const fn mail_from(&self) -> &'static str {
        ""
    }

    pub fn rcpt_to(&self) -> &str {
        &self.rcpt_to
    }

    pub fn message(&self) -> &[u8] {
        &self.message
    }
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Only bare dot-atoms and DNS domains are supported. No address lists,
// display names, SMTP parameters or quoted local parts.
fn valid_mailbox(address: &str) -> bool {
    address.len() <= 254
        && address.split_once('@').is_some_and(|(local, domain)| {
            local.len() <= 64
                && local.split('.').all(|atom| {
                    !atom.is_empty()
                        && atom.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
                        })
                })
                && valid_domain(domain)
        })
}

fn printable(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
}

/// Validate physical header lines before copying. Only identification fields
/// can begin a line in the excerpt, so no MIME delimiter can be introduced.
fn header_excerpt(message: &[u8]) -> Result<String, DsnError> {
    let mut excerpt = String::new();
    let mut copying = false;
    let mut field_start = 0;
    let mut full = false;
    for (index, raw) in message.split_inclusive(|&b| b == b'\n').enumerate() {
        let terminated = raw.strip_suffix(b"\n");
        let line = terminated.map_or(raw, |line| line.strip_suffix(b"\r").unwrap_or(line));
        if line.len() > MAX_LINE || line.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
            return Err(DsnError::InvalidHeaders);
        }
        if terminated.is_none() {
            break;
        }
        if line.is_empty() {
            return Ok(excerpt);
        }
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            if index == 0 || line.trim_ascii().is_empty() {
                return Err(DsnError::InvalidHeaders);
            }
        } else {
            let name = line
                .iter()
                .position(|&b| b == b':')
                .and_then(|end| line.get(..end))
                .ok_or(DsnError::InvalidHeaders)?;
            if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
                return Err(DsnError::InvalidHeaders);
            }
            field_start = excerpt.len();
            copying = ["Date", "From", "To", "Cc", "Subject", "Message-ID"]
                .iter()
                .any(|field| name.eq_ignore_ascii_case(field.as_bytes()));
        }
        // Folds inherit the field's disposition. Never decode excluded values.
        if !copying {
            continue;
        }
        if !line.is_ascii() {
            return Err(DsnError::InvalidHeaders);
        }
        if !full {
            let line = std::str::from_utf8(line).map_err(|_| DsnError::InvalidHeaders)?;
            let next_len = excerpt
                .len()
                .checked_add(line.len())
                .and_then(|len| len.checked_add(2))
                .ok_or(DsnError::InvalidHeaders)?;
            if next_len > MAX_HEADER_BYTES {
                // Drop the entire folded field, including earlier lines.
                excerpt.truncate(field_start);
                full = true;
            } else {
                excerpt.push_str(line);
                excerpt.push_str("\r\n");
            }
        }
    }
    // Without a header/body separator no bytes are safe to return.
    Ok(String::new())
}

/// Generate one multipart/report, preserving the supplied recipient order.
/// All fields are validated before returning any wire data.
pub fn build_dsn(request: &DsnRequest<'_>) -> Result<Dsn, DsnError> {
    let sender = request.original_sender;
    let mta = request.reporting_mta;
    if matches!(sender, "" | "<>") {
        return Err(DsnError::NullSender);
    }
    if !valid_mailbox(sender) {
        return Err(DsnError::InvalidMailbox);
    }
    if !valid_domain(mta) {
        return Err(DsnError::InvalidMta);
    }
    if !(1..=1000).contains(&request.recipients.len()) {
        return Err(DsnError::InvalidRecipientCount);
    }
    let utc = request.date.to_zoned(TimeZone::UTC);
    if utc.year() < 1900 {
        return Err(DsnError::InvalidDate);
    }
    let date = rfc2822::to_string(&utc).map_err(|_| DsnError::InvalidDate)?;
    let mut text = String::from("Delivery status for your message:\r\n");
    let mut status = format!("Reporting-MTA: dns; {mta}\r\n");
    for recipient in request.recipients {
        let address = recipient.final_recipient;
        if !valid_mailbox(address) {
            return Err(DsnError::InvalidMailbox);
        }
        let action = recipient.action.as_str();
        let code = recipient.status;
        if !recipient.action.accepts(code) {
            return Err(DsnError::InvalidStatus);
        }
        text.push_str(&format!("  {address}: {action} ({code})\r\n"));
        status.push_str(&format!(
            "\r\nFinal-Recipient: rfc822; {address}\r\nAction: {action}\r\nStatus: {code}\r\n"
        ));
        if let Some(remote) = recipient.remote_mta {
            if !valid_domain(remote) {
                return Err(DsnError::InvalidMta);
            }
            status.push_str(&format!("Remote-MTA: dns; {remote}\r\n"));
        }
        if let Some(reply) = recipient.diagnostic {
            if reply.len() > MAX_LINE - DIAGNOSTIC_PREFIX.len()
                || !printable(reply.as_bytes())
                || reply.trim().is_empty()
            {
                return Err(DsnError::InvalidDiagnostic);
            }
            status.push_str(DIAGNOSTIC_PREFIX);
            status.push_str(reply);
            status.push_str("\r\n");
        }
    }
    let headers = header_excerpt(request.original_message)?;
    // Hash only report material. Neither the boundary nor the Message-ID
    // should reveal a change to the original body or excluded headers.
    let mut hash = Sha256::new();
    hash.update(request.date.as_nanosecond().to_be_bytes());
    hash.update(sender);
    hash.update(b"\0");
    hash.update(&status);
    hash.update(b"\0");
    hash.update(&headers);
    let mut id = format!("{:x}", hash.finalize());
    id.truncate(32);
    let boundary = format!("=_setjoin_dsn_{id}");
    let mut message = format!(
        "Date: {date}\r\n\
         From: Mail Delivery System <MAILER-DAEMON@{mta}>\r\n\
         To: <{sender}>\r\n\
         Message-ID: <dsn.{id}@{mta}>\r\n\
         Subject: Delivery Status Notification\r\n\
         Auto-Submitted: auto-replied\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type=delivery-status;\r\n \
         boundary=\"{boundary}\"\r\n\r\n\
         --{boundary}\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\n{text}\r\n\
         --{boundary}\r\nContent-Type: message/delivery-status\r\n\r\n{status}\r\n"
    );
    if !headers.is_empty() {
        message.push_str(&format!(
            "--{boundary}\r\nContent-Type: text/rfc822-headers\r\n\r\n{headers}\r\n"
        ));
    }
    message.push_str(&format!("--{boundary}--\r\n"));
    Ok(Dsn {
        rcpt_to: sender.to_owned(),
        message: message.into_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mailparse::{parse_mail, MailHeaderMap};

    const FAILED: Recipient<'static> = Recipient {
        final_recipient: "missing@example.test",
        action: Action::Failed,
        status: "5.1.1",
        remote_mta: Some("mx.example.test"),
        diagnostic: Some("550 5.1.1 Mailbox unavailable"),
    };

    fn request<'a>(recipients: &'a [Recipient<'a>], message: &'a [u8]) -> DsnRequest<'a> {
        DsnRequest {
            original_sender: "sender+tag@example.test",
            reporting_mta: "mail.example.test",
            date: Timestamp::UNIX_EPOCH,
            recipients,
            original_message: message,
        }
    }

    #[test]
    fn parses_as_a_report_with_ordered_recipient_blocks_and_null_envelope() {
        let recipients = [
            FAILED,
            Recipient {
                final_recipient: "later@example.test",
                action: Action::Delayed,
                status: "4.4.1",
                remote_mta: None,
                diagnostic: None,
            },
        ];
        let input = request(&recipients, b"Subject: test\r\n\r\nprivate");
        let dsn = build_dsn(&input).unwrap();
        assert_eq!(dsn.reverse_path(), "<>");
        assert_eq!(format!("MAIL FROM:<{}>", dsn.mail_from()), "MAIL FROM:<>");
        assert_eq!(dsn.rcpt_to(), input.original_sender);
        let parsed = parse_mail(dsn.message()).unwrap();
        let header = |name| parsed.headers.get_first_value(name).unwrap();
        assert!(parsed.headers.get_first_value("Return-Path").is_none());
        assert_eq!(header("Auto-Submitted"), "auto-replied");
        assert_eq!(header("To"), "<sender+tag@example.test>");
        assert_eq!(header("Date"), "Thu, 1 Jan 1970 00:00:00 +0000");
        assert_eq!(header("MIME-Version"), "1.0");
        assert_eq!(parsed.ctype.mimetype, "multipart/report");
        assert_eq!(parsed.ctype.params["report-type"], "delivery-status");
        let boundary = &parsed.ctype.params["boundary"];
        assert!(boundary.len() <= 70);
        let wire = std::str::from_utf8(dsn.message()).unwrap();
        assert!(wire.ends_with(&format!("--{boundary}--\r\n")));
        assert_eq!(wire.matches(&format!("--{boundary}")).count(), 4);
        assert!(wire
            .split("\r\n")
            .all(|line| line.len() <= MAX_LINE && printable(line.as_bytes())));
        assert_eq!(parsed.subparts.len(), 3);
        let parts = &parsed.subparts;
        assert_eq!(parts[0].ctype.mimetype, "text/plain");
        assert!(parts[0]
            .get_body()
            .unwrap()
            .contains("missing@example.test"));
        assert_eq!(parts[1].ctype.mimetype, "message/delivery-status");
        assert_eq!(
            parts[1].get_body().unwrap().trim_end(),
            "Reporting-MTA: dns; mail.example.test\r\n\r\n\
             Final-Recipient: rfc822; missing@example.test\r\n\
             Action: failed\r\nStatus: 5.1.1\r\n\
             Remote-MTA: dns; mx.example.test\r\n\
             Diagnostic-Code: smtp; 550 5.1.1 Mailbox unavailable\r\n\r\n\
             Final-Recipient: rfc822; later@example.test\r\n\
             Action: delayed\r\nStatus: 4.4.1"
        );
        assert_eq!(parts[2].ctype.mimetype, "text/rfc822-headers");
        assert_eq!(parts[2].get_body().unwrap().trim_end(), "Subject: test");
    }

    #[test]
    fn rejects_dates_before_the_rfc_5322_minimum() {
        let mut input = request(&[FAILED], b"");
        input.date = "1899-12-31T23:59:59Z".parse().unwrap();
        assert_eq!(build_dsn(&input).err(), Some(DsnError::InvalidDate));
        input.date = "1900-01-01T00:00:00Z".parse().unwrap();
        assert!(build_dsn(&input).is_ok());
    }

    #[test]
    fn omitted_and_unseparated_headers_produce_only_two_parts() {
        for raw in [
            b"".as_slice(),
            b"Subject: unsafe\r\n",
            b"\r\nSubject: body\r\n\r\n",
        ] {
            let dsn = build_dsn(&request(&[FAILED], raw)).unwrap();
            let parsed = parse_mail(dsn.message()).unwrap();
            assert_eq!(parsed.subparts.len(), 2);
        }
    }

    #[test]
    fn body_and_hidden_headers_have_no_effect_on_any_output_byte() {
        let generate = |raw: &[u8]| build_dsn(&request(&[FAILED], raw)).unwrap().message;
        let expected = generate(b"Subject: report\r\n folded\r\n\r\n");
        assert_eq!(
            parse_mail(&expected).unwrap().ctype.params["boundary"],
            "=_setjoin_dsn_7716387d83c1d495157bcc8390874edd"
        );
        for raw in [
            b"Subject: report\r\n folded\r\n\r\nSubject: private\r\n\r\n\xff\0".as_slice(),
            b"Subject: report\n folded\n\nMessage-ID: <body@example.test>\r\n\r\n",
            b"Subject: report\r\n folded\n\r\nFrom: body@example.test\r\n\r\n",
            b"Bcc: private@example.test\r\nSubject: report\r\n folded\r\nX-Private: value\r\n more\r\n\r\n",
        ] {
            assert_eq!(generate(raw), expected);
        }
        assert_ne!(generate(b"Subject: changed\r\n\r\n"), expected);
    }

    #[test]
    fn tab_folds_follow_their_field_without_leaking_skipped_headers() {
        let raw = b"Subject:\treport\r\n\tcontinued\r\n\
                    Received: from relay.example.test\r\n\tby mx.example.test\r\n\
                    \tSubject: hidden\r\nX-Private: \xff\r\n\tmore\r\n\
                    To: user@example.test\r\n\r\nbody";
        let expected = b"Subject:\treport\r\n\tcontinued\r\nTo: user@example.test\r\n\r\n";
        let dsn = build_dsn(&request(&[FAILED], raw)).unwrap();
        assert_eq!(
            dsn.message(),
            build_dsn(&request(&[FAILED], expected)).unwrap().message()
        );
        assert_eq!(
            header_excerpt(raw).unwrap(),
            "Subject:\treport\r\n\tcontinued\r\nTo: user@example.test\r\n"
        );
        assert_eq!(
            header_excerpt(b"Subject: report\r\n\t\xff\r\n\r\n"),
            Err(DsnError::InvalidHeaders)
        );
    }

    #[test]
    fn tabs_cannot_disguise_invalid_fields_or_inject_lines() {
        for raw in [
            "\torphan\r\n\r\n",
            "Sub\tject: bad\r\n\r\n",
            "Subject: ok\r\n\t \r\n\r\n",
            "Subject: ok\r\n\tbad\0value\r\n\r\n",
            "Subject: ok\r\n\tbad\rBcc: hidden\r\n\r\n",
            "Subject: ok\r\n\tfolded\r\n--boundary\r\n\r\n",
            "Received: relay\r\n\tby mx\r\nSubject: bad\0value\r\n\r\n",
        ] {
            assert_eq!(
                build_dsn(&request(&[FAILED], raw.as_bytes())).err(),
                Some(DsnError::InvalidHeaders),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn caps_normalized_headers_at_complete_field_boundaries() {
        let line = format!("Subject: {}\n", "a".repeat(989));
        let prefix = line.repeat(4);
        let exact = format!("{prefix}Subject: {}\n\n", "b".repeat(85));
        assert_eq!(
            header_excerpt(exact.as_bytes()).unwrap().len(),
            MAX_HEADER_BYTES
        );
        let overflow = format!("{prefix}Subject: {}\n x\nTo: ignored\n\n", "b".repeat(85));
        assert_eq!(
            header_excerpt(overflow.as_bytes()).unwrap(),
            prefix.replace('\n', "\r\n")
        );
    }

    #[test]
    fn only_original_header_values_accept_horizontal_tabs_among_controls() {
        for c in (0u8..=31)
            .map(char::from)
            .chain(['\x7f', '\u{85}', '\u{2028}', '\u{2029}'])
        {
            let address = format!("bad{c}@example.test");
            let domain = format!("mx{c}.test");
            let status = format!("5.1.1{c}");
            let reply = format!("550 bad{c}Bcc: private@example.test");
            let mut input = request(&[FAILED], b"");
            input.original_sender = &address;
            assert_eq!(build_dsn(&input).err(), Some(DsnError::InvalidMailbox));
            input.original_sender = "valid@example.test";
            input.reporting_mta = &domain;
            assert_eq!(build_dsn(&input).err(), Some(DsnError::InvalidMta));
            for invalid in [
                Recipient {
                    final_recipient: &address,
                    ..FAILED
                },
                Recipient {
                    status: &status,
                    ..FAILED
                },
                Recipient {
                    remote_mta: Some(&domain),
                    ..FAILED
                },
                Recipient {
                    diagnostic: Some(&reply),
                    ..FAILED
                },
            ] {
                assert!(build_dsn(&request(&[FAILED, invalid], b"")).is_err());
            }
            let raw = format!("Subject: before{c}after\r\n\r\n");
            if c == '\t' {
                assert_eq!(
                    header_excerpt(raw.as_bytes()).unwrap(),
                    "Subject: before\tafter\r\n"
                );
            } else {
                assert_eq!(
                    header_excerpt(raw.as_bytes()),
                    Err(DsnError::InvalidHeaders)
                );
            }
        }
    }

    #[test]
    fn rejects_loops_lists_and_malformed_fields() {
        for sender in ["", "<>"] {
            let mut input = request(&[FAILED], b"");
            input.original_sender = sender;
            assert_eq!(build_dsn(&input).err(), Some(DsnError::NullSender));
        }
        for address in [
            "a@b.test,other@c.test",
            "a@b.test> SIZE=1",
            "a..b@test",
            "a@-test",
        ] {
            assert!(!valid_mailbox(address));
        }
        for raw in [
            " orphan\r\n\r\n",
            "Subject: ok\r\n--boundary\r\n\r\n",
            "Bad Name: value\r\n\r\n",
            "Subject: ok\r\nBcc: bad\0value\r\n\r\n",
        ] {
            assert_eq!(
                header_excerpt(raw.as_bytes()),
                Err(DsnError::InvalidHeaders)
            );
        }
        assert_eq!(
            build_dsn(&request(&[], b"")).err(),
            Some(DsnError::InvalidRecipientCount)
        );
        let long = "a".repeat(MAX_LINE - DIAGNOSTIC_PREFIX.len() + 1);
        for diagnostic in ["", " ", "550 error\r\nBcc: hidden@example.test", &long] {
            let bad = Recipient {
                diagnostic: Some(diagnostic),
                ..FAILED
            };
            assert_eq!(
                build_dsn(&request(&[bad], b"")).err(),
                Some(DsnError::InvalidDiagnostic)
            );
        }
    }

    #[test]
    fn validates_enhanced_codes_and_action_classes() {
        for code in [
            "", "5", "5.1.", "5.01.1", "5.1.1000", "5.1.1.1", "2.0.0", "5.1.x",
        ] {
            assert!(!Action::Failed.accepts(code));
        }
        assert!(Action::Failed.accepts("4.4.7"));
        assert!(!Action::Delayed.accepts("5.0.0"));
        for action in [Action::Delivered, Action::Relayed, Action::Expanded] {
            assert!(action.accepts("2.0.0"));
            assert!(!action.accepts("4.1.1"));
        }
    }
}
