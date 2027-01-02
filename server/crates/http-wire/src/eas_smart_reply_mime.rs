//! Compose a decoded ActiveSync SmartReply or SmartForward. This profile
//! accepts single-part UTF-8 plain text from clients, CRLF lines and bare SMTP addresses
//! preceding Subject. ReplaceMime requires an explicit matching From. For a
//! partial message, an absent From is filled from the session.
//! The host supplies a live partnership, authenticated mailbox and authorized
//! source snapshot. Serialize through submission, persist wipe/denial changes
//! even on error, and commit the ClientId receipt with the send.
//!
//! Pass original OPAQUE MIME bytes. Validate separately supplied header values
//! with [crate::eas_meeting_response::validate_header] before serialization.
//! An already serialized legal recipient field cannot reveal its provenance.
#![forbid(unsafe_code)]

use crate::eas_meeting_response::{
    self as mail, ClientId, MailCommand, MailEnvelope, Source, MAX_HEADER_BYTES, MAX_MIME_BYTES,
};
use crate::eas_policy::DeviceState;
use crate::eas_provision::{self as provision, PolicyKey, Provisioner};

/// Combined To, Cc and Bcc, before any downstream deduplication.
pub const MAX_RECIPIENTS: usize = 100;
/// Includes server-added text, quote prefixes, MIME parts and framing.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_LINE_BYTES: usize = 998;
// Stable across ClientId retries. Reject collisions in every part.
const BOUNDARY: &str = "=_Setjoin_SmartForward_1";
const TEXT_HEADERS: &str =
    "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Provision(provision::Error),
    Envelope(mail::Error),
    InvalidCommand,
    SourceDenied,
    InvalidSender,
    InvalidHeader,
    InvalidRecipient,
    TooManyRecipients,
    InvalidReplacement,
    InvalidAttachment,
    InvalidBody,
    TooLarge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Owner {
    pub tenant_id: i64,
    pub user_id: i64,
    pub mailbox_id: i64,
}

/// From the authenticated session, never from ComposeMail.
#[derive(Clone, Copy)]
pub struct AuthenticatedMailbox<'a> {
    pub owner: Owner,
    pub sender: &'a str,
}

/// One authorized snapshot of the exact item. ReplaceMime needs only metadata.
#[derive(Clone, Copy)]
pub struct SourceMessage<'a> {
    pub owner: Owner,
    pub source: Source<'a>,
    /// Decoded plain text. Use Some("") for an attachment-only message.
    pub text: Option<&'a str>,
    /// Complete ordered MIME entities including part headers and original
    /// transfer-encoded contents, excluding enclosing boundary CRLFs. Binary
    /// files remain base64. Some(&[]) confirms no parts. None means unknown.
    pub attachments: Option<&'a [&'a str]>,
}

/// Submit exactly this MIME with the returned SMTP envelope. Bcc addresses
/// are envelope-only. The transport owns SMTP dot-stuffing.
pub struct ComposedMail<'a> {
    pub client_id: ClientId<'a>,
    pub save_in_sent_items: bool,
    pub sender: &'a str,
    pub recipients: Vec<&'a str>,
    pub mime: String,
}

/// Verify the current final key and fresh evidence before inspecting the
/// message. ReplaceMime still requires the exact owned source and a complete
/// client message, and never appends any part of the original.
pub fn compose<'a>(
    partnership: &mut Provisioner<'_>,
    device: &DeviceState<'_>,
    key: PolicyKey,
    mailbox: AuthenticatedMailbox<'a>,
    original: Option<SourceMessage<'_>>,
    request: MailEnvelope<'a>,
) -> Result<ComposedMail<'a>, Error> {
    partnership.verify(key, device).map_err(Error::Provision)?;
    let (separator, prefix) = match request.command {
        MailCommand::SmartReply => ("\r\n", "> "),
        MailCommand::SmartForward => ("\r\n---------- Forwarded message ---------\r\n", ""),
        MailCommand::SendMail => return Err(Error::InvalidCommand),
    };
    let original = original.ok_or(Error::SourceDenied)?;
    let owner = mailbox.owner;
    if owner.tenant_id <= 0
        || owner.user_id <= 0
        || owner.mailbox_id <= 0
        || original.owner != owner
    {
        return Err(Error::SourceDenied);
    }
    if !valid_address(mailbox.sender) {
        return Err(Error::InvalidSender);
    }
    let client_id = request.validate().map_err(Error::Envelope)?;
    if request.source != Some(original.source) {
        return Err(Error::SourceDenied);
    }
    if request.mime.len() > MAX_HEADER_BYTES + MAX_BODY_BYTES {
        return Err(Error::TooLarge);
    }
    let (raw, body) = std::str::from_utf8(request.mime)
        .map_err(|_| Error::InvalidBody)?
        .split_once("\r\n\r\n")
        .ok_or(Error::InvalidHeader)?;
    let headers = Headers::parse(raw)?;
    if headers.from.is_some_and(|value| value != mailbox.sender) {
        return Err(Error::InvalidSender);
    }
    if body.len() > MAX_BODY_BYTES {
        return Err(Error::TooLarge);
    }
    if request.replace_mime && (headers.from.is_none() || body.trim().is_empty()) {
        return Err(Error::InvalidReplacement);
    }
    headers.check_content(body)?;
    let recipients = headers.recipients()?;
    let parts = if request.command == MailCommand::SmartForward && !request.replace_mime {
        original.attachments.ok_or(Error::SourceDenied)?
    } else {
        &[]
    };
    if parts.len() > crate::eas_sync::MAX_ITEM_OPERATIONS {
        return Err(Error::TooLarge);
    }
    let mut mime = headers.render(mailbox.sender, !parts.is_empty())?;
    let limit = mime
        .len()
        .checked_add(MAX_BODY_BYTES)
        .ok_or(Error::TooLarge)?
        .min(MAX_MIME_BYTES);
    if !parts.is_empty() {
        mime.push_str(&format!("--{BOUNDARY}\r\n{TEXT_HEADERS}"));
    }
    // Exclude the generated boundary parameter and opening delimiter.
    let text_start = mime.len();
    append_text(&mut mime, limit, "", body)?;
    if !request.replace_mime {
        let text = original.text.ok_or(Error::InvalidBody)?;
        if !text.is_empty() || !parts.is_empty() {
            append_text(&mut mime, limit, "", separator)?;
            append_text(&mut mime, limit, prefix, text)?;
        } else if request.command == MailCommand::SmartForward {
            return Err(Error::InvalidBody);
        }
    }
    if !parts.is_empty() {
        if contains_boundary(mime.get(text_start..).ok_or(Error::InvalidAttachment)?) {
            return Err(Error::InvalidAttachment);
        }
        append_parts(&mut mime, limit, parts)?;
    }
    Ok(ComposedMail {
        client_id,
        save_in_sent_items: request.save_in_sent_items,
        sender: mailbox.sender,
        recipients,
        mime,
    })
}

// A single dot-atom addr-spec. No display names, encoded words, comments,
// groups, quoted strings, domain literals or additional mailboxes.
fn valid_address(address: &str) -> bool {
    if address.len() > 254 || address.contains("=?") {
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
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~`{|}".contains(&b))
        })
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn forbidden_header_char(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{fffe}'
            | '\u{ffff}'
    )
}

fn valid_text_encoding(value: &str, body: &str) -> bool {
    value.eq_ignore_ascii_case("8bit") || (value.eq_ignore_ascii_case("7bit") && body.is_ascii())
}

#[derive(Default)]
struct Headers<'a> {
    from: Option<&'a str>,
    to: Option<&'a str>,
    cc: Option<&'a str>,
    bcc: Option<&'a str>,
    subject: Option<&'a str>,
    version: Option<&'a str>,
    content_type: Option<&'a str>,
    encoding: Option<&'a str>,
}

impl<'a> Headers<'a> {
    // MailEnvelope already checked framing, field syntax, controls,
    // folding and address placement. Enforce the smart command profile.
    fn parse(raw: &'a str) -> Result<Self, Error> {
        let mut fields = Self::default();
        for line in raw.split("\r\n") {
            let (name, value) = line.split_once(':').ok_or(Error::InvalidHeader)?;
            let slot = match name.to_ascii_lowercase().as_str() {
                "from" => &mut fields.from,
                "to" => &mut fields.to,
                "cc" => &mut fields.cc,
                "bcc" => &mut fields.bcc,
                "subject" => &mut fields.subject,
                "mime-version" => &mut fields.version,
                "content-type" => &mut fields.content_type,
                "content-transfer-encoding" => &mut fields.encoding,
                _ => return Err(Error::InvalidHeader),
            };
            if slot.is_some()
                || value.contains('\t')
                || value.contains(forbidden_header_char)
                || value.contains("=?")
            {
                return Err(Error::InvalidHeader);
            }
            *slot = Some(value.trim_matches(' '));
        }
        Ok(fields)
    }

    fn check_content(&self, body: &str) -> Result<(), Error> {
        if self.version.is_some_and(|v| v != "1.0") {
            return Err(Error::InvalidHeader);
        }
        if let Some(value) = self.content_type {
            let mut parts = value.split(';').map(|s| s.trim_matches(' '));
            if !parts
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("text/plain"))
                || parts.next().is_some_and(|p| {
                    !p.eq_ignore_ascii_case("charset=utf-8")
                        && !p.eq_ignore_ascii_case("charset=\"utf-8\"")
                })
                || parts.next().is_some()
            {
                return Err(Error::InvalidHeader);
            }
        }
        if self.encoding.is_some_and(|v| !valid_text_encoding(v, body)) {
            return Err(Error::InvalidHeader);
        }
        Ok(())
    }

    fn recipients(&self) -> Result<Vec<&'a str>, Error> {
        let mut recipients = Vec::new();
        for field in [self.to, self.cc, self.bcc].into_iter().flatten() {
            for part in field.split(',') {
                if recipients.len() >= MAX_RECIPIENTS {
                    return Err(Error::TooManyRecipients);
                }
                let address = part.trim_matches(' ');
                if !valid_address(address) {
                    return Err(Error::InvalidRecipient);
                }
                recipients.push(address);
            }
        }
        if recipients.is_empty() {
            return Err(Error::InvalidRecipient);
        }
        Ok(recipients)
    }

    fn render(&self, sender: &str, multipart: bool) -> Result<String, Error> {
        let mut mime = String::new();
        for (name, value) in [
            ("From", Some(sender)),
            ("To", self.to),
            ("Cc", self.cc),
            ("Subject", self.subject),
            ("MIME-Version", Some("1.0")),
        ] {
            if let Some(text) = value {
                let value = format!(" {text}");
                mail::validate_header(name, &value).map_err(Error::Envelope)?;
                mime.push_str(name);
                mime.push(':');
                mime.push_str(&value);
                mime.push_str("\r\n");
            }
        }
        if multipart {
            mime.push_str("Content-Transfer-Encoding: 8bit\r\n");
            mime.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"{BOUNDARY}\"\r\n\r\n"
            ));
        } else {
            mime.push_str(TEXT_HEADERS);
        }
        if mime.len() > MAX_HEADER_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(mime)
    }
}

fn contains_boundary(entity: &str) -> bool {
    entity
        .as_bytes()
        .windows(BOUNDARY.len())
        .any(|bytes| bytes.eq_ignore_ascii_case(BOUNDARY.as_bytes()))
}

fn append_parts(out: &mut String, limit: usize, parts: &[&str]) -> Result<(), Error> {
    // RFC 2046 assigns the preceding CRLF to the delimiter, even when the
    // preceding entity already ends in CRLF. Never trim the stored bytes.
    let delimiter = format!("\r\n--{BOUNDARY}");
    let closing = format!("{delimiter}--\r\n");
    let opening = format!("{delimiter}\r\n");
    let mut end = out
        .len()
        .checked_add(closing.len())
        .ok_or(Error::TooLarge)?;
    for part in parts {
        end = end
            .checked_add(opening.len())
            .and_then(|n| n.checked_add(part.len()))
            .ok_or(Error::TooLarge)?;
        if end > limit {
            return Err(Error::TooLarge);
        }
        validate_part(part)?;
        out.push_str(&opening);
        out.push_str(part);
    }
    out.push_str(&closing);
    Ok(())
}

// Require an unambiguous type/subtype before any parameters. A nested
// delimiter can be a prefix of ours even if the full boundary never occurs.
fn is_leaf_type(value: &str) -> bool {
    let media_type = value.split_once(';').map_or(value, |(ty, _)| ty);
    let Some((top, sub)) = media_type.trim_end_matches([' ', '\t']).split_once('/') else {
        return false;
    };
    !top.eq_ignore_ascii_case("multipart")
        && !top.eq_ignore_ascii_case("message")
        && [top, sub].iter().all(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
        })
}

fn validate_part(part: &str) -> Result<(), Error> {
    let (headers, body) = part
        .split_once("\r\n\r\n")
        .ok_or(Error::InvalidAttachment)?;
    if headers.len() > MAX_HEADER_BYTES - 4 || contains_boundary(part) {
        return Err(Error::InvalidAttachment);
    }
    // Only MIME entity headers belong here. Never copy message routing fields.
    const FIELDS: [&str; 7] = [
        "Content-Type",
        "Content-Disposition",
        "Content-Transfer-Encoding",
        "Content-ID",
        "Content-Description",
        "Content-Location",
        "Content-Language",
    ];
    let mut seen = [false; FIELDS.len()];
    let mut encoding = "7bit";
    for line in headers.split("\r\n") {
        let (name, value) = line.split_once(':').ok_or(Error::InvalidAttachment)?;
        mail::validate_header(name, value).map_err(|_| Error::InvalidAttachment)?;
        let (field, present) = FIELDS
            .iter()
            .zip(&mut seen)
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .ok_or(Error::InvalidAttachment)?;
        if *present || value.trim().is_empty() || value.contains(forbidden_header_char) {
            return Err(Error::InvalidAttachment);
        }
        *present = true;
        let value = value.trim_matches([' ', '\t']);
        match *field {
            "Content-Type" if !is_leaf_type(value) => return Err(Error::InvalidAttachment),
            "Content-Transfer-Encoding" => encoding = value,
            _ => {}
        }
    }
    if !seen[0] && !seen[1] {
        return Err(Error::InvalidAttachment);
    }
    let encoded = encoding.eq_ignore_ascii_case("quoted-printable")
        || encoding.eq_ignore_ascii_case("base64");
    if !(valid_text_encoding(encoding, body) || (encoded && body.is_ascii())) {
        return Err(Error::InvalidAttachment);
    }
    if body.split("\r\n").any(|line| {
        line.len() > MAX_LINE_BYTES || line.chars().any(|c| c.is_control() && c != '\t')
    }) {
        return Err(Error::InvalidAttachment);
    }
    Ok(())
}

fn append_text(out: &mut String, limit: usize, prefix: &str, text: &str) -> Result<(), Error> {
    if text.len() > MAX_BODY_BYTES {
        return Err(Error::TooLarge);
    }
    for line in text.split_terminator("\r\n") {
        let len = prefix
            .len()
            .checked_add(line.len())
            .ok_or(Error::TooLarge)?;
        if len > MAX_LINE_BYTES || line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(Error::InvalidBody);
        }
        let end = out
            .len()
            .checked_add(len)
            .and_then(|n| n.checked_add(2))
            .ok_or(Error::TooLarge)?;
        if end > limit {
            return Err(Error::TooLarge);
        }
        out.push_str(prefix);
        out.push_str(line);
        out.push_str("\r\n");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eas_policy::{
        DevicePolicy, PinEvidence, ProvisionDoc, Software, Version, VersionRule,
    };
    use provision::{PolicyStatus, Request, Response};

    const RULE: VersionRule<'static> = VersionRule {
        id: "test",
        minimum: Version([1, 0, 0, 0]),
        allowed_versions: None,
    };
    const POLICY: DevicePolicy<'static> = DevicePolicy {
        provision: ProvisionDoc {
            min_pin_length: 6,
            allow_simple_pin: false,
            alphanumeric_min_groups: None,
            pin_expiration_days: 90,
            max_failed_attempts: 10,
            require_device_encryption: true,
            max_inactivity_seconds: 300,
        },
        operating_systems: &[RULE],
        applications: &[RULE],
    };
    const SOFTWARE: Software<'static> = Software {
        id: "test",
        version: "1",
    };
    const DEVICE: DeviceState<'static> = DeviceState {
        pin: Some(PinEvidence {
            length: 6,
            simple: false,
            alphanumeric: false,
            character_groups: 1,
            age_days: 1,
        }),
        failed_attempts: Some(0),
        encrypted: Some(true),
        inactivity_lock_seconds: Some(60),
        os: SOFTWARE,
        app: SOFTWARE,
    };
    const KEY: PolicyKey = PolicyKey(2);
    const MAILBOX: AuthenticatedMailbox<'static> = AuthenticatedMailbox {
        owner: Owner {
            tenant_id: 1,
            user_id: 2,
            mailbox_id: 3,
        },
        sender: "me@example.org",
    };
    const SOURCE: Source<'static> = Source {
        folder_id: "inbox",
        item_id: "3:17",
    };
    const ORIGINAL: SourceMessage<'static> = SourceMessage {
        owner: MAILBOX.owner,
        source: SOURCE,
        text: Some("original\r\nFrom: body only"),
        attachments: Some(&[]),
    };
    const REPLY: MailEnvelope<'static> = MailEnvelope {
        command: MailCommand::SmartReply,
        client_id: "Ab-42",
        save_in_sent_items: true,
        replace_mime: false,
        source: Some(SOURCE),
        mime: b"To: a@example.org\r\nCc: b@example.org\r\nBcc: c@example.org\r\nSubject: Re: hello\r\n\r\nthanks",
    };
    const REPLACE: MailEnvelope<'static> = MailEnvelope {
        replace_mime: true,
        mime: b"fRoM: me@example.org\r\nTo: a@example.org\r\nMIME-Version: 1.0\r\n\
            Content-Type: text/plain; charset=\"UTF-8\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\nnew\r\n",
        ..REPLY
    };
    const FORWARD: MailEnvelope<'static> = MailEnvelope {
        command: MailCommand::SmartForward,
        ..REPLY
    };
    const BINARY: &str = "Content-Type: application/octet-stream\r\n\
        Content-Disposition: attachment; filename=\"data.bin\"\r\n\
        Content-Transfer-Encoding: base64\r\n\r\nAP8B\r\nAgM=";
    const INLINE: &str = "Content-Type: image/png\r\nContent-ID: <logo>\r\n\
        Content-Disposition: inline\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw==\r\n";

    fn active() -> Provisioner<'static> {
        let mut p = Provisioner::new(POLICY).unwrap();
        assert_eq!(
            p.handle(Request::RequestPolicy, &DEVICE),
            Ok(Response::PolicyOffer(PolicyKey(1), POLICY.provision))
        );
        assert_eq!(
            p.handle(
                Request::AckPolicy(PolicyKey(1), PolicyStatus::Applied),
                &DEVICE
            ),
            Ok(Response::Provisioned(KEY))
        );
        p
    }

    fn submit(request: MailEnvelope<'_>) -> Result<ComposedMail<'_>, Error> {
        compose(
            &mut active(),
            &DEVICE,
            KEY,
            MAILBOX,
            Some(ORIGINAL),
            request,
        )
    }

    #[test]
    fn reply_and_forward_keep_only_the_intended_headers_and_body() {
        let reply = submit(REPLY).unwrap();
        assert_eq!(reply.sender, MAILBOX.sender);
        assert_eq!(
            reply.recipients,
            ["a@example.org", "b@example.org", "c@example.org"]
        );
        assert!(reply.save_in_sent_items);
        assert_eq!(reply.client_id.as_str(), "Ab-42");
        assert_eq!(reply.mime, "From: me@example.org\r\nTo: a@example.org\r\nCc: b@example.org\r\n\
            Subject: Re: hello\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\
            Content-Transfer-Encoding: 8bit\r\n\r\nthanks\r\n\r\n> original\r\n> From: body only\r\n");
        let forward = submit(MailEnvelope {
            command: MailCommand::SmartForward,
            save_in_sent_items: false,
            ..REPLY
        })
        .unwrap();
        assert!(!forward.save_in_sent_items);
        assert!(forward.mime.ends_with(
            "\r\n\r\nthanks\r\n\r\n---------- Forwarded message ---------\r\n\
             original\r\nFrom: body only\r\n"
        ));
    }

    #[test]
    fn attachment_only_reply_omits_the_quote_and_requires_known_text() {
        let original = SourceMessage {
            text: Some(""),
            attachments: Some(&[BINARY, INLINE]),
            ..ORIGINAL
        };
        let send =
            |source, request| compose(&mut active(), &DEVICE, KEY, MAILBOX, Some(source), request);
        let reply = send(original, REPLY).unwrap();
        assert_eq!(
            reply.mime,
            "From: me@example.org\r\nTo: a@example.org\r\nCc: b@example.org\r\n\
            Subject: Re: hello\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\
            Content-Transfer-Encoding: 8bit\r\n\r\nthanks\r\n"
        );
        let unknown = SourceMessage {
            text: None,
            ..original
        };
        for request in [REPLY, FORWARD] {
            assert_eq!(send(unknown, request).err(), Some(Error::InvalidBody));
        }
        let empty = SourceMessage {
            attachments: Some(&[]),
            ..original
        };
        assert_eq!(send(empty, REPLY).unwrap().mime, reply.mime);
        assert_eq!(send(empty, FORWARD).err(), Some(Error::InvalidBody));
    }

    #[test]
    fn forward_keeps_order_repeats_transfer_encoding_and_terminal_crlf() {
        let original = SourceMessage {
            attachments: Some(&[BINARY, INLINE, BINARY]),
            ..ORIGINAL
        };
        let send = |request| {
            compose(
                &mut active(),
                &DEVICE,
                KEY,
                MAILBOX,
                Some(original),
                request,
            )
            .unwrap()
        };
        let mail = send(FORWARD);
        assert_eq!(
            mail.recipients,
            ["a@example.org", "b@example.org", "c@example.org"]
        );
        let (headers, body) = mail.mime.split_once("\r\n\r\n").unwrap();
        assert!(!headers.contains("Bcc:"));
        assert!(headers.ends_with(&format!(
            "Content-Type: multipart/mixed; boundary=\"{BOUNDARY}\""
        )));
        let expected = format!(
            "--{BOUNDARY}\r\n{TEXT_HEADERS}thanks\r\n\r\n---------- Forwarded message ---------\r\n\
            original\r\nFrom: body only\r\n\r\n--{BOUNDARY}\r\n{BINARY}\r\n--{BOUNDARY}\r\n\
            {INLINE}\r\n--{BOUNDARY}\r\n{BINARY}\r\n--{BOUNDARY}--\r\n"
        );
        assert_eq!(body.as_bytes(), expected.as_bytes());
        assert_eq!(mail.mime, send(FORWARD).mime);
        assert_eq!(send(REPLY).mime, submit(REPLY).unwrap().mime);
        let replaced = send(MailEnvelope {
            command: MailCommand::SmartForward,
            ..REPLACE
        });
        assert_eq!(replaced.mime, submit(REPLACE).unwrap().mime);
    }

    #[test]
    fn incomplete_snapshot_or_unsafe_part_never_yields_a_partial_forward() {
        fn forward(original: SourceMessage<'_>) -> Result<ComposedMail<'static>, Error> {
            compose(
                &mut active(),
                &DEVICE,
                KEY,
                MAILBOX,
                Some(original),
                FORWARD,
            )
        }
        let missing = SourceMessage {
            attachments: None,
            ..ORIGINAL
        };
        assert_eq!(forward(missing).err(), Some(Error::SourceDenied));
        let only = SourceMessage {
            text: Some(""),
            attachments: Some(&[BINARY]),
            ..ORIGINAL
        };
        assert!(forward(only).unwrap().mime.contains(BINARY));
        let collision = format!("--{BOUNDARY}--");
        for text in [&collision, &collision.to_ascii_lowercase()] {
            assert_eq!(
                forward(SourceMessage {
                    text: Some(text),
                    ..only
                })
                .err(),
                Some(Error::InvalidAttachment)
            );
        }
        let injected = format!("Content-Type: text/plain\r\n\r\n{collision}");
        for bad in [
            "",
            "Content-Type: text/plain",
            "Content-Type: x\nBcc: x@y\r\n\r\nbad",
            "Content-Type: text/plain\r\nBcc: x@y\r\n\r\nbad",
            "Content-Type: text/plain\r\n Content-ID: x\r\n\r\nbad",
            "Content-Type: text/plain\r\ncontent-type: text/html\r\n\r\nbad",
            "Content-Type: text/plain\r\n\r\na\nb",
            &injected,
        ] {
            let parts = [BINARY, bad];
            assert_eq!(
                forward(SourceMessage {
                    attachments: Some(&parts),
                    ..ORIGINAL
                })
                .err(),
                Some(Error::InvalidAttachment),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn forward_checks_client_text_for_the_boundary_only_when_multipart() {
        let token = BOUNDARY.to_ascii_uppercase();
        let mime = format!("To: a@example.org\r\n\r\nbefore{token}after");
        let request = MailEnvelope {
            mime: mime.as_bytes(),
            ..FORWARD
        };
        assert!(submit(request).is_ok());
        let original = SourceMessage {
            attachments: Some(&[BINARY]),
            ..ORIGINAL
        };
        assert_eq!(
            compose(
                &mut active(),
                &DEVICE,
                KEY,
                MAILBOX,
                Some(original),
                request
            )
            .err(),
            Some(Error::InvalidAttachment)
        );
    }

    #[test]
    fn forward_rejects_boundary_reuse_and_nested_prefixes() {
        let nested = format!("Content-Type: multipart/mixed; boundary=\"{BOUNDARY}\"\r\n\r\nx");
        let token = BOUNDARY.to_ascii_lowercase();
        let filename =
            format!("Content-Disposition: attachment; filename=\"a{token}.txt\"\r\n\r\nx");
        let body = format!("Content-Type: text/plain\r\n\r\nbefore{token}after");
        for part in [
            "Content-Type: MuLtIpArT/alternative; boundary=\"=\"\r\n\r\n--=--",
            "Content-Type: multipart (nested)/mixed; boundary=\"=\"\r\n\r\nx",
            "Content-Type: message/rfc822\r\n\r\nx",
            &nested,
            &filename,
            &body,
        ] {
            assert_eq!(
                validate_part(part),
                Err(Error::InvalidAttachment),
                "{part:?}"
            );
        }
    }

    #[test]
    fn forward_declares_eight_bit_multipart_for_utf8_text() {
        let original = SourceMessage {
            text: Some("café"),
            attachments: Some(&[BINARY]),
            ..ORIGINAL
        };
        let mail = compose(
            &mut active(),
            &DEVICE,
            KEY,
            MAILBOX,
            Some(original),
            FORWARD,
        )
        .unwrap();
        let (headers, body) = mail.mime.split_once("\r\n\r\n").unwrap();
        assert!(headers
            .lines()
            .any(|h| h == "Content-Transfer-Encoding: 8bit"));
        assert!(body.contains("café"));
        assert!(body.contains(BINARY));
    }

    #[test]
    fn forward_checks_transfer_encoding_and_rejects_encoded_composites() {
        assert_eq!(
            validate_part("Content-Type: text/plain; charset=utf-8\r\n\r\ncafé"),
            Err(Error::InvalidAttachment)
        );
        for (encoding, body, expected) in [
            ("7Bit", "ASCII", Ok(())),
            ("7bit", "café", Err(Error::InvalidAttachment)),
            ("8bit", "café", Ok(())),
            ("Quoted-Printable", "caf=C3=A9", Ok(())),
            ("quoted-printable", "café", Err(Error::InvalidAttachment)),
            ("BASE64", "YQ==", Ok(())),
            ("base64", "café", Err(Error::InvalidAttachment)),
            ("binary", "x", Err(Error::InvalidAttachment)),
            ("8bit; extra", "x", Err(Error::InvalidAttachment)),
        ] {
            let part = format!(
                "Content-Type: text/plain; charset=utf-8\r\ncontent-transfer-encoding: {encoding}\r\n\r\n{body}"
            );
            assert_eq!(validate_part(&part), expected, "{encoding}");
        }
        for ty in ["multipart/mixed; boundary=x", "MeSsAgE/rfc822"] {
            for encoding in ["base64", "quoted-printable"] {
                let part = format!(
                    "Content-Transfer-Encoding: {encoding}\r\ncontent-type: {ty}\r\n\r\nYWJj"
                );
                assert_eq!(
                    validate_part(&part),
                    Err(Error::InvalidAttachment),
                    "{part:?}"
                );
            }
        }
    }

    #[test]
    fn forward_rejects_bidi_controls_and_noncharacters_in_part_headers() {
        for c in ('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain(['\u{061c}', '\u{200e}', '\u{200f}', '\u{fffe}', '\u{ffff}'])
        {
            let part =
                format!("Content-Disposition: attachment; filename=\"a{c}txt.exe\"\r\n\r\nx");
            assert_eq!(validate_part(&part), Err(Error::InvalidAttachment), "{c:?}");
        }
    }

    #[test]
    fn forward_limit_includes_all_parts_and_the_closing_boundary() {
        fn forward(parts: &[&str]) -> Result<ComposedMail<'static>, Error> {
            compose(
                &mut active(),
                &DEVICE,
                KEY,
                MAILBOX,
                Some(SourceMessage {
                    attachments: Some(parts),
                    ..ORIGINAL
                }),
                FORWARD,
            )
        }
        let many = [BINARY; crate::eas_sync::MAX_ITEM_OPERATIONS + 1];
        assert_eq!(forward(&many).err(), Some(Error::TooLarge));
        let mut part = String::from("Content-Type: text/plain\r\n\r\n");
        let initial = forward(&[&part]).unwrap();
        let available = MAX_BODY_BYTES - initial.mime.split_once("\r\n\r\n").unwrap().1.len();
        part.push_str(&"abcde\r\n".repeat(available / 7));
        part.push_str(&"x".repeat(available % 7));
        let full = forward(&[&part]).unwrap();
        assert_eq!(
            full.mime.split_once("\r\n\r\n").unwrap().1.len(),
            MAX_BODY_BYTES
        );
        part.push('x');
        assert_eq!(forward(&[&part]).err(), Some(Error::TooLarge));
    }

    #[test]
    fn replacement_requires_a_complete_message_and_never_copies_source_text() {
        for command in [MailCommand::SmartReply, MailCommand::SmartForward] {
            let request = MailEnvelope { command, ..REPLACE };
            for text in [None, ORIGINAL.text] {
                let original = SourceMessage {
                    text,
                    attachments: None,
                    ..ORIGINAL
                };
                let result = compose(
                    &mut active(),
                    &DEVICE,
                    KEY,
                    MAILBOX,
                    Some(original),
                    request,
                )
                .unwrap();
                assert_eq!(result.mime.split_once("\r\n\r\n").unwrap().1, "new\r\n");
                assert!(result.mime.starts_with("From: me@example.org\r\n"));
            }
            for mime in [
                REPLY.mime,
                b"From: me@example.org\r\nTo: a@example.org\r\n\r\n",
                b"From: me@example.org\r\nTo: a@example.org\r\n\r\n \r\n",
            ] {
                assert_eq!(
                    submit(MailEnvelope { mime, ..request }).err(),
                    Some(Error::InvalidReplacement)
                );
            }
        }
        assert_eq!(
            submit(MailEnvelope {
                command: MailCommand::SendMail,
                ..REPLACE
            })
            .err(),
            Some(Error::InvalidCommand)
        );
    }

    #[test]
    fn policy_and_wipe_precede_source_and_mime_checks() {
        let mut p = active();
        for key in [PolicyKey(0), PolicyKey(1), PolicyKey(3)] {
            assert_eq!(
                compose(&mut p, &DEVICE, key, MAILBOX, None, REPLY).err(),
                Some(Error::Provision(provision::Error::InvalidPolicyKey))
            );
        }
        p.handle(Request::RequestPolicy, &DEVICE).unwrap();
        for key in [KEY, PolicyKey(3)] {
            assert_eq!(
                compose(&mut p, &DEVICE, key, MAILBOX, Some(ORIGINAL), REPLACE).err(),
                Some(Error::Provision(provision::Error::InvalidPolicyKey))
            );
        }

        let mut p = active();
        let failed = DeviceState {
            failed_attempts: Some(10),
            ..DEVICE
        };
        let malformed = MailEnvelope { mime: b"", ..REPLY };
        let pending = Some(Error::Provision(provision::Error::WipePending));
        assert_eq!(
            compose(&mut p, &failed, KEY, MAILBOX, None, malformed).err(),
            pending
        );
        assert_eq!(
            compose(&mut p, &DEVICE, KEY, MAILBOX, Some(ORIGINAL), REPLACE).err(),
            pending
        );
        assert_eq!(
            p.handle(Request::RequestPolicy, &DEVICE),
            Ok(Response::RemoteWipe)
        );
        assert_eq!(
            p.handle(Request::AckRemoteWipe { success: true }, &DEVICE),
            Ok(Response::WipeAcked)
        );
        assert_eq!(
            compose(&mut p, &DEVICE, KEY, MAILBOX, Some(ORIGINAL), REPLY).err(),
            Some(Error::Provision(provision::Error::WipeAcked))
        );
    }

    #[test]
    fn denied_device_cannot_resume_with_the_same_key() {
        let mut p = active();
        let unknown = DeviceState {
            encrypted: None,
            ..DEVICE
        };
        for device in [unknown, DEVICE] {
            assert_eq!(
                compose(&mut p, &device, KEY, MAILBOX, Some(ORIGINAL), REPLACE).err(),
                Some(Error::Provision(provision::Error::Denied))
            );
        }
    }

    #[test]
    fn bind_the_exact_owned_item_even_when_replacing() {
        let owner = MAILBOX.owner;
        for request in [REPLY, REPLACE] {
            for original in [
                None,
                Some(SourceMessage {
                    owner: Owner {
                        tenant_id: 9,
                        ..owner
                    },
                    ..ORIGINAL
                }),
                Some(SourceMessage {
                    owner: Owner {
                        user_id: 9,
                        ..owner
                    },
                    ..ORIGINAL
                }),
                Some(SourceMessage {
                    owner: Owner {
                        mailbox_id: 9,
                        ..owner
                    },
                    ..ORIGINAL
                }),
                Some(SourceMessage {
                    source: Source {
                        folder_id: "Inbox",
                        ..SOURCE
                    },
                    ..ORIGINAL
                }),
                Some(SourceMessage {
                    source: Source {
                        item_id: "3:18",
                        ..SOURCE
                    },
                    ..ORIGINAL
                }),
            ] {
                assert_eq!(
                    compose(&mut active(), &DEVICE, KEY, MAILBOX, original, request).err(),
                    Some(Error::SourceDenied)
                );
            }
            assert_eq!(
                submit(MailEnvelope {
                    source: None,
                    ..request
                })
                .err(),
                Some(Error::Envelope(mail::Error::InvalidSource))
            );
            assert_eq!(
                submit(MailEnvelope {
                    client_id: "",
                    ..request
                })
                .err(),
                Some(Error::Envelope(mail::Error::InvalidClientId))
            );
        }
    }

    #[test]
    fn reject_sender_overrides_duplicate_fields_and_injected_headers() {
        for from in [
            "other@example.org",
            "Me@example.org",
            "me@example.org, other@example.org",
            "Other <me@example.org>",
        ] {
            let mime = format!("From: {from}\r\nTo: a@example.org\r\n\r\nbody");
            for request in [REPLY, REPLACE] {
                let request = MailEnvelope {
                    mime: mime.as_bytes(),
                    ..request
                };
                assert_eq!(submit(request).err(), Some(Error::InvalidSender));
            }
        }
        for header in [
            "FrOm: me@example.org",
            "Sender: other@example.org",
            "Resent-From: other@example.org",
            "Reply-To: other@example.org",
            "Return-Path: other@example.org",
            "tO: other@example.org",
            "Subject: hi\r\nBcc: other@example.org",
            "Subject: hi\nCc: other@example.org",
            "Subject: hi\rFrom: other@example.org",
            "Subject: hi\r\n Bcc: other@example.org",
            "Subject: hi\0",
            "Subject: hi\u{2028}Bcc: other@example.org",
            "Subject: hi\u{202e}",
            "Subject: =?utf-8?Q?hi=0D=0A?=",
            "Content-Type: multipart/mixed; boundary=x",
            "Content-Type: text/plain; charset=utf-8; charset=utf-7",
            "Content-Transfer-Encoding: base64",
        ] {
            let mime = format!("From: me@example.org\r\nTo: a@example.org\r\n{header}\r\n\r\nbody");
            for request in [REPLY, REPLACE] {
                let request = MailEnvelope {
                    mime: mime.as_bytes(),
                    ..request
                };
                assert!(
                    matches!(
                        submit(request),
                        Err(Error::InvalidHeader | Error::Envelope(mail::Error::InvalidHeader))
                    ),
                    "{header:?}"
                );
            }
        }
        for sender in [
            "",
            "me@example.org\r\nBcc: other@example.org",
            "me@example.org,other@example.org",
        ] {
            let mailbox = AuthenticatedMailbox { sender, ..MAILBOX };
            assert_eq!(
                compose(&mut active(), &DEVICE, KEY, mailbox, Some(ORIGINAL), REPLY).err(),
                Some(Error::InvalidSender)
            );
        }
    }

    #[test]
    fn recipient_limit_is_shared_and_empty_or_ambiguous_lists_fail() {
        for field in [
            "Subject: only",
            "To: ",
            "To: a@b,",
            "Cc: a@-b",
            "Bcc: a@b@c",
            "To: a..b@c",
            "To: a@b; c@d",
        ] {
            let mime = format!("{field}\r\n\r\nbody");
            assert_eq!(
                submit(MailEnvelope {
                    mime: mime.as_bytes(),
                    ..REPLY
                })
                .err(),
                Some(Error::InvalidRecipient)
            );
        }
        let to = "a@b,".repeat(MAX_RECIPIENTS - 3);
        for (bcc, expected) in [
            ("x@y", Ok(MAX_RECIPIENTS)),
            ("x@y,z@w", Err(Error::TooManyRecipients)),
        ] {
            let mime = format!("To: {to}a@b\r\nCc: c@d\r\nBcc: {bcc}\r\n\r\nbody");
            assert_eq!(
                submit(MailEnvelope {
                    mime: mime.as_bytes(),
                    ..REPLY
                })
                .map(|m| m.recipients.len()),
                expected
            );
        }
    }

    #[test]
    fn body_limit_includes_framing_and_quote_expansion() {
        let full = format!("{}\r\n", "a".repeat(510)).repeat(MAX_BODY_BYTES / 512);
        assert_eq!(full.len(), MAX_BODY_BYTES);
        let mime = format!("From: me@example.org\r\nTo: a@example.org\r\n\r\n{full}");
        let request = MailEnvelope {
            mime: mime.as_bytes(),
            ..REPLACE
        };
        let result = submit(request).unwrap();
        assert_eq!(result.mime.split_once("\r\n\r\n").unwrap().1, full);
        assert_eq!(
            submit(MailEnvelope {
                replace_mime: false,
                ..request
            })
            .err(),
            Some(Error::TooLarge)
        );
        let over = format!("{mime}x");
        assert_eq!(
            submit(MailEnvelope {
                mime: over.as_bytes(),
                ..REPLACE
            })
            .err(),
            Some(Error::TooLarge)
        );
        for (text, error) in [
            (&full, Error::TooLarge),
            (&"a".repeat(997), Error::InvalidBody),
        ] {
            let original = SourceMessage {
                text: Some(text),
                ..ORIGINAL
            };
            assert_eq!(
                compose(&mut active(), &DEVICE, KEY, MAILBOX, Some(original), REPLY).err(),
                Some(error)
            );
        }
        for body in ["a\0b", "a\rb", "a\nb", &"a".repeat(999)] {
            let mime = format!("To: a@example.org\r\n\r\n{body}");
            assert_eq!(
                submit(MailEnvelope {
                    mime: mime.as_bytes(),
                    ..REPLY
                })
                .err(),
                Some(Error::InvalidBody)
            );
        }
    }
}
