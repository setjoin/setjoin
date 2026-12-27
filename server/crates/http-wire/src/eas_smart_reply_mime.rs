//! Compose a decoded ActiveSync SmartReply or SmartForward. This profile
//! accepts single-part UTF-8 plain text, CRLF lines and bare SMTP addresses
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
/// Includes server-added text, quote prefixes and CRLFs.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_LINE_BYTES: usize = 998;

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

/// From the current mailbox lookup. Supply only the decoded plain-text body,
/// without original headers or attachments. ReplaceMime needs only metadata.
#[derive(Clone, Copy)]
pub struct SourceMessage<'a> {
    pub owner: Owner,
    pub source: Source<'a>,
    pub text: Option<&'a str>,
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
    let mut mime = headers.render(mailbox.sender)?;
    let limit = mime
        .len()
        .checked_add(MAX_BODY_BYTES)
        .ok_or(Error::TooLarge)?
        .min(MAX_MIME_BYTES);
    append_text(&mut mime, limit, "", body)?;
    if !request.replace_mime {
        let text = original
            .text
            .filter(|s| !s.is_empty())
            .ok_or(Error::InvalidBody)?;
        append_text(&mut mime, limit, "", separator)?;
        append_text(&mut mime, limit, prefix, text)?;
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
    // MailEnvelope already checked framing, field syntax, controls and
    // folding. Close the address block before any free-form subject text.
    fn parse(raw: &'a str) -> Result<Self, Error> {
        let mut fields = Self::default();
        for line in raw.split("\r\n") {
            let (name, value) = line.split_once(':').ok_or(Error::InvalidHeader)?;
            let slot = match name.to_ascii_lowercase().as_str() {
                "from" if fields.subject.is_none() => &mut fields.from,
                "to" if fields.subject.is_none() => &mut fields.to,
                "cc" if fields.subject.is_none() => &mut fields.cc,
                "bcc" if fields.subject.is_none() => &mut fields.bcc,
                "subject" => &mut fields.subject,
                "mime-version" => &mut fields.version,
                "content-type" => &mut fields.content_type,
                "content-transfer-encoding" => &mut fields.encoding,
                _ => return Err(Error::InvalidHeader),
            };
            if slot.is_some()
                || value.contains(['\t', '\u{061c}', '\u{200e}', '\u{200f}'])
                || value
                    .contains(|c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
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
        if let Some(value) = self.encoding {
            if !(value.eq_ignore_ascii_case("8bit")
                || (value.eq_ignore_ascii_case("7bit") && body.is_ascii()))
            {
                return Err(Error::InvalidHeader);
            }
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

    fn render(&self, sender: &str) -> Result<String, Error> {
        let mut mime = String::new();
        for (name, value) in [
            ("From", Some(sender)),
            ("To", self.to),
            ("Cc", self.cc),
            ("Subject", self.subject),
            ("MIME-Version", Some("1.0")),
            ("Content-Type", Some("text/plain; charset=utf-8")),
            ("Content-Transfer-Encoding", Some("8bit")),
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
        mime.push_str("\r\n");
        if mime.len() > MAX_HEADER_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(mime)
    }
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
    fn replacement_requires_a_complete_message_and_never_copies_source_text() {
        for command in [MailCommand::SmartReply, MailCommand::SmartForward] {
            let request = MailEnvelope { command, ..REPLACE };
            for text in [None, ORIGINAL.text] {
                let original = SourceMessage { text, ..ORIGINAL };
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
