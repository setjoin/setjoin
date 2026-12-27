//! Wrap one rule-selected delivery using a trusted transport snapshot. Resolve
//! both routes and effective journaling coverage after alias/group expansion.
//! Supply bare ASCII dot-atom addresses with DNS domains. Match the whole
//! address case-insensitively while preserving the original P1 spelling.
//! A denial must stop the operation, never silently exempt mail from journaling.
#![forbid(unsafe_code)]

use crate::journal_wrap_envelope::{
    build_journal_envelope, JournalEnvelope, JournalError, Recipient, MAX_HEADER_BYTES,
    MAX_ORIGINAL_BYTES, MAX_RECIPIENTS,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::ActorId;

pub const MAX_ATTACHMENTS: usize = 250;
pub const MAX_ATTACHMENT_NAME_BYTES: usize = 255;
pub const MAX_ATTACHMENT_METADATA_BYTES: usize = 64 << 10;

/// Directory identity and canonical SMTP address in the same tenant snapshot.
#[derive(Clone, Copy)]
pub struct Mailbox<'a> {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub address: &'a str,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub journal: Mailbox<'a>,
    pub alternate_ndr: Mailbox<'a>,
    /// None for incomplete evidence. Include every applicable journal rule.
    pub alternate_journaled: Option<bool>,
}

/// Disjoint MIME payloads in the original, excluding multipart containers.
/// Names and bare media types are metadata only, never copied into headers.
#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    pub name: &'a str,
    pub media_type: &'a str,
    pub encoded_bytes: usize,
}

#[derive(Clone, Copy)]
pub struct Message<'a> {
    pub tenant_id: i64,
    /// Trusted transport flag, independent of sender-controlled headers.
    pub already_journaled: bool,
    /// Complete delivery list, including Bcc. Convert signed UTC seconds with
    /// a checked conversion to the envelope's unsigned timestamp.
    pub envelope: &'a JournalEnvelope<'a>,
    pub original: &'a [u8],
    /// Complete inventory supplied by the same transport parser.
    pub attachments: &'a [Attachment<'a>],
}

/// Deliver the report only to the journal. Route a delivery failure only to
/// the alternate, never to the original sender. Persist the transport flag
/// on both paths independently of the MIME marker.
#[must_use]
pub struct Report<'a> {
    pub journal: Mailbox<'a>,
    pub alternate_ndr: Mailbox<'a>,
    pub already_journaled: bool,
    pub bytes: Vec<u8>,
}

/// Only these fixed reasons are suitable for logging.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidJournal,
    InvalidAlternate,
    AlternateNotExcluded,
    RoutingLoop,
    InvalidAttachment,
    AttachmentLimit,
    Envelope(JournalError),
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Denial> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

/// Evaluate with live principals from the same request. No queue or I/O effects.
pub fn evaluate<'a>(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    policy: Policy<'a>,
    message: Message<'_>,
) -> Result<Report<'a>, Denial> {
    require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
    if admin.actor() != user.user() || admin.generation() != user.generation() {
        return Err(Denial::Forbidden);
    }
    evaluate_for(
        user.domain_id(),
        |required| admin.require_global_permission(required).is_ok(),
        policy,
        message,
    )
}

fn evaluate_for<'a>(
    tenant: Option<i64>,
    has_global: impl FnOnce(&[&str]) -> bool,
    policy: Policy<'a>,
    message: Message<'_>,
) -> Result<Report<'a>, Denial> {
    let tenant = tenant.filter(|id| *id > 0).ok_or(Denial::Forbidden)?;
    let journal = policy.journal;
    let alternate = policy.alternate_ndr;
    if !has_global(&["compliance.write"])
        || message.tenant_id != tenant
        || journal.tenant_id != tenant
        || alternate.tenant_id != tenant
    {
        return Err(Denial::Forbidden);
    }
    if journal.mailbox_id <= 0 || !valid_mailbox(journal.address) {
        return Err(Denial::InvalidJournal);
    }
    if alternate.mailbox_id <= 0 || !valid_mailbox(alternate.address) {
        return Err(Denial::InvalidAlternate);
    }
    if journal.mailbox_id == alternate.mailbox_id
        || journal.address.eq_ignore_ascii_case(alternate.address)
    {
        return Err(Denial::RoutingLoop);
    }
    if policy.alternate_journaled != Some(false) {
        return Err(Denial::AlternateNotExcluded);
    }
    if message.already_journaled {
        return Err(Denial::Envelope(JournalError::AlreadyJournaled));
    }
    if !(1..=MAX_ORIGINAL_BYTES).contains(&message.original.len()) {
        return Err(Denial::Envelope(JournalError::MessageSize));
    }
    check_headers(message.original)?;
    check_participants(message.envelope, journal.address, alternate.address)?;
    check_attachments(message.attachments, message.original.len())?;

    // The writer enforces the complete serialized P1 budget and checks the
    // top-level X-MS-Journal-Report field independently of transport state.
    let bytes = build_journal_envelope(
        message.envelope,
        message.original,
        message.already_journaled,
    )
    .map_err(Denial::Envelope)?;
    Ok(Report {
        journal,
        alternate_ndr: alternate,
        already_journaled: true,
        bytes,
    })
}

pub(crate) fn valid_mailbox(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return false;
    }
    let Some((_, last)) = domain.rsplit_once('.') else {
        return false;
    };
    // As in forward_target_guard, authz runs the url::Host::parse special-host
    // parser (including IDNA) but permits public IPs. Exclude every numeric
    // ending first, including shortened, octal and hexadecimal IPv4.
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    setjoin_authz::ssrf::valid_url(&format!("https://{domain}"))
}

fn forbidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

// Tighten the writer's header character policy without decoding the binary body.
fn check_headers(original: &[u8]) -> Result<(), Denial> {
    let invalid = Denial::Envelope(JournalError::InvalidHeaders);
    let head = original.get(..MAX_HEADER_BYTES).unwrap_or(original);
    for line in head.split_inclusive(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r\n").ok_or(invalid)?;
        if line.is_empty() {
            return Ok(());
        }
        if line.len() > 998
            || std::str::from_utf8(line)
                .map_err(|_| invalid)?
                .contains(|c| c != '\t' && forbidden_char(c))
        {
            return Err(invalid);
        }
    }
    Err(invalid)
}

pub(crate) fn check_participants(
    envelope: &JournalEnvelope<'_>,
    journal: &str,
    alternate: &str,
) -> Result<(), Denial> {
    if envelope.recipients.is_empty()
        || envelope
            .recipients
            .len()
            .checked_add(envelope.expanded.len())
            .is_none_or(|n| n > MAX_RECIPIENTS)
    {
        return Err(Denial::Envelope(JournalError::RecipientCount));
    }
    let check = |address: &str| {
        if !valid_mailbox(address) {
            return Err(Denial::Envelope(JournalError::InvalidField));
        }
        if address.eq_ignore_ascii_case(journal) || address.eq_ignore_ascii_case(alternate) {
            return Err(Denial::RoutingLoop);
        }
        Ok(())
    };
    check(envelope.sender)?;
    if let Some(delegate) = envelope.on_behalf_of {
        check(delegate)?;
    }
    for &recipient in &envelope.recipients {
        let (Recipient::To(address) | Recipient::Cc(address) | Recipient::Bcc(address)) = recipient;
        check(address)?;
    }
    for expansion in &envelope.expanded {
        if expansion.list.len() > 256 || expansion.list.contains(forbidden_char) {
            return Err(Denial::Envelope(JournalError::InvalidField));
        }
        check(expansion.member)?;
    }
    Ok(())
}

// RFC 6838 restricted names, without parameters.
fn valid_media_type(value: &str) -> bool {
    value.len() <= 255
        && value.split_once('/').is_some_and(|(kind, subtype)| {
            [kind, subtype].iter().all(|token| {
                token.len() <= 127
                    && token
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
            })
        })
}

fn check_attachments(attachments: &[Attachment<'_>], original_bytes: usize) -> Result<(), Denial> {
    if attachments.len() > MAX_ATTACHMENTS {
        return Err(Denial::AttachmentLimit);
    }
    let mut metadata = MAX_ATTACHMENT_METADATA_BYTES;
    let mut payload = original_bytes;
    for file in attachments {
        if !(1..=MAX_ATTACHMENT_NAME_BYTES).contains(&file.name.len())
            || file.name.trim().is_empty()
            || file.name.contains(forbidden_char)
            || !valid_media_type(file.media_type)
        {
            return Err(Denial::InvalidAttachment);
        }
        metadata = metadata
            .checked_sub(file.name.len())
            .and_then(|n| n.checked_sub(file.media_type.len()))
            .ok_or(Denial::AttachmentLimit)?;
        payload = payload
            .checked_sub(file.encoded_bytes)
            .ok_or(Denial::AttachmentLimit)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal_wrap_envelope::{parse_journal_envelope, Expansion};

    const POLICY: Policy<'static> = Policy {
        journal: Mailbox {
            tenant_id: 7,
            mailbox_id: 11,
            address: "archive@example.test",
        },
        alternate_ndr: Mailbox {
            tenant_id: 7,
            mailbox_id: 12,
            address: "failures@example.test",
        },
        alternate_journaled: Some(false),
    };
    const FILE: Attachment<'static> = Attachment {
        name: "notes.txt",
        media_type: "text/plain",
        encoded_bytes: 3,
    };
    const ORIGINAL: &[u8] = b"Subject: notes\r\n\r\nX-MS-Journal-Report:\r\n\tabc\xff";

    fn envelope() -> JournalEnvelope<'static> {
        JournalEnvelope {
            sender: "sender@example.test",
            message_id: "<mid@example.test>",
            recipients: vec![
                Recipient::To("Team@example.test"),
                Recipient::Cc("copy@example.test"),
                Recipient::Bcc("blind@example.test"),
            ],
            expanded: vec![Expansion {
                list: "Team",
                member: "blind@example.test",
            }],
            on_behalf_of: None,
            timestamp_unix: 0,
        }
    }

    fn message<'a>(envelope: &'a JournalEnvelope<'a>) -> Message<'a> {
        Message {
            tenant_id: 7,
            already_journaled: false,
            envelope,
            original: ORIGINAL,
            attachments: &[FILE],
        }
    }

    fn writer(required: &[&str]) -> bool {
        required == ["compliance.write"]
    }

    fn wrap<'a>(policy: Policy<'a>, msg: Message<'_>) -> Result<Report<'a>, Denial> {
        evaluate_for(Some(7), writer, policy, msg)
    }

    #[test]
    fn confidential_report_has_one_destination_and_separate_failure_route() -> Result<(), Denial> {
        let input = envelope();
        let report = wrap(POLICY, message(&input))?;
        assert!(report.already_journaled);
        assert_eq!(report.journal.mailbox_id, 11);
        assert_eq!(report.alternate_ndr.mailbox_id, 12);
        let (parsed, raw) = parse_journal_envelope(&report.bytes).map_err(Denial::Envelope)?;
        assert!(parsed == input);
        assert_eq!(raw, ORIGINAL);
        Ok(())
    }

    #[test]
    fn only_direct_global_writers_in_the_same_tenant() {
        let actor = ActorId::new(1).unwrap();
        assert_eq!(require_direct_user(false, None, None), Ok(()));
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(actor), None),
            (false, None, Some("grant")),
            (false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, grant),
                Err(Denial::Forbidden)
            );
        }
        let input = envelope();
        let mut msg = message(&input);
        msg.already_journaled = true;
        for tenant in [None, Some(-1), Some(0), Some(8)] {
            assert_eq!(
                evaluate_for(tenant, writer, POLICY, msg).err(),
                Some(Denial::Forbidden)
            );
        }
        assert_eq!(
            evaluate_for(Some(7), |_| false, POLICY, msg).err(),
            Some(Denial::Forbidden)
        );
        let mut wrong = POLICY;
        wrong.journal.tenant_id = 8;
        assert_eq!(wrap(wrong, msg).err(), Some(Denial::Forbidden));
        wrong = POLICY;
        wrong.alternate_ndr.tenant_id = 8;
        assert_eq!(wrap(wrong, msg).err(), Some(Denial::Forbidden));
        msg.tenant_id = 8;
        assert_eq!(wrap(POLICY, msg).err(), Some(Denial::Forbidden));
    }

    #[test]
    fn rejects_transport_loops_and_conflicting_top_level_markers() -> Result<(), Denial> {
        let input = envelope();
        let mut msg = message(&input);
        let report = wrap(POLICY, msg)?;
        msg.already_journaled = true;
        assert_eq!(
            wrap(POLICY, msg).err(),
            Some(Denial::Envelope(JournalError::AlreadyJournaled))
        );
        msg.already_journaled = false;
        for original in [
            report.bytes.as_slice(),
            b"Subject: test\r\nx-mS-JOURNAL-report: forged\r\n\r\n",
            b"X-MS-Journal-Report:\r\n\r\n",
        ] {
            msg.original = original;
            assert_eq!(
                wrap(POLICY, msg).err(),
                Some(Denial::Envelope(JournalError::UnexpectedJournalHeader))
            );
        }
        Ok(())
    }

    #[test]
    fn alternate_requires_positive_exclusion_evidence_and_distinct_identity() {
        let input = envelope();
        let msg = message(&input);
        for alternate_journaled in [None, Some(true)] {
            let policy = Policy {
                alternate_journaled,
                ..POLICY
            };
            assert_eq!(
                wrap(
                    policy,
                    Message {
                        already_journaled: true,
                        ..msg
                    }
                )
                .err(),
                Some(Denial::AlternateNotExcluded)
            );
        }
        let mut policy = POLICY;
        policy.alternate_ndr.mailbox_id = policy.journal.mailbox_id;
        assert_eq!(wrap(policy, msg).err(), Some(Denial::RoutingLoop));
        policy = POLICY;
        policy.alternate_ndr.address = "ArCHive@EXAMPLE.test";
        assert_eq!(wrap(policy, msg).err(), Some(Denial::RoutingLoop));
        policy.alternate_ndr.mailbox_id = 0;
        assert_eq!(wrap(policy, msg).err(), Some(Denial::InvalidAlternate));
        policy = POLICY;
        policy.journal.mailbox_id = -1;
        assert_eq!(wrap(policy, msg).err(), Some(Denial::InvalidJournal));
    }

    #[test]
    fn bare_dns_mailboxes_only_and_denials_do_not_echo_input() {
        let input = envelope();
        let msg = message(&input);
        assert!(valid_mailbox("user+alerts@xn--bcher-kva.test"));
        for bad in [
            "",
            "user",
            "user@localhost",
            "a..b@example.test",
            "a@b@example.test",
            "user@8.8.8.8",
            "user@0x8.0X8.0x8.0X8",
            "user@8.0x080808",
            "user@010.010.010.010",
            "user@0x08080808",
            "user@[::1]",
            "user@xn--a.test",
            "user@xn--.test",
            "user@-bad.test",
            "user@bad.test.",
            "user@bad..test",
            "user@bad%2etest",
            "Private <user@example.test>",
            "user@example.test\r\nBcc: hidden@example.test",
            "user@\u{202e}example.test",
            "user@example.test\t",
        ] {
            let mut policy = POLICY;
            policy.alternate_ndr.address = bad;
            let denial = wrap(policy, msg).err();
            assert_eq!(format!("{denial:?}"), "Some(InvalidAlternate)");
            policy = POLICY;
            policy.journal.address = bad;
            assert_eq!(wrap(policy, msg).err(), Some(Denial::InvalidJournal));
        }
        assert!(!valid_mailbox(&format!("{}@example.test", "a".repeat(65))));
        assert!(!valid_mailbox(&format!("a@{}.test", "a".repeat(64))));
    }

    #[test]
    fn neither_route_may_participate_in_the_original_delivery() {
        for address in ["ARCHIVE@example.test", "Failures@EXAMPLE.TEST"] {
            for slot in 0..4 {
                let mut input = envelope();
                match slot {
                    0 => input.sender = address,
                    1 => input.on_behalf_of = Some(address),
                    2 => input.recipients.push(Recipient::Bcc(address)),
                    _ => input.expanded[0].member = address,
                }
                assert_eq!(
                    wrap(POLICY, message(&input)).err(),
                    Some(Denial::RoutingLoop)
                );
            }
        }
    }

    #[test]
    fn rejects_header_and_metadata_controls_without_scanning_the_body() {
        for control in [
            "\0", "\t", "\r\n\t", "\r", "\n", "\u{061c}", "\u{200f}", "\u{2028}", "\u{2029}",
            "\u{202e}", "\u{2066}",
        ] {
            let text = format!("private{control}name");
            let raw = format!("Subject: {text}\r\n\r\nbody\0");
            let mut input = envelope();
            let mut msg = message(&input);
            msg.original = raw.as_bytes();
            let result = wrap(POLICY, msg);
            if matches!(control, "\t" | "\r\n\t") {
                assert!(result.is_ok(), "header whitespace {control:?}");
            } else {
                assert_eq!(
                    result.err(),
                    Some(Denial::Envelope(JournalError::InvalidHeaders)),
                    "header control {control:?}"
                );
            }
            let files = [Attachment {
                name: &text,
                ..FILE
            }];
            assert_eq!(
                wrap(
                    POLICY,
                    Message {
                        attachments: &files,
                        ..message(&input)
                    }
                )
                .err(),
                Some(Denial::InvalidAttachment)
            );
            input.expanded[0].list = &text;
            assert_eq!(
                wrap(POLICY, message(&input)).err(),
                Some(Denial::Envelope(JournalError::InvalidField))
            );
        }
    }

    #[test]
    fn counts_every_delivery_and_expansion_before_serialization() {
        let mut input = envelope();
        input.recipients.clear();
        let limit = Some(Denial::Envelope(JournalError::RecipientCount));
        assert_eq!(wrap(POLICY, message(&input)).err(), limit);
        input.recipients = vec![Recipient::Bcc("blind@example.test"); MAX_RECIPIENTS - 1];
        assert!(wrap(POLICY, message(&input)).is_ok());
        input.recipients.push(Recipient::To("BLIND@example.test"));
        assert_eq!(wrap(POLICY, message(&input)).err(), limit);
        input = envelope();
        input.timestamp_unix = u64::MAX;
        assert_eq!(
            wrap(POLICY, message(&input)).err(),
            Some(Denial::Envelope(JournalError::InvalidField))
        );
    }

    #[test]
    fn attachment_budgets_cover_counts_metadata_and_payload_overflow() {
        let limit = Err(Denial::AttachmentLimit);
        assert_eq!(check_attachments(&[], 0), Ok(()));
        assert_eq!(
            check_attachments(&[FILE; MAX_ATTACHMENTS], MAX_ATTACHMENTS * 3),
            Ok(())
        );
        assert_eq!(
            check_attachments(&[FILE; MAX_ATTACHMENTS + 1], MAX_ORIGINAL_BYTES),
            limit
        );
        assert_eq!(check_attachments(&[FILE, FILE], 5), limit);
        let huge = Attachment {
            encoded_bytes: usize::MAX,
            ..FILE
        };
        assert_eq!(check_attachments(&[FILE, huge], MAX_ORIGINAL_BYTES), limit);
        let name = "a".repeat(MAX_ATTACHMENT_NAME_BYTES);
        let long = Attachment {
            name: &name,
            ..FILE
        };
        assert_eq!(
            check_attachments(&[long; MAX_ATTACHMENTS], MAX_ORIGINAL_BYTES),
            limit
        );
        for bad in [
            Attachment { name: "", ..FILE },
            Attachment {
                name: &"x".repeat(MAX_ATTACHMENT_NAME_BYTES + 1),
                ..FILE
            },
            Attachment {
                media_type: "text/plain\r\nX: bad",
                ..FILE
            },
            Attachment {
                media_type: "text/",
                ..FILE
            },
        ] {
            assert_eq!(
                check_attachments(&[bad], 10),
                Err(Denial::InvalidAttachment)
            );
        }
    }
}
