//! MS-OXOMSG preflight for one ordinary RopSubmitMessage (0x32).
//! The ROP only identifies the open message and supplies SubmitFlags. Resolve
//! the handle in the authenticated session and read the message under the same
//! lock as the live grants and policy. Recheck authority at delivery, including
//! retries and deferred sends. The reducer owns the actual send and Sent writes.
#![forbid(unsafe_code)]

use crate::mapi_rop_codec::PropertyValue;

pub const ROP_SUBMIT_MESSAGE: u8 = 0x32;
/// Local ceilings match SMTP submission and JMAP maxDelayedSend.
pub const MAX_RECIPIENTS: usize = 1_000;
pub const MAX_DELAY_SECONDS: u32 = 31_536_000;
pub const MAX_ADDRESS_BYTES: usize = 254;
/// Count inline parts too. The count and logical message limits match Email/set.
pub const MAX_ATTACHMENTS: usize = 100;
pub const MAX_ATTACHMENT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_FILENAME_BYTES: usize = 255;

const TICKS_PER_SECOND: u64 = 10_000_000;
/// Last 100 ns tick of 9999-12-31 UTC, measured from 1601-01-01 UTC.
const LAST_FILETIME: u64 = 2_650_467_743_999_999_999;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidRequest,
    UnsupportedSubmitFlags,
    WrongHandle,
    InvalidMailbox,
    WrongMailbox,
    SendAsDenied,
    SendOnBehalfDenied,
    InvalidOriginator,
    WrongOriginator,
    NoRecipients,
    TooManyRecipients,
    InvalidRecipient,
    TooManyAttachments,
    AttachmentTooLarge,
    MessageTooLarge,
    InvalidFilename,
    DigestMismatch,
    InvalidClock,
    InvalidDeferredSendTime,
    NotInFuture,
    DelayTooLong,
    InvalidSensitivity,
    SensitivityTooLow,
    EncryptionRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendMode {
    Owner,
    SendAs,
    SendOnBehalf,
}

/// Live rights of the authenticated actor for exactly one represented mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxRights {
    pub mailbox_id: i64,
    /// Controls mailbox access only. Never satisfies a send permission.
    pub full_access: bool,
    pub send_as: bool,
    pub send_on_behalf: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SentCopyPolicy {
    #[default]
    Both,
    SenderOnly,
    SharedOnly,
}

/// Local policy orders the four PidTagSensitivity values by their wire codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sensitivity {
    Normal,
    Personal,
    Private,
    CompanyConfidential,
}

/// Trusted inputs for the selected mailbox and send mode. A zero delay limit
/// disables scheduling. A zero recipient limit blocks all submissions.
pub struct SubmitPolicy {
    pub max_recipients: usize,
    pub max_delay_seconds: u32,
    pub minimum_sensitivity: Sensitivity,
    /// Some(Normal) requires encryption for every message.
    pub encrypt_from: Option<Sensitivity>,
    pub sent_copy: SentCopyPolicy,
}

/// Server evidence for this open message. Never take rights, sender identity,
/// clock or encryption status from client-controlled message properties.
pub struct SubmitContext<'a> {
    pub logon_id: u8,
    pub input_handle_index: u8,
    /// Personal mailbox of the authenticated actor, distinct from the user ID.
    pub sender_mailbox_id: i64,
    /// Live directory identities of the actor and the represented mailbox.
    pub actor_address: &'a str,
    pub represented_address: &'a str,
    pub rights: MailboxRights,
    pub policy: SubmitPolicy,
    pub now_utc_filetime: u64,
    pub encryption_verified: bool,
}

/// Immutable bytes and the expected content address from the staging record.
/// The adapter must recompute SHA-256 after preflight and before dispatch.
#[derive(Clone, Copy)]
pub struct StagedAttachment<'a> {
    pub filename: &'a str,
    pub content: &'a [u8],
    pub sha256: [u8; 32],
}

/// Snapshot of the resolved message. Use bare SMTP addresses after directory
/// resolution. None means a property is absent. Preserve failed property reads
/// as Error or Unavailable so they cannot silently select a default.
pub struct Message<'a> {
    pub represented_mailbox_id: i64,
    pub mode: SendMode,
    /// Exactly one From and at most one Sender. Reject duplicate properties
    /// during resolution. Only a genuinely absent Sender maps to None.
    pub from: &'a str,
    pub sender: Option<&'a str>,
    pub to: &'a [&'a str],
    pub cc: &'a [&'a str],
    pub bcc: &'a [&'a str],
    /// Resolved header, body and framing bytes excluding staged file payloads.
    pub non_attachment_content: &'a [u8],
    pub attachments: &'a [StagedAttachment<'a>],
    /// PidTagDeferredSendTime (0x3FEF0040), UTC FILETIME.
    pub deferred_send_time: Option<&'a PropertyValue<'a>>,
    /// PidTagSensitivity (0x00360003), PtypInteger32.
    pub sensitivity: Option<&'a PropertyValue<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SubmitPlan {
    pub mode: SendMode,
    pub recipient_count: usize,
    pub sensitivity: Sensitivity,
    /// None requests immediate delivery.
    pub deferred_send_time_utc: Option<u64>,
    /// One Sent reference per distinct mailbox, sharing the same message bytes.
    pub sent_mailbox_ids: Vec<i64>,
}

/// Validate exactly one unframed request against its resolved message.
/// Only normal submission is supported. Reject special processing flags
/// instead of silently dropping their semantics.
pub fn validate_submit_message(
    request: &[u8],
    message: &Message<'_>,
    context: &SubmitContext<'_>,
) -> Result<SubmitPlan, Error> {
    let &[ROP_SUBMIT_MESSAGE, logon_id, index, flags] = request else {
        return Err(Error::InvalidRequest);
    };
    if flags != 0 {
        return Err(Error::UnsupportedSubmitFlags);
    }
    if logon_id != context.logon_id || index != context.input_handle_index {
        return Err(Error::WrongHandle);
    }

    let sender = context.sender_mailbox_id;
    let represented = message.represented_mailbox_id;
    let rights = context.rights;
    if sender <= 0 || represented <= 0 || rights.mailbox_id <= 0 {
        return Err(Error::InvalidMailbox);
    }
    if represented != rights.mailbox_id {
        return Err(Error::WrongMailbox);
    }
    match message.mode {
        SendMode::Owner if sender != represented => return Err(Error::WrongMailbox),
        SendMode::SendAs if !rights.send_as => return Err(Error::SendAsDenied),
        SendMode::SendOnBehalf if !rights.send_on_behalf => return Err(Error::SendOnBehalfDenied),
        SendMode::Owner | SendMode::SendAs | SendMode::SendOnBehalf => {}
    }

    validate_originator(message, context)?;
    let policy = &context.policy;
    let recipient_count = validate_recipients(message, policy.max_recipients)?;
    validate_attachments(message)?;
    let deferred_send_time_utc = validate_deferred_send(
        message.deferred_send_time,
        context.now_utc_filetime,
        policy.max_delay_seconds,
    )?;
    let sensitivity = match message.sensitivity {
        None | Some(PropertyValue::PtypInteger32(0)) => Sensitivity::Normal,
        Some(PropertyValue::PtypInteger32(1)) => Sensitivity::Personal,
        Some(PropertyValue::PtypInteger32(2)) => Sensitivity::Private,
        Some(PropertyValue::PtypInteger32(3)) => Sensitivity::CompanyConfidential,
        _ => return Err(Error::InvalidSensitivity),
    };
    if sensitivity < policy.minimum_sensitivity {
        return Err(Error::SensitivityTooLow);
    }
    if policy
        .encrypt_from
        .is_some_and(|floor| sensitivity >= floor)
        && !context.encryption_verified
    {
        return Err(Error::EncryptionRequired);
    }

    let sent_mailbox_ids = match policy.sent_copy {
        SentCopyPolicy::Both if sender != represented => vec![sender, represented],
        SentCopyPolicy::Both | SentCopyPolicy::SenderOnly => vec![sender],
        SentCopyPolicy::SharedOnly => vec![represented],
    };
    Ok(SubmitPlan {
        mode: message.mode,
        recipient_count,
        sensitivity,
        deferred_send_time_utc,
        sent_mailbox_ids,
    })
}

fn same_address(left: &str, right: &str) -> bool {
    let (Some((local, domain)), Some((other_local, other_domain))) =
        (left.split_once('@'), right.split_once('@'))
    else {
        return false;
    };
    local == other_local && domain.eq_ignore_ascii_case(other_domain)
}

fn validate_originator(message: &Message<'_>, context: &SubmitContext<'_>) -> Result<(), Error> {
    let actor = context.actor_address;
    let represented = context.represented_address;
    if !valid_address(actor)
        || !valid_address(represented)
        || !valid_address(message.from)
        || message.sender.is_some_and(|sender| !valid_address(sender))
    {
        return Err(Error::InvalidOriginator);
    }
    let own = context.sender_mailbox_id == message.represented_mailbox_id;
    if own != same_address(actor, represented) || !same_address(message.from, represented) {
        return Err(Error::WrongOriginator);
    }
    let matches_mode = match message.mode {
        SendMode::Owner | SendMode::SendAs => message
            .sender
            .is_none_or(|sender| same_address(sender, represented)),
        SendMode::SendOnBehalf => {
            !own && message
                .sender
                .is_some_and(|sender| same_address(sender, actor))
        }
    };
    if !matches_mode {
        return Err(Error::WrongOriginator);
    }
    Ok(())
}

fn add_attachment_bytes(total: usize, size: usize) -> Result<usize, Error> {
    if size > MAX_ATTACHMENT_BYTES {
        return Err(Error::AttachmentTooLarge);
    }
    total
        .checked_add(size)
        .filter(|&bytes| bytes <= MAX_MESSAGE_BYTES)
        .ok_or(Error::MessageTooLarge)
}

fn validate_attachments(message: &Message<'_>) -> Result<(), Error> {
    if message.attachments.len() > MAX_ATTACHMENTS {
        return Err(Error::TooManyAttachments);
    }
    let mut total = message.non_attachment_content.len();
    if total > MAX_MESSAGE_BYTES {
        return Err(Error::MessageTooLarge);
    }
    for file in message.attachments {
        total = add_attachment_bytes(total, file.content.len())?;
        let name = file.filename;
        if name.is_empty()
            || name.len() > MAX_FILENAME_BYTES
            || name.trim() != name
            || name.ends_with('.')
            || name.contains(['/', '\\', ':', '\u{2028}', '\u{2029}'])
            || name.contains(char::is_control)
        {
            return Err(Error::InvalidFilename);
        }
    }
    Ok(())
}

fn validate_recipients(message: &Message<'_>, limit: usize) -> Result<usize, Error> {
    let count = message
        .to
        .len()
        .checked_add(message.cc.len())
        .and_then(|n| n.checked_add(message.bcc.len()))
        .ok_or(Error::TooManyRecipients)?;
    if count == 0 {
        return Err(Error::NoRecipients);
    }
    if count > limit.min(MAX_RECIPIENTS) {
        return Err(Error::TooManyRecipients);
    }
    for address in message.to.iter().chain(message.cc).chain(message.bcc) {
        if !valid_address(address) {
            return Err(Error::InvalidRecipient);
        }
    }
    Ok(count)
}

// ASCII dot-atom and DNS labels only. Bound the whole path before scanning.
fn valid_address(address: &str) -> bool {
    if address.len() > MAX_ADDRESS_BYTES {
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
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_\x60{|}~".contains(&b))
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
}

fn validate_deferred_send(
    value: Option<&PropertyValue<'_>>,
    now: u64,
    limit_seconds: u32,
) -> Result<Option<u64>, Error> {
    if !(1..=LAST_FILETIME).contains(&now) {
        return Err(Error::InvalidClock);
    }
    let Some(value) = value else {
        return Ok(None);
    };
    let PropertyValue::PtypTime(at) = *value else {
        return Err(Error::InvalidDeferredSendTime);
    };
    if !(1..=LAST_FILETIME).contains(&at) {
        return Err(Error::InvalidDeferredSendTime);
    }
    let delay = at
        .checked_sub(now)
        .filter(|&d| d > 0)
        .ok_or(Error::NotInFuture)?;
    let limit = u64::from(limit_seconds.min(MAX_DELAY_SECONDS))
        .checked_mul(TICKS_PER_SECOND)
        .ok_or(Error::DelayTooLong)?;
    if delay > limit {
        return Err(Error::DelayTooLong);
    }
    Ok(Some(at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use PropertyValue::{PtypInteger32, PtypTime};

    const ROP: &[u8] = &[0x32, 7, 2, 0];
    const NOW: u64 = 134_000_000_000_000_000;
    const ADDRESS: &str = "a.b+tag@mx-1.example.test";
    const ACTOR: &str = "actor@example.test";
    const SHARED: &str = "shared@example.test";

    fn context() -> SubmitContext<'static> {
        SubmitContext {
            logon_id: 7,
            input_handle_index: 2,
            sender_mailbox_id: 11,
            actor_address: ACTOR,
            represented_address: SHARED,
            rights: MailboxRights {
                mailbox_id: 22,
                full_access: false,
                send_as: true,
                send_on_behalf: false,
            },
            policy: SubmitPolicy {
                max_recipients: MAX_RECIPIENTS,
                max_delay_seconds: MAX_DELAY_SECONDS,
                minimum_sensitivity: Sensitivity::Normal,
                encrypt_from: Some(Sensitivity::Private),
                sent_copy: SentCopyPolicy::default(),
            },
            now_utc_filetime: NOW,
            encryption_verified: false,
        }
    }

    fn message() -> Message<'static> {
        Message {
            represented_mailbox_id: 22,
            mode: SendMode::SendAs,
            from: SHARED,
            sender: None,
            to: &[ADDRESS],
            cc: &[],
            bcc: &[],
            non_attachment_content: b"body",
            attachments: &[],
            deferred_send_time: None,
            sensitivity: None,
        }
    }

    #[test]
    fn exact_ordinary_request_for_resolved_handle_only() {
        let check = |bytes: &[u8]| validate_submit_message(bytes, &message(), &context());
        for end in 0..ROP.len() {
            assert_eq!(check(&ROP[..end]), Err(Error::InvalidRequest));
        }
        assert_eq!(check(&[0x33, 7, 2, 0]), Err(Error::InvalidRequest));
        assert_eq!(check(&[0x32, 7, 2, 0, 0]), Err(Error::InvalidRequest));
        assert_eq!(check(&[0x32, 8, 2, 0]), Err(Error::WrongHandle));
        assert_eq!(check(&[0x32, 7, 1, 0]), Err(Error::WrongHandle));
        for flags in 1..=u8::MAX {
            assert_eq!(
                check(&[0x32, 7, 2, flags]),
                Err(Error::UnsupportedSubmitFlags)
            );
        }
        assert_eq!(
            check(ROP),
            Ok(SubmitPlan {
                mode: SendMode::SendAs,
                recipient_count: 1,
                sensitivity: Sensitivity::Normal,
                deferred_send_time_utc: None,
                sent_mailbox_ids: vec![11, 22],
            })
        );
    }

    #[test]
    fn only_the_matching_live_send_grant_counts() {
        let mut ctx = context();
        for full_access in [false, true] {
            for send_as in [false, true] {
                for send_on_behalf in [false, true] {
                    ctx.rights = MailboxRights {
                        mailbox_id: 22,
                        full_access,
                        send_as,
                        send_on_behalf,
                    };
                    for (mode, allowed, denial) in [
                        (SendMode::SendAs, send_as, Error::SendAsDenied),
                        (
                            SendMode::SendOnBehalf,
                            send_on_behalf,
                            Error::SendOnBehalfDenied,
                        ),
                        (SendMode::Owner, false, Error::WrongMailbox),
                    ] {
                        let msg = Message {
                            mode,
                            sender: (mode == SendMode::SendOnBehalf).then_some(ACTOR),
                            ..message()
                        };
                        let result = validate_submit_message(ROP, &msg, &ctx);
                        if allowed {
                            assert_eq!(result.map(|p| p.mode), Ok(mode));
                        } else {
                            assert_eq!(result, Err(denial));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn full_access_alone_cannot_send_as_the_represented_mailbox() {
        let mut ctx = context();
        ctx.rights.full_access = true;
        ctx.rights.send_as = false;
        assert_eq!(
            validate_submit_message(ROP, &message(), &ctx),
            Err(Error::SendAsDenied)
        );
    }

    #[test]
    fn originators_must_match_the_requested_mode_even_with_both_grants() {
        let mut ctx = context();
        ctx.rights.send_on_behalf = true;
        for (mode, from, sender) in [
            (SendMode::SendAs, SHARED, Some(ACTOR)),
            (SendMode::SendAs, ACTOR, None),
            (SendMode::SendAs, "Shared@example.test", None),
            (SendMode::SendOnBehalf, SHARED, None),
            (SendMode::SendOnBehalf, SHARED, Some(SHARED)),
            (SendMode::SendOnBehalf, SHARED, Some(ADDRESS)),
            (SendMode::SendOnBehalf, ADDRESS, Some(ACTOR)),
        ] {
            let msg = Message {
                mode,
                from,
                sender,
                ..message()
            };
            assert_eq!(
                validate_submit_message(ROP, &msg, &ctx),
                Err(Error::WrongOriginator)
            );
        }
        for bad in [
            "",
            " ",
            "a@x.test\r\nBcc:b@y.test",
            "a@x.test\0",
            "a@x.test,b@y.test",
        ] {
            for msg in [
                Message {
                    from: bad,
                    ..message()
                },
                Message {
                    sender: Some(bad),
                    ..message()
                },
            ] {
                assert_eq!(
                    validate_submit_message(ROP, &msg, &ctx),
                    Err(Error::InvalidOriginator)
                );
            }
        }
        let mut msg = message();
        msg.sender = Some("shared@EXAMPLE.TEST");
        assert!(validate_submit_message(ROP, &msg, &ctx).is_ok());
        ctx.actor_address = SHARED;
        assert_eq!(
            validate_submit_message(ROP, &msg, &ctx),
            Err(Error::WrongOriginator)
        );
    }

    const FILE: StagedAttachment<'static> = StagedAttachment {
        filename: "report.pdf",
        content: b"x",
        sha256: [0; 32],
    };

    #[test]
    fn attachment_count_and_logical_bytes_include_every_part() {
        let check = |attachments: &[StagedAttachment<'_>]| {
            let msg = Message {
                attachments,
                ..message()
            };
            validate_submit_message(ROP, &msg, &context()).map(|_| ())
        };
        assert_eq!(check(&[FILE; MAX_ATTACHMENTS]), Ok(()));
        assert_eq!(
            check(&[FILE; MAX_ATTACHMENTS + 1]),
            Err(Error::TooManyAttachments)
        );

        let bytes = vec![0; MAX_MESSAGE_BYTES + 1];
        let oversized = Message {
            non_attachment_content: &bytes,
            ..message()
        };
        assert_eq!(
            validate_submit_message(ROP, &oversized, &context()),
            Err(Error::MessageTooLarge)
        );
        let file = |size: usize| StagedAttachment {
            content: &bytes[..size],
            ..FILE
        };
        assert_eq!(
            check(&[file(MAX_ATTACHMENT_BYTES + 1)]),
            Err(Error::AttachmentTooLarge)
        );
        let first = file(MAX_ATTACHMENT_BYTES);
        let rest =
            MAX_MESSAGE_BYTES - MAX_ATTACHMENT_BYTES - message().non_attachment_content.len();
        assert_eq!(check(&[first, file(rest)]), Ok(()));
        assert_eq!(check(&[first, file(rest + 1)]), Err(Error::MessageTooLarge));
        assert_eq!(
            add_attachment_bytes(usize::MAX, 1),
            Err(Error::MessageTooLarge)
        );
        assert_eq!(
            add_attachment_bytes(0, usize::MAX),
            Err(Error::AttachmentTooLarge)
        );
    }

    #[test]
    fn filenames_are_bounded_single_components_on_both_platforms() {
        let check = |filename: &str| {
            let msg = Message {
                attachments: &[StagedAttachment { filename, ..FILE }],
                ..message()
            };
            validate_submit_message(ROP, &msg, &context()).map(|_| ())
        };
        for name in [
            "",
            "  ",
            ".",
            "..",
            "../a",
            r"..\a",
            "a/b",
            r"C:\a",
            "C:a",
            "a:stream",
            "a\r\nBcc: x",
            "a\0b",
            "a\tb",
            "a\u{85}b",
            "a\u{2028}b",
            "a. ",
        ] {
            assert_eq!(check(name), Err(Error::InvalidFilename));
        }
        assert_eq!(check(&"a".repeat(MAX_FILENAME_BYTES)), Ok(()));
        assert_eq!(
            check(&"a".repeat(MAX_FILENAME_BYTES + 1)),
            Err(Error::InvalidFilename)
        );
        assert_eq!(check("report..final.pdf"), Ok(()));
    }

    #[test]
    fn cannot_retarget_a_grant_or_use_invalid_mailbox_ids() {
        let mut ctx = context();
        let mut msg = message();
        msg.represented_mailbox_id = 33;
        assert_eq!(
            validate_submit_message(ROP, &msg, &ctx),
            Err(Error::WrongMailbox)
        );
        for id in [0, -1] {
            msg.represented_mailbox_id = id;
            assert_eq!(
                validate_submit_message(ROP, &msg, &ctx),
                Err(Error::InvalidMailbox)
            );
            ctx.sender_mailbox_id = id;
            assert_eq!(
                validate_submit_message(ROP, &message(), &ctx),
                Err(Error::InvalidMailbox)
            );
            ctx = context();
        }
    }

    #[test]
    fn sent_destinations_are_unique_and_never_grant_authority() -> Result<(), Error> {
        let mut ctx = context();
        for (policy, ids) in [
            (SentCopyPolicy::Both, &[11, 22][..]),
            (SentCopyPolicy::SenderOnly, &[11][..]),
            (SentCopyPolicy::SharedOnly, &[22][..]),
        ] {
            ctx.policy.sent_copy = policy;
            for mode in [SendMode::SendAs, SendMode::SendOnBehalf] {
                ctx.rights.send_on_behalf = true;
                let msg = Message {
                    mode,
                    sender: (mode == SendMode::SendOnBehalf).then_some(ACTOR),
                    ..message()
                };
                let plan = validate_submit_message(ROP, &msg, &ctx)?;
                assert_eq!(plan.sent_mailbox_ids, ids);
            }
            let mut own = context();
            own.policy.sent_copy = policy;
            own.sender_mailbox_id = 22;
            own.actor_address = SHARED;
            own.rights.send_as = false;
            let msg = Message {
                mode: SendMode::Owner,
                ..message()
            };
            assert_eq!(
                validate_submit_message(ROP, &msg, &own)?.sent_mailbox_ids,
                [22]
            );
            assert_eq!(
                validate_submit_message(ROP, &message(), &own),
                Err(Error::SendAsDenied)
            );
            own.rights.send_as = true;
            assert_eq!(
                validate_submit_message(ROP, &message(), &own)?.sent_mailbox_ids,
                [22]
            );
        }
        Ok(())
    }

    #[test]
    fn count_all_rows_before_inspecting_addresses() -> Result<(), Error> {
        let mut ctx = context();
        let rows = [ADDRESS; MAX_RECIPIENTS];
        let mut msg = Message {
            to: &[],
            ..message()
        };
        assert_eq!(
            validate_submit_message(ROP, &msg, &ctx),
            Err(Error::NoRecipients)
        );
        msg.bcc = &rows;
        assert_eq!(
            validate_submit_message(ROP, &msg, &ctx)?.recipient_count,
            MAX_RECIPIENTS
        );
        ctx.policy.max_recipients = usize::MAX;
        msg.cc = &["bad"];
        assert_eq!(
            validate_submit_message(ROP, &msg, &ctx),
            Err(Error::TooManyRecipients)
        );
        ctx.policy.max_recipients = 2;
        msg.cc = &[ADDRESS];
        msg.bcc = &[ADDRESS];
        assert_eq!(validate_submit_message(ROP, &msg, &ctx)?.recipient_count, 2);
        msg.to = &[ADDRESS];
        assert_eq!(
            validate_submit_message(ROP, &msg, &ctx),
            Err(Error::TooManyRecipients)
        );
        ctx.policy.max_recipients = 0;
        assert_eq!(
            validate_submit_message(ROP, &message(), &ctx),
            Err(Error::TooManyRecipients)
        );
        Ok(())
    }

    #[test]
    fn only_bounded_bare_smtp_addresses_in_every_list() {
        for bad in [
            "",
            "x",
            "@example.test",
            "a@",
            "a@b@c.test",
            "a..b@x.test",
            ".a@x.test",
            "a.@x.test",
            "a@localhost",
            "a@x..test",
            "a@-x.test",
            "a@x-.test",
            "a@x.test.",
            "a@x_y.test",
            "a@x.test\r\nBcc:b@y.test",
            "a\0@x.test",
            " a@x.test",
            "a@x.test ",
            "a b@x.test",
            "a@x.test,b@y.test",
            "Name <a@x.test>",
            "a@\u{e9}.test",
        ] {
            let row = &[bad];
            for msg in [
                Message {
                    to: row,
                    ..message()
                },
                Message {
                    cc: row,
                    ..message()
                },
                Message {
                    bcc: row,
                    ..message()
                },
            ] {
                assert_eq!(
                    validate_submit_message(ROP, &msg, &context()),
                    Err(Error::InvalidRecipient)
                );
            }
        }
        let label = "a".repeat(63);
        let max = format!("x@{label}.{label}.{label}.{}", "b".repeat(60));
        assert_eq!(max.len(), MAX_ADDRESS_BYTES);
        assert!(valid_address(&max));
        assert!(!valid_address(&format!("{max}b")));
        assert!(valid_address(&format!("{label}a@example.test")));
        assert!(!valid_address(&format!("{label}aa@example.test")));
        assert!(!valid_address(&format!("x@{label}a.test")));
    }

    #[test]
    fn deferred_time_uses_exact_utc_ticks_and_both_limits() {
        let check = |now, at, limit| {
            let mut ctx = context();
            ctx.now_utc_filetime = now;
            ctx.policy.max_delay_seconds = limit;
            let msg = Message {
                deferred_send_time: Some(&PtypTime(at)),
                ..message()
            };
            validate_submit_message(ROP, &msg, &ctx).map(|p| p.deferred_send_time_utc)
        };
        for at in [NOW - 1, NOW] {
            assert_eq!(check(NOW, at, 1), Err(Error::NotInFuture));
        }
        assert_eq!(check(NOW, NOW + 1, 0), Err(Error::DelayTooLong));
        assert_eq!(check(NOW, NOW + 1, 1), Ok(Some(NOW + 1)));
        for (limit, ticks) in [(1, 10_000_000), (u32::MAX, 315_360_000_000_000)] {
            let last = NOW + ticks;
            assert_eq!(check(NOW, last, limit), Ok(Some(last)));
            assert_eq!(check(NOW, last + 1, limit), Err(Error::DelayTooLong));
        }
        assert_eq!(
            check(LAST_FILETIME - 1, LAST_FILETIME, 1),
            Ok(Some(LAST_FILETIME))
        );
        for invalid in [0, LAST_FILETIME + 1, u64::MAX] {
            assert_eq!(check(NOW, invalid, 1), Err(Error::InvalidDeferredSendTime));
            let mut ctx = context();
            ctx.now_utc_filetime = invalid;
            assert_eq!(
                validate_submit_message(ROP, &message(), &ctx),
                Err(Error::InvalidClock)
            );
        }
    }

    #[test]
    fn unreadable_or_mistyped_properties_cannot_select_defaults() {
        for value in [
            PropertyValue::Unavailable,
            PropertyValue::Error(1),
            PropertyValue::PtypBoolean(true),
        ] {
            let msg = Message {
                deferred_send_time: Some(&value),
                ..message()
            };
            assert_eq!(
                validate_submit_message(ROP, &msg, &context()),
                Err(Error::InvalidDeferredSendTime)
            );
            let msg = Message {
                sensitivity: Some(&value),
                ..message()
            };
            assert_eq!(
                validate_submit_message(ROP, &msg, &context()),
                Err(Error::InvalidSensitivity)
            );
        }
        for code in [-1, 4, i32::MAX] {
            let msg = Message {
                sensitivity: Some(&PtypInteger32(code)),
                ..message()
            };
            assert_eq!(
                validate_submit_message(ROP, &msg, &context()),
                Err(Error::InvalidSensitivity)
            );
        }
    }

    #[test]
    fn encryption_does_not_override_the_sensitivity_floor() {
        let mut ctx = context();
        ctx.policy.minimum_sensitivity = Sensitivity::Personal;
        for verified in [true, false] {
            ctx.encryption_verified = verified;
            assert_eq!(
                validate_submit_message(ROP, &message(), &ctx),
                Err(Error::SensitivityTooLow)
            );
            for (code, level) in [
                (0, Sensitivity::Normal),
                (1, Sensitivity::Personal),
                (2, Sensitivity::Private),
                (3, Sensitivity::CompanyConfidential),
            ] {
                let msg = Message {
                    sensitivity: Some(&PtypInteger32(code)),
                    ..message()
                };
                let result = validate_submit_message(ROP, &msg, &ctx).map(|p| p.sensitivity);
                let expected = match code {
                    0 => Err(Error::SensitivityTooLow),
                    2 | 3 if !verified => Err(Error::EncryptionRequired),
                    _ => Ok(level),
                };
                assert_eq!(result, expected);
            }
        }
        ctx.policy.minimum_sensitivity = Sensitivity::Normal;
        ctx.policy.encrypt_from = Some(Sensitivity::Normal);
        assert_eq!(
            validate_submit_message(ROP, &message(), &ctx),
            Err(Error::EncryptionRequired)
        );
    }
}
