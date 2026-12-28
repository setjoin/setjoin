//! Bounded validation of decoded ActiveSync MeetingResponse and ComposeMail
//! requests. Bind meeting answers to a live invitation with `validate_for`.
//! The caller consumes the pending invitation atomically with the response
//! and commits each ComposeMail send with its ClientId receipt.
#![forbid(unsafe_code)]

use crate::eas_smart_reply_mime::Owner;

pub const MAX_ID_BYTES: usize = 256;
pub const MAX_CLIENT_ID_BYTES: usize = 40;
/// The enclosing WBXML document must independently fit its transport limit.
pub const MAX_MIME_BYTES: usize = crate::wbxml::MAX_BODY_BYTES;
/// Includes the empty line separating the headers from the opaque body.
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_LINE_BYTES: usize = 998;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidCollectionId,
    InvalidRequestId,
    InvalidUserResponse,
    InvalidProposedTime,
    AccessDenied,
    InvalidTransition,
    InvalidClientId,
    InvalidSource,
    InvalidReplaceMime,
    InvalidMimeSize,
    InvalidHeader,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum UserResponse {
    Accept = 1,
    Tentative = 2,
    Decline = 3,
}

impl TryFrom<u8> for UserResponse {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Accept),
            2 => Ok(Self::Tentative),
            3 => Ok(Self::Decline),
            _ => Err(Error::InvalidUserResponse),
        }
    }
}

/// One Request element. Times are decoded UTC milliseconds since the Unix epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MeetingResponse<'a> {
    pub collection_id: &'a str,
    pub request_id: &'a str,
    pub user_response: u8,
    pub proposed_start_ms: Option<i64>,
    pub proposed_end_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvitationState {
    Pending,
    Answered(UserResponse),
    Cancelled,
    Superseded,
}

/// The current attendee copy from the store, independent of the wire fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Invitation<'a> {
    pub owner: Owner,
    pub collection_id: &'a str,
    pub request_id: &'a str,
    pub state: InvitationState,
}

fn valid_id(id: &str) -> bool {
    id.len() <= MAX_ID_BYTES
        && !id.is_empty()
        && id != "0"
        && !id.contains(|c: char| c.is_control() || c.is_whitespace())
}

impl MeetingResponse<'_> {
    /// The adapter gates proposed times on EAS 16.1 before decoding them.
    pub fn validate(&self) -> Result<UserResponse, Error> {
        if !valid_id(self.collection_id) {
            return Err(Error::InvalidCollectionId);
        }
        if !valid_id(self.request_id) {
            return Err(Error::InvalidRequestId);
        }
        let response = UserResponse::try_from(self.user_response)?;
        match (response, self.proposed_start_ms, self.proposed_end_ms) {
            (_, None, None) => Ok(response),
            (UserResponse::Tentative, Some(start), Some(end)) if start < end => Ok(response),
            _ => Err(Error::InvalidProposedTime),
        }
    }

    /// Check the authenticated mailbox before revealing invitation state.
    /// A changed answer needs a fresh request, even for the same meeting.
    pub fn validate_for(
        &self,
        actor: Owner,
        invitation: &Invitation<'_>,
    ) -> Result<UserResponse, Error> {
        let response = self.validate()?;
        if actor.tenant_id <= 0
            || actor.user_id <= 0
            || actor.mailbox_id <= 0
            || invitation.owner != actor
            || invitation.collection_id != self.collection_id
            || invitation.request_id != self.request_id
        {
            return Err(Error::AccessDenied);
        }
        if invitation.state != InvitationState::Pending {
            return Err(Error::InvalidTransition);
        }
        Ok(response)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailCommand {
    SendMail,
    SmartReply,
    SmartForward,
}

/// This profile references the original message by FolderId and ItemId.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Source<'a> {
    pub folder_id: &'a str,
    pub item_id: &'a str,
}

/// Case-sensitive retry key. Reuse the exact value for a retry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ClientId<'a>(&'a str);

impl<'a> ClientId<'a> {
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

#[derive(Clone, Copy)]
pub struct MailEnvelope<'a> {
    pub command: MailCommand,
    pub client_id: &'a str,
    /// Presence of SaveInSentItems is independent of command and ReplaceMime.
    pub save_in_sent_items: bool,
    pub replace_mime: bool,
    pub source: Option<Source<'a>>,
    pub mime: &'a [u8],
}

impl<'a> MailEnvelope<'a> {
    /// Return the exact visible-ASCII ClientId for the caller's replay check.
    /// MIME headers must be single-line UTF-8 fields with CRLF framing.
    pub fn validate(&self) -> Result<ClientId<'a>, Error> {
        if self.client_id.is_empty()
            || self.client_id.len() > MAX_CLIENT_ID_BYTES
            || !self.client_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Error::InvalidClientId);
        }
        match (self.command, self.source) {
            (MailCommand::SendMail, None) => {
                if self.replace_mime {
                    return Err(Error::InvalidReplaceMime);
                }
            }
            (MailCommand::SmartReply | MailCommand::SmartForward, Some(source))
                if valid_id(source.folder_id) && valid_id(source.item_id) => {}
            _ => return Err(Error::InvalidSource),
        }
        validate_mime(self.mime)?;
        Ok(ClientId(self.client_id))
    }
}

/// Check each externally supplied field before joining it into a MIME message.
/// A serialized message cannot distinguish an injected field from an intended
/// one. The value includes any whitespace to be written after the colon.
pub fn validate_header(name: &str, value: &str) -> Result<(), Error> {
    let len = name
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(value.len()))
        .ok_or(Error::InvalidHeader)?;
    if len > MAX_LINE_BYTES
        || name.is_empty()
        || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
        || value
            .chars()
            .any(|c| (c.is_control() && c != '\t') || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(Error::InvalidHeader);
    }
    Ok(())
}

// Require complete CRLF lines and reject folding. Stop at the first blank line
// so binary attachments and header-like text in the body remain untouched.
fn validate_mime(mime: &[u8]) -> Result<(), Error> {
    if mime.is_empty() || mime.len() > MAX_MIME_BYTES {
        return Err(Error::InvalidMimeSize);
    }
    let prefix = mime.get(..MAX_HEADER_BYTES).unwrap_or(mime);
    // All three ComposeMail commands close the address block at Subject.
    // Reject duplicate singletons even if their spelling or case changes.
    const ADDRESSES: [&str; 6] = ["From", "Sender", "Reply-To", "To", "Cc", "Bcc"];
    const MIME_FIELDS: [&str; 3] = ["MIME-Version", "Content-Type", "Content-Transfer-Encoding"];
    let mut seen = [false; ADDRESSES.len() + MIME_FIELDS.len()];
    let mut subject = false;
    for (index, line) in prefix.split_inclusive(|&b| b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\r\n").ok_or(Error::InvalidHeader)?;
        if line.is_empty() && index > 0 {
            return Ok(());
        }
        let (name, value) = std::str::from_utf8(line)
            .ok()
            .and_then(|s| s.split_once(':'))
            .ok_or(Error::InvalidHeader)?;
        validate_header(name, value)?;
        if name.eq_ignore_ascii_case("Subject") {
            if subject {
                return Err(Error::InvalidHeader);
            }
            subject = true;
        } else if let Some(index) = ADDRESSES
            .iter()
            .chain(&MIME_FIELDS)
            .position(|field| name.eq_ignore_ascii_case(field))
        {
            if (subject && index < ADDRESSES.len()) || seen[index] {
                return Err(Error::InvalidHeader);
            }
            seen[index] = true;
        } else if name.eq_ignore_ascii_case("Return-Path")
            || name
                .get(.."Resent-".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("Resent-"))
        {
            return Err(Error::InvalidHeader);
        }
    }
    Err(Error::InvalidHeader)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEETING: MeetingResponse<'static> = MeetingResponse {
        collection_id: "calendar",
        request_id: "5:42",
        user_response: 1,
        proposed_start_ms: None,
        proposed_end_ms: None,
    };
    const MAIL: MailEnvelope<'static> = MailEnvelope {
        command: MailCommand::SendMail,
        client_id: "Send-123",
        save_in_sent_items: false,
        replace_mime: false,
        source: None,
        mime: b"To: a@example.org\r\nSubject: Test\r\n\r\nbody",
    };
    const SOURCE: Source<'static> = Source {
        folder_id: "inbox",
        item_id: "3:17",
    };

    #[test]
    fn only_defined_responses_round_trip() {
        for code in u8::MIN..=u8::MAX {
            let expected = match code {
                1 => Ok(UserResponse::Accept),
                2 => Ok(UserResponse::Tentative),
                3 => Ok(UserResponse::Decline),
                _ => Err(Error::InvalidUserResponse),
            };
            let request = MeetingResponse {
                user_response: code,
                ..MEETING
            };
            assert_eq!(request.validate(), expected);
            if let Ok(response) = expected {
                assert_eq!(response as u8, code);
            }
        }
    }

    #[test]
    fn only_tentative_responses_can_propose_an_ordered_pair() {
        let proposal = |user_response, proposed_start_ms, proposed_end_ms| {
            MeetingResponse {
                user_response,
                proposed_start_ms,
                proposed_end_ms,
                ..MEETING
            }
            .validate()
        };
        let invalid = Err(Error::InvalidProposedTime);
        for code in 1..=3 {
            assert_eq!(proposal(code, None, Some(1)), invalid);
            assert_eq!(proposal(code, Some(1), None), invalid);
            assert_eq!(proposal(code, Some(1), Some(1)), invalid);
            assert_eq!(proposal(code, Some(2), Some(1)), invalid);
        }
        assert_eq!(proposal(1, Some(1), Some(2)), invalid);
        assert_eq!(proposal(2, Some(1), Some(2)), Ok(UserResponse::Tentative));
        assert_eq!(proposal(3, Some(1), Some(2)), invalid);
    }

    const ACTOR: Owner = Owner {
        tenant_id: 7,
        user_id: 11,
        mailbox_id: 17,
    };
    const INVITATION: Invitation<'static> = Invitation {
        owner: ACTOR,
        collection_id: MEETING.collection_id,
        request_id: MEETING.request_id,
        state: InvitationState::Pending,
    };

    #[test]
    fn tentative_proposal_requires_the_owners_pending_invitation() {
        let proposal = MeetingResponse {
            user_response: 2,
            proposed_start_ms: Some(1_800_000_000_000),
            proposed_end_ms: Some(1_800_001_800_000),
            ..MEETING
        };
        assert_eq!(
            proposal.validate_for(ACTOR, &INVITATION),
            Ok(UserResponse::Tentative)
        );
        let other = Owner {
            mailbox_id: 18,
            ..ACTOR
        };
        assert_eq!(
            proposal.validate_for(other, &INVITATION),
            Err(Error::AccessDenied)
        );
        let closed = Invitation {
            state: InvitationState::Cancelled,
            ..INVITATION
        };
        assert_eq!(
            proposal.validate_for(ACTOR, &closed),
            Err(Error::InvalidTransition)
        );
    }

    #[test]
    fn only_the_exact_attendee_copy_can_be_answered() {
        for owner in [
            Owner {
                tenant_id: 8,
                ..ACTOR
            },
            Owner {
                mailbox_id: 18,
                ..ACTOR
            },
            Owner {
                user_id: 12,
                ..ACTOR
            },
        ] {
            let other = Invitation {
                owner,
                ..INVITATION
            };
            assert_eq!(
                MEETING.validate_for(ACTOR, &other),
                Err(Error::AccessDenied)
            );
        }
        for owner in [
            Owner {
                tenant_id: 0,
                ..ACTOR
            },
            Owner {
                mailbox_id: -1,
                ..ACTOR
            },
            Owner {
                user_id: 0,
                ..ACTOR
            },
        ] {
            let invalid = Invitation {
                owner,
                ..INVITATION
            };
            assert_eq!(
                MEETING.validate_for(owner, &invalid),
                Err(Error::AccessDenied)
            );
        }
        for other in [
            Invitation {
                collection_id: "Calendar",
                ..INVITATION
            },
            Invitation {
                request_id: "5:420",
                state: InvitationState::Cancelled,
                ..INVITATION
            },
        ] {
            assert_eq!(
                MEETING.validate_for(ACTOR, &other),
                Err(Error::AccessDenied)
            );
        }
    }

    #[test]
    fn only_pending_invitations_can_transition_once() {
        for code in 1..=3 {
            let request = MeetingResponse {
                user_response: code,
                ..MEETING
            };
            assert_eq!(
                request.validate_for(ACTOR, &INVITATION),
                UserResponse::try_from(code)
            );
            for state in [
                InvitationState::Answered(UserResponse::Accept),
                InvitationState::Answered(UserResponse::Tentative),
                InvitationState::Answered(UserResponse::Decline),
                InvitationState::Cancelled,
                InvitationState::Superseded,
            ] {
                let stored = Invitation {
                    state,
                    ..INVITATION
                };
                assert_eq!(
                    request.validate_for(ACTOR, &stored),
                    Err(Error::InvalidTransition)
                );
            }
        }
    }

    #[test]
    fn meeting_and_source_ids_are_bounded_and_never_trimmed() {
        let limit = "a".repeat(MAX_ID_BYTES);
        let too_long = format!("{limit}b");
        let mut meeting = MEETING;
        meeting.collection_id = &limit;
        meeting.request_id = &limit;
        assert_eq!(meeting.validate(), Ok(UserResponse::Accept));

        for id in ["", "0", " ", " a", "x\0", "x\r\nBcc:y", &too_long] {
            let mut request = MEETING;
            request.collection_id = id;
            assert_eq!(request.validate(), Err(Error::InvalidCollectionId));
            request.collection_id = MEETING.collection_id;
            request.request_id = id;
            assert_eq!(request.validate(), Err(Error::InvalidRequestId));

            let mut mail = MAIL;
            mail.command = MailCommand::SmartReply;
            mail.source = Some(Source {
                folder_id: id,
                ..SOURCE
            });
            assert_eq!(mail.validate(), Err(Error::InvalidSource));
            mail.source = Some(Source {
                item_id: id,
                ..SOURCE
            });
            assert_eq!(mail.validate(), Err(Error::InvalidSource));
        }
    }

    #[test]
    fn client_id_is_an_exact_bounded_retry_key() {
        let mut mail = MAIL;
        let key = "Ab".repeat(20);
        mail.client_id = &key;
        let original = mail.validate();
        assert_eq!(original.map(ClientId::as_str), Ok(key.as_str()));
        let retry = key.clone();
        mail.client_id = &retry;
        assert_eq!(mail.validate(), original);
        let lower = key.to_ascii_lowercase();
        mail.client_id = &lower;
        assert_eq!(mail.validate(), Ok(ClientId(&lower)));
        assert_ne!(mail.validate(), original);
        for id in ["", " ", "a b", "a\rb", "a\nb", "a\0b", &format!("{key}x")] {
            mail.client_id = id;
            assert_eq!(mail.validate(), Err(Error::InvalidClientId));
        }
    }

    #[test]
    fn only_smart_commands_require_source_and_allow_replace_mime() {
        use MailCommand::*;
        for save_in_sent_items in [false, true] {
            let mut mail = MailEnvelope {
                save_in_sent_items,
                ..MAIL
            };
            assert!(mail.validate().is_ok());
            mail.replace_mime = true;
            assert_eq!(mail.validate(), Err(Error::InvalidReplaceMime));
            mail.replace_mime = false;
            mail.source = Some(SOURCE);
            assert_eq!(mail.validate(), Err(Error::InvalidSource));
            for command in [SmartReply, SmartForward] {
                mail.command = command;
                mail.source = None;
                assert_eq!(mail.validate(), Err(Error::InvalidSource));
                mail.source = Some(SOURCE);
                for replace in [false, true] {
                    mail.replace_mime = replace;
                    assert_eq!(mail.validate(), Ok(ClientId(MAIL.client_id)));
                }
            }
        }
    }

    #[test]
    fn individual_header_fields_cannot_introduce_new_lines() {
        for name in ["", "Bad Name", "Bad:", "X\r\nBcc"] {
            assert_eq!(validate_header(name, "ok"), Err(Error::InvalidHeader));
        }
        for value in ["x\r\nBcc: b@example.org", "\r", "\n", "\0", "\u{2028}"] {
            assert_eq!(validate_header("Subject", value), Err(Error::InvalidHeader));
        }
        assert_eq!(validate_header("Subject", "\tHello"), Ok(()));
        assert_eq!(validate_header("X", &"x".repeat(996)), Ok(()));
        assert_eq!(
            validate_header("X", &"x".repeat(997)),
            Err(Error::InvalidHeader)
        );
    }

    #[test]
    fn require_crlf_headers_without_folding_or_embedded_controls() {
        let mut mail = MAIL;
        for mime in [
            b"\r\nbody".as_slice(),
            b"Subject: missing separator\r\n",
            b"Subject: x\r\n\r",
            b"no colon\r\n\r\n",
            b"Subject: x\nBcc: y\r\n\r\n",
            b"Subject: x\rBcc: y\r\n\r\n",
            b"Subject: x\r\n Bcc: y\r\n\r\n",
            b"Subject: x\0y\r\n\r\n",
            b"Subject: \xff\r\n\r\n",
        ] {
            mail.mime = mime;
            assert_eq!(mail.validate(), Err(Error::InvalidHeader));
        }
        mail.mime = b"Subject: x\r\n\r\n\xff\0\r\nBcc: body\n";
        assert!(mail.validate().is_ok());
    }

    #[test]
    fn send_mail_rejects_late_routing_fields_and_duplicate_singletons() {
        for injected in [
            "bCc: other@example.org",
            "Cc: other@example.org",
            "From: other@example.org",
            "Reply-To: other@example.org",
            "Return-Path: other@example.org",
            "Resent-To: other@example.org",
            "sUbJeCt: again",
            "Content-Type: text/plain\r\ncontent-type: text/html",
        ] {
            let raw = format!("To: a@example.org\r\nSubject: hello\r\n{injected}\r\n\r\nbody");
            assert_eq!(
                MailEnvelope {
                    mime: raw.as_bytes(),
                    ..MAIL
                }
                .validate(),
                Err(Error::InvalidHeader)
            );
        }
        let duplicate = b"To: a@example.org\r\ntO: b@example.org\r\n\r\n";
        assert_eq!(
            MailEnvelope {
                mime: duplicate,
                ..MAIL
            }
            .validate(),
            Err(Error::InvalidHeader)
        );
    }

    #[test]
    fn mime_and_header_budgets_include_framing() {
        let mut headers = "X:ab\r\n".repeat((MAX_HEADER_BYTES - 2) / 6);
        headers.push_str("\r\n");
        assert_eq!(headers.len(), MAX_HEADER_BYTES);
        assert_eq!(validate_mime(headers.as_bytes()), Ok(()));
        headers.insert(0, 'X');
        assert_eq!(validate_mime(headers.as_bytes()), Err(Error::InvalidHeader));

        assert_eq!(validate_mime(b""), Err(Error::InvalidMimeSize));
        let mut mime = Vec::with_capacity(MAX_MIME_BYTES + 1);
        mime.extend_from_slice(MAIL.mime);
        mime.resize(MAX_MIME_BYTES, 0);
        assert_eq!(validate_mime(&mime), Ok(()));
        mime.push(0);
        assert_eq!(validate_mime(&mime), Err(Error::InvalidMimeSize));
    }
}
