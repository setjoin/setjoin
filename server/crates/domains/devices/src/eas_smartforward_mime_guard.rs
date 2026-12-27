//! Final MIME admission for ActiveSync SmartForward and SmartReply. Serialize
//! one guard per stored partnership with access changes and submission. Replay
//! committed stops on restart. The host owns provisioning, source and sender
//! authorization, legal clearance, rate limits and durable ClientId receipts.
//!
//! Supply the final MIME and complete SMTP envelope, including hidden Bcc
//! recipients and repeats. Submit exactly those deliveries. Check individual
//! header values before serialization, since a well-formed added field cannot
//! in general be distinguished from an intended field after serialization.
#![forbid(unsafe_code)]

use crate::eas_sendmail_cap_guard as sendmail;
pub use sendmail::{Denial, Device, Request, Target};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_meeting_response::{
    MailCommand, MailEnvelope, MAX_HEADER_BYTES, MAX_MIME_BYTES,
};
use setjoin_http_wire::eas_smart_reply_mime::MAX_RECIPIENTS;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Inclusive limits from the live tenant policy.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_recipients: usize,
    pub max_mime_bytes: usize,
}

pub struct Access {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox_id: MailboxId,
    direct_owner: bool,
    grant: Option<(Target, MailCommand)>,
}

impl Access {
    /// Use fresh sealed principals and a grant for this exact source and
    /// command. Pass None if any required authorization is unavailable.
    pub fn for_user(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        grant: Option<(Target, MailCommand)>,
    ) -> Self {
        Self {
            domain_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            mailbox_id: mailbox.mailbox(),
            direct_owner: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner(),
            grant,
        }
    }

    fn require_direct_user(&self, target: Target, command: MailCommand) -> Result<(), Denial> {
        if !matches!(command, MailCommand::SmartForward | MailCommand::SmartReply)
            || !self.direct_owner
            || self.domain_id != Some(target.binding.tenant_id)
            || self.user.1 == Generation(0)
            || self.user != (target.binding.enrollment.owner, target.generation)
            || self.mailbox_actor != self.user
            || self.mailbox_id != target.mailbox_id
            || self.grant != Some((target, command))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    partnership: sendmail::Guard,
    last_now: i64,
}

impl Guard {
    pub fn new(target: Target) -> Result<Self, Denial> {
        Ok(Self {
            partnership: sendmail::Guard::new(target)?,
            last_now: 0,
        })
    }

    /// Feed committed events even when no command is pending. The shared
    /// SendMail fence checks the full binding before reading its first stop.
    /// Wipe outranks simultaneous revocation. Quarantine is transient.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        self.partnership.observe(device)
    }

    /// Sample nondecreasing Unix seconds under the partnership lock. Only a
    /// successful admission advances the clock.
    pub fn admit(
        &mut self,
        device: Device,
        access: Access,
        policy: Policy,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(device)?;
        access.require_direct_user(device.target, request.envelope.command)?;
        if policy.tenant_id != device.target.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_RECIPIENTS).contains(&policy.max_recipients)
            || !(1..=MAX_MIME_BYTES).contains(&policy.max_mime_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if request.envelope.mime.len() > policy.max_mime_bytes {
            return Err(Denial::MimeTooLarge);
        }
        if request.recipients.len() > policy.max_recipients {
            return Err(Denial::TooManyRecipients);
        }
        if request.recipients.is_empty() {
            return Err(Denial::InvalidRecipient);
        }
        check_message(request)?;
        self.last_now = now;
        Ok(())
    }
}

fn headers<'a>(envelope: MailEnvelope<'a>) -> Result<&'a str, Denial> {
    // Checks ClientId, source, CRLF, unfolded UTF-8 fields and line lengths.
    // Never interpret an opaque body as header text.
    envelope.validate().map_err(|_| Denial::InvalidMessage)?;
    let source = envelope.source.ok_or(Denial::InvalidMessage)?;
    if source.folder_id.contains(invisible) || source.item_id.contains(invisible) {
        return Err(Denial::InvalidMessage);
    }
    let prefix = envelope
        .mime
        .get(..MAX_HEADER_BYTES)
        .unwrap_or(envelope.mime);
    let end = prefix
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Denial::InvalidMessage)?;
    let raw = prefix.get(..end).ok_or(Denial::InvalidMessage)?;
    std::str::from_utf8(raw).map_err(|_| Denial::InvalidMessage)
}

fn check_message(request: Request<'_>) -> Result<(), Denial> {
    let raw = headers(request.envelope)?;
    let mut remaining = Vec::new();
    remaining
        .try_reserve_exact(request.recipients.len())
        .map_err(|_| Denial::Capacity)?;
    let mut url = String::new();
    url.try_reserve_exact("https://".len() + 253)
        .map_err(|_| Denial::Capacity)?;
    for &address in request.recipients {
        check_address(address, &mut url)?;
        remaining.push(Some(address));
    }

    // Match the composer profile. Bcc is envelope-only. Each visible address
    // consumes a separate slot, even when it differs only in ASCII case.
    const FIELDS: [&str; 7] = [
        "From",
        "To",
        "Cc",
        "Subject",
        "MIME-Version",
        "Content-Type",
        "Content-Transfer-Encoding",
    ];
    let mut seen = [false; FIELDS.len()];
    let mut subject_seen = false;
    for line in raw.split("\r\n") {
        let (name, value) = line.split_once(':').ok_or(Denial::InvalidMessage)?;
        let (field, used) = FIELDS
            .iter()
            .zip(&mut seen)
            .find(|(field, _)| name.eq_ignore_ascii_case(field))
            .ok_or(Denial::InvalidMessage)?;
        if *used || value.contains(invisible) || value.contains("=?") {
            return Err(Denial::InvalidMessage);
        }
        *used = true;
        match *field {
            "Subject" => subject_seen = true,
            "From" | "To" | "Cc" if subject_seen => return Err(Denial::InvalidMessage),
            "From" => check_address(value.trim_matches([' ', '\t']), &mut url)?,
            "To" | "Cc" => {
                for part in value.split(',') {
                    let address = part.trim_matches([' ', '\t']);
                    let slot = remaining
                        .iter_mut()
                        .find(|slot| slot.is_some_and(|s| s.eq_ignore_ascii_case(address)))
                        .ok_or(Denial::InvalidRecipient)?;
                    *slot = None;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

// A single bare ASCII dot-atom mailbox per delivery. The shared URL validator
// runs the same special-host parser as url::Host::parse but accepts public
// IPv4, so exclude decimal, shortened, octal and hex endings first.
fn check_address(address: &str, url: &mut String) -> Result<(), Denial> {
    if address.len() > 254 || address.contains("=?") {
        return Err(Denial::InvalidRecipient);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidRecipient)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom.bytes().all(|b| {
                    matches!(b.to_ascii_lowercase(), b'a'..=b'z' | b'0'..=b'9')
                        || b"!#$%&'*+-/=?^_~`{|}".contains(&b)
                })
        })
        || setjoin_http_wire::input::domain(domain).is_err()
    {
        return Err(Denial::InvalidRecipient);
    }
    let (_, last) = domain.rsplit_once('.').ok_or(Denial::InvalidRecipient)?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidRecipient);
    }
    url.clear();
    url.push_str("https://");
    url.push_str(domain);
    if !setjoin_authz::ssrf::valid_url(url) {
        return Err(Denial::InvalidRecipient);
    }
    Ok(())
}

// The wire layer rejects C0/C1 controls except HTAB in unfolded values.
fn invisible(c: char) -> bool {
    (!c.is_ascii() && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{fffe}' | '\u{ffff}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, State, WipeLevel};
    use crate::remote_wipe_ledger::Binding;
    use setjoin_http_wire::eas_meeting_response::{
        MailCommand::{SendMail, SmartForward, SmartReply},
        Source,
    };
    use setjoin_http_wire::eas_sync::RemoteWipe;

    const MIME: &[u8] =
        b"To: A@example.test\r\nCc:\ta@EXAMPLE.test\r\nSubject:\tprivate\r\n\r\n\xff\0\n";
    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_recipients: 3,
        max_mime_bytes: MIME.len(),
    };

    fn target() -> Target {
        Target {
            binding: Binding {
                tenant_id: 1,
                enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
            },
            generation: Generation(5),
            mailbox_id: MailboxId::new(6).unwrap(),
        }
    }

    fn device() -> Device {
        Device {
            target: target(),
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn access(command: MailCommand) -> Access {
        let t = target();
        let user = (t.binding.enrollment.owner, t.generation);
        Access {
            domain_id: Some(t.binding.tenant_id),
            user,
            mailbox_actor: user,
            mailbox_id: t.mailbox_id,
            direct_owner: true,
            grant: Some((t, command)),
        }
    }

    fn request(command: MailCommand) -> Request<'static> {
        Request {
            envelope: MailEnvelope {
                command,
                client_id: "client",
                save_in_sent_items: true,
                replace_mime: false,
                source: Some(Source {
                    folder_id: "folder",
                    item_id: "item",
                }),
                mime: MIME,
            },
            recipients: &["hidden@example.test", "a@example.test", "a@example.test"],
        }
    }

    fn send(guard: &mut Guard, command: MailCommand, now: i64) -> Result<(), Denial> {
        guard.admit(device(), access(command), POLICY, request(command), now)
    }

    #[test]
    fn full_binding_precedes_reading_or_installing_stops() {
        let t = target();
        let mut tenant = t;
        tenant.binding.tenant_id = 2;
        let mut owner = t;
        owner.binding.enrollment.owner = ActorId::new(7).unwrap();
        let mut other = t;
        other.binding.enrollment = Enrollment::new(t.binding.enrollment.owner, 8, 4).unwrap();
        let mut renewed = t;
        renewed.binding.enrollment = Enrollment::new(t.binding.enrollment.owner, 3, 5).unwrap();
        let zero = Target {
            generation: Generation(0),
            ..t
        };
        assert!(matches!(Guard::new(zero), Err(Denial::BindingMismatch)));
        let mut invalid = t;
        invalid.binding.tenant_id = 0;
        assert!(matches!(Guard::new(invalid), Err(Denial::BindingMismatch)));
        let mut guard = Guard::new(t).unwrap();
        let foreign = [
            tenant,
            owner,
            other,
            renewed,
            zero,
            Target {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..t
            },
            Target {
                generation: Generation(6),
                ..t
            },
        ];
        for target in foreign {
            let wipe = Device {
                target,
                remote_wipe: RemoteWipe::Pending,
                ..device()
            };
            assert_eq!(guard.observe(wipe), Err(Denial::BindingMismatch));
        }
        assert_eq!(send(&mut guard, SmartReply, 0), Ok(()));
        assert_eq!(
            guard.observe(Device {
                state: Some(State::Revoked),
                ..device()
            }),
            Err(Denial::Revoked)
        );
        for target in foreign {
            assert_eq!(
                guard.observe(Device { target, ..device() }),
                Err(Denial::BindingMismatch)
            );
        }
    }

    #[test]
    fn terminal_evidence_precedes_bad_grant_policy_clock_and_stale_states() {
        for (state, remote_wipe, reason) in [
            (State::Revoked, RemoteWipe::None, Denial::Revoked),
            (State::Revoked, RemoteWipe::Pending, Denial::WipeFenced),
            (State::Quarantined, RemoteWipe::Acked, Denial::WipeFenced),
            (State::Allowed, RemoteWipe::Wiped, Denial::WipeFenced),
            (
                State::WipeRequested(None),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                State::WipeExecuted(WipeLevel::Device),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
        ] {
            let mut guard = Guard::new(target()).unwrap();
            let stop = Device {
                state: Some(state),
                remote_wipe,
                ..device()
            };
            let denied = Access {
                direct_owner: false,
                grant: None,
                ..access(SmartReply)
            };
            let invalid = Policy {
                max_mime_bytes: 0,
                ..POLICY
            };
            assert_eq!(
                guard.admit(stop, denied, invalid, request(SendMail), -1),
                Err(reason)
            );
            for state in [
                None,
                Some(State::Blocked),
                Some(State::Quarantined),
                Some(State::Allowed),
            ] {
                assert_eq!(guard.observe(Device { state, ..device() }), Err(reason));
            }
            assert_eq!(send(&mut guard, SmartForward, i64::MAX), Err(reason));
            assert_eq!(send(&mut guard, SmartReply, 0), Err(reason));
        }
    }

    #[test]
    fn quarantine_is_transient_and_grants_require_the_direct_owner_and_command() {
        let mut guard = Guard::new(target()).unwrap();
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            assert_eq!(
                guard.observe(Device { state, ..device() }),
                Err(Denial::DeviceNotAllowed)
            );
        }
        let other = ActorId::new(9).unwrap();
        let t = target();
        for denied in [
            Access {
                direct_owner: false,
                ..access(SmartReply)
            },
            Access {
                domain_id: None,
                ..access(SmartReply)
            },
            Access {
                domain_id: Some(2),
                ..access(SmartReply)
            },
            Access {
                user: (other, t.generation),
                ..access(SmartReply)
            },
            Access {
                user: (t.binding.enrollment.owner, Generation(0)),
                ..access(SmartReply)
            },
            Access {
                mailbox_actor: (other, t.generation),
                ..access(SmartReply)
            },
            Access {
                mailbox_actor: (t.binding.enrollment.owner, Generation(6)),
                ..access(SmartReply)
            },
            Access {
                mailbox_id: MailboxId::new(8).unwrap(),
                ..access(SmartReply)
            },
            Access {
                grant: None,
                ..access(SmartReply)
            },
            Access {
                grant: Some((
                    Target {
                        generation: Generation(6),
                        ..t
                    },
                    SmartReply,
                )),
                ..access(SmartReply)
            },
            access(SmartForward),
        ] {
            assert_eq!(
                guard.admit(device(), denied, POLICY, request(SmartReply), 7),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(send(&mut guard, SendMail, 7), Err(Denial::Forbidden));
        assert_eq!(send(&mut guard, SmartForward, 0), Ok(()));
        assert_eq!(send(&mut guard, SmartReply, 0), Ok(()));
    }

    #[test]
    fn neither_invalid_policy_nor_bad_time_can_move_the_clock() {
        let mut guard = Guard::new(target()).unwrap();
        assert_eq!(send(&mut guard, SmartReply, 7), Ok(()));
        let req = request(SmartReply);
        for policy in [
            Policy {
                max_mime_bytes: 0,
                ..POLICY
            },
            Policy {
                max_mime_bytes: MAX_MIME_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_recipients: 0,
                ..POLICY
            },
            Policy {
                max_recipients: MAX_RECIPIENTS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit(device(), access(SmartReply), policy, req, 100),
                Err(Denial::InvalidPolicy)
            );
        }
        let foreign = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            guard.admit(device(), access(SmartReply), foreign, req, 100),
            Err(Denial::BindingMismatch)
        );
        for now in [-1, 6, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                send(&mut guard, SmartForward, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(send(&mut guard, SmartForward, 7), Ok(()));
        assert_eq!(send(&mut guard, SmartReply, MAX_UNIX_SECONDS), Ok(()));
    }

    #[test]
    fn inclusive_caps_count_the_final_bytes_hidden_recipients_and_duplicates() {
        let mut guard = Guard::new(target()).unwrap();
        for command in [SmartForward, SmartReply] {
            let req = request(command);
            let short = Policy {
                max_mime_bytes: MIME.len() - 1,
                ..POLICY
            };
            let few = Policy {
                max_recipients: 2,
                ..POLICY
            };
            assert_eq!(
                guard.admit(device(), access(command), short, req, 8),
                Err(Denial::MimeTooLarge)
            );
            assert_eq!(
                guard.admit(device(), access(command), few, req, 8),
                Err(Denial::TooManyRecipients)
            );
            for recipients in [&[][..], &["a@example.test", "hidden@example.test"][..]] {
                let missing = Request { recipients, ..req };
                assert_eq!(
                    guard.admit(device(), access(command), POLICY, missing, 8),
                    Err(Denial::InvalidRecipient)
                );
            }
            assert_eq!(send(&mut guard, command, 0), Ok(()));
        }
    }

    #[test]
    fn composer_headers_and_bcc_only_deliveries_work_at_the_recipient_ceiling() {
        let mut guard = Guard::new(target()).unwrap();
        let policy = Policy {
            max_recipients: MAX_RECIPIENTS,
            max_mime_bytes: MAX_MIME_BYTES,
            ..POLICY
        };
        let recipients = ["a@example.test"; MAX_RECIPIENTS];
        let mut req = request(SmartForward);
        req.recipients = &recipients;
        req.envelope.mime = b"From: owner@example.test\r\nSubject: Fwd\r\nMIME-Version: 1.0\r\n\
            Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nbody";
        assert_eq!(
            guard.admit(device(), access(SmartForward), policy, req, 0),
            Ok(())
        );
        req.envelope.mime = b"To: a@example.test,\tA@example.test\r\n\r\nbody";
        assert_eq!(
            guard.admit(device(), access(SmartForward), policy, req, 0),
            Ok(())
        );
        req.recipients = &["a@example.test"; MAX_RECIPIENTS + 1];
        assert_eq!(
            guard.admit(device(), access(SmartForward), policy, req, 0),
            Err(Denial::TooManyRecipients)
        );
    }

    #[test]
    fn source_must_be_present_and_free_of_invisibles() {
        let mut guard = Guard::new(target()).unwrap();
        for source in [
            None,
            Some(Source {
                folder_id: "x\u{115f}",
                item_id: "item",
            }),
            Some(Source {
                folder_id: "folder",
                item_id: "x\u{e0100}",
            }),
        ] {
            let mut req = request(SmartReply);
            req.envelope.source = source;
            assert_eq!(
                guard.admit(device(), access(SmartReply), POLICY, req, 8),
                Err(Denial::InvalidMessage)
            );
        }
        assert_eq!(send(&mut guard, SmartReply, 0), Ok(()));
    }

    #[test]
    fn envelope_only_recipients_are_validated_without_disclosing_them() {
        let mut guard = Guard::new(target()).unwrap();
        for address in [
            "",
            "x..y@example.test",
            "x@bad-.test",
            "x@xn--a.test",
            "x@127.1",
            "x@0177.0.0.1",
            "x@0x7f.0x1",
            "x@example.test,z@example.test",
            "x@example.test\r\nBcc: z@example.test",
            "x\u{3164}@example.test",
        ] {
            let req = Request {
                recipients: &[address, "a@example.test", "a@example.test"],
                ..request(SmartForward)
            };
            let result = guard.admit(device(), access(SmartForward), POLICY, req, 8);
            assert_eq!(format!("{result:?}"), "Err(InvalidRecipient)");
        }
    }

    fn check_mime(mime: &[u8]) -> Result<(), Denial> {
        let mut guard = Guard::new(target()).unwrap();
        let policy = Policy {
            max_mime_bytes: MAX_MIME_BYTES,
            ..POLICY
        };
        let mut req = request(SmartReply);
        req.envelope.mime = mime;
        guard.admit(device(), access(SmartReply), policy, req, 0)
    }

    #[test]
    fn single_line_fields_require_crlf_and_forbid_address_injection() {
        for raw in [
            "Subject: private\rBcc: x@example.test\r\n\r\nbody",
            "Subject: private\nBcc: x@example.test\r\n\r\nbody",
            "Subject: private\r\nBcc: x@example.test\r\n\r\nbody",
            "Subject: private\r\nTo: a@example.test\r\n\r\nbody",
            "Subject: private\r\n\tcontinued\r\n\r\nbody",
            "Subject: private\r\nsUBJEct: again\r\n\r\nbody",
            "Subject: private\r\nbody",
            "Subject: =?utf-8?Q?test?=\r\n\r\nbody",
        ] {
            assert_eq!(
                format!("{:?}", check_mime(raw.as_bytes())),
                "Err(InvalidMessage)"
            );
        }
        assert_eq!(
            check_mime(b"Subject: \xff\r\n\r\n"),
            Err(Denial::InvalidMessage)
        );
        assert_eq!(check_mime(MIME), Ok(()));
        assert_eq!(check_mime("Subject:\t你好\r\n\r\nbody".as_bytes()), Ok(()));
    }

    #[test]
    fn refuses_controls_whitespace_fillers_and_variation_selectors() {
        for bad in ('\0'..='\u{1f}')
            .filter(|&c| c != '\t')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{034f}', '\u{061c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{2028}', '\u{2029}', '\u{202e}', '\u{2067}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let mime = format!("Subject: a{bad}b\r\n\r\nbody");
            assert_eq!(check_mime(mime.as_bytes()), Err(Denial::InvalidMessage));
        }
    }
}
