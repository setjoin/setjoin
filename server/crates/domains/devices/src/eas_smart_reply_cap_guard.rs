//! Final ActiveSync SmartReply and SmartForward admission. Share one guard per
//! tenant across connections. Serialize the check and submission with device,
//! grant and hold changes. Feed committed terminal events to Guard::refresh.
//! The host owns provisioning, source and attachment authorization, ClientId
//! replay protection and durable recovery of fences and recent charges.
//! Never refund a reservation on submission failure.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_http_wire::eas_attachment_fetch::MAX_REFERENCE_BYTES;
use setjoin_http_wire::eas_meeting_response::{validate_header, MailCommand, MAX_HEADER_BYTES};
use setjoin_http_wire::eas_smart_reply_mime::{ComposedMail, MAX_BODY_BYTES, MAX_RECIPIENTS};
use setjoin_http_wire::eas_sync::{RemoteWipe, MAX_ITEM_OPERATIONS};
use std::collections::VecDeque;

pub const MAX_ATTACHMENT_REFS: usize = MAX_ITEM_OPERATIONS;
pub const MAX_SENDS_PER_MINUTE: usize = 600;
const MAX_TENANT_CHARGES: usize = 4096;
const MAX_TENANT_FENCES: usize = 4096;
const WINDOW_SECONDS: i64 = 60;

/// Inclusive limits. Zero attachment references disables attachments.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_recipients: usize,
    pub max_body_bytes: usize,
    pub max_attachment_refs: usize,
    pub device_sends_per_minute: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum LegalHold {
    Clear,
    Active,
    Unknown,
}

/// Fresh server decisions for this exact source, mailbox and enrollment.
/// Resolve the two permissions independently. Use None for a missing grant
/// and Unknown for incomplete mailbox, source or attachment hold evidence.
#[derive(Clone, Copy)]
pub struct Grant {
    pub binding: Binding,
    pub generation: Generation,
    pub can_reply: bool,
    pub can_forward: bool,
    pub legal_hold: LegalHold,
}

pub struct Access {
    target: Binding,
    actor: ActorId,
    domain_id: Option<i64>,
    generation: Generation,
    direct: bool,
    grant: Option<Grant>,
}

impl Access {
    /// The authenticated session supplies the target independently of the
    /// current device evidence. User and enrollment generations are distinct.
    pub fn for_user(user: &UserPrincipal, target: Binding, grant: Option<Grant>) -> Self {
        Self {
            target,
            actor: user.user(),
            domain_id: user.domain_id(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            grant,
        }
    }

    fn require_direct_user(&self) -> Result<(), Denial> {
        if !self.direct
            || self.generation == Generation(0)
            || self.domain_id != Some(self.target.tenant_id)
            || self.actor != self.target.enrollment.owner
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, command: MailCommand) -> Result<(), Denial> {
        let grant = self.grant.ok_or(Denial::Forbidden)?;
        if grant.binding != self.target || grant.generation != self.generation {
            return Err(Denial::Forbidden);
        }
        match command {
            MailCommand::SmartReply if grant.can_reply => {}
            MailCommand::SmartForward if grant.can_forward => {}
            _ => return Err(Denial::Forbidden),
        }
        if grant.legal_hold != LegalHold::Clear {
            return Err(Denial::LegalHold);
        }
        Ok(())
    }
}

/// Supply the unmodified output of eas_smart_reply_mime::compose and every
/// authorized FileReference, including inherited references and duplicates.
/// Submit only this envelope. No client-declared lengths or counts are used.
pub struct Request<'a> {
    pub command: MailCommand,
    pub mail: &'a ComposedMail<'a>,
    pub attachment_refs: &'a [&'a str],
}

/// Fixed audit codes only. No identities, addresses, payloads or tokens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    BindingMismatch,
    Forbidden,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    LegalHold,
    InvalidClock,
    InvalidMessage,
    InvalidRecipient,
    TooManyRecipients,
    BodyTooLarge,
    TooManyAttachments,
    InvalidReference,
    RateLimited,
    Capacity,
}

impl Policy {
    fn check(&self, request: Request<'_>) -> Result<(), Denial> {
        // The composer includes Bcc and repeats in the SMTP envelope even
        // though Bcc is absent from the serialized headers.
        let recipients = &request.mail.recipients;
        if recipients.len() > self.max_recipients {
            return Err(Denial::TooManyRecipients);
        }
        if recipients.is_empty() {
            return Err(Denial::InvalidRecipient);
        }
        if request.attachment_refs.len() > self.max_attachment_refs {
            return Err(Denial::TooManyAttachments);
        }
        let mime = &request.mail.mime;
        let max_size = MAX_HEADER_BYTES
            .checked_add(self.max_body_bytes)
            .ok_or(Denial::InvalidPolicy)?;
        if mime.len() > max_size {
            return Err(Denial::BodyTooLarge);
        }
        let (headers, body) = mime.split_once("\r\n\r\n").ok_or(Denial::InvalidMessage)?;
        if headers
            .len()
            .checked_add(4)
            .is_none_or(|n| n > MAX_HEADER_BYTES)
            || body.is_empty()
        {
            return Err(Denial::InvalidMessage);
        }
        // Includes server-added quotes, forwarding separators and CRLFs.
        if body.len() > self.max_body_bytes {
            return Err(Denial::BodyTooLarge);
        }
        for recipient in recipients {
            check_recipient(recipient)?;
        }
        for line in headers.split("\r\n") {
            let (name, value) = line.split_once(':').ok_or(Denial::InvalidMessage)?;
            validate_header(name, value).map_err(|_| Denial::InvalidMessage)?;
            if value.chars().any(invisible) {
                return Err(Denial::InvalidMessage);
            }
        }
        for reference in request.attachment_refs {
            if reference.is_empty()
                || reference.len() > MAX_REFERENCE_BYTES
                || !reference
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(Denial::InvalidReference);
            }
        }
        Ok(())
    }
}

// One bare mailbox per slot, including envelope-only Bcc. Fold the ASCII
// local part for validation without changing the wire message or deduplicating.
fn check_recipient(address: &str) -> Result<(), Denial> {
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
    // As in ResolveRecipients, authz uses the same special-host parser as
    // url::Host::parse. Exclude numeric endings since it accepts public IPs.
    let (_, last) = domain.rsplit_once('.').ok_or(Denial::InvalidRecipient)?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidRecipient);
    }
    let mut url = String::new();
    url.try_reserve_exact("https://".len() + 253)
        .map_err(|_| Denial::Capacity)?;
    url.push_str("https://");
    url.push_str(domain);
    if !setjoin_authz::ssrf::valid_url(&url) {
        return Err(Denial::InvalidRecipient);
    }
    Ok(())
}

// The wire validator already rejects controls except horizontal tab.
fn invisible(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
        | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}'
        | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
    )
}

struct Charge {
    device_id: i64,
    expires_at: i64,
}

pub struct Guard {
    policy: Policy,
    fences: Vec<(Binding, Denial)>,
    sealed: bool,
    charges: VecDeque<Charge>,
    last_admitted: i64,
}

impl Guard {
    pub fn new(policy: Policy) -> Result<Self, Denial> {
        if policy.tenant_id <= 0
            || !(1..=MAX_RECIPIENTS).contains(&policy.max_recipients)
            || !(1..=MAX_BODY_BYTES).contains(&policy.max_body_bytes)
            || policy.max_attachment_refs > MAX_ATTACHMENT_REFS
            || !(1..=MAX_SENDS_PER_MINUTE).contains(&policy.device_sends_per_minute)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            policy,
            fences: Vec::new(),
            sealed: false,
            charges: VecDeque::new(),
            last_admitted: 0,
        })
    }

    /// Consume committed evidence even when no send is pending. Terminal
    /// observations never expire and the first terminal reason is immutable.
    pub fn refresh(&mut self, target: Binding, device: Device) -> Result<(), Denial> {
        if target.tenant_id != self.policy.tenant_id || target != device.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some((_, reason)) = self.fences.iter().find(|(b, _)| *b == target) {
            return Err(*reason);
        }
        let wipe = device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            );
        if wipe || device.state == Some(State::Revoked) {
            let reason = if wipe {
                Denial::WipeFenced
            } else {
                Denial::Revoked
            };
            if self.fences.len() >= MAX_TENANT_FENCES || self.fences.try_reserve(1).is_err() {
                // Never evict a stop or reopen an unrecorded binding later.
                self.sealed = true;
            } else {
                self.fences.push((target, reason));
            }
            return Err(reason);
        }
        if self.sealed {
            return Err(Denial::Capacity);
        }
        if device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        Ok(())
    }

    /// Charge both commands against the same canonical device, even across
    /// re-enrollment. Sample nondecreasing server Unix seconds under the lock.
    pub fn admit(
        &mut self,
        access: Access,
        device: Device,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        access.require_direct_user()?;
        self.refresh(access.target, device)?;
        access.authorize(request.command)?;
        if now < 0 || now < self.last_admitted {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(WINDOW_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        self.policy.check(request)?;

        let device_id = access.target.enrollment.device_id();
        let live = self.charges.iter().filter(|c| c.expires_at > now);
        if live.filter(|c| c.device_id == device_id).count() >= self.policy.device_sends_per_minute
        {
            return Err(Denial::RateLimited);
        }
        if self.charges.front().is_none_or(|c| c.expires_at > now) {
            if self.charges.len() >= MAX_TENANT_CHARGES {
                return Err(Denial::Capacity);
            }
            self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        while self.charges.front().is_some_and(|c| c.expires_at <= now) {
            self.charges.pop_front();
        }
        self.charges.push_back(Charge {
            device_id,
            expires_at,
        });
        self.last_admitted = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_http_wire::eas_meeting_response::{
        MailCommand::{SendMail, SmartForward, SmartReply},
        MailEnvelope, Source,
    };

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_recipients: 2,
        max_body_bytes: 4,
        max_attachment_refs: 1,
        device_sends_per_minute: 2,
    };

    fn device(id: i64, generation: u64) -> Device {
        Device {
            binding: Binding {
                tenant_id: 1,
                enrollment: Enrollment::new(ActorId::new(7).unwrap(), id, generation).unwrap(),
            },
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn access(d: Device) -> Access {
        Access {
            target: d.binding,
            actor: d.binding.enrollment.owner,
            domain_id: Some(d.binding.tenant_id),
            generation: Generation(3),
            direct: true,
            grant: Some(Grant {
                binding: d.binding,
                generation: Generation(3),
                can_reply: true,
                can_forward: true,
                legal_hold: LegalHold::Clear,
            }),
        }
    }

    fn mail() -> ComposedMail<'static> {
        let envelope = MailEnvelope {
            command: SmartReply,
            client_id: "case-sensitive",
            save_in_sent_items: true,
            replace_mime: false,
            source: Some(Source {
                folder_id: "folder",
                item_id: "item",
            }),
            mime: b"To: a@example.test\r\n\r\nok",
        };
        ComposedMail {
            client_id: envelope.validate().unwrap(),
            save_in_sent_items: true,
            sender: "sender@example.test",
            recipients: vec!["a@example.test", "a@example.test"],
            mime: "To: a@example.test\r\nSubject:\tx\r\n\r\né\r\n".into(),
        }
    }

    fn request<'a>(mail: &'a ComposedMail<'a>, command: MailCommand) -> Request<'a> {
        Request {
            command,
            mail,
            attachment_refs: &["ref_1"],
        }
    }

    fn send(g: &mut Guard, d: Device, command: MailCommand, now: i64) -> Result<(), Denial> {
        g.admit(access(d), d, request(&mail(), command), now)
    }

    #[test]
    fn rejects_invalid_policy_without_clamping() {
        for policy in [
            Policy {
                tenant_id: 0,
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
            Policy {
                max_body_bytes: 0,
                ..POLICY
            },
            Policy {
                max_body_bytes: MAX_BODY_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_attachment_refs: MAX_ATTACHMENT_REFS + 1,
                ..POLICY
            },
            Policy {
                device_sends_per_minute: 0,
                ..POLICY
            },
            Policy {
                device_sends_per_minute: MAX_SENDS_PER_MINUTE + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(policy), Err(Denial::InvalidPolicy)));
        }
        let mut guard = Guard::new(Policy {
            max_attachment_refs: 0,
            ..POLICY
        })
        .unwrap();
        let d = device(1, 1);
        assert_eq!(
            send(&mut guard, d, SmartForward, 0),
            Err(Denial::TooManyAttachments)
        );
        let msg = mail();
        let no_refs = Request {
            attachment_refs: &[],
            ..request(&msg, SmartForward)
        };
        assert_eq!(guard.admit(access(d), d, no_refs, 0), Ok(()));
    }

    #[test]
    fn foreign_evidence_neither_reads_nor_installs_a_fence() {
        let d = device(1, 1);
        let mut tenant = d;
        tenant.binding.tenant_id = 2;
        let mut owner = d;
        owner.binding.enrollment.owner = ActorId::new(8).unwrap();
        let mut guard = Guard::new(POLICY).unwrap();
        for mut foreign in [tenant, owner, device(2, 1), device(1, 2)] {
            foreign.remote_wipe = RemoteWipe::Pending;
            assert_eq!(
                guard.admit(access(d), foreign, request(&mail(), SmartReply), -1),
                Err(Denial::BindingMismatch)
            );
        }
        assert_eq!(
            send(&mut guard, tenant, SmartReply, 0),
            Err(Denial::BindingMismatch)
        );
        assert!(guard.fences.is_empty());
        assert_eq!(send(&mut guard, d, SmartReply, 0), Ok(()));
        assert_eq!(
            guard.refresh(
                d.binding,
                Device {
                    state: Some(State::Revoked),
                    ..d
                }
            ),
            Err(Denial::Revoked)
        );
        assert_eq!(
            guard.refresh(d.binding, owner),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(send(&mut guard, device(1, 2), SmartForward, 0), Ok(()));
    }

    #[test]
    fn terminal_evidence_outranks_bad_clock_grant_payload_and_later_state() {
        let d = device(1, 1);
        let blocked = Some(State::Blocked);
        for (state, remote_wipe, reason) in [
            (blocked, RemoteWipe::Pending, Denial::WipeFenced),
            (None, RemoteWipe::Acked, Denial::WipeFenced),
            (d.state, RemoteWipe::Wiped, Denial::WipeFenced),
            (
                Some(State::WipeRequested(None)),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (Some(State::Revoked), RemoteWipe::None, Denial::Revoked),
        ] {
            for now in [-1, 4, i64::MAX] {
                let mut guard = Guard::new(POLICY).unwrap();
                assert_eq!(send(&mut guard, d, SmartReply, 5), Ok(()));
                let terminal = Device {
                    state,
                    remote_wipe,
                    ..d
                };
                let no_grant = Access {
                    grant: None,
                    ..access(d)
                };
                assert_eq!(
                    guard.admit(no_grant, terminal, request(&mail(), SendMail), now),
                    Err(reason)
                );
                for state in [None, blocked, Some(State::Quarantined), d.state] {
                    let stale = Device { state, ..d };
                    assert_eq!(send(&mut guard, stale, SmartForward, -1), Err(reason));
                    assert_eq!(send(&mut guard, stale, SmartReply, 100), Err(reason));
                }
                let later = Device {
                    remote_wipe: RemoteWipe::Wiped,
                    ..d
                };
                assert_eq!(guard.refresh(d.binding, later), Err(reason));
                assert_eq!(guard.charges.len(), 1);
                assert_eq!(guard.fences.len(), 1);
            }
        }
    }

    #[test]
    fn requires_current_direct_owner_and_exact_permission_and_hold_clearance() {
        let d = device(1, 1);
        let mut guard = Guard::new(POLICY).unwrap();
        let grant = access(d).grant.unwrap();
        let msg = mail();
        for a in [
            Access {
                direct: false,
                ..access(d)
            },
            Access {
                actor: ActorId::new(8).unwrap(),
                ..access(d)
            },
            Access {
                domain_id: None,
                ..access(d)
            },
            Access {
                domain_id: Some(2),
                ..access(d)
            },
            Access {
                generation: Generation(0),
                ..access(d)
            },
            Access {
                grant: None,
                ..access(d)
            },
            Access {
                grant: Some(Grant {
                    binding: device(1, 2).binding,
                    ..grant
                }),
                ..access(d)
            },
            Access {
                grant: Some(Grant {
                    generation: Generation(4),
                    ..grant
                }),
                ..access(d)
            },
        ] {
            assert_eq!(
                guard.admit(a, d, request(&msg, SmartReply), 5),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(send(&mut guard, d, SendMail, 5), Err(Denial::Forbidden));
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            assert_eq!(
                send(&mut guard, Device { state, ..d }, SmartReply, 5),
                Err(Denial::DeviceNotAllowed)
            );
        }
        for command in [SmartReply, SmartForward] {
            let other = Grant {
                can_reply: command != SmartReply,
                can_forward: command != SmartForward,
                ..grant
            };
            let denied = Access {
                grant: Some(other),
                ..access(d)
            };
            assert_eq!(
                guard.admit(denied, d, request(&msg, command), 5),
                Err(Denial::Forbidden)
            );
            for legal_hold in [LegalHold::Active, LegalHold::Unknown] {
                let held = Access {
                    grant: Some(Grant {
                        legal_hold,
                        ..grant
                    }),
                    ..access(d)
                };
                assert_eq!(
                    guard.admit(held, d, request(&msg, command), 5),
                    Err(Denial::LegalHold)
                );
            }
            assert_eq!(send(&mut guard, d, command, 0), Ok(()));
        }
    }

    #[test]
    fn counts_final_bytes_bcc_and_repeats_without_charging_denials() {
        let mut guard = Guard::new(POLICY).unwrap();
        let d = device(1, 1);
        let mut msg = mail();
        msg.recipients.push("hidden@example.test");
        assert_eq!(
            guard.admit(access(d), d, request(&msg, SmartReply), 7),
            Err(Denial::TooManyRecipients)
        );
        msg.recipients.clear();
        assert_eq!(
            guard.admit(access(d), d, request(&msg, SmartReply), 7),
            Err(Denial::InvalidRecipient)
        );
        let mut msg = mail();
        msg.mime.push('x');
        assert_eq!(
            guard.admit(access(d), d, request(&msg, SmartForward), 7),
            Err(Denial::BodyTooLarge)
        );
        let msg = mail();
        let repeated = Request {
            attachment_refs: &["same", "same"],
            ..request(&msg, SmartForward)
        };
        assert_eq!(
            guard.admit(access(d), d, repeated, 7),
            Err(Denial::TooManyAttachments)
        );
        for reference in [
            "",
            "../",
            "a\nb",
            "\u{3164}",
            &"x".repeat(MAX_REFERENCE_BYTES + 1),
        ] {
            let invalid = Request {
                attachment_refs: &[reference],
                ..request(&msg, SmartForward)
            };
            assert_eq!(
                guard.admit(access(d), d, invalid, 7),
                Err(Denial::InvalidReference)
            );
        }
        assert!(guard.charges.is_empty());
        assert_eq!(send(&mut guard, d, SmartReply, 0), Ok(()));
    }

    #[test]
    fn rejects_invalid_envelope_only_addresses_with_fixed_diagnostics() {
        let mut msg = mail();
        for address in [
            "",
            "a@example.test,b@example.test",
            "a..b@example.test",
            "a@xn--a.test",
            "a@example.123",
            "a@example.0Xf",
            "a@bad-.test",
            "a\r\n@example.test",
            "a\u{115f}@example.test",
            "a@exam\u{e0fff}ple.test",
        ] {
            msg.recipients = vec!["a@example.test", address];
            assert_eq!(
                format!("{:?}", POLICY.check(request(&msg, SmartReply))),
                "Err(InvalidRecipient)"
            );
        }
        msg.recipients = vec!["A+TAG@EXAMPLE.TEST", "a+tag@example.test"];
        assert_eq!(POLICY.check(request(&msg, SmartReply)), Ok(()));
    }

    #[test]
    fn rejects_hidden_header_characters_but_allows_horizontal_tab() {
        let mut msg = mail();
        assert_eq!(POLICY.check(request(&msg, SmartReply)), Ok(()));
        for bad in [
            '\0',
            '\r',
            '\u{85}',
            '\u{034f}',
            '\u{0600}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            msg.mime = format!("Subject: x{bad}\r\n\r\nok");
            assert_eq!(
                POLICY.check(request(&msg, SmartForward)),
                Err(Denial::InvalidMessage)
            );
        }
    }

    #[test]
    fn device_window_is_rolling_and_shared_across_commands_and_generations() {
        let mut guard = Guard::new(POLICY).unwrap();
        let d = device(1, 1);
        let renewed = device(1, 2);
        assert_eq!(send(&mut guard, d, SmartReply, 1), Ok(()));
        assert_eq!(send(&mut guard, d, SmartForward, 59), Ok(()));
        assert_eq!(
            send(&mut guard, renewed, SmartReply, 60),
            Err(Denial::RateLimited)
        );
        assert_eq!(send(&mut guard, device(2, 1), SmartReply, 60), Ok(()));
        assert_eq!(send(&mut guard, renewed, SmartForward, 61), Ok(()));
        assert_eq!(
            send(&mut guard, renewed, SmartReply, 118),
            Err(Denial::RateLimited)
        );
        assert_eq!(send(&mut guard, renewed, SmartReply, 119), Ok(()));
    }

    #[test]
    fn invalid_time_cannot_expire_usage_or_poison_clock() {
        let mut guard = Guard::new(POLICY).unwrap();
        let d = device(1, 1);
        assert_eq!(send(&mut guard, d, SmartReply, 2), Ok(()));
        for now in [-1, 1, i64::MAX - WINDOW_SECONDS + 1] {
            assert_eq!(
                send(&mut guard, d, SmartForward, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(send(&mut guard, d, SmartForward, 2), Ok(()));
        assert_eq!(send(&mut guard, d, SmartReply, 2), Err(Denial::RateLimited));
        assert_eq!(
            send(&mut guard, d, SmartReply, i64::MAX - WINDOW_SECONDS),
            Ok(())
        );
    }

    #[test]
    fn tenant_capacity_never_evicts_live_usage_or_reopens_a_missed_stop() {
        let mut guard = Guard::new(POLICY).unwrap();
        let d = device(1, 1);
        guard
            .charges
            .extend((0..MAX_TENANT_CHARGES).map(|_| Charge {
                device_id: 2,
                expires_at: 60,
            }));
        assert_eq!(send(&mut guard, d, SmartReply, 59), Err(Denial::Capacity));
        assert_eq!(send(&mut guard, d, SmartReply, 60), Ok(()));
        assert_eq!(guard.charges.len(), 1);
        guard
            .fences
            .resize(MAX_TENANT_FENCES, (device(2, 1).binding, Denial::Revoked));
        let wipe = Device {
            remote_wipe: RemoteWipe::Pending,
            ..d
        };
        assert_eq!(guard.refresh(d.binding, wipe), Err(Denial::WipeFenced));
        assert_eq!(
            send(&mut guard, d, SmartForward, 120),
            Err(Denial::Capacity)
        );
        assert_eq!(
            send(&mut guard, device(2, 1), SmartReply, 120),
            Err(Denial::Revoked)
        );
        let mut other = Guard::new(Policy {
            tenant_id: 2,
            ..POLICY
        })
        .unwrap();
        let mut same_device_id = d;
        same_device_id.binding.tenant_id = 2;
        assert_eq!(send(&mut other, same_device_id, SmartForward, 120), Ok(()));
    }
}
