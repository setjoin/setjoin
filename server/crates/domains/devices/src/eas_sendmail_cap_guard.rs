//! Final ActiveSync SendMail, SmartForward and SmartReply admission.
//! Serialize one Guard per stored partnership and one TenantWindow per tenant
//! across connections, including submission and changes to device access.
//! Feed committed stops to every affected partnership, including replacements.
//! Restore fences and recent charges before serving traffic after restart.
//! The caller owns provisioning, source and sender authorization, hold checks,
//! ClientId replay protection and submission of exactly the admitted envelope.
//! Never refund a reservation on a failed or uncertain submission.
#![forbid(unsafe_code)]

use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_meeting_response::{
    MailCommand, MailEnvelope, MAX_HEADER_BYTES, MAX_MIME_BYTES,
};
use setjoin_http_wire::eas_smart_reply_mime::MAX_RECIPIENTS;
use setjoin_http_wire::eas_sync::RemoteWipe;
use std::collections::VecDeque;

const WINDOW_SECONDS: i64 = 60;
pub const MAX_DEVICE_SENDS_PER_MINUTE: usize = 600;
pub const MAX_TENANT_SENDS_PER_MINUTE: usize = 4096;

/// Server-resolved partnership. The authorization generation is independent
/// of the nonzero enrollment generation in Binding.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Target {
    pub binding: Binding,
    pub mailbox_id: MailboxId,
    pub generation: Generation,
}

/// Committed evidence resolved independently of the request and principals.
#[derive(Clone, Copy)]
pub struct Device {
    pub target: Target,
    pub state: Option<State>,
    pub remote_wipe: RemoteWipe,
}

/// Fresh, inclusive tenant limits. Changing limits never resets usage.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_recipients: usize,
    pub max_mime_bytes: usize,
    pub device_sends_per_minute: usize,
    pub tenant_sends_per_minute: usize,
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
    /// Use fresh sealed principals and the authorized partnership and command
    /// for this submission. Supply None if any grant or clearance is missing.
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
        if !self.direct_owner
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

/// Supply the final MIME bytes after composition and the complete SMTP
/// envelope, including Bcc, expanded addresses and repeats. Do not derive
/// additional deliveries from the headers after admission.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub envelope: MailEnvelope<'a>,
    pub recipients: &'a [&'a str],
}

/// Fixed audit outcomes. No message data, tokens or identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidMessage,
    InvalidRecipient,
    TooManyRecipients,
    MimeTooLarge,
    RateLimited,
    Capacity,
}

pub struct Guard {
    target: Target,
    closed: Option<Denial>,
}

impl Guard {
    pub fn new(target: Target) -> Result<Self, Denial> {
        if target.binding.tenant_id <= 0 || target.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            target,
            closed: None,
        })
    }

    /// Observe even without a send. The first terminal fact is permanent
    /// and requires no allocation. Quarantine only denies the current check.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.target != self.target {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        let reason = match device.state {
            _ if device.remote_wipe != RemoteWipe::None => Denial::WipeFenced,
            Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_)) => {
                Denial::WipeFenced
            }
            Some(State::Revoked) => Denial::Revoked,
            Some(State::Allowed) => return Ok(()),
            Some(State::Quarantined | State::Blocked) | None => {
                return Err(Denial::DeviceNotAllowed)
            }
        };
        self.closed = Some(reason);
        Err(reason)
    }

    /// Sample nondecreasing server Unix seconds under the tenant lock.
    pub fn admit(
        &mut self,
        window: &mut TenantWindow,
        device: Device,
        access: Access,
        policy: Policy,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(device)?;
        access.require_direct_user(self.target, request.envelope.command)?;
        let binding = self.target.binding;
        if window.tenant_id != binding.tenant_id || policy.tenant_id != binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        policy.validate()?;
        if now < 0 || now < window.last_now {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(WINDOW_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        policy.check_message(request)?;
        window.reserve(binding.enrollment.device_id(), policy, now, expires_at)
    }
}

struct Charge {
    device_id: i64,
    expires_at: i64,
}

/// A single bounded queue charges both limits. Re-enrollment, switching
/// mailboxes and switching commands cannot buy a fresh device window.
pub struct TenantWindow {
    tenant_id: i64,
    last_now: i64,
    charges: VecDeque<Charge>,
}

impl TenantWindow {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            last_now: 0,
            charges: VecDeque::new(),
        })
    }

    fn reserve(
        &mut self,
        device_id: i64,
        policy: Policy,
        now: i64,
        expires_at: i64,
    ) -> Result<(), Denial> {
        // Expirations stay sorted because all commands use the same window.
        self.last_now = now;
        while self.charges.front().is_some_and(|c| c.expires_at <= now) {
            self.charges.pop_front();
        }
        if self.charges.len() >= policy.tenant_sends_per_minute
            || self
                .charges
                .iter()
                .filter(|c| c.device_id == device_id)
                .count()
                >= policy.device_sends_per_minute
        {
            return Err(Denial::RateLimited);
        }
        self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.charges.push_back(Charge {
            device_id,
            expires_at,
        });
        Ok(())
    }
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_RECIPIENTS).contains(&self.max_recipients)
            || !(1..=MAX_MIME_BYTES).contains(&self.max_mime_bytes)
            || !(1..=MAX_DEVICE_SENDS_PER_MINUTE).contains(&self.device_sends_per_minute)
            || !(1..=MAX_TENANT_SENDS_PER_MINUTE).contains(&self.tenant_sends_per_minute)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn check_message(self, request: Request<'_>) -> Result<(), Denial> {
        if request.recipients.is_empty() {
            return Err(Denial::InvalidRecipient);
        }
        if request.recipients.len() > self.max_recipients {
            return Err(Denial::TooManyRecipients);
        }
        let envelope = request.envelope;
        if envelope.mime.len() > self.max_mime_bytes {
            return Err(Denial::MimeTooLarge);
        }
        envelope.validate().map_err(|_| Denial::InvalidMessage)?;
        if envelope
            .source
            .is_some_and(|s| s.folder_id.contains(invisible) || s.item_id.contains(invisible))
        {
            return Err(Denial::InvalidMessage);
        }
        // The wire validator enforces single-line UTF-8 headers and CRLF,
        // allowing HTAB. Stop at the separator before any opaque body bytes.
        let prefix = envelope
            .mime
            .get(..MAX_HEADER_BYTES)
            .unwrap_or(envelope.mime);
        for line in prefix.split(|&b| b == b'\n') {
            if line == b"\r" {
                break;
            }
            if std::str::from_utf8(line)
                .map_err(|_| Denial::InvalidMessage)?
                .contains(invisible)
            {
                return Err(Denial::InvalidMessage);
            }
        }
        let mut url = String::new();
        url.try_reserve_exact("https://".len() + 253)
            .map_err(|_| Denial::Capacity)?;
        for address in request.recipients {
            check_recipient(address, &mut url)?;
        }
        Ok(())
    }
}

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

// One bare dot-atom mailbox per envelope slot, as in SmartReply. Fold
// ASCII for validation only. Never merge recipients when counting usage.
fn check_recipient(address: &str, url: &mut String) -> Result<(), Denial> {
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
    // Authz uses the same special-host parser as url::Host::parse. Reject
    // numeric and hexadecimal endings first, including abbreviated IPv4.
    let (_, last) = domain.rsplit_once('.').ok_or(Denial::InvalidRecipient)?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_http_wire::eas_meeting_response::{
        MailCommand::{SendMail, SmartForward, SmartReply},
        Source,
    };

    const MIME: &[u8] = b"To: a@example.test\r\nSubject:\tprivate\r\n\r\n\xff\0";
    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_recipients: 2,
        max_mime_bytes: MIME.len(),
        device_sends_per_minute: 2,
        tenant_sends_per_minute: 3,
    };

    fn target() -> Target {
        Target {
            binding: Binding {
                tenant_id: 1,
                enrollment: Enrollment::new(ActorId::new(7).unwrap(), 901, 2).unwrap(),
            },
            mailbox_id: MailboxId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn device(target: Target) -> Device {
        Device {
            target,
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn access(t: Target, command: MailCommand) -> Access {
        let actor = (t.binding.enrollment.owner, t.generation);
        Access {
            domain_id: Some(t.binding.tenant_id),
            user: actor,
            mailbox_actor: actor,
            mailbox_id: t.mailbox_id,
            direct_owner: true,
            grant: Some((t, command)),
        }
    }

    fn request(command: MailCommand) -> Request<'static> {
        Request {
            envelope: MailEnvelope {
                command,
                client_id: "retry",
                save_in_sent_items: true,
                replace_mime: false,
                source: (command != SendMail).then_some(Source {
                    folder_id: "folder",
                    item_id: "item",
                }),
                mime: MIME,
            },
            recipients: &["a@example.test", "A@example.test"],
        }
    }

    fn setup() -> (Guard, TenantWindow) {
        (Guard::new(target()).unwrap(), TenantWindow::new(1).unwrap())
    }

    fn send(
        g: &mut Guard,
        w: &mut TenantWindow,
        command: MailCommand,
        now: i64,
    ) -> Result<(), Denial> {
        g.admit(
            w,
            device(g.target),
            access(g.target, command),
            POLICY,
            request(command),
            now,
        )
    }

    #[test]
    fn foreign_evidence_cannot_read_or_set_the_latch() {
        let t = target();
        let mut tenant = t;
        tenant.binding.tenant_id = 2;
        let mut owner = t;
        owner.binding.enrollment.owner = ActorId::new(8).unwrap();
        let mut other_device = t;
        other_device.binding.enrollment =
            Enrollment::new(t.binding.enrollment.owner, 902, 2).unwrap();
        let mut renewed = t;
        renewed.binding.enrollment = Enrollment::new(t.binding.enrollment.owner, 901, 3).unwrap();
        for foreign in [
            tenant,
            owner,
            other_device,
            renewed,
            Target {
                mailbox_id: MailboxId::new(5).unwrap(),
                ..t
            },
            Target {
                generation: Generation(5),
                ..t
            },
            Target {
                generation: Generation(0),
                ..t
            },
        ] {
            let (mut g, mut w) = setup();
            let wrong = Device {
                remote_wipe: RemoteWipe::Pending,
                ..device(foreign)
            };
            assert_eq!(g.observe(wrong), Err(Denial::BindingMismatch));
            assert_eq!(send(&mut g, &mut w, SendMail, 0), Ok(()));
            assert_eq!(
                g.observe(Device {
                    state: Some(State::Revoked),
                    ..device(t)
                }),
                Err(Denial::Revoked)
            );
            assert_eq!(g.observe(wrong), Err(Denial::BindingMismatch));
        }
        tenant.binding.tenant_id = 0;
        assert!(Guard::new(tenant).is_err());
        assert!(Guard::new(Target {
            generation: Generation(0),
            ..t
        })
        .is_err());
        assert!(TenantWindow::new(-1).is_err());
    }

    #[test]
    fn terminal_facts_outrank_invalid_access_policy_clock_and_later_evidence() {
        let t = target();
        for (state, remote_wipe, reason) in [
            (Some(State::Revoked), RemoteWipe::None, Denial::Revoked),
            (
                Some(State::Revoked),
                RemoteWipe::Pending,
                Denial::WipeFenced,
            ),
            (None, RemoteWipe::Acked, Denial::WipeFenced),
            (
                Some(State::Quarantined),
                RemoteWipe::Wiped,
                Denial::WipeFenced,
            ),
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
        ] {
            let (mut g, mut w) = setup();
            assert_eq!(send(&mut g, &mut w, SmartReply, 10), Ok(()));
            let denied = Access {
                direct_owner: false,
                domain_id: None,
                ..access(t, SendMail)
            };
            let bad = Policy {
                max_mime_bytes: 0,
                ..POLICY
            };
            let terminal = Device {
                target: t,
                state,
                remote_wipe,
            };
            assert_eq!(
                g.admit(&mut w, terminal, denied, bad, request(SmartForward), -1),
                Err(reason)
            );
            for state in [
                None,
                Some(State::Blocked),
                Some(State::Quarantined),
                Some(State::Revoked),
            ] {
                assert_eq!(g.observe(Device { state, ..device(t) }), Err(reason));
            }
            assert_eq!(
                g.observe(Device {
                    remote_wipe: RemoteWipe::Pending,
                    ..device(t)
                }),
                Err(reason)
            );
            for now in [-1, 9, i64::MAX, 100] {
                assert_eq!(send(&mut g, &mut w, SmartReply, now), Err(reason));
            }
            assert_eq!((w.last_now, w.charges.len()), (10, 1));
        }
    }

    #[test]
    fn quarantine_block_and_missing_state_are_transient() {
        let (mut g, mut w) = setup();
        for state in [Some(State::Quarantined), Some(State::Blocked), None] {
            let d = Device {
                state,
                ..device(target())
            };
            assert_eq!(
                g.admit(
                    &mut w,
                    d,
                    access(target(), SendMail),
                    POLICY,
                    request(SendMail),
                    100
                ),
                Err(Denial::DeviceNotAllowed)
            );
        }
        assert_eq!(send(&mut g, &mut w, SendMail, 0), Ok(()));
    }

    #[test]
    fn requires_direct_owner_current_generation_and_specific_command() {
        let (mut g, mut w) = setup();
        let t = target();
        let owner = t.binding.enrollment.owner;
        let other = ActorId::new(8).unwrap();
        let mut foreign = t;
        foreign.binding.enrollment = Enrollment::new(owner, 902, 2).unwrap();
        let a = || access(t, SmartForward);
        for invalid in [
            Access {
                direct_owner: false,
                ..a()
            },
            Access {
                domain_id: None,
                ..a()
            },
            Access {
                domain_id: Some(2),
                ..a()
            },
            Access {
                user: (other, t.generation),
                mailbox_actor: (other, t.generation),
                ..a()
            },
            Access {
                user: (owner, Generation(0)),
                ..a()
            },
            Access {
                user: (owner, Generation(9)),
                mailbox_actor: (owner, Generation(9)),
                ..a()
            },
            Access {
                mailbox_actor: (other, t.generation),
                ..a()
            },
            Access {
                mailbox_actor: (owner, Generation(0)),
                ..a()
            },
            Access {
                mailbox_id: MailboxId::new(8).unwrap(),
                ..a()
            },
            Access { grant: None, ..a() },
            Access {
                grant: Some((foreign, SmartForward)),
                ..a()
            },
            access(t, SmartReply),
            access(t, SendMail),
        ] {
            assert_eq!(
                g.admit(
                    &mut w,
                    device(t),
                    invalid,
                    POLICY,
                    request(SmartForward),
                    10
                ),
                Err(Denial::Forbidden)
            );
        }
        let mut other_window = TenantWindow::new(2).unwrap();
        assert_eq!(
            send(&mut g, &mut other_window, SmartForward, 10),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(
            g.admit(
                &mut w,
                device(t),
                a(),
                Policy {
                    tenant_id: 2,
                    ..POLICY
                },
                request(SmartForward),
                10
            ),
            Err(Denial::BindingMismatch)
        );
        assert_eq!((w.last_now, w.charges.len()), (0, 0));
    }

    #[test]
    fn rejects_out_of_range_policy_without_advancing_time_or_expiring_usage() {
        let (mut g, mut w) = setup();
        assert_eq!(send(&mut g, &mut w, SendMail, 5), Ok(()));
        for bad in [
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
            Policy {
                device_sends_per_minute: 0,
                ..POLICY
            },
            Policy {
                device_sends_per_minute: MAX_DEVICE_SENDS_PER_MINUTE + 1,
                ..POLICY
            },
            Policy {
                tenant_sends_per_minute: 0,
                ..POLICY
            },
            Policy {
                tenant_sends_per_minute: MAX_TENANT_SENDS_PER_MINUTE + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.admit(
                    &mut w,
                    device(target()),
                    access(target(), SendMail),
                    bad,
                    request(SendMail),
                    1000
                ),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!((w.last_now, w.charges.len()), (5, 1));
        }
        let ceiling = Policy {
            max_mime_bytes: MAX_MIME_BYTES,
            max_recipients: MAX_RECIPIENTS,
            device_sends_per_minute: MAX_DEVICE_SENDS_PER_MINUTE,
            tenant_sends_per_minute: MAX_TENANT_SENDS_PER_MINUTE,
            ..POLICY
        };
        assert_eq!(
            g.admit(
                &mut w,
                device(target()),
                access(target(), SendMail),
                ceiling,
                request(SendMail),
                5
            ),
            Ok(())
        );
        assert_eq!(
            send(&mut g, &mut w, SmartForward, 6),
            Err(Denial::RateLimited)
        );
    }

    #[test]
    fn counts_all_envelope_slots_and_final_binary_mime_bytes_for_every_command() {
        for command in [SendMail, SmartForward, SmartReply] {
            let (mut g, mut w) = setup();
            let d = device(target());
            let req = request(command);
            let extra = Request {
                recipients: &["a@example.test", "a@example.test", "bcc@example.test"],
                ..req
            };
            assert_eq!(
                g.admit(&mut w, d, access(target(), command), POLICY, extra, 0),
                Err(Denial::TooManyRecipients)
            );
            let short = Policy {
                max_mime_bytes: MIME.len() - 1,
                ..POLICY
            };
            assert_eq!(
                g.admit(&mut w, d, access(target(), command), short, req, 0),
                Err(Denial::MimeTooLarge)
            );
            assert_eq!(
                POLICY.check_message(Request {
                    recipients: &[],
                    ..req
                }),
                Err(Denial::InvalidRecipient)
            );
            assert!(w.charges.is_empty());
            assert_eq!(send(&mut g, &mut w, command, 0), Ok(()));
            assert_eq!(w.charges.len(), 1);
        }
    }

    #[test]
    fn fixed_diagnostics_for_malformed_envelopes_and_hidden_header_characters() {
        let mut req = request(SmartForward);
        for bad in [
            "",
            "a@example.test,b@example.test",
            "a..b@example.test",
            "a@bad-.test",
            "a@xn--a.test",
            "a@1.2",
            "a@0x1.0Xf",
            "a@010.0.0.1",
            "a\r\n@example.test",
            "a\u{3164}@example.test",
            "a@exam\u{e0100}ple.test",
        ] {
            let recipients = ["a@example.test", bad];
            let result = POLICY.check_message(Request {
                recipients: &recipients,
                ..req
            });
            assert_eq!(format!("{result:?}"), "Err(InvalidRecipient)");
        }
        for bad in [
            '\0',
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let mime = format!("Subject:\tprivate{bad}\r\n\r\nbody");
            let envelope = MailEnvelope {
                mime: mime.as_bytes(),
                ..req.envelope
            };
            let result = POLICY.check_message(Request { envelope, ..req });
            assert_eq!(format!("{result:?}"), "Err(InvalidMessage)");
        }
        req.envelope.source = None;
        assert_eq!(POLICY.check_message(req), Err(Denial::InvalidMessage));
        req.envelope.command = SendMail;
        req.envelope.mime = b"";
        assert_eq!(POLICY.check_message(req), Err(Denial::InvalidMessage));
    }

    #[test]
    fn clock_faults_never_evict_usage_or_poison_the_next_attempt() {
        let (mut g, mut w) = setup();
        assert_eq!(send(&mut g, &mut w, SendMail, 1), Ok(()));
        for now in [-1, 0, i64::MAX - WINDOW_SECONDS + 1, i64::MAX] {
            assert_eq!(
                send(&mut g, &mut w, SendMail, now),
                Err(Denial::InvalidClock)
            );
            assert_eq!((w.last_now, w.charges.len()), (1, 1));
        }
        assert_eq!(send(&mut g, &mut w, SmartReply, 1), Ok(()));
        assert_eq!(
            send(&mut g, &mut w, SmartReply, i64::MAX - WINDOW_SECONDS),
            Ok(())
        );
        assert_eq!(w.charges.len(), 1);
    }

    #[test]
    fn rolling_device_and_tenant_limits_survive_command_and_partnership_changes() {
        let (mut g, mut w) = setup();
        let mut next = target();
        next.binding.enrollment = Enrollment::new(next.binding.enrollment.owner, 901, 3).unwrap();
        next.mailbox_id = MailboxId::new(4).unwrap();
        let mut renewed = Guard::new(next).unwrap();
        next.binding.enrollment = Enrollment::new(next.binding.enrollment.owner, 902, 1).unwrap();
        let mut other = Guard::new(next).unwrap();
        assert_eq!(send(&mut g, &mut w, SendMail, 1), Ok(()));
        assert_eq!(send(&mut g, &mut w, SmartForward, 59), Ok(()));
        assert_eq!(
            send(&mut renewed, &mut w, SmartReply, 60),
            Err(Denial::RateLimited)
        );
        assert_eq!(send(&mut other, &mut w, SendMail, 60), Ok(()));
        assert_eq!(
            send(&mut other, &mut w, SmartForward, 60),
            Err(Denial::RateLimited)
        );
        assert_eq!(send(&mut renewed, &mut w, SmartReply, 61), Ok(()));
        assert_eq!(
            send(&mut g, &mut w, SendMail, 118),
            Err(Denial::RateLimited)
        );
        assert_eq!(send(&mut g, &mut w, SmartForward, 119), Ok(()));
        assert_eq!(w.charges.len(), 3);
    }
}
