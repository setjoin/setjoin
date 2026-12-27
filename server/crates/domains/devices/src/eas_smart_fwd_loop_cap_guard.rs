//! Final ActiveSync SmartForward admission. Serialize one guard per partnership
//! and one rolling window per tenant with access changes and submission.
//! Replay committed stops and recent charges before serving after restart.
//! The host owns provisioning, sender and source authorization, legal clearance,
//! ClientId receipts and delivery of exactly the returned envelope and MIME.
//! Never refund a reservation after a failed or uncertain send.
#![forbid(unsafe_code)]

use crate::eas_sendmail_cap_guard as sendmail;
pub use sendmail::{Device, Request, Target};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_meeting_response::{
    validate_header, MailCommand, Source, MAX_HEADER_BYTES, MAX_MIME_BYTES,
};
use setjoin_http_wire::eas_smart_reply_mime::MAX_RECIPIENTS;
use std::collections::VecDeque;

const LOOP_HEADER: &[u8] = b"X-Setjoin-Forward-Loop: 1\r\n";
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WINDOW_SECONDS: i64 = 60;

/// Live inclusive limits. Tightening or relaxing them preserves recent usage.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_recipients: usize,
    pub device_forwards_per_minute: usize,
    pub tenant_forwards_per_minute: usize,
}

#[derive(Clone, Copy)]
pub enum Protection {
    Plain,
    Irm,
    Protected,
    Unknown,
}

/// Fresh server authorization for this source and final delivery. Supply all
/// original unfolded headers, including repeats. Missing headers fail closed.
/// Set dlp_reevaluated only after DLP clears this exact recomposition and
/// envelope.
pub struct Grant<'a> {
    pub target: Target,
    pub source: Source<'a>,
    pub source_headers: &'a [(&'a str, &'a str)],
    pub protection: Protection,
    pub dlp_reevaluated: bool,
}

pub struct Access<'a> {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox_id: MailboxId,
    direct_owner: bool,
    grant: Option<Grant<'a>>,
}

impl<'a> Access<'a> {
    /// Use fresh sealed principals. Pass None for missing or stale clearance.
    pub fn for_user(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        grant: Option<Grant<'a>>,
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

    fn require_direct_user(self, target: Target) -> Result<Grant<'a>, Denial> {
        let grant = self.grant.ok_or(Denial::Forbidden)?;
        if !self.direct_owner
            || self.domain_id != Some(target.binding.tenant_id)
            || self.user.1 == Generation(0)
            || self.user != (target.binding.enrollment.owner, target.generation)
            || self.mailbox_actor != self.user
            || self.mailbox_id != target.mailbox_id
            || grant.target != target
        {
            return Err(Denial::Forbidden);
        }
        Ok(grant)
    }
}

/// Fixed audit codes. Keep identities, headers and delivery data out of logs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipePending,
    Revoked,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidMessage,
    InvalidRecipient,
    TooManyRecipients,
    ForwardingLoop,
    DlpRequired,
    RateLimited,
    Capacity,
}

/// Send both slices in order, without inserting a separator or adding headers.
/// The first line is always server-owned. Bcc stays envelope-only.
#[must_use]
pub struct Forward<'a> {
    mime: &'a [u8],
    recipients: Vec<String>,
}

impl Forward<'_> {
    pub fn mime_parts(&self) -> [&[u8]; 2] {
        [LOOP_HEADER, self.mime]
    }

    pub fn recipients(&self) -> &[String] {
        &self.recipients
    }
}

pub struct Guard {
    partnership: sendmail::Guard,
}

impl Guard {
    pub fn new(target: Target) -> Result<Self, Denial> {
        Ok(Self {
            partnership: sendmail::Guard::new(target).map_err(|_| Denial::BindingMismatch)?,
        })
    }

    /// Feed committed evidence even without a command. The SendMail fence
    /// checks the full binding before consulting its permanent first stop.
    /// Wipe outranks simultaneous revocation. Quarantine is transient.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        self.partnership.observe(device).map_err(|e| match e {
            sendmail::Denial::BindingMismatch => Denial::BindingMismatch,
            sendmail::Denial::WipeFenced => Denial::WipePending,
            sendmail::Denial::Revoked => Denial::Revoked,
            sendmail::Denial::DeviceNotAllowed => Denial::DeviceNotAllowed,
            _ => Denial::Forbidden,
        })
    }

    /// Supply the final composer output before stamping, every SMTP recipient
    /// including repeats and hidden copies, and nondecreasing server Unix seconds.
    pub fn admit<'a>(
        &mut self,
        window: &mut TenantWindow,
        device: Device,
        access: Access<'_>,
        policy: Policy,
        request: Request<'a>,
        now: i64,
    ) -> Result<Forward<'a>, Denial> {
        self.observe(device)?;
        let grant = access.require_direct_user(device.target)?;
        let binding = device.target.binding;
        if window.tenant_id != binding.tenant_id || policy.tenant_id != binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_RECIPIENTS).contains(&policy.max_recipients)
            || !(1..=sendmail::MAX_DEVICE_SENDS_PER_MINUTE)
                .contains(&policy.device_forwards_per_minute)
            || !(1..=sendmail::MAX_TENANT_SENDS_PER_MINUTE)
                .contains(&policy.tenant_forwards_per_minute)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(window.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(WINDOW_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        if request.recipients.len() > policy.max_recipients {
            return Err(Denial::TooManyRecipients);
        }
        let forward = grant.check(request)?;
        window.reserve(binding.enrollment.device_id(), policy, now, expires_at)?;
        Ok(forward)
    }
}

struct Charge {
    device_id: i64,
    expires_at: i64,
}

/// One bounded queue across connections and generations. A replacement
/// enrollment cannot reset the canonical device's share of the tenant budget.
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
        // A single fixed duration keeps expirations in admission order.
        let live = self.charges.iter().filter(|c| c.expires_at > now);
        if live.clone().count() >= policy.tenant_forwards_per_minute
            || live.filter(|c| c.device_id == device_id).count()
                >= policy.device_forwards_per_minute
        {
            return Err(Denial::RateLimited);
        }
        while self.charges.front().is_some_and(|c| c.expires_at <= now) {
            self.charges.pop_front();
        }
        self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.charges.push_back(Charge {
            device_id,
            expires_at,
        });
        self.last_now = now;
        Ok(())
    }
}

impl Grant<'_> {
    fn check<'a>(self, request: Request<'a>) -> Result<Forward<'a>, Denial> {
        let envelope = request.envelope;
        if envelope.command != MailCommand::SmartForward {
            return Err(Denial::Forbidden);
        }
        envelope.validate().map_err(|_| Denial::InvalidMessage)?;
        if envelope.source != Some(self.source) || matches!(self.protection, Protection::Unknown) {
            return Err(Denial::Forbidden);
        }
        if self.source.folder_id.contains(invisible) || self.source.item_id.contains(invisible) {
            return Err(Denial::InvalidMessage);
        }
        if !envelope.replace_mime
            && matches!(self.protection, Protection::Irm | Protection::Protected)
            && !self.dlp_reevaluated
        {
            return Err(Denial::DlpRequired);
        }
        check_source_headers(self.source_headers)?;
        let mime = envelope.mime;
        let prefix = mime.get(..MAX_HEADER_BYTES).unwrap_or(mime);
        let end = prefix
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(Denial::InvalidMessage)?;
        if end
            .checked_add(4)
            .and_then(|n| n.checked_add(LOOP_HEADER.len()))
            .is_none_or(|n| n > MAX_HEADER_BYTES)
            || mime
                .len()
                .checked_add(LOOP_HEADER.len())
                .is_none_or(|n| n > MAX_MIME_BYTES)
        {
            return Err(Denial::InvalidMessage);
        }
        let raw = prefix.get(..end).ok_or(Denial::InvalidMessage)?;
        let headers = std::str::from_utf8(raw).map_err(|_| Denial::InvalidMessage)?;
        let recipients = check_deliveries(headers, request.recipients)?;
        Ok(Forward { mime, recipients })
    }
}

// Match the forwarding vetoes in the rules domain. No incoming marker,
// including an empty one, is usable as evidence of an authorized hop.
fn loop_marker(name: &str) -> bool {
    [
        "X-Loop",
        "X-Setjoin-Loop",
        "X-Setjoin-Forward-Loop",
        "X-Setjoin-Forwarding-Loop",
        "X-Setjoin-Rule-Loop",
        "X-Setjoin-Mailflow-Loop",
        "X-Setjoin-Transport-Loop",
        "X-Setjoin-Transport-Rule-Loop",
        "X-MS-Exchange-Transport-Rules-Loop",
        "X-MS-Exchange-Inbox-Rules-Loop",
        "X-MS-Exchange-ForwardingLoop",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
}

fn check_source_headers(headers: &[(&str, &str)]) -> Result<(), Denial> {
    if headers.is_empty() {
        return Err(Denial::InvalidMessage);
    }
    let mut remaining = MAX_HEADER_BYTES
        .checked_sub(2)
        .ok_or(Denial::InvalidMessage)?;
    for &(name, value) in headers {
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(value.len()))
            .and_then(|n| n.checked_sub(3)) // colon and CRLF
            .ok_or(Denial::InvalidMessage)?;
        validate_header(name, value).map_err(|_| Denial::InvalidMessage)?;
        if value.contains(invisible) {
            return Err(Denial::InvalidMessage);
        }
        if loop_marker(name) {
            return Err(Denial::ForwardingLoop);
        }
    }
    Ok(())
}

// The wire validator already checked single-line UTF-8, controls (except
// HTAB) and framing. Enforce the same singleton profile as the EAS composer.
fn check_deliveries(headers: &str, addresses: &[&str]) -> Result<Vec<String>, Denial> {
    if addresses.is_empty() {
        return Err(Denial::InvalidRecipient);
    }
    let mut recipients = Vec::new();
    recipients
        .try_reserve_exact(addresses.len())
        .map_err(|_| Denial::Capacity)?;
    for address in addresses {
        recipients.push(mailbox(address)?);
    }
    let mut matched = [false; MAX_RECIPIENTS];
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
    for line in headers.split("\r\n") {
        let (name, value) = line.split_once(':').ok_or(Denial::InvalidMessage)?;
        if loop_marker(name) {
            return Err(Denial::ForwardingLoop);
        }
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
            "From" => {
                mailbox(value.trim_matches([' ', '\t']))?;
            }
            "To" | "Cc" => {
                // Consume a distinct envelope slot even for case-only repeats.
                for part in value.split(',') {
                    let visible = part.trim_matches([' ', '\t']);
                    let (_, slot) = recipients
                        .iter()
                        .zip(&mut matched)
                        .find(|(address, used)| !**used && address.eq_ignore_ascii_case(visible))
                        .ok_or(Denial::InvalidRecipient)?;
                    *slot = true;
                }
            }
            _ => {}
        }
    }
    Ok(recipients)
}

// Bare ASCII dot-atoms only. Reject source routes and every numeric host
// spelling before using authz's URL special-host parser (url::Host::parse).
fn mailbox(address: &str) -> Result<String, Denial> {
    if address.len() > 254 || address.contains("=?") {
        return Err(Denial::InvalidRecipient);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidRecipient)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~\x60{|}".contains(&b))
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
    let url_len = "https://"
        .len()
        .checked_add(domain.len())
        .ok_or(Denial::InvalidRecipient)?;
    let mut normalized = String::new();
    normalized
        .try_reserve_exact(address.len().max(url_len))
        .map_err(|_| Denial::Capacity)?;
    normalized.push_str("https://");
    normalized.push_str(domain);
    if !setjoin_authz::ssrf::valid_url(&normalized) {
        return Err(Denial::InvalidRecipient);
    }
    normalized.clear();
    normalized.push_str(address);
    normalized.make_ascii_lowercase();
    Ok(normalized)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, State, WipeLevel};
    use crate::remote_wipe_ledger::Binding;
    use setjoin_http_wire::eas_meeting_response::MailEnvelope;
    use setjoin_http_wire::eas_sync::RemoteWipe;

    const SOURCE: Source<'static> = Source {
        folder_id: "inbox",
        item_id: "item",
    };
    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_recipients: 3,
        device_forwards_per_minute: 2,
        tenant_forwards_per_minute: 3,
    };
    const MAIL: Request<'static> = Request {
        envelope: MailEnvelope {
            command: MailCommand::SmartForward,
            client_id: "client",
            save_in_sent_items: true,
            replace_mime: false,
            source: Some(SOURCE),
            mime: b"To: A@example.test\r\nCc:\ta@EXAMPLE.test\r\nSubject:\tprivate\r\n\r\nX-Loop: body\xff",
        },
        recipients: &["Hidden@Example.TEST", "a@example.test", "A@EXAMPLE.TEST"],
    };

    fn target(id: i64) -> Target {
        Target {
            binding: Binding {
                tenant_id: 1,
                enrollment: Enrollment::new(ActorId::new(2).unwrap(), id, 3).unwrap(),
            },
            mailbox_id: MailboxId::new(4).unwrap(),
            generation: Generation(5),
        }
    }

    fn device(target: Target) -> Device {
        Device {
            target,
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn grant(target: Target) -> Grant<'static> {
        Grant {
            target,
            source: SOURCE,
            source_headers: &[("Subject", "\toriginal")],
            protection: Protection::Plain,
            dlp_reevaluated: false,
        }
    }

    fn access(t: Target) -> Access<'static> {
        let actor = (t.binding.enrollment.owner, t.generation);
        Access {
            domain_id: Some(t.binding.tenant_id),
            user: actor,
            mailbox_actor: actor,
            mailbox_id: t.mailbox_id,
            direct_owner: true,
            grant: Some(grant(t)),
        }
    }

    fn setup() -> (Guard, TenantWindow) {
        (
            Guard::new(target(7)).unwrap(),
            TenantWindow::new(1).unwrap(),
        )
    }

    fn send(g: &mut Guard, w: &mut TenantWindow, t: Target, now: i64) -> Result<(), Denial> {
        g.admit(w, device(t), access(t), POLICY, MAIL, now)
            .map(|_| ())
    }

    #[test]
    fn binding_is_checked_before_installing_or_reading_a_stop() {
        let t = target(7);
        let zero = Target {
            generation: Generation(0),
            ..t
        };
        let mut tenant = t;
        tenant.binding.tenant_id = 2;
        let mut owner = t;
        owner.binding.enrollment.owner = ActorId::new(6).unwrap();
        let mut renewed = t;
        renewed.binding.enrollment = Enrollment::new(t.binding.enrollment.owner, 7, 4).unwrap();
        assert!(matches!(Guard::new(zero), Err(Denial::BindingMismatch)));
        for other in [
            zero,
            tenant,
            owner,
            renewed,
            target(8),
            Target {
                generation: Generation(6),
                ..t
            },
            Target {
                mailbox_id: MailboxId::new(8).unwrap(),
                ..t
            },
        ] {
            let (mut g, mut w) = setup();
            let wipe = Device {
                remote_wipe: RemoteWipe::Pending,
                ..device(other)
            };
            assert_eq!(g.observe(wipe), Err(Denial::BindingMismatch));
            assert_eq!(send(&mut g, &mut w, t, 0), Ok(()));
            assert_eq!(
                g.observe(Device { target: t, ..wipe }),
                Err(Denial::WipePending)
            );
            assert_eq!(g.observe(device(other)), Err(Denial::BindingMismatch));
        }
    }

    #[test]
    fn matching_stops_precede_missing_grants_bad_policy_and_clock() {
        let t = target(7);
        for (state, remote_wipe, expected) in [
            (State::Revoked, RemoteWipe::Pending, Denial::WipePending),
            (State::Revoked, RemoteWipe::None, Denial::Revoked),
            (
                State::WipeRequested(None),
                RemoteWipe::None,
                Denial::WipePending,
            ),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
                Denial::WipePending,
            ),
            (
                State::WipeExecuted(WipeLevel::Device),
                RemoteWipe::None,
                Denial::WipePending,
            ),
            (State::Quarantined, RemoteWipe::Acked, Denial::WipePending),
            (State::Allowed, RemoteWipe::Wiped, Denial::WipePending),
        ] {
            let (mut g, mut w) = setup();
            let evidence = Device {
                target: t,
                state: Some(state),
                remote_wipe,
            };
            let denied = Access {
                grant: None,
                ..access(t)
            };
            let invalid = Policy {
                max_recipients: 0,
                ..POLICY
            };
            assert_eq!(
                g.admit(&mut w, evidence, denied, invalid, MAIL, -1).err(),
                Some(expected)
            );
            for state in [
                None,
                Some(State::Blocked),
                Some(State::Quarantined),
                Some(State::Allowed),
            ] {
                assert_eq!(g.observe(Device { state, ..device(t) }), Err(expected));
            }
            assert_eq!(send(&mut g, &mut w, t, i64::MAX), Err(expected));
            assert_eq!(send(&mut g, &mut w, t, 0), Err(expected));
            assert!(w.charges.is_empty());
        }
    }

    #[test]
    fn quarantine_is_transient_and_access_requires_direct_owner_and_exact_source() {
        let t = target(7);
        let (mut g, mut w) = setup();
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            assert_eq!(
                g.observe(Device { state, ..device(t) }),
                Err(Denial::DeviceNotAllowed)
            );
        }
        let other = (ActorId::new(8).unwrap(), t.generation);
        let wrong_source = Grant {
            source: Source {
                item_id: "other",
                ..SOURCE
            },
            ..grant(t)
        };
        for denied in [
            Access {
                domain_id: None,
                ..access(t)
            },
            Access {
                domain_id: Some(9),
                ..access(t)
            },
            Access {
                direct_owner: false,
                ..access(t)
            },
            Access {
                user: other,
                ..access(t)
            },
            Access {
                user: (t.binding.enrollment.owner, Generation(0)),
                ..access(t)
            },
            Access {
                mailbox_actor: other,
                ..access(t)
            },
            Access {
                mailbox_id: MailboxId::new(8).unwrap(),
                ..access(t)
            },
            Access {
                grant: None,
                ..access(t)
            },
            Access {
                grant: Some(grant(target(8))),
                ..access(t)
            },
            Access {
                grant: Some(wrong_source),
                ..access(t)
            },
        ] {
            assert_eq!(
                g.admit(&mut w, device(t), denied, POLICY, MAIL, 100).err(),
                Some(Denial::Forbidden)
            );
        }
        for command in [MailCommand::SmartReply, MailCommand::SendMail] {
            let mut req = MAIL;
            req.envelope.command = command;
            assert_eq!(grant(t).check(req).err(), Some(Denial::Forbidden));
        }
        assert_eq!(send(&mut g, &mut w, t, 0), Ok(()));
    }

    #[test]
    fn dlp_pass_is_required_for_inherited_protected_content() {
        let t = target(7);
        for protection in [Protection::Irm, Protection::Protected] {
            for replace_mime in [false, true] {
                for dlp_reevaluated in [false, true] {
                    let (mut g, mut w) = setup();
                    let mut req = MAIL;
                    req.envelope.replace_mime = replace_mime;
                    let evidence = Grant {
                        protection,
                        dlp_reevaluated,
                        ..grant(t)
                    };
                    let auth = Access {
                        grant: Some(evidence),
                        ..access(t)
                    };
                    let result = g.admit(&mut w, device(t), auth, POLICY, req, 25);
                    if replace_mime || dlp_reevaluated {
                        assert!(result.is_ok());
                        assert_eq!(w.charges.len(), 1);
                    } else {
                        assert_eq!(result.err(), Some(Denial::DlpRequired));
                        assert!(w.charges.is_empty());
                        assert_eq!(w.last_now, 0);
                    }
                }
            }
        }
        let unknown = Grant {
            protection: Protection::Unknown,
            dlp_reevaluated: true,
            ..grant(t)
        };
        assert_eq!(unknown.check(MAIL).err(), Some(Denial::Forbidden));
    }

    #[test]
    fn server_pins_one_header_and_counts_hidden_and_repeated_deliveries() {
        let t = target(7);
        let (mut g, mut w) = setup();
        let few = Policy {
            max_recipients: 2,
            ..POLICY
        };
        assert_eq!(
            g.admit(&mut w, device(t), access(t), few, MAIL, 90).err(),
            Some(Denial::TooManyRecipients)
        );
        for recipients in [&[][..], &["a@example.test", "hidden@example.test"][..]] {
            let req = Request { recipients, ..MAIL };
            assert_eq!(grant(t).check(req).err(), Some(Denial::InvalidRecipient));
        }
        let forward = g
            .admit(&mut w, device(t), access(t), POLICY, MAIL, 0)
            .unwrap();
        let [pin, original] = forward.mime_parts();
        assert_eq!(pin, b"X-Setjoin-Forward-Loop: 1\r\n");
        assert_eq!(original, MAIL.envelope.mime);
        assert_eq!(
            forward.recipients(),
            ["hidden@example.test", "a@example.test", "a@example.test"]
        );
    }

    #[test]
    fn inclusive_ceiling_applies_even_to_bcc_only_forwards() {
        let (mut g, mut w) = setup();
        let t = target(7);
        let policy = Policy {
            max_recipients: MAX_RECIPIENTS,
            device_forwards_per_minute: sendmail::MAX_DEVICE_SENDS_PER_MINUTE,
            tenant_forwards_per_minute: sendmail::MAX_TENANT_SENDS_PER_MINUTE,
            ..POLICY
        };
        let mut req = MAIL;
        req.envelope.mime = b"Subject: private\r\n\r\nbody";
        req.recipients = &["a@example.test"; MAX_RECIPIENTS + 1];
        assert_eq!(
            g.admit(&mut w, device(t), access(t), policy, req, 1).err(),
            Some(Denial::TooManyRecipients)
        );
        req.recipients = &["a@example.test"; MAX_RECIPIENTS];
        let forward = g
            .admit(&mut w, device(t), access(t), policy, req, 0)
            .unwrap();
        assert_eq!(forward.recipients().len(), MAX_RECIPIENTS);
        assert_eq!(w.charges.len(), 1);
    }

    #[test]
    fn stamp_counts_toward_wire_size_and_source_headers_must_be_present() {
        let t = target(7);
        let missing = Grant {
            source_headers: &[],
            ..grant(t)
        };
        assert_eq!(missing.check(MAIL).err(), Some(Denial::InvalidMessage));
        let mut mime = MAIL.envelope.mime.to_vec();
        mime.resize(MAX_MIME_BYTES - LOOP_HEADER.len(), 0);
        let mut req = MAIL;
        req.envelope.mime = &mime;
        assert!(grant(t).check(req).is_ok());
        mime.push(0);
        let mut oversized = MAIL;
        oversized.envelope.mime = &mime;
        assert_eq!(
            grant(t).check(oversized).err(),
            Some(Denial::InvalidMessage)
        );
    }

    #[test]
    fn reject_existing_and_forged_loop_markers_in_any_case() {
        let t = target(7);
        for name in [
            "x-LoOp",
            "X-Setjoin-Loop",
            "x-setJOIN-FORWARD-loop",
            "X-MS-Exchange-Inbox-Rules-Loop",
            "X-MS-Exchange-ForwardingLoop",
            "X-MS-Exchange-Transport-Rules-Loop",
        ] {
            let source_headers = &[("Subject", "private"), (name, "")];
            let original = Grant {
                source_headers,
                ..grant(t)
            };
            assert_eq!(original.check(MAIL).err(), Some(Denial::ForwardingLoop));
            let raw = format!("Subject: private\r\n{name}: 1\r\n\r\nbody");
            let mut req = MAIL;
            req.envelope.mime = raw.as_bytes();
            assert_eq!(grant(t).check(req).err(), Some(Denial::ForwardingLoop));
        }
    }

    #[test]
    fn single_line_checks_cover_source_and_outgoing_headers_and_ids() {
        let t = target(7);
        for bad in ('\0'..='\u{1f}')
            .filter(|&c| c != '\t')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{034f}', '\u{061c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{2028}', '\u{202e}', '\u{2067}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let value = format!("a{bad}b");
            let source_headers = &[("Subject", value.as_str())];
            let original = Grant {
                source_headers,
                ..grant(t)
            };
            assert_eq!(original.check(MAIL).err(), Some(Denial::InvalidMessage));
            let raw = format!("Subject: {value}\r\n\r\nbody");
            let mut req = MAIL;
            req.envelope.mime = raw.as_bytes();
            assert_eq!(grant(t).check(req).err(), Some(Denial::InvalidMessage));
            let source = Source {
                folder_id: &value,
                ..SOURCE
            };
            let mut req = MAIL;
            req.envelope.source = Some(source);
            assert_eq!(
                Grant { source, ..grant(t) }.check(req).err(),
                Some(Denial::InvalidMessage)
            );
        }
    }

    #[test]
    fn no_source_routes_header_injection_or_sensitive_errors() {
        let t = target(7);
        for address in [
            "@route.test:a@example.test",
            "<@a.test,@b.test:c@example.test>",
            "x..y@example.test",
            "a@0177.1",
            "a@0x7f.1",
            "a@xn--a.test",
            "a@example.test\r\nBcc: b@example.test",
            "a\u{3164}@example.test",
        ] {
            let req = Request {
                recipients: &[address, "a@example.test", "a@example.test"],
                ..MAIL
            };
            assert_eq!(
                format!("{:?}", grant(t).check(req).err()),
                "Some(InvalidRecipient)"
            );
        }
        for raw in [
            "From: @route.test:a@example.test\r\n\r\nbody",
            "To: <@a.test:b@example.test>\r\n\r\nbody",
            "Subject: private\r\nBcc: b@example.test\r\n\r\nbody",
            "Subject: private\r\n\tcontinued\r\n\r\nbody",
            "Subject: =?utf-8?Q?hidden?=\r\n\r\nbody",
        ] {
            let mut req = MAIL;
            req.envelope.mime = raw.as_bytes();
            assert!(matches!(
                grant(t).check(req),
                Err(Denial::InvalidMessage | Denial::InvalidRecipient)
            ));
        }
    }

    #[test]
    fn bad_policy_and_time_cannot_age_out_charges_or_poison_clock() {
        let t = target(7);
        let (mut g, mut w) = setup();
        assert_eq!(send(&mut g, &mut w, t, 7), Ok(()));
        for policy in [
            Policy {
                max_recipients: 0,
                ..POLICY
            },
            Policy {
                max_recipients: MAX_RECIPIENTS + 1,
                ..POLICY
            },
            Policy {
                device_forwards_per_minute: 0,
                ..POLICY
            },
            Policy {
                device_forwards_per_minute: sendmail::MAX_DEVICE_SENDS_PER_MINUTE + 1,
                ..POLICY
            },
            Policy {
                tenant_forwards_per_minute: 0,
                ..POLICY
            },
            Policy {
                tenant_forwards_per_minute: sendmail::MAX_TENANT_SENDS_PER_MINUTE + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.admit(&mut w, device(t), access(t), policy, MAIL, 100)
                    .err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 6, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(send(&mut g, &mut w, t, now), Err(Denial::InvalidClock));
        }
        let foreign = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            g.admit(&mut w, device(t), access(t), foreign, MAIL, 100)
                .err(),
            Some(Denial::BindingMismatch)
        );
        let mut other = TenantWindow::new(2).unwrap();
        assert_eq!(
            send(&mut g, &mut other, t, 100),
            Err(Denial::BindingMismatch)
        );
        assert!(other.charges.is_empty());
        assert_eq!(w.last_now, 7);
        assert_eq!(w.charges.len(), 1);
        assert_eq!(send(&mut g, &mut w, t, 7), Ok(()));
        assert_eq!(send(&mut g, &mut w, t, 7), Err(Denial::RateLimited));
    }

    #[test]
    fn rolling_device_and_tenant_caps_reclaim_only_expired_charges() {
        let (mut first, mut w) = setup();
        let a = target(7);
        let b = target(8);
        let mut second = Guard::new(b).unwrap();
        assert_eq!(send(&mut first, &mut w, a, 0), Ok(()));
        assert_eq!(send(&mut first, &mut w, a, 10), Ok(()));
        let mut renewed = a;
        renewed.binding.enrollment = Enrollment::new(a.binding.enrollment.owner, 7, 4).unwrap();
        renewed.generation = Generation(6);
        let mut replacement = Guard::new(renewed).unwrap();
        assert_eq!(
            send(&mut replacement, &mut w, renewed, 11),
            Err(Denial::RateLimited)
        );
        assert_eq!(send(&mut second, &mut w, b, 20), Ok(()));
        assert_eq!(send(&mut second, &mut w, b, 59), Err(Denial::RateLimited));
        let tight = Policy {
            tenant_forwards_per_minute: 2,
            ..POLICY
        };
        assert_eq!(
            second
                .admit(&mut w, device(b), access(b), tight, MAIL, 60)
                .err(),
            Some(Denial::RateLimited)
        );
        assert_eq!(w.last_now, 20);
        assert_eq!(send(&mut second, &mut w, b, 59), Err(Denial::RateLimited));
        assert_eq!(send(&mut replacement, &mut w, renewed, 60), Ok(()));
        assert_eq!(w.charges.len(), 3);
        assert_eq!(send(&mut first, &mut w, a, 120), Ok(()));
        assert_eq!(w.charges.len(), 1);
    }
}
