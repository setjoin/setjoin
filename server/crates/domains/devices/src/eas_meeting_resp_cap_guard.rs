//! Final admission for one complete ActiveSync MeetingResponse batch. Serialize
//! with device, grant and invitation changes. Restore committed stops before
//! serving after restart. Bound decoding and lookups by the same tenant limit.
//! The writer must recheck and consume each pending invitation atomically,
//! sending only to its stored organizer. Never execute a denied prefix.
#![forbid(unsafe_code)]

pub use crate::eas_sendmail_cap_guard::{Device, Target};
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_meeting_response::{Error, MeetingResponse, UserResponse};
use setjoin_http_wire::eas_sync::{RemoteWipe, MAX_ITEM_OPERATIONS};
use std::collections::HashSet;

/// Use the ActiveSync item operation ceiling for RSVP batches too.
pub const MAX_REQUESTS: usize = MAX_ITEM_OPERATIONS;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_requests: usize,
    pub allow_delegates: bool,
}

/// Fresh sealed principals and server-resolved, alias-expanded addresses.
pub struct Access<'a> {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox_id: MailboxId,
    direct: bool,
    authority: &'a MailboxAuthority,
    actor_address: &'a str,
    mailbox_address: &'a str,
}

impl<'a> Access<'a> {
    /// Resolve the actor and represented mailbox independently of the payload.
    pub fn for_user(
        user: &UserPrincipal,
        mailbox: &'a MailboxPrincipal,
        actor_address: &'a str,
        mailbox_address: &'a str,
    ) -> Self {
        Self {
            domain_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            mailbox_id: mailbox.mailbox(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none(),
            authority: mailbox.authority(),
            actor_address,
            mailbox_address,
        }
    }

    fn require_direct_user(&self, target: Target, allow_delegates: bool) -> Result<(), Denial> {
        if !self.direct
            || self.domain_id != Some(target.binding.tenant_id)
            || self.user.1 == Generation(0)
            || self.user != (target.binding.enrollment.owner, target.generation)
            || self.mailbox_actor != self.user
            || self.mailbox_id != target.mailbox_id
            || !self.authority.can_manage_calendar()
            || (!self.authority.is_owner() && !allow_delegates)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Trusted snapshot of the exact invitation. Tenant and mailbox identify the
/// stored attendee copy. Only an outstanding, authorized scheduling REQUEST
/// is actionable. Replies, cancellations and consumed requests never are.
#[derive(Clone, Copy)]
pub struct Invitation<'a> {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub collection_id: &'a str,
    pub request_id: &'a str,
    pub attendee: &'a str,
    pub organizer: &'a str,
    pub actionable: bool,
}

/// One decoded Request and its independently resolved evidence. Check the
/// actual outgoing recipient even when the client supplied no address.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub response: MeetingResponse<'a>,
    pub invitation: Invitation<'a>,
    pub reply_to: &'a str,
}

/// Only these fixed codes may be recorded in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    Quarantined,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    EmptyBatch,
    TooManyRequests,
    InvalidRequest,
    InvalidUserResponse,
    DuplicateRequest,
    OrganizerMismatch,
    CalendarLoop,
    Capacity,
}

pub struct Guard {
    target: Target,
    closed: Option<Denial>,
    last_now: i64,
}

impl Guard {
    pub fn new(target: Target) -> Result<Self, Denial> {
        if target.binding.tenant_id <= 0 || target.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            target,
            closed: None,
            last_now: 0,
        })
    }

    /// Feed committed events even without a request. A wipe can supersede
    /// revocation, but no later observation can reopen the partnership.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.target != self.target {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipeFenced);
        } else if device.state == Some(State::Revoked) && self.closed.is_none() {
            self.closed = Some(Denial::Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        match device.state {
            Some(State::Allowed) => Ok(()),
            Some(State::Quarantined) => Err(Denial::Quarantined),
            _ => Err(Denial::DeviceNotAllowed),
        }
    }

    /// Sample nondecreasing server Unix seconds. No rejected batch consumes
    /// clock progress or leaves behind any request identifiers.
    pub fn admit(
        &mut self,
        device: Device,
        access: Access<'_>,
        policy: Policy,
        requests: &[Request<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(device)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if policy.tenant_id != self.target.binding.tenant_id
            || !(1..=MAX_REQUESTS).contains(&policy.max_requests)
        {
            return Err(Denial::InvalidPolicy);
        }
        access.require_direct_user(self.target, policy.allow_delegates)?;
        if requests.is_empty() {
            return Err(Denial::EmptyBatch);
        }
        if requests.len() > policy.max_requests {
            return Err(Denial::TooManyRequests);
        }

        check_address(access.actor_address)?;
        check_address(access.mailbox_address)?;
        let mut seen = HashSet::new();
        seen.try_reserve(requests.len())
            .map_err(|_| Denial::Capacity)?;
        for request in requests {
            request.check(self.target, &access)?;
            let response = request.response;
            if !seen.insert((response.collection_id, response.request_id)) {
                return Err(Denial::DuplicateRequest);
            }
        }
        self.last_now = now;
        Ok(())
    }
}

impl Request<'_> {
    fn check(&self, target: Target, access: &Access<'_>) -> Result<(), Denial> {
        let response = self.response;
        match response.validate() {
            Ok(UserResponse::Accept | UserResponse::Tentative | UserResponse::Decline) => {}
            Err(Error::InvalidUserResponse) => return Err(Denial::InvalidUserResponse),
            Err(_) => return Err(Denial::InvalidRequest),
        }
        if response.collection_id.contains(invisible) || response.request_id.contains(invisible) {
            return Err(Denial::InvalidRequest);
        }
        let invite = self.invitation;
        if invite.tenant_id != target.binding.tenant_id
            || invite.mailbox_id != target.mailbox_id
            || invite.collection_id != response.collection_id
            || invite.request_id != response.request_id
            || !access.mailbox_address.eq_ignore_ascii_case(invite.attendee)
        {
            return Err(Denial::Forbidden);
        }
        check_address(invite.organizer)?;
        // Fold the ASCII local-part as well as the domain. Equality to the
        // checked address also bounds and validates the recipient spelling.
        if !invite.organizer.eq_ignore_ascii_case(self.reply_to) {
            return Err(Denial::OrganizerMismatch);
        }
        if !invite.actionable
            || invite.organizer.eq_ignore_ascii_case(invite.attendee)
            || invite.organizer.eq_ignore_ascii_case(access.actor_address)
        {
            return Err(Denial::CalendarLoop);
        }
        Ok(())
    }
}

// Bare ASCII dot-atoms and DNS names only. As in ResolveRecipients, exclude
// numeric and hex endings before using authz's URL host parser (which also
// accepts public IPs). Parsing here performs no network access.
fn check_address(address: &str) -> Result<(), Denial> {
    if address.len() > 254 || address.contains("=?") {
        return Err(Denial::InvalidRequest);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidRequest)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~`{|}".contains(&b))
        })
        || setjoin_http_wire::input::domain(domain).is_err()
    {
        return Err(Denial::InvalidRequest);
    }
    let (_, last) = domain.rsplit_once('.').ok_or(Denial::InvalidRequest)?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidRequest);
    }
    let mut url = String::new();
    url.try_reserve_exact("https://".len() + 253)
        .map_err(|_| Denial::Capacity)?;
    url.push_str("https://");
    url.push_str(domain);
    if !setjoin_authz::ssrf::valid_url(&url) {
        return Err(Denial::InvalidRequest);
    }
    Ok(())
}

// The wire validator has already bounded both IDs and rejected all controls
// and whitespace. Also exclude invisible formatting and variation selectors.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use crate::remote_wipe_ledger::Binding;
    use setjoin_authz::principals::DelegatePermission;
    use setjoin_http_wire::eas_meeting_response::MAX_ID_BYTES;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_requests: 2,
        allow_delegates: true,
    };

    fn device() -> Device {
        Device {
            target: Target {
                binding: Binding {
                    tenant_id: 1,
                    enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
                },
                mailbox_id: MailboxId::new(5).unwrap(),
                generation: Generation(6),
            },
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn guard() -> Guard {
        Guard::new(device().target).unwrap()
    }

    fn access() -> Access<'static> {
        let target = device().target;
        let user = (target.binding.enrollment.owner, target.generation);
        Access {
            domain_id: Some(1),
            user,
            mailbox_actor: user,
            mailbox_id: target.mailbox_id,
            direct: true,
            authority: &MailboxAuthority::Owner,
            actor_address: "guest@example.test",
            mailbox_address: "Guest@example.test",
        }
    }

    fn request<'a>(collection: &'a str, id: &'a str) -> Request<'a> {
        Request {
            response: MeetingResponse {
                collection_id: collection,
                request_id: id,
                user_response: 1,
                proposed_start_ms: None,
                proposed_end_ms: None,
            },
            invitation: Invitation {
                tenant_id: 1,
                mailbox_id: device().target.mailbox_id,
                collection_id: collection,
                request_id: id,
                attendee: "guest@EXAMPLE.test",
                organizer: "Host@example.test",
                actionable: true,
            },
            reply_to: "host@EXAMPLE.test",
        }
    }

    fn attempt(g: &mut Guard, batch: &[Request<'_>], now: i64) -> Result<(), Denial> {
        g.admit(device(), access(), POLICY, batch, now)
    }

    #[test]
    fn inclusive_cap_and_exact_pair_uniqueness_apply_per_call() {
        let mut g = guard();
        let a = request("a", "1");
        let b = request("b", "1");
        let c = request("a", "2");
        assert_eq!(attempt(&mut g, &[a, b], 0), Ok(()));
        assert_eq!(attempt(&mut g, &[a, c], 0), Ok(()));
        let mut changed = a;
        changed.response.user_response = 3;
        assert_eq!(attempt(&mut g, &[], 9), Err(Denial::EmptyBatch));
        assert_eq!(attempt(&mut g, &[a, b, c], 9), Err(Denial::TooManyRequests));
        assert_eq!(
            attempt(&mut g, &[a, changed], 9),
            Err(Denial::DuplicateRequest)
        );
        assert_eq!(g.last_now, 0);

        let ids: Vec<_> = (1..=MAX_REQUESTS).map(|n| n.to_string()).collect();
        let batch: Vec<_> = ids.iter().map(|id| request("a", id)).collect();
        let ceiling = Policy {
            max_requests: MAX_REQUESTS,
            ..POLICY
        };
        assert_eq!(g.admit(device(), access(), ceiling, &batch, 1), Ok(()));
    }

    #[test]
    fn whole_batch_requires_valid_wire_responses_and_proposals() {
        let mut g = guard();
        let a = request("a", "1");
        let mut b = request("a", "2");
        for code in 0..=u8::MAX {
            b.response.user_response = code;
            let expected = match code {
                1..=3 => Ok(()),
                _ => Err(Denial::InvalidUserResponse),
            };
            assert_eq!(attempt(&mut g, &[a, b], 1), expected);
        }
        for code in 1..=3 {
            b.response.user_response = code;
            for (start, end) in [
                (Some(10), None),
                (None, Some(11)),
                (Some(10), Some(10)),
                (Some(11), Some(10)),
            ] {
                b.response.proposed_start_ms = start;
                b.response.proposed_end_ms = end;
                assert_eq!(attempt(&mut g, &[a, b], 9), Err(Denial::InvalidRequest));
            }
        }
        b.response.proposed_start_ms = Some(10);
        b.response.proposed_end_ms = Some(11);
        for code in [1, 3] {
            b.response.user_response = code;
            assert_eq!(attempt(&mut g, &[a, b], 9), Err(Denial::InvalidRequest));
        }
        assert_eq!(g.last_now, 1);
        b.response.user_response = 2;
        assert_eq!(attempt(&mut g, &[a, b], 2), Ok(()));
        assert_eq!(g.last_now, 2);
    }

    #[test]
    fn invalid_policy_and_time_cannot_poison_progress() {
        let mut g = guard();
        let batch = [request("a", "1")];
        for (tenant_id, max_requests) in [(2, 1), (1, 0), (1, MAX_REQUESTS + 1), (1, usize::MAX)] {
            let bad = Policy {
                tenant_id,
                max_requests,
                ..POLICY
            };
            assert_eq!(
                g.admit(device(), access(), bad, &batch, MAX_UNIX_SECONDS),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(attempt(&mut g, &batch, now), Err(Denial::InvalidClock));
        }
        assert_eq!(attempt(&mut g, &batch, 1), Ok(()));
        assert_eq!(attempt(&mut g, &batch, 0), Err(Denial::InvalidClock));
        assert_eq!(g.last_now, 1);
    }

    #[test]
    fn only_the_direct_bound_user_and_mailbox_can_respond() {
        let mut g = guard();
        let batch = [request("a", "1")];
        let other = ActorId::new(8).unwrap();
        for bad in [
            Access {
                direct: false,
                ..access()
            },
            Access {
                domain_id: None,
                ..access()
            },
            Access {
                domain_id: Some(9),
                ..access()
            },
            Access {
                mailbox_id: MailboxId::new(8).unwrap(),
                ..access()
            },
            Access {
                mailbox_actor: (other, Generation(6)),
                ..access()
            },
            Access {
                mailbox_actor: (access().user.0, Generation(7)),
                ..access()
            },
        ] {
            assert_eq!(
                g.admit(device(), bad, POLICY, &batch, 9),
                Err(Denial::Forbidden)
            );
        }
        for user in [
            (other, Generation(6)),
            (access().user.0, Generation(0)),
            (access().user.0, Generation(7)),
        ] {
            let bad = Access {
                user,
                mailbox_actor: user,
                ..access()
            };
            assert_eq!(
                g.admit(device(), bad, POLICY, &batch, 9),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn delegate_needs_live_calendar_authority_and_same_tenant() {
        use DelegatePermission::*;
        let mut g = guard();
        let mut r = request("a", "1");
        for permission in [Read, SendAs, SendOnBehalf, ManageCalendar, FullAccess] {
            let authority = MailboxAuthority::Delegated([permission].into());
            let delegate = || Access {
                actor_address: "delegate@example.test",
                authority: &authority,
                ..access()
            };
            let expected = match permission {
                ManageCalendar | FullAccess => Ok(()),
                _ => Err(Denial::Forbidden),
            };
            assert_eq!(g.admit(device(), delegate(), POLICY, &[r], 1), expected);
            let owners = Policy {
                allow_delegates: false,
                ..POLICY
            };
            assert_eq!(
                g.admit(device(), delegate(), owners, &[r], 9),
                Err(Denial::Forbidden)
            );
            let foreign = Access {
                domain_id: Some(2),
                ..delegate()
            };
            assert_eq!(
                g.admit(device(), foreign, POLICY, &[r], 9),
                Err(Denial::Forbidden)
            );
            r.invitation.tenant_id = 2;
            assert_eq!(
                g.admit(device(), delegate(), POLICY, &[r], 9),
                Err(Denial::Forbidden)
            );
            r.invitation.tenant_id = 1;
        }
        let authority = MailboxAuthority::Delegated([ManageCalendar].into());
        let delegate = Access {
            actor_address: "HOST@example.test",
            authority: &authority,
            ..access()
        };
        assert_eq!(
            g.admit(device(), delegate, POLICY, &[r], 9),
            Err(Denial::CalendarLoop)
        );
        assert_eq!(g.last_now, 1);
    }

    #[test]
    fn final_recipient_and_invitation_must_match_without_reply_loops() {
        let mut g = guard();
        let a = request("a", "1");
        let b = request("a", "2");
        let invite = b.invitation;
        for invitation in [
            Invitation {
                tenant_id: 2,
                ..invite
            },
            Invitation {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..invite
            },
            Invitation {
                collection_id: "b",
                ..invite
            },
            Invitation {
                request_id: "1",
                ..invite
            },
            Invitation {
                attendee: "other@example.test",
                ..invite
            },
        ] {
            let bad = Request { invitation, ..b };
            assert_eq!(attempt(&mut g, &[a, bad], 9), Err(Denial::Forbidden));
        }
        let spoof = Request {
            reply_to: "other@example.test",
            ..b
        };
        assert_eq!(
            attempt(&mut g, &[a, spoof], 9),
            Err(Denial::OrganizerMismatch)
        );
        let mut reply = b;
        reply.invitation.actionable = false;
        assert_eq!(attempt(&mut g, &[a, reply], 9), Err(Denial::CalendarLoop));
        let mut own = b;
        own.invitation.organizer = "GUEST@example.test";
        own.reply_to = own.invitation.organizer;
        assert_eq!(attempt(&mut g, &[a, own], 9), Err(Denial::CalendarLoop));
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn reject_controls_fillers_and_invisible_identifiers_and_addresses() {
        let mut g = guard();
        for ch in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let dirty = format!("a{ch}z");
            let email = format!("{dirty}@example.test");
            let mut bad = request("a", "1");
            bad.invitation.organizer = &email;
            bad.reply_to = &email;
            for r in [request(&dirty, "1"), request("a", &dirty), bad] {
                assert_eq!(attempt(&mut g, &[r], 9), Err(Denial::InvalidRequest));
            }
        }
        for id in ["", "0", &"a".repeat(MAX_ID_BYTES + 1)] {
            assert_eq!(
                attempt(&mut g, &[request("a", id)], 9),
                Err(Denial::InvalidRequest)
            );
        }
        for email in [
            "",
            "a..b@example.test",
            "a@127.1",
            "a@0x7f.0x1",
            "a@invalid",
            "a@xn--.test",
        ] {
            assert_eq!(check_address(email), Err(Denial::InvalidRequest));
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn foreign_bindings_cannot_set_or_read_a_stop() {
        let mut g = guard();
        let revoked = Device {
            state: Some(State::Revoked),
            ..device()
        };
        for (tenant_id, actor, id, enrollment, mailbox, generation) in [
            (9, 2, 3, 4, 5, 6),
            (1, 9, 3, 4, 5, 6),
            (1, 2, 9, 4, 5, 6),
            (1, 2, 3, 9, 5, 6),
            (1, 2, 3, 4, 9, 6),
            (1, 2, 3, 4, 5, 9),
            (1, 2, 3, 4, 5, 0),
            (0, 2, 3, 4, 5, 6),
        ] {
            let target = Target {
                binding: Binding {
                    tenant_id,
                    enrollment: Enrollment::new(ActorId::new(actor).unwrap(), id, enrollment)
                        .unwrap(),
                },
                mailbox_id: MailboxId::new(mailbox).unwrap(),
                generation: Generation(generation),
            };
            if generation == 0 || tenant_id == 0 {
                assert!(matches!(Guard::new(target), Err(Denial::BindingMismatch)));
            }
            let foreign = Device {
                target,
                remote_wipe: RemoteWipe::Wiped,
                ..device()
            };
            assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
            assert_eq!(g.observe(device()), Ok(()));
            let mut closed = guard();
            assert_eq!(closed.observe(revoked), Err(Denial::Revoked));
            assert_eq!(closed.observe(foreign), Err(Denial::BindingMismatch));
            assert_eq!(closed.observe(device()), Err(Denial::Revoked));
        }
    }

    #[test]
    fn matching_stops_precede_bad_actor_clock_policy_and_nonterminal_evidence() {
        use Denial::{Revoked, WipeFenced};
        for (state, remote_wipe, reason) in [
            (Some(State::Revoked), RemoteWipe::None, Revoked),
            (Some(State::Revoked), RemoteWipe::Pending, WipeFenced),
            (None, RemoteWipe::Acked, WipeFenced),
            (Some(State::Quarantined), RemoteWipe::Wiped, WipeFenced),
            (
                Some(State::WipeRequested(None)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                RemoteWipe::None,
                WipeFenced,
            ),
        ] {
            let mut g = guard();
            let event = Device {
                state,
                remote_wipe,
                ..device()
            };
            let bad = Access {
                direct: false,
                ..access()
            };
            let invalid = Policy {
                max_requests: 0,
                ..POLICY
            };
            assert_eq!(g.admit(event, bad, invalid, &[], -1), Err(reason));
            let unknown = Device {
                state: None,
                ..device()
            };
            assert_eq!(
                g.admit(unknown, access(), POLICY, &[], i64::MAX),
                Err(reason)
            );
            assert_eq!(attempt(&mut g, &[request("a", "1")], 0), Err(reason));
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn quarantine_is_transient_but_wipe_upgrades_revocation_permanently() {
        let mut g = guard();
        for (state, reason) in [
            (Some(State::Quarantined), Denial::Quarantined),
            (Some(State::Blocked), Denial::DeviceNotAllowed),
            (None, Denial::DeviceNotAllowed),
        ] {
            assert_eq!(g.observe(Device { state, ..device() }), Err(reason));
            assert_eq!(attempt(&mut g, &[request("a", "1")], 0), Ok(()));
        }
        let revoked = Device {
            state: Some(State::Revoked),
            ..device()
        };
        let wipe = Device {
            remote_wipe: RemoteWipe::Pending,
            ..device()
        };
        assert_eq!(g.observe(revoked), Err(Denial::Revoked));
        assert_eq!(g.observe(wipe), Err(Denial::WipeFenced));
        assert_eq!(g.observe(revoked), Err(Denial::WipeFenced));
        assert_eq!(g.observe(device()), Err(Denial::WipeFenced));
    }
}
