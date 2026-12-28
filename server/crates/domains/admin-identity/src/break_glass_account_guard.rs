//! One serialized request for a server-designated emergency account. Resolve
//! the binding from trusted account state and use fresh principals per action.
//! The owner must prevent concurrent grants and request ID reuse, persist
//! terminal decisions and evict sessions on lockout. Check every use against
//! the guard and schedule expiry at the current exclusive deadline.
//! All clocks use Unix seconds. No credentials or incident text are kept.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory};

pub const MAX_TTL_SECS: i64 = 3600;
pub const MAX_TICKET_BYTES: usize = 128;
pub const MAX_REASON_BYTES: usize = 1024;

const MANAGE: &str = "access.policy_write";
const APPROVE: &str = "approvals.manage";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account: ActorId,
    pub request_id: i64,
}

/// The exact proposal presented to each reviewer.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub requester: ActorId,
    pub ttl_secs: i64,
    pub ticket: &'a str,
    pub reason: &'a str,
}

/// Closed audit vocabulary. Neither success nor refusal includes input data.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditDescriptor {
    Requested,
    FirstApproval,
    Activated,
    LoginAllowed,
    Revoked,
    Expired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTtl,
    InvalidTime,
    InvalidTicket,
    InvalidReason,
    RequestMismatch,
    SelfApproval,
    DuplicateApproval,
    PendingApproval,
    AlreadyActive,
    Revoked,
    Expired,
}

pub(crate) fn valid_line(value: &str, limit: usize) -> bool {
    if value.is_empty() || value.len() > limit {
        return false;
    }
    let mut visible = false;
    for c in value.chars() {
        // Other covers controls, bidi and other format characters, private use
        // and unassigned code points. Some default ignorables are letters or marks.
        if matches!(
            c,
            '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}' | '\u{e0100}'..='\u{e01ef}'
        ) || matches!(
            c.general_category(),
            GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator
        ) {
            return false;
        }
        match c.general_category_group() {
            GeneralCategoryGroup::Other => return false,
            GeneralCategoryGroup::Separator | GeneralCategoryGroup::Mark => {}
            _ => visible = true,
        }
    }
    visible
}

impl Request<'_> {
    fn incident(&self) -> Result<CtOutput<Sha256>, Denial> {
        if !valid_line(self.ticket, MAX_TICKET_BYTES) {
            return Err(Denial::InvalidTicket);
        }
        if !valid_line(self.reason, MAX_REASON_BYTES) {
            return Err(Denial::InvalidReason);
        }
        // NUL cannot occur in either validated field.
        let mut hash = Sha256::new();
        hash.update(self.ticket.as_bytes());
        hash.update([0]);
        hash.update(self.reason.as_bytes());
        Ok(CtOutput::new(hash.finalize()))
    }
}

fn require_direct_user(
    tenant: i64,
    domain: Option<i64>,
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denial> {
    if tenant <= 0
        || domain != Some(tenant)
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn direct_user(tenant: i64, user: &UserPrincipal) -> Result<ActorId, Denial> {
    if user.generation() == Generation(0) {
        return Err(Denial::Forbidden);
    }
    require_direct_user(
        tenant,
        user.domain_id(),
        user.is_guest(),
        user.impersonator(),
        user.agent_grant_id(),
    )?;
    Ok(user.user())
}

fn authorize(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    sod_enforced: bool,
    security_class: bool,
    permission: &str,
    has_global: impl FnOnce(&[&str]) -> bool,
) -> Result<ActorId, Denial> {
    if user != admin || (sod_enforced && !security_class) || !has_global(&[permission]) {
        return Err(Denial::Forbidden);
    }
    Ok(user.0)
}

fn administrator(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    permission: &str,
) -> Result<ActorId, Denial> {
    let actor = direct_user(tenant, user)?;
    authorize(
        (actor, user.generation()),
        (admin.actor(), admin.generation()),
        admin.sod_enforced(),
        admin.active_sod_classes().contains("security"),
        permission,
        |required| admin.require_global_permission(required).is_ok(),
    )
}

enum Phase {
    Pending(Option<ActorId>),
    Active,
    Revoked,
    Expired,
}

/// Fixed-size, non-cloneable state. Only a successful login check admits
/// the account. Audit events are never bearer grants.
pub struct Guard {
    binding: Binding,
    requester: ActorId,
    incident: CtOutput<Sha256>,
    ttl_secs: i64,
    last_seen: i64,
    deadline: i64,
    phase: Phase,
}

impl Guard {
    /// The tenant maximum also bounds how long an incomplete vote may wait.
    pub fn request(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        max_ttl_secs: i64,
        now: i64,
    ) -> Result<(Self, AuditDescriptor), Denial> {
        let requester = administrator(request.binding.tenant_id, user, admin, MANAGE)?;
        if requester != request.requester {
            return Err(Denial::Forbidden);
        }
        Self::open(request, max_ttl_secs, now, |_| Ok(requester))
    }

    fn open(
        request: Request<'_>,
        max_ttl_secs: i64,
        now: i64,
        authenticate: impl FnOnce(i64) -> Result<ActorId, Denial>,
    ) -> Result<(Self, AuditDescriptor), Denial> {
        let binding = request.binding;
        if binding.tenant_id <= 0 || binding.request_id <= 0 {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_TTL_SECS).contains(&max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        if !(1..=max_ttl_secs).contains(&request.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let deadline = now
            .checked_add(max_ttl_secs)
            .filter(|_| now >= 0)
            .ok_or(Denial::InvalidTime)?;
        let requester = authenticate(binding.tenant_id)?;
        if requester != request.requester {
            return Err(Denial::Forbidden);
        }
        let guard = Self {
            binding,
            requester,
            incident: request.incident()?,
            ttl_secs: request.ttl_secs,
            last_seen: now,
            deadline,
            phase: Phase::Pending(None),
        };
        Ok((guard, AuditDescriptor::Requested))
    }

    /// Exclusive deadline for pending approvals or active access.
    pub fn deadline(&self) -> i64 {
        self.deadline
    }

    fn check_binding(&self, binding: Binding) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn check_clock(&self, now: i64) -> Result<(), Denial> {
        match self.phase {
            Phase::Revoked => Err(Denial::Revoked),
            Phase::Expired => Err(Denial::Expired),
            _ if now < self.last_seen => Err(Denial::InvalidTime),
            _ => Ok(()),
        }
    }

    fn check_deadline(&mut self, now: i64) -> Result<(), Denial> {
        if now >= self.deadline {
            self.phase = Phase::Expired;
            return Err(Denial::Expired);
        }
        Ok(())
    }

    /// A second independent approval opens the window exactly once.
    pub fn approve(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        now: i64,
    ) -> Result<AuditDescriptor, Denial> {
        direct_user(request.binding.tenant_id, user)?;
        self.vote(request, now, |tenant| {
            administrator(tenant, user, admin, APPROVE)
        })
    }

    fn vote(
        &mut self,
        request: Request<'_>,
        now: i64,
        authenticate: impl FnOnce(i64) -> Result<ActorId, Denial>,
    ) -> Result<AuditDescriptor, Denial> {
        self.check_binding(request.binding)?;
        self.check_clock(now)?;
        // An overdue request must still latch expiry even at i64::MAX.
        let activation_deadline = match self.phase {
            Phase::Pending(Some(_)) if now < self.deadline => {
                Some(now.checked_add(self.ttl_secs).ok_or(Denial::InvalidTime)?)
            }
            _ => None,
        };
        let actor = authenticate(self.binding.tenant_id)?;
        if actor == self.requester || actor == self.binding.account {
            return Err(Denial::SelfApproval);
        }
        self.check_deadline(now)?;
        let Phase::Pending(first) = self.phase else {
            return Err(Denial::AlreadyActive);
        };
        if first == Some(actor) {
            return Err(Denial::DuplicateApproval);
        }
        if request.requester != self.requester
            || request.ttl_secs != self.ttl_secs
            || request.incident()? != self.incident
        {
            return Err(Denial::RequestMismatch);
        }
        let event = if let Some(deadline) = activation_deadline {
            self.deadline = deadline;
            self.phase = Phase::Active;
            AuditDescriptor::Activated
        } else {
            self.phase = Phase::Pending(Some(actor));
            AuditDescriptor::FirstApproval
        };
        self.last_seen = now;
        Ok(event)
    }

    pub fn check_login(
        &mut self,
        binding: Binding,
        user: &UserPrincipal,
        now: i64,
    ) -> Result<AuditDescriptor, Denial> {
        direct_user(binding.tenant_id, user)?;
        self.login(binding, now, |tenant| direct_user(tenant, user))
    }

    fn login(
        &mut self,
        binding: Binding,
        now: i64,
        authenticate: impl FnOnce(i64) -> Result<ActorId, Denial>,
    ) -> Result<AuditDescriptor, Denial> {
        self.check_binding(binding)?;
        self.check_clock(now)?;
        if authenticate(binding.tenant_id)? != self.binding.account {
            return Err(Denial::Forbidden);
        }
        self.check_deadline(now)?;
        self.last_seen = now;
        if !matches!(self.phase, Phase::Active) {
            return Err(Denial::PendingApproval);
        }
        Ok(AuditDescriptor::LoginAllowed)
    }

    /// Timer hook. Emit an expiry event only on the transition.
    pub fn expire(&mut self, now: i64) -> Result<Option<AuditDescriptor>, Denial> {
        match self.check_clock(now) {
            Err(Denial::Expired | Denial::Revoked) => return Ok(None),
            result => result?,
        }
        match self.check_deadline(now) {
            Err(Denial::Expired) => Ok(Some(AuditDescriptor::Expired)),
            Err(other) => Err(other),
            Ok(()) => {
                self.last_seen = now;
                Ok(None)
            }
        }
    }

    /// Administrative cancellation works before and after activation.
    pub fn revoke(
        &mut self,
        binding: Binding,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
    ) -> Result<AuditDescriptor, Denial> {
        self.check_binding(binding)?;
        administrator(binding.tenant_id, user, admin, MANAGE)?;
        self.observe_revocation(binding)
    }

    /// For already verified, committed revocation evidence only. Latch even
    /// if no valid clock is available. Never accept a client-supplied event.
    pub fn observe_revocation(&mut self, binding: Binding) -> Result<AuditDescriptor, Denial> {
        self.check_binding(binding)?;
        match self.phase {
            Phase::Expired => return Err(Denial::Expired),
            Phase::Revoked => return Err(Denial::Revoked),
            _ => {}
        }
        self.phase = Phase::Revoked;
        Ok(AuditDescriptor::Revoked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AuditDescriptor as Event;

    fn id(value: i64) -> ActorId {
        ActorId::new(value).unwrap()
    }

    fn request() -> Request<'static> {
        Request {
            binding: Binding {
                tenant_id: 7,
                account: id(1),
                request_id: 42,
            },
            requester: id(2),
            ttl_secs: 10,
            ticket: "INC-42",
            reason: "恢复登录",
        }
    }

    fn actor(value: i64) -> impl FnOnce(i64) -> Result<ActorId, Denial> {
        move |tenant| {
            require_direct_user(tenant, Some(7), false, None, None)?;
            Ok(id(value))
        }
    }

    fn pending() -> Guard {
        let (guard, event) = Guard::open(request(), 30, 0, actor(2)).unwrap();
        assert_eq!(event, Event::Requested);
        guard
    }

    fn active() -> Guard {
        let mut guard = pending();
        assert_eq!(guard.vote(request(), 1, actor(3)), Ok(Event::FirstApproval));
        assert_eq!(guard.vote(request(), 2, actor(4)), Ok(Event::Activated));
        guard
    }

    #[test]
    fn only_direct_tenant_members_with_matching_authority() {
        for (domain, guest, impersonator, agent) in [
            (None, false, None, None),
            (Some(8), false, None, None),
            (Some(7), true, None, None),
            (Some(7), false, Some(id(3)), None),
            (Some(7), false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(7, domain, guest, impersonator, agent),
                Err(Denial::Forbidden)
            );
        }
        let user = (id(2), Generation(1));
        for admin in [(id(3), Generation(1)), (id(2), Generation(2))] {
            assert_eq!(
                authorize(user, admin, true, true, MANAGE, |_| true),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            authorize(user, user, true, false, APPROVE, |_| true),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            authorize(user, user, true, true, APPROVE, |p| p == ["approvals.view"]),
            Err(Denial::Forbidden)
        );
        for (permission, exact) in [
            (APPROVE, "approvals.manage"),
            (MANAGE, "access.policy_write"),
        ] {
            assert_eq!(
                authorize(user, user, true, true, permission, |p| p == [exact]),
                Ok(id(2))
            );
        }
    }

    #[test]
    fn two_independent_approvals_and_only_the_bound_account_can_login() {
        let mut g = pending();
        let r = request();
        assert_eq!(
            g.login(r.binding, 0, actor(1)),
            Err(Denial::PendingApproval)
        );
        for who in [1, 2] {
            assert_eq!(g.vote(r, 0, actor(who)), Err(Denial::SelfApproval));
        }
        assert_eq!(g.vote(r, 1, actor(3)), Ok(Event::FirstApproval));
        assert_eq!(g.vote(r, 1, actor(3)), Err(Denial::DuplicateApproval));
        assert_eq!(
            g.login(r.binding, 1, actor(1)),
            Err(Denial::PendingApproval)
        );
        assert_eq!(g.vote(r, 2, actor(4)), Ok(Event::Activated));
        assert_eq!(g.login(r.binding, 2, actor(2)), Err(Denial::Forbidden));
        assert_eq!(g.login(r.binding, 2, actor(1)), Ok(Event::LoginAllowed));
        assert_eq!(g.vote(r, 9, actor(5)), Err(Denial::AlreadyActive));
        assert_eq!(g.deadline(), 12);
        assert_eq!(g.login(r.binding, 11, actor(1)), Ok(Event::LoginAllowed));
        assert_eq!(g.login(r.binding, 10, actor(1)), Err(Denial::InvalidTime));
        assert_eq!(g.login(r.binding, 12, actor(1)), Err(Denial::Expired));
        for now in [-1, 2, i64::MAX] {
            assert_eq!(g.login(r.binding, now, actor(1)), Err(Denial::Expired));
            assert_eq!(g.vote(r, now, actor(5)), Err(Denial::Expired));
        }
    }

    #[test]
    fn votes_cannot_be_transferred_or_reinterpreted() {
        let mut g = pending();
        let r = request();
        assert_eq!(
            Guard::open(r, 30, 0, actor(4)).err(),
            Some(Denial::Forbidden)
        );
        assert_eq!(g.vote(r, 1, actor(3)), Ok(Event::FirstApproval));
        for other in [
            Request {
                requester: id(6),
                ..r
            },
            Request { ttl_secs: 11, ..r },
            Request {
                ticket: "INC-43",
                ..r
            },
            Request {
                reason: "different",
                ..r
            },
        ] {
            assert_eq!(g.vote(other, 2, actor(4)), Err(Denial::RequestMismatch));
        }
        let mut split = Request {
            ticket: "ab",
            reason: "c",
            ..r
        };
        let mut other = Guard::open(split, 30, 0, actor(2)).unwrap().0;
        split.ticket = "a";
        split.reason = "bc";
        assert_eq!(other.vote(split, 1, actor(3)), Err(Denial::RequestMismatch));
        assert_eq!(g.vote(r, 2, actor(4)), Ok(Event::Activated));
    }

    #[test]
    fn wrong_binding_or_ineligible_actor_cannot_change_state() {
        let r = request();
        let b = r.binding;
        let mut g = pending();
        for binding in [
            Binding { tenant_id: 8, ..b },
            Binding {
                account: id(5),
                ..b
            },
            Binding {
                request_id: 43,
                ..b
            },
        ] {
            assert_eq!(
                g.vote(Request { binding, ..r }, 30, actor(3)),
                Err(Denial::Forbidden)
            );
            assert_eq!(g.observe_revocation(binding), Err(Denial::Forbidden));
            assert_eq!(g.login(binding, 30, actor(1)), Err(Denial::Forbidden));
        }
        assert_eq!(
            g.vote(r, 30, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(g.login(b, 30, actor(5)), Err(Denial::Forbidden));
        assert_eq!(g.vote(r, 1, actor(3)), Ok(Event::FirstApproval));
    }

    #[test]
    fn terminal_events_survive_clock_failure_and_rollback() {
        let r = request();
        for mut g in [pending(), active()] {
            assert_eq!(g.observe_revocation(r.binding), Ok(Event::Revoked));
            for now in [-1, 0, i64::MAX] {
                assert_eq!(g.vote(r, now, actor(3)), Err(Denial::Revoked));
                assert_eq!(g.login(r.binding, now, actor(1)), Err(Denial::Revoked));
                assert_eq!(g.expire(now), Ok(None));
            }
        }
        let mut g = active();
        assert_eq!(g.expire(11), Ok(None));
        assert_eq!(g.expire(i64::MAX), Ok(Some(Event::Expired)));
        assert_eq!(g.expire(-1), Ok(None));
        assert_eq!(g.login(r.binding, 11, actor(1)), Err(Denial::Expired));
        let mut g = pending();
        assert_eq!(g.vote(r, 29, actor(3)), Ok(Event::FirstApproval));
        assert_eq!(g.vote(r, 30, actor(4)), Err(Denial::Expired));
        assert_eq!(g.vote(r, 29, actor(4)), Err(Denial::Expired));
    }

    #[test]
    fn reject_out_of_range_policy_ttl_and_time_without_clamping() {
        let r = request();
        for max in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert_eq!(
                Guard::open(r, max, 0, actor(2)).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for ttl_secs in [i64::MIN, 0, 31, i64::MAX] {
            assert_eq!(
                Guard::open(Request { ttl_secs, ..r }, 30, 0, actor(2)).err(),
                Some(Denial::InvalidTtl)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                Guard::open(r, 30, now, |_| unreachable!()).err(),
                Some(Denial::InvalidTime)
            );
        }
        let mut g = pending();
        assert_eq!(g.vote(r, -1, |_| unreachable!()), Err(Denial::InvalidTime));
        assert_eq!(
            g.login(r.binding, -1, |_| unreachable!()),
            Err(Denial::InvalidTime)
        );
        assert_eq!(g.expire(-1), Err(Denial::InvalidTime));
        let max = Request {
            ttl_secs: MAX_TTL_SECS,
            ..r
        };
        let mut g = Guard::open(max, MAX_TTL_SECS, 0, actor(2)).unwrap().0;
        assert_eq!(g.vote(max, 0, actor(3)), Ok(Event::FirstApproval));
        assert_eq!(g.vote(max, 0, actor(4)), Ok(Event::Activated));
        assert_eq!(g.deadline(), MAX_TTL_SECS);
    }

    #[test]
    fn activation_overflow_never_opens_the_account() {
        let r = request();
        let start = i64::MAX - r.ttl_secs;
        let mut g = Guard::open(r, r.ttl_secs, start, actor(2)).unwrap().0;
        assert_eq!(g.vote(r, start, actor(3)), Ok(Event::FirstApproval));
        assert_eq!(
            g.vote(r, start + 1, |_| unreachable!()),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            g.login(r.binding, start + 1, actor(1)),
            Err(Denial::PendingApproval)
        );
        assert_eq!(g.vote(r, i64::MAX, actor(4)), Err(Denial::Expired));
        assert_eq!(g.login(r.binding, -1, actor(1)), Err(Denial::Expired));
    }

    #[test]
    fn incident_fields_are_bounded_nonblank_and_single_line() {
        let invalid = |text: &str| {
            let r = request();
            assert_eq!(
                Request { ticket: text, ..r }.incident().err(),
                Some(Denial::InvalidTicket)
            );
            assert_eq!(
                Request { reason: text, ..r }.incident().err(),
                Some(Denial::InvalidReason)
            );
        };
        for text in [
            "",
            " \u{a0}\u{3000}",
            "\u{0301}",
            "\ntext",
            "text\r",
            "x\ty",
        ] {
            invalid(text);
        }
        for c in [
            '\0',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{180b}',
            '\u{200b}',
            '\u{200d}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
        ] {
            invalid(&format!("a{c}b"));
        }
        let ticket = "X".repeat(MAX_TICKET_BYTES);
        let reason = "é".repeat(MAX_REASON_BYTES / 2);
        let r = Request {
            ticket: &ticket,
            reason: &reason,
            ..request()
        };
        assert!(r.incident().is_ok());
        assert_eq!(
            Request {
                ticket: &format!("{ticket}x"),
                ..r
            }
            .incident()
            .err(),
            Some(Denial::InvalidTicket)
        );
        assert_eq!(
            Request {
                reason: &format!("{reason}x"),
                ..r
            }
            .incident()
            .err(),
            Some(Denial::InvalidReason)
        );
    }
}
