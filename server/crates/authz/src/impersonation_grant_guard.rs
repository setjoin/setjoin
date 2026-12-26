//! Admission for one server-issued impersonation grant. The host must serialize
//! checks and use with revocation, persist terminal decisions across restarts,
//! and never reissue a binding. No token or audit text is stored here.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, OperationId};
use std::collections::BTreeSet;

/// Match the identity issuer's 15-minute lifetime. No refresh or extension.
pub const MAX_TTL_SECS: i64 = 900;
pub const MAX_TICKET_BYTES: usize = 64;
pub const MAX_REASON_BYTES: usize = 512;
const PERMISSION: &str = "users.impersonate";

/// From the server's grant record. Resolve tenant membership for the actor
/// independently of signed domain scope. Never take these fields from a body.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub grant_id: OperationId,
    pub tenant_id: i64,
    pub actor: ActorId,
    pub generation: Generation,
    pub target: ActorId,
}

/// Complete, live directory classification. Only an active ordinary member
/// without any administrative or security authority qualifies.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum TargetKind {
    ActiveMember,
    Admin,
    SecurityPrincipal,
    Ineligible,
}

#[derive(Clone, Copy)]
pub struct Target {
    pub tenant_id: i64,
    pub user: ActorId,
    pub kind: TargetKind,
}

/// Fresh, independently resolved principals and target for this operation.
pub struct Access<'a> {
    /// Current tenant membership of the authenticated user, independent of
    /// the grant record and the target directory entry.
    pub actor_tenant_id: i64,
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub target: Target,
}

pub struct Request<'a> {
    pub ttl_secs: i64,
    pub ticket: &'a str,
    pub reason: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Active,
    Revoked,
    Ended,
    Expired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidJustification,
    InvalidTtl,
    InvalidClock,
    Revoked,
    Ended,
    Expired,
}

fn require_direct_user(
    binding: Binding,
    actor_tenant_id: i64,
    user: &UserPrincipal,
    admin: (ActorId, Generation),
) -> Result<(), Denial> {
    if actor_tenant_id != binding.tenant_id
        || user.domain_id() != Some(binding.tenant_id)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || user.generation() == Generation(0)
        || (user.user(), user.generation()) != admin
        || admin != (binding.actor, binding.generation)
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_permission(
    sod_classes: Option<&BTreeSet<String>>,
    global: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    // The shared map deliberately gives users.impersonate no eligible SoD
    // class. Even a security role cannot override that exclusion.
    if let Some(classes) = sod_classes {
        if classes.len() != 1
            || !perm_sod_classes(PERMISSION)
                .iter()
                .any(|c| classes.contains(*c))
        {
            return Err(Denial::Forbidden);
        }
    }
    if !global(&[PERMISSION]) {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl Target {
    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.tenant_id != binding.tenant_id
            || self.user != binding.target
            || self.kind != TargetKind::ActiveMember
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Access<'_> {
    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        let admin = self.admin;
        require_direct_user(
            binding,
            self.actor_tenant_id,
            self.user,
            (admin.actor(), admin.generation()),
        )?;
        self.target.validate(binding)?;
        require_permission(
            admin.sod_enforced().then(|| admin.active_sod_classes()),
            |required| admin.require_global_permission(required).is_ok(),
        )
    }
}

/// Reject controls, format characters, bidi overrides, blank fillers and
/// default ignorables anywhere in the original single line, including edges.
fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

impl Request<'_> {
    fn validate_justification(&self) -> Result<(), Denial> {
        let ticket = self.ticket.as_bytes();
        if ticket.len() > MAX_TICKET_BYTES
            || self.reason.len() > MAX_REASON_BYTES
            || !ticket.first().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket.last().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || self.reason.trim() != self.reason
            || self.reason.chars().any(forbidden)
            || !self.reason.chars().any(char::is_alphanumeric)
        {
            return Err(Denial::InvalidJustification);
        }
        Ok(())
    }
}

fn validate_ttl(ttl_secs: i64, max_ttl_secs: i64) -> Result<(), Denial> {
    if !(1..=MAX_TTL_SECS).contains(&max_ttl_secs) || !(1..=max_ttl_secs).contains(&ttl_secs) {
        return Err(Denial::InvalidTtl);
    }
    Ok(())
}

/// Keep a single instance for the lifetime of this binding. The guard holds
/// no collection of users, grants or tenants and cannot be cloned.
pub struct Grant {
    binding: Binding,
    ttl_secs: i64,
    expires_at: i64,
    last_seen: i64,
    status: Status,
}

impl Grant {
    /// Use trusted Unix seconds and the current tenant policy. Issue only
    /// after verifying this is a fresh binding and arranging durable audit.
    pub fn issue(
        binding: Binding,
        access: Access<'_>,
        request: Request<'_>,
        now: i64,
        max_ttl_secs: i64,
    ) -> Result<Self, Denial> {
        Self::validate_binding(binding)?;
        access.authorize(binding)?;
        Self::prepare(binding, request, now, max_ttl_secs)
    }

    fn validate_binding(binding: Binding) -> Result<(), Denial> {
        if binding.tenant_id <= 0
            || binding.grant_id == OperationId([0; 16])
            || binding.generation == Generation(0)
            || binding.actor == binding.target
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn prepare(
        binding: Binding,
        request: Request<'_>,
        now: i64,
        max_ttl_secs: i64,
    ) -> Result<Self, Denial> {
        Self::validate_binding(binding)?;
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        validate_ttl(request.ttl_secs, max_ttl_secs)?;
        let expires_at = now
            .checked_add(request.ttl_secs)
            .ok_or(Denial::InvalidClock)?;
        request.validate_justification()?;
        Ok(Self {
            binding,
            ttl_secs: request.ttl_secs,
            expires_at,
            last_seen: now,
            status: Status::Active,
        })
    }

    /// Exclusive Unix deadline. This timestamp alone confers no access.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// Check immediately before use. Supply the authoritative status even
    /// when fresh access evidence is unavailable. None never permits use.
    pub fn check(
        &mut self,
        binding: Binding,
        status: Status,
        access: Option<Access<'_>>,
        now: i64,
        max_ttl_secs: i64,
    ) -> Result<(), Denial> {
        self.observe_terminal(binding, status, now)?;
        access.ok_or(Denial::Forbidden)?.authorize(binding)?;
        self.check_nonterminal(now, max_ttl_secs)?;
        self.last_seen = now;
        Ok(())
    }

    fn observe_terminal(
        &mut self,
        binding: Binding,
        status: Status,
        now: i64,
    ) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        // The first terminal observation wins, even across clock rollback,
        // policy failures, loss of admin access and stale active snapshots.
        if self.status == Status::Active && status != Status::Active {
            self.status = status;
        }
        if self.status == Status::Active && now >= self.expires_at {
            self.status = Status::Expired;
        }
        match self.status {
            Status::Revoked => return Err(Denial::Revoked),
            Status::Ended => return Err(Denial::Ended),
            Status::Expired => return Err(Denial::Expired),
            Status::Active => {}
        }
        Ok(())
    }

    fn check_nonterminal(&self, now: i64, max_ttl_secs: i64) -> Result<(), Denial> {
        if now < self.last_seen {
            return Err(Denial::InvalidClock);
        }
        validate_ttl(self.ttl_secs, max_ttl_secs)
    }

    #[cfg(test)]
    fn observe(
        &mut self,
        binding: Binding,
        status: Status,
        now: i64,
        max_ttl_secs: i64,
    ) -> Result<(), Denial> {
        self.observe_terminal(binding, status, now)?;
        self.check_nonterminal(now, max_ttl_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;

    fn binding() -> Binding {
        Binding {
            grant_id: OperationId([1; 16]),
            tenant_id: 7,
            actor: ActorId::new(11).unwrap(),
            generation: Generation(9),
            target: ActorId::new(12).unwrap(),
        }
    }

    fn request() -> Request<'static> {
        Request {
            ttl_secs: 60,
            ticket: "INC-123",
            reason: "Diagnose delivery failures",
        }
    }

    #[test]
    fn only_a_direct_user_matching_the_live_admin_and_binding_qualifies() {
        let b = binding();
        let admin = (b.actor, b.generation);
        let user = |guest, impersonator, generation, domain_id| {
            UserPrincipal::new(
                b.actor,
                guest,
                domain_id,
                Default::default(),
                BTreeSet::new(),
                generation,
                impersonator,
                AuditMeta::new("", ""),
            )
        };
        let direct = user(false, None, b.generation, Some(b.tenant_id));
        assert_eq!(require_direct_user(b, 7, &direct, admin), Ok(()));
        for invalid in [
            user(true, None, b.generation, Some(b.tenant_id)),
            user(false, Some(b.target), b.generation, Some(b.tenant_id)),
            direct.clone().with_agent_grant_id(Some(String::new())),
            user(false, None, Generation(0), Some(b.tenant_id)),
            user(false, None, b.generation, None),
            user(false, None, b.generation, Some(8)),
        ] {
            assert_eq!(
                require_direct_user(b, 7, &invalid, admin),
                Err(Denial::Forbidden)
            );
        }
        for (tenant, proof) in [
            (8, admin),
            (7, (b.target, b.generation)),
            (7, (b.actor, Generation(8))),
        ] {
            assert_eq!(
                require_direct_user(b, tenant, &direct, proof),
                Err(Denial::Forbidden)
            );
        }
        let stale = Binding {
            generation: Generation(8),
            ..b
        };
        assert_eq!(
            require_direct_user(stale, 7, &direct, admin),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn only_exact_global_permission_and_permitted_sod_classes() {
        assert_eq!(
            require_permission(None, |required| required == ["users.impersonate"]),
            Ok(())
        );
        for other in ["users.read", "security.write", "users.impersonate.all", "*"] {
            assert_eq!(
                require_permission(None, |required| required.contains(&other)),
                Err(Denial::Forbidden)
            );
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["security".into()]),
            BTreeSet::from(["audit".into(), "system".into()]),
        ] {
            assert_eq!(
                require_permission(Some(&classes), |_| true),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn refuse_self_invalid_bindings_and_privileged_or_substituted_targets() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                actor: b.target,
                ..b
            },
            Binding {
                grant_id: OperationId([0; 16]),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                Grant::prepare(invalid, request(), 0, 60).err(),
                Some(Denial::Forbidden)
            );
        }
        let member = Target {
            tenant_id: 7,
            user: b.target,
            kind: TargetKind::ActiveMember,
        };
        assert_eq!(member.validate(b), Ok(()));
        for other in [
            Target {
                user: b.actor,
                ..member
            },
            Target {
                tenant_id: 8,
                ..member
            },
            Target {
                kind: TargetKind::Admin,
                ..member
            },
            Target {
                kind: TargetKind::SecurityPrincipal,
                ..member
            },
            Target {
                kind: TargetKind::Ineligible,
                ..member
            },
        ] {
            assert_eq!(other.validate(b), Err(Denial::Forbidden));
        }
    }

    #[test]
    fn justification_is_bounded_and_single_line_without_echoing_input() {
        let valid = |ticket: &str, reason: &str| {
            Request {
                ticket,
                reason,
                ..request()
            }
            .validate_justification()
        };
        assert_eq!(valid("CASE_20", "排查投递问题"), Ok(()));
        assert_eq!(
            valid(&"1".repeat(MAX_TICKET_BYTES), &"x".repeat(MAX_REASON_BYTES)),
            Ok(())
        );
        let invalid = Err(Denial::InvalidJustification);
        assert_eq!(valid(&"1".repeat(MAX_TICKET_BYTES + 1), "Help"), invalid);
        assert_eq!(valid("T1", &"é".repeat(MAX_REASON_BYTES / 2 + 1)), invalid);
        for ticket in ["", " ", "-A", "A-", "A B", "A/B", "A@B", "A:B", "A.B"] {
            assert_eq!(valid(ticket, "Help"), invalid);
        }
        for reason in ["", "  ", "...", " Help", "Help ", "\tHelp", "Help\n"] {
            assert_eq!(valid("T1", reason), invalid);
        }
        let hidden = "\0\t\r\n\u{7f}\u{85}\u{9f}\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\
                      \u{180e}\u{200b}\u{200f}\u{2028}\u{2029}\u{202e}\u{2066}\u{2069}\
                      \u{2800}\u{3164}\u{fe00}\u{fe0f}\u{feff}\u{ffa0}\u{e0100}\u{e0fff}";
        for c in hidden.chars() {
            let input = format!("A{c}1");
            assert_eq!(valid(&input, "Help"), invalid);
            assert_eq!(valid("T1", &input), invalid);
        }
        let refusal = valid("private/marker", "Restricted details").unwrap_err();
        assert_eq!(format!("{refusal:?}"), "InvalidJustification");
    }

    #[test]
    fn reject_invalid_policy_duration_clock_and_overflow_without_clamping() {
        let deadline = |now, ttl_secs, max| {
            Grant::prepare(
                binding(),
                Request {
                    ttl_secs,
                    ..request()
                },
                now,
                max,
            )
            .map(|g| g.expires_at())
        };
        assert_eq!(deadline(0, 900, 900), Ok(900));
        assert_eq!(deadline(i64::MAX - 1, 1, 1), Ok(i64::MAX));
        for (ttl, max) in [
            (-1, 60),
            (0, 60),
            (61, 60),
            (1, 0),
            (1, -1),
            (1, 901),
            (1, i64::MAX),
        ] {
            assert_eq!(deadline(0, ttl, max), Err(Denial::InvalidTtl));
        }
        assert_eq!(deadline(-1, 1, 60), Err(Denial::InvalidClock));
        assert_eq!(deadline(i64::MAX, 1, 60), Err(Denial::InvalidClock));
    }

    #[test]
    fn terminal_evidence_wins_even_without_access_or_a_usable_clock_or_policy() {
        let b = binding();
        for (status, denial) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Ended, Denial::Ended),
            (Status::Expired, Denial::Expired),
        ] {
            for now in [-1, 1, 11, i64::MAX] {
                let mut grant = Grant::prepare(b, request(), 10, 60).unwrap();
                assert_eq!(grant.check(b, status, None, now, 0), Err(denial));
                for later in [
                    Status::Active,
                    Status::Expired,
                    Status::Revoked,
                    Status::Ended,
                ] {
                    assert_eq!(grant.check(b, later, None, -1, 901), Err(denial));
                }
                assert_eq!(grant.observe(b, Status::Active, 11, 60), Err(denial));
            }
        }
    }

    #[test]
    fn unrelated_events_cannot_close_the_grant() {
        let b = binding();
        let mut grant = Grant::prepare(b, request(), 10, 60).unwrap();
        for other in [
            Binding { tenant_id: 8, ..b },
            Binding {
                actor: b.target,
                ..b
            },
            Binding {
                target: b.actor,
                ..b
            },
            Binding {
                generation: Generation(8),
                ..b
            },
            Binding {
                grant_id: OperationId([2; 16]),
                ..b
            },
        ] {
            assert_eq!(
                grant.check(other, Status::Revoked, None, 99, 60),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(grant.observe(b, Status::Active, 10, 60), Ok(()));
        assert_eq!(
            grant.check(b, Status::Active, None, 10, 60),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn live_policy_cannot_extend_the_grant_or_revive_expiry() {
        let b = binding();
        let mut grant = Grant::prepare(b, request(), 10, 60).unwrap();
        assert_eq!(
            grant.observe(b, Status::Active, 9, 60),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            grant.observe(b, Status::Active, 11, 59),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(
            grant.observe(b, Status::Active, 11, 901),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(grant.observe(b, Status::Active, 69, 900), Ok(()));
        assert_eq!(
            grant.observe(b, Status::Active, 70, 0),
            Err(Denial::Expired)
        );
        assert_eq!(
            grant.observe(b, Status::Active, 11, 60),
            Err(Denial::Expired)
        );
        assert_eq!(
            grant.observe(b, Status::Revoked, -1, 0),
            Err(Denial::Expired)
        );
    }
}
