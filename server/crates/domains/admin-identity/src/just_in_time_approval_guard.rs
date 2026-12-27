//! In-memory JIT admission for one tenant assignment and requester generation.
//! Serialize one guard per binding. The writer resolves eligibility (including
//! existing role conflicts and target scope), supplies fresh principals and
//! verified affirmative votes, and consumes the proposal and audits atomically.
//! Persist terminal outcomes even on denial. Never recreate a consumed binding.
//! Times are trusted Unix seconds. Return a uniform refusal outside the domain.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub use crate::admin_role_expiry_guard::MAX_TTL_SECS;
pub const MAX_TICKET_BYTES: usize = 64;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const APPROVE: &str = "approvals.manage";

// roles::PERM_CLASSES is private. Keep this mirror under the parity test below.
const PERM_CLASSES: &[(&str, &[&str])] = &[
    ("users.read", &["system", "security", "audit"]),
    ("users.create", &["system"]),
    ("users.delete", &["system"]),
    ("domains.read", &["system"]),
    ("domains.write", &["system"]),
    ("queue.read", &["system"]),
    ("queue.write", &["system"]),
    ("backup.read", &["system"]),
    ("backup.write", &["system"]),
    ("system.config", &["system"]),
    ("system.upgrade", &["system"]),
    ("mail.pipeline", &["system"]),
    ("mail.offline_policy", &["system"]),
    ("reports.read", &["system"]),
    ("users.suspend", &["security"]),
    ("users.password_reset", &["security"]),
    ("roles.manage", &["security"]),
    ("security.write", &["security"]),
    ("mail.security", &["security"]),
    ("identity.write", &["security"]),
    ("mam.write", &["security"]),
    ("compliance.write", &["security"]),
    ("compliance.read", &["security", "audit"]),
    ("scope_sets.manage", &["security"]),
    ("approvals.view", &["security"]),
    ("approvals.manage", &["security"]),
    ("sharing.read", &["security"]),
    ("sharing.manage", &["security"]),
    ("audit.read", &["audit"]),
    ("audit.export", &["audit"]),
    ("mam.read", &["audit"]),
    ("access.policy_read", &["security"]),
    ("access.policy_write", &["security"]),
    ("exchange.assessment.read", &["system", "security", "audit"]),
    ("exchange.assessment.run", &["system"]),
    ("exchange.assessment.decide", &["security"]),
    ("exchange.assessment.attest", &["audit"]),
    ("exchange.assessment.audit", &["audit"]),
    ("exchange.assessment.publish", &["security"]),
    ("exchange.assessment.delete", &["system"]),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub requester_id: ActorId,
    pub role_id: i64,
    pub generation: Generation,
}

/// Complete stored role. The permission bits are local to this process.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Role {
    class: &'static str,
    permissions: u64,
}

impl Role {
    pub fn new(class: &str, permissions: &[&str]) -> Result<Self, Denial> {
        let class = match class {
            "system" => "system",
            "security" => "security",
            "audit" => "audit",
            _ => return Err(Denial::Forbidden),
        };
        if permissions.is_empty() || permissions.len() > PERM_CLASSES.len() {
            return Err(Denial::Forbidden);
        }
        let mut bits = 0;
        for &key in permissions {
            let bit = PERM_CLASSES
                .iter()
                .position(|&(name, classes)| key == name && classes.contains(&class))
                .and_then(|i| u32::try_from(i).ok())
                .and_then(|i| 1u64.checked_shl(i))
                .ok_or(Denial::Forbidden)?;
            if bits & bit != 0 {
                return Err(Denial::Forbidden);
            }
            bits |= bit;
        }
        Ok(Self {
            class,
            permissions: bits,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
}

#[derive(Clone, Copy)]
pub enum Status {
    Eligible,
    Ineligible,
    Revoked,
    Suspended,
}

/// Authoritative snapshot, independent of the request and decisions.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub role: Role,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub role: Role,
    pub ticket: &'a str,
    pub issued_at: i64,
    pub ttl_secs: i64,
}

/// The immutable proposal recorded with this signer's affirmative decision.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub request: Request<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    InvalidTicket,
    RequestMismatch,
    SelfApproval,
    DuplicateApproval,
    AlreadyActive,
    Inactive,
    Expired,
    Revoked,
    Suspended,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Activated {
    pub expires_at: i64,
}

type Identity = (ActorId, Generation);

impl Binding {
    fn require_requester(self, identity: Identity) -> Result<(), Denial> {
        if identity != (self.requester_id, self.generation) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn require_quorum(self, requester: Identity, approvers: [ActorId; 2]) -> Result<(), Denial> {
        self.require_requester(requester)?;
        if approvers.contains(&self.requester_id) {
            return Err(Denial::SelfApproval);
        }
        let [first, second] = approvers;
        if first == second {
            return Err(Denial::DuplicateApproval);
        }
        Ok(())
    }
}

fn require_direct_user(
    tenant: i64,
    domain: Option<i64>,
    identity: Identity,
    guest: bool,
    impersonated: bool,
    agent: bool,
) -> Result<Identity, Denial> {
    if tenant <= 0
        || domain != Some(tenant)
        || identity.1 == Generation(0)
        || guest
        || impersonated
        || agent
    {
        return Err(Denial::Forbidden);
    }
    Ok(identity)
}

fn direct(tenant: i64, user: &UserPrincipal) -> Result<Identity, Denial> {
    require_direct_user(
        tenant,
        user.domain_id(),
        (user.user(), user.generation()),
        user.is_guest(),
        user.impersonator().is_some(),
        user.agent_grant_id().is_some(),
    )
}

struct Authority<'a> {
    admin: Identity,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Authority<'_> {
    fn approve(
        &self,
        tenant: i64,
        user: Identity,
        has: impl FnOnce(&str) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        if user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.enforced_classes.is_none()
            || self.enforced_classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || !has(APPROVE)
            // The permission union may combine an OU-only permission and
            // an unrelated unconfined role. Require independent proof of reach.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[APPROVE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Approval<'_> {
    fn authorize(self, tenant: i64, user: Identity) -> Result<(), Denial> {
        let admin = self.admin;
        Authority {
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        }
        .approve(
            tenant,
            user,
            |key| admin.has_permission(key),
            |keys| admin.global_any(keys),
        )
    }
}

fn ticket_digest(ticket: &str) -> Result<CtOutput<Sha256>, Denial> {
    // Same closed ASCII identifier grammar as the SoD matrix change guard.
    let bytes = ticket.as_bytes();
    if bytes.len() > MAX_TICKET_BYTES
        || !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Denial::InvalidTicket);
    }
    let digest = CtOutput::new(Sha256::digest(bytes));
    if digest == CtOutput::<Sha256>::new([0; 32].into()) {
        return Err(Denial::InvalidTicket);
    }
    Ok(digest)
}

struct Window {
    role: Role,
    ticket: CtOutput<Sha256>,
    ceiling: i64,
    issued_at: i64,
    deadline: i64,
    last_now: i64,
}

enum Phase {
    Ready,
    Active(Window),
    Closed(Denial),
}

/// Fixed space, with no shared replay table or cloneable activation.
pub struct Guard {
    binding: Binding,
    phase: Phase,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.role_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            phase: Phase::Ready,
        })
    }

    /// Feed committed evidence even when a clock, principals or policy cannot
    /// be obtained. Success here alone grants no access.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if let Phase::Closed(reason) = self.phase {
            return Err(reason);
        }
        let reason = match status {
            Status::Revoked => Denial::Revoked,
            Status::Suspended => Denial::Suspended,
            Status::Ineligible => return Err(Denial::Forbidden),
            Status::Eligible => return Ok(()),
        };
        self.phase = Phase::Closed(reason);
        Err(reason)
    }

    fn validate(&mut self, live: Live, now: i64) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if !(1..=MAX_TTL_SECS).contains(&live.policy.max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        if let Phase::Active(window) = &self.phase {
            if live.policy.max_ttl_secs > window.ceiling {
                return Err(Denial::InvalidPolicy);
            }
            if now < window.last_now {
                return Err(Denial::InvalidTime);
            }
            let elapsed = now
                .checked_sub(window.issued_at)
                .ok_or(Denial::InvalidTime)?;
            if now >= window.deadline || elapsed >= live.policy.max_ttl_secs {
                self.phase = Phase::Closed(Denial::Expired);
                return Err(Denial::Expired);
            }
        }
        Ok(())
    }

    /// Two separate signers must approve the exact proposal. Time spent
    /// waiting for votes consumes the window, including on a delayed retry.
    pub fn activate(
        &mut self,
        live: Live,
        requester: &UserPrincipal,
        request: Request<'_>,
        approvals: [Approval<'_>; 2],
        now: i64,
    ) -> Result<Activated, Denial> {
        let [first, second] = approvals;
        let tenant = live.binding.tenant_id;
        self.open(live, request, [first.request, second.request], now, || {
            let requester = direct(tenant, requester)?;
            let a = direct(tenant, first.user)?;
            let b = direct(tenant, second.user)?;
            live.binding.require_quorum(requester, [a.0, b.0])?;
            first.authorize(tenant, a)?;
            second.authorize(tenant, b)
        })
    }

    fn open(
        &mut self,
        live: Live,
        request: Request<'_>,
        votes: [Request<'_>; 2],
        now: i64,
        authenticate: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Activated, Denial> {
        self.validate(live, now)?;
        if !matches!(self.phase, Phase::Ready) {
            return Err(Denial::AlreadyActive);
        }
        if request.binding != self.binding || request.role != live.role {
            return Err(Denial::RequestMismatch);
        }
        if !(1..=live.policy.max_ttl_secs).contains(&request.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let deadline = request
            .issued_at
            .checked_add(request.ttl_secs)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        if request.issued_at < 0 || !(request.issued_at..deadline).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let ticket = ticket_digest(request.ticket)?;
        for vote in votes {
            if vote.binding != self.binding
                || vote.role != request.role
                || vote.issued_at != request.issued_at
                || vote.ttl_secs != request.ttl_secs
                || ticket_digest(vote.ticket)? != ticket
            {
                return Err(Denial::RequestMismatch);
            }
        }
        authenticate()?;
        self.phase = Phase::Active(Window {
            role: request.role,
            ticket,
            ceiling: live.policy.max_ttl_secs,
            issued_at: request.issued_at,
            deadline,
            last_now: now,
        });
        Ok(Activated {
            expires_at: deadline,
        })
    }

    /// Recheck every use. A valid shorter live cap can only shorten the window.
    pub fn check(
        &mut self,
        live: Live,
        requester: &UserPrincipal,
        ticket: &str,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_use(live, ticket, now, || {
            direct(live.binding.tenant_id, requester)
        })
    }

    fn check_use(
        &mut self,
        live: Live,
        ticket: &str,
        now: i64,
        authenticate: impl FnOnce() -> Result<Identity, Denial>,
    ) -> Result<(), Denial> {
        self.validate(live, now)?;
        self.binding.require_requester(authenticate()?)?;
        let Phase::Active(window) = &mut self.phase else {
            return Err(Denial::Inactive);
        };
        if live.role != window.role || ticket_digest(ticket)? != window.ticket {
            return Err(Denial::RequestMismatch);
        }
        let cap = window
            .issued_at
            .checked_add(live.policy.max_ttl_secs)
            .ok_or(Denial::InvalidTime)?;
        window.deadline = window.deadline.min(cap);
        window.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn live() -> Live {
        Live {
            binding: Binding {
                tenant_id: 7,
                requester_id: actor(1),
                role_id: 11,
                generation: Generation(3),
            },
            status: Status::Eligible,
            role: Role::new("security", &["users.read", "roles.manage"]).unwrap(),
            policy: Policy { max_ttl_secs: 60 },
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: live().binding,
            role: live().role,
            ticket: "CHG-42",
            issued_at: 10,
            ttl_secs: 30,
        }
    }

    fn requester() -> Identity {
        (actor(1), Generation(3))
    }

    fn quorum() -> Result<(), Denial> {
        live()
            .binding
            .require_quorum(requester(), [actor(2), actor(3)])
    }

    fn ready() -> Guard {
        Guard::new(live().binding).unwrap()
    }

    fn active() -> Guard {
        let mut guard = ready();
        let r = request();
        let event = guard.open(live(), r, [r; 2], 13, quorum).unwrap();
        assert_eq!(format!("{event:?}"), "Activated { expires_at: 40 }");
        guard
    }

    fn check(guard: &mut Guard, live: Live, now: i64) -> Result<(), Denial> {
        guard.check_use(live, request().ticket, now, || Ok(requester()))
    }

    #[test]
    fn class_table_matches_the_private_roles_catalog() {
        let catalog = include_str!("roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap()
            .1
            .split_once("= &[")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let rows = PERM_CLASSES
            .iter()
            .map(|(name, classes)| format!("({name:?}, &{classes:?}),"))
            .collect::<Vec<_>>();
        assert_eq!(
            catalog.trim().lines().map(str::trim).collect::<Vec<_>>(),
            rows
        );
        assert!(Role::new("security", &[APPROVE]).is_ok());
        for &(name, classes) in PERM_CLASSES {
            for class in ["system", "security", "audit"] {
                assert_eq!(Role::new(class, &[name]).is_ok(), classes.contains(&class));
            }
        }
    }

    #[test]
    fn role_requires_a_single_compatible_class_and_exact_permissions() {
        for permissions in [
            &[][..],
            &["users.impersonate"],
            &["users.read.more"],
            &["users.*"],
            &["users.read", "users.read"],
            &["users.create", "roles.manage"],
            &["roles.manage", "audit.read"],
            &["unknown"],
            &["users.read"; 65],
        ] {
            assert_eq!(
                Role::new("security", permissions).err(),
                Some(Denial::Forbidden)
            );
        }
        assert!(Role::new("security ", &["users.read"]).is_err());
        let reordered = Role::new("security", &["roles.manage", "users.read"]).unwrap();
        assert!(reordered == live().role);
        assert!(
            Role::new("audit", &["users.read"]).unwrap()
                != Role::new("system", &["users.read"]).unwrap()
        );
    }

    #[test]
    fn only_direct_tenant_users_with_nonzero_generation() {
        let id = requester();
        assert_eq!(
            require_direct_user(7, Some(7), id, false, false, false),
            Ok(id)
        );
        for (domain, who, guest, impersonated, agent) in [
            (None, id, false, false, false),
            (Some(8), id, false, false, false),
            (Some(7), (actor(1), Generation(0)), false, false, false),
            (Some(7), id, true, false, false),
            (Some(7), id, false, true, false),
            (Some(7), id, false, false, true),
        ] {
            assert_eq!(
                require_direct_user(7, domain, who, guest, impersonated, agent),
                Err(Denial::Forbidden)
            );
        }
        let b = live().binding;
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { role_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(invalid).err(), Some(Denial::Forbidden));
        }
    }

    #[test]
    fn signer_requires_enforcement_exact_class_and_unconfined_permission() {
        let signer = (actor(2), Generation(6));
        let security = BTreeSet::from(["security".to_owned()]);
        let valid = Authority {
            admin: signer,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            enforced_classes: Some(&security),
        };
        let has = |key: &str| key == "approvals.manage";
        assert_eq!(valid.approve(7, signer, has, |_| false), Ok(()));
        for invalid in [
            Authority {
                admin: (actor(3), signer.1),
                ..valid
            },
            Authority {
                admin: (actor(2), Generation(5)),
                ..valid
            },
            Authority {
                admin_scope: Some(8),
                ..valid
            },
            Authority { roles: 0, ..valid },
            Authority {
                unconfined: false,
                ..valid
            },
            Authority {
                enforced_classes: None,
                ..valid
            },
            Authority {
                enforced_classes: Some(&BTreeSet::new()),
                ..valid
            },
            Authority {
                enforced_classes: Some(&BTreeSet::from(["audit".into()])),
                ..valid
            },
            Authority {
                enforced_classes: Some(&BTreeSet::from(["security".into(), "system".into()])),
                ..valid
            },
        ] {
            assert_eq!(
                invalid.approve(7, signer, |_| unreachable!(), |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        for ambiguous in [
            Authority { roles: 2, ..valid },
            Authority {
                admin_scope: None,
                ..valid
            },
        ] {
            assert_eq!(
                ambiguous.approve(7, signer, has, |_| false),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                ambiguous.approve(7, signer, has, |keys| keys == ["approvals.manage"]),
                Ok(())
            );
        }
        for other in [
            "approvals.view",
            "approvals.manage.extra",
            "roles.manage",
            "*",
        ] {
            assert_eq!(
                valid.approve(7, signer, |key| key == other, |_| true),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn independent_quorum_and_requester_identity_are_mandatory() {
        let r = request();
        let mut g = ready();
        for (who, votes, denial) in [
            (requester(), [1, 2], Denial::SelfApproval),
            (requester(), [2, 1], Denial::SelfApproval),
            (requester(), [2, 2], Denial::DuplicateApproval),
            ((actor(4), Generation(3)), [2, 3], Denial::Forbidden),
            ((actor(1), Generation(4)), [2, 3], Denial::Forbidden),
        ] {
            assert_eq!(
                g.open(live(), r, [r; 2], 20, || r
                    .binding
                    .require_quorum(who, votes.map(actor))),
                Err(denial)
            );
        }
        assert_eq!(
            g.open(live(), r, [r; 2], 10, quorum),
            Ok(Activated { expires_at: 40 })
        );
        assert_eq!(
            g.open(live(), r, [r; 2], 11, quorum),
            Err(Denial::AlreadyActive)
        );
    }

    #[test]
    fn neither_vote_can_change_the_ticket_role_generation_or_window() {
        let r = request();
        let other = Role::new("security", &["security.write"]).unwrap();
        let mut g = ready();
        for changed in [
            Request {
                binding: Binding {
                    role_id: 12,
                    ..r.binding
                },
                ..r
            },
            Request {
                binding: Binding {
                    generation: Generation(4),
                    ..r.binding
                },
                ..r
            },
            Request {
                binding: Binding {
                    requester_id: actor(4),
                    ..r.binding
                },
                ..r
            },
            Request {
                binding: Binding {
                    tenant_id: 8,
                    ..r.binding
                },
                ..r
            },
            Request { role: other, ..r },
            Request {
                ticket: "chg-42",
                ..r
            },
            Request { ttl_secs: 31, ..r },
            Request { issued_at: 9, ..r },
        ] {
            for votes in [[changed, r], [r, changed]] {
                assert_eq!(
                    g.open(live(), r, votes, 10, || unreachable!()),
                    Err(Denial::RequestMismatch)
                );
            }
        }
        let changed = Live {
            role: other,
            ..live()
        };
        assert_eq!(
            g.open(changed, r, [r; 2], 10, quorum),
            Err(Denial::RequestMismatch)
        );
        assert_eq!(
            check(&mut active(), changed, 15),
            Err(Denial::RequestMismatch)
        );
    }

    #[test]
    fn bounded_ascii_ticket_only() {
        for ticket in [
            "",
            " ",
            "-id",
            "id_",
            "a b",
            "a/b",
            "a.b",
            &"x".repeat(MAX_TICKET_BYTES + 1),
        ] {
            assert_eq!(ticket_digest(ticket).err(), Some(Denial::InvalidTicket));
        }
        for ch in [
            '\0',
            '\t',
            '\n',
            '\x0c',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(
                ticket_digest(&format!("a{ch}b")).err(),
                Some(Denial::InvalidTicket)
            );
        }
        for ticket in ["0", "INC_A-2", &"a".repeat(MAX_TICKET_BYTES)] {
            assert!(ticket_digest(ticket).is_ok());
        }
    }

    #[test]
    fn policy_and_requested_ttl_are_never_clamped() {
        let mut l = live();
        for ttl_secs in [i64::MIN, 0, 61, MAX_TTL_SECS + 1, i64::MAX] {
            let r = Request {
                ttl_secs,
                ..request()
            };
            assert_eq!(
                ready().open(l, r, [r; 2], 10, || unreachable!()),
                Err(Denial::InvalidTtl)
            );
        }
        l.policy.max_ttl_secs = MAX_TTL_SECS;
        let r = Request {
            issued_at: 0,
            ttl_secs: 8 * 3600,
            ..request()
        };
        let mut g = ready();
        assert_eq!(
            g.open(l, r, [r; 2], 0, quorum),
            Ok(Activated { expires_at: 28_800 })
        );
        assert_eq!(check(&mut g, l, 28_799), Ok(()));
        assert_eq!(check(&mut g, l, 28_800), Err(Denial::Expired));
        assert_eq!(check(&mut g, l, 0), Err(Denial::Expired));
    }

    #[test]
    fn invalid_clock_policy_or_authentication_never_advances_time() {
        for (issued_at, now) in [
            (-1, 0),
            (10, -1),
            (10, 9),
            (10, 40),
            (10, i64::MAX),
            (i64::MAX, 10),
            (MAX_UNIX_SECONDS, MAX_UNIX_SECONDS),
        ] {
            let r = Request {
                issued_at,
                ..request()
            };
            assert_eq!(
                ready().open(live(), r, [r; 2], now, || unreachable!()),
                Err(Denial::InvalidTime)
            );
        }
        let mut g = active();
        for now in [-1, 12, i64::MAX] {
            assert_eq!(check(&mut g, live(), now), Err(Denial::InvalidTime));
        }
        for max_ttl_secs in [-1, 0, 61, MAX_TTL_SECS + 1, i64::MAX] {
            let invalid = Live {
                policy: Policy { max_ttl_secs },
                ..live()
            };
            assert_eq!(check(&mut g, invalid, 100), Err(Denial::InvalidPolicy));
        }
        assert_eq!(
            g.check_use(live(), "CHG-43", 35, || Ok(requester())),
            Err(Denial::RequestMismatch)
        );
        assert_eq!(
            g.check_use(live(), request().ticket, 35, || Ok((
                actor(1),
                Generation(4)
            ))),
            Err(Denial::Forbidden)
        );
        assert_eq!(check(&mut g, live(), 14), Ok(()));
        assert_eq!(check(&mut g, live(), 13), Err(Denial::InvalidTime));
    }

    #[test]
    fn shortened_window_cannot_reopen() {
        let mut g = active();
        let mut shorter = live();
        shorter.policy.max_ttl_secs = 10;
        assert_eq!(check(&mut g, shorter, 15), Ok(()));
        assert_eq!(check(&mut g, live(), 19), Ok(()));
        assert_eq!(check(&mut g, live(), 20), Err(Denial::Expired));
        assert_eq!(check(&mut g, live(), 19), Err(Denial::Expired));
    }

    #[test]
    fn binding_precedes_terminal_state_which_precedes_every_other_check() {
        let b = live().binding;
        let foreign = [
            Binding { tenant_id: 8, ..b },
            Binding {
                requester_id: actor(8),
                ..b
            },
            Binding { role_id: 12, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ];
        for (status, denied) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Suspended, Denial::Suspended),
        ] {
            let evidence = Live {
                status,
                policy: Policy { max_ttl_secs: 0 },
                ..live()
            };
            let mut g = ready();
            for other in foreign {
                assert_eq!(g.observe(other, status), Err(Denial::Forbidden));
            }
            assert_eq!(g.observe(b, Status::Eligible), Ok(()));
            let r = request();
            assert_eq!(
                g.open(evidence, r, [r; 2], -1, || unreachable!()),
                Err(denied)
            );
            assert_eq!(g.observe(b, Status::Ineligible), Err(denied));
            for other in foreign {
                assert_eq!(g.observe(other, Status::Eligible), Err(Denial::Forbidden));
            }
            let mut running = active();
            assert_eq!(
                running.check_use(evidence, "", i64::MAX, || unreachable!()),
                Err(denied)
            );
            assert_eq!(check(&mut running, live(), -1), Err(denied));
            assert_eq!(check(&mut running, live(), 14), Err(denied));
            let mut separate = active();
            assert_eq!(
                separate.observe(b, Status::Ineligible),
                Err(Denial::Forbidden)
            );
            assert_eq!(check(&mut separate, live(), 14), Ok(()));
        }
    }
}
