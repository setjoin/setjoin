//! Serialize all elevations through one session table per tenant and one guard
//! per assignment binding. Keep the guard across expiry and retries. The writer
//! resolves eligibility (including dormant SoD conflicts and target protection),
//! verifies the affirmative decision, consumes it and audits atomically. Persist
//! terminal observations even on refusal. Never rebuild a lost guard from a
//! request. Only a fresh successful check permits use at the supplied Unix second.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};

// Reuse the exact PERM_CLASSES validator and its parity test against roles.rs.
pub use crate::just_in_time_approval_guard::{Role, MAX_TICKET_BYTES, MAX_TTL_SECS};

pub const MAX_CONCURRENT: usize = 8;
pub const MAX_SESSIONS_PER_TENANT: usize = 4_096;
pub const MAX_JUSTIFICATION_BYTES: usize = 512;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const APPROVE: &str = "approvals.manage";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub role_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
    /// Per actor across all roles and generations in this tenant.
    pub max_concurrent: usize,
}

#[derive(Clone, Copy)]
pub enum State {
    Eligible,
    Ineligible,
    Quarantined,
    Revoked,
}

/// Trusted assignment evidence. Compromise can coincide with revocation.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
}

/// Fresh server facts, including the complete stored role and effective domain.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence,
    pub domain_scope: Option<i64>,
    pub class: &'a str,
    pub permissions: &'a [&'a str],
    pub policy: Policy,
}

/// Server-issued IDs increase strictly per binding. Approval time consumes TTL.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub role: Role,
    pub session_id: i64,
    pub issued_at: i64,
    pub ttl_secs: i64,
    pub ticket: &'a str,
    pub justification: &'a str,
}

/// Fresh principals for the signer and the immutable request they approved.
pub struct Approval<'a> {
    pub signer: Principal<'a>,
    pub request: Request<'a>,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct Activated {
    pub expires_at: i64,
}

/// Internal outcomes only. Return a uniform refusal at the external boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    SelfApproval,
    RequestMismatch,
    InvalidTicket,
    InvalidJustification,
    InvalidTime,
    InvalidPolicy,
    InvalidTtl,
    Replay,
    ConcurrentLimit,
    Capacity,
    Inactive,
    Revoked,
    Compromised,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs)
            || !(1..=MAX_CONCURRENT).contains(&self.max_concurrent)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

fn forbidden(ch: char) -> bool {
    ch.general_category_group() == GeneralCategoryGroup::Other
        || (ch.is_whitespace() && ch != ' ')
        || matches!(ch,
            '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

impl Request<'_> {
    fn reason_digest(self) -> Result<CtOutput<Sha256>, Denial> {
        let ticket = self.ticket.as_bytes();
        if ticket.len() > MAX_TICKET_BYTES
            || !ticket.first().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket.last().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidTicket);
        }
        let note = self.justification;
        if note.len() > MAX_JUSTIFICATION_BYTES
            || note.trim() != note
            || !note.chars().any(char::is_alphanumeric)
            || note.chars().any(forbidden)
        {
            return Err(Denial::InvalidJustification);
        }
        // Neither field can contain NUL. Do not retain the text or its digest.
        let mut hash = Sha256::new();
        hash.update(ticket);
        hash.update([0]);
        hash.update(note.as_bytes());
        let digest = CtOutput::new(hash.finalize());
        if digest == CtOutput::<Sha256>::new([0; 32].into()) {
            return Err(Denial::RequestMismatch);
        }
        Ok(digest)
    }

    fn deadline(
        self,
        role: Role,
        live: Live<'_>,
        approved: Request<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        if self.binding != live.evidence.binding
            || self.role != role
            || self.session_id <= 0
            || approved.binding != self.binding
            || approved.role != self.role
            || approved.session_id != self.session_id
            || approved.issued_at != self.issued_at
            || approved.ttl_secs != self.ttl_secs
        {
            return Err(Denial::RequestMismatch);
        }
        if !(1..=live.policy.max_ttl_secs).contains(&self.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let end = self
            .issued_at
            .checked_add(self.ttl_secs)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        if self.issued_at < 0 || !(self.issued_at..end).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if self.reason_digest()? != approved.reason_digest()? {
            return Err(Denial::RequestMismatch);
        }
        Ok(end)
    }
}

type Identity = (ActorId, Generation);

struct Actor {
    identity: Identity,
    domain: Option<i64>,
    direct: bool,
}

impl Actor {
    fn from_user(user: &UserPrincipal) -> Self {
        Self {
            identity: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(&self, tenant: i64, expected: Identity) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.identity.1 == Generation(0)
            || self.identity != expected
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Principal<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

struct Authority<'a> {
    actor: Actor,
    identity: Identity,
    admin_scope: Option<i64>,
    roles: &'a [i64],
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

#[derive(Clone, Copy)]
enum Purpose<'a> {
    Request(Live<'a>),
    Use(Live<'a>),
    Approve,
}

impl Authority<'_> {
    fn authorize(
        self,
        binding: Binding,
        purpose: Purpose<'_>,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        self.actor.require_direct_user(tenant, self.identity)?;
        let (expected, required) = match purpose {
            Purpose::Approve => {
                if self.identity.0 == binding.actor_id {
                    return Err(Denial::SelfApproval);
                }
                ("security", std::slice::from_ref(&APPROVE))
            }
            Purpose::Request(live) | Purpose::Use(live) => {
                if self.identity != (binding.actor_id, binding.generation) {
                    return Err(Denial::Forbidden);
                }
                (live.class, live.permissions)
            }
        };
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !(1..=256).contains(&self.roles.len())
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > crate::roles::ALL_PERMISSIONS.len()
            || self
                .permissions
                .iter()
                .any(|p| Role::new(expected, &[p.as_str()]).is_err())
        {
            return Err(Denial::Forbidden);
        }
        // A dormant role need not already grant the requested permissions.
        // On use, prove both the active role and reach for every permission.
        if matches!(purpose, Purpose::Request(_)) {
            return Ok(());
        }
        if matches!(purpose, Purpose::Use(_)) && !self.roles.contains(&binding.role_id) {
            return Err(Denial::Forbidden);
        }
        // An unrelated unrestricted role cannot lift an OU-only permission.
        let require_global = self.roles.len() > 1 || self.admin_scope.is_none();
        for &key in required {
            if !self.permissions.contains(key) || (require_global && !global_any(&[key])) {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

impl Principal<'_> {
    fn authorize(self, binding: Binding, purpose: Purpose<'_>) -> Result<(), Denial> {
        let admin = self.admin;
        let authority = Authority {
            actor: Actor::from_user(self.user),
            identity: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        };
        authority.authorize(binding, purpose, |keys| admin.global_any(keys))?;
        if let Purpose::Request(live) | Purpose::Use(live) = purpose {
            if admin.refused_for_scope(live.permissions) {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

struct Session {
    binding: Binding,
    id: i64,
    issued_at: i64,
    expires_at: i64,
}

/// Shared across bindings so a new role or generation cannot reset the count.
/// Expired sessions and terminal bindings consume no permanent table entries.
pub struct TenantSessions {
    tenant_id: i64,
    entries: Vec<Session>,
    last_now: i64,
}

impl TenantSessions {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            entries: Vec::new(),
            last_now: 0,
        })
    }

    fn advance(&mut self, binding: Binding, policy: Policy, now: i64) -> usize {
        self.entries.retain_mut(|session| {
            if session.binding == binding {
                // A valid tightening can shorten but never extend a grant.
                let Some(cap) = session.issued_at.checked_add(policy.max_ttl_secs) else {
                    return false;
                };
                session.expires_at = session.expires_at.min(cap);
            }
            now < session.expires_at
        });
        self.last_now = now;
        self.entries
            .iter()
            .filter(|s| s.binding.actor_id == binding.actor_id)
            .count()
    }
}

/// Keep the terminal latch and replay watermark independent of session storage.
pub struct Guard {
    binding: Binding,
    role: Role,
    ceiling: Policy,
    last_session_id: i64,
    terminal: Option<Denial>,
}

impl Guard {
    pub fn new(binding: Binding, role: Role, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.role_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        ceiling.validate()?;
        Ok(Self {
            binding,
            role,
            ceiling,
            last_session_id: 0,
            terminal: None,
        })
    }

    /// Feed committed evidence even if no usable principal, policy or clock
    /// exists. Compromise takes precedence, including a later escalation.
    pub fn observe(
        &mut self,
        sessions: &mut TenantSessions,
        evidence: Evidence,
    ) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if evidence.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if self.terminal.is_none() && matches!(evidence.state, State::Revoked) {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            sessions.entries.retain(|s| s.binding != self.binding);
            return Err(reason);
        }
        if sessions.tenant_id != self.binding.tenant_id
            || !matches!(evidence.state, State::Eligible)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn preflight(
        &mut self,
        sessions: &mut TenantSessions,
        live: Live<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(sessions, live.evidence)?;
        if !(sessions.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        live.policy.validate()?;
        if live.policy.max_ttl_secs > self.ceiling.max_ttl_secs
            || live.policy.max_concurrent > self.ceiling.max_concurrent
        {
            return Err(Denial::InvalidPolicy);
        }
        if live.domain_scope != Some(self.binding.tenant_id)
            || Role::new(live.class, live.permissions).ok() != Some(self.role)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    pub fn activate(
        &mut self,
        sessions: &mut TenantSessions,
        live: Live<'_>,
        actor: Principal<'_>,
        request: Request<'_>,
        approval: Approval<'_>,
        now: i64,
    ) -> Result<Activated, Denial> {
        self.open(sessions, live, request, approval.request, now, |binding| {
            actor.authorize(binding, Purpose::Request(live))?;
            approval.signer.authorize(binding, Purpose::Approve)
        })
    }

    fn open(
        &mut self,
        sessions: &mut TenantSessions,
        live: Live<'_>,
        request: Request<'_>,
        approved: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Activated, Denial> {
        self.preflight(sessions, live, now)?;
        let expires_at = request.deadline(self.role, live, approved, now)?;
        authorize(self.binding)?;
        if request.session_id <= self.last_session_id {
            return Err(Denial::Replay);
        }
        if sessions.advance(self.binding, live.policy, now) >= live.policy.max_concurrent {
            return Err(Denial::ConcurrentLimit);
        }
        if sessions.entries.len() >= MAX_SESSIONS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        sessions
            .entries
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        sessions.entries.push(Session {
            binding: self.binding,
            id: request.session_id,
            issued_at: request.issued_at,
            expires_at,
        });
        self.last_session_id = request.session_id;
        Ok(Activated { expires_at })
    }

    /// Resolve the session ID from the verified session, never from a ticket.
    pub fn check(
        &mut self,
        sessions: &mut TenantSessions,
        live: Live<'_>,
        actor: Principal<'_>,
        session_id: i64,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_use(sessions, live, session_id, now, |binding| {
            actor.authorize(binding, Purpose::Use(live))
        })
    }

    fn check_use(
        &mut self,
        sessions: &mut TenantSessions,
        live: Live<'_>,
        session_id: i64,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.preflight(sessions, live, now)?;
        if session_id <= 0 {
            return Err(Denial::Forbidden);
        }
        authorize(self.binding)?;
        if sessions.advance(self.binding, live.policy, now) > live.policy.max_concurrent {
            return Err(Denial::ConcurrentLimit);
        }
        if !sessions
            .entries
            .iter()
            .any(|s| s.binding == self.binding && s.id == session_id)
        {
            return Err(Denial::Inactive);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: i64) -> ActorId {
        ActorId::new(value).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            role_id: 11,
            actor_id: id(1),
            generation: Generation(3),
        }
    }

    fn live() -> Live<'static> {
        Live {
            evidence: Evidence {
                binding: binding(),
                state: State::Eligible,
                compromised: false,
            },
            domain_scope: Some(7),
            class: "security",
            permissions: &["users.read", "roles.manage"],
            policy: Policy {
                max_ttl_secs: 60,
                max_concurrent: 2,
            },
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            role: Role::new(live().class, live().permissions).unwrap(),
            session_id: 1,
            issued_at: 10,
            ttl_secs: 30,
            ticket: "CHG-42",
            justification: "Repair access",
        }
    }

    fn ready() -> (Guard, TenantSessions) {
        (
            Guard::new(binding(), request().role, live().policy).unwrap(),
            TenantSessions::new(7).unwrap(),
        )
    }

    fn active() -> (Guard, TenantSessions) {
        let (mut g, mut table) = ready();
        let event = g
            .open(&mut table, live(), request(), request(), 15, |_| Ok(()))
            .unwrap();
        assert_eq!(format!("{event:?}"), "Activated { expires_at: 40 }");
        (g, table)
    }

    fn check(
        g: &mut Guard,
        table: &mut TenantSessions,
        snapshot: Live<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.check_use(table, snapshot, 1, now, |_| Ok(()))
    }

    #[test]
    fn binding_and_live_scope_precede_access() {
        let b = binding();
        assert_eq!(TenantSessions::new(0).err(), Some(Denial::Forbidden));
        for invalid in [
            Binding { tenant_id: -1, ..b },
            Binding { role_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                Guard::new(invalid, request().role, live().policy).err(),
                Some(Denial::Forbidden)
            );
        }
        let (mut g, mut table) = active();
        for bad in [
            Live {
                domain_scope: None,
                ..live()
            },
            Live {
                domain_scope: Some(8),
                ..live()
            },
            Live {
                class: "audit",
                ..live()
            },
            Live {
                permissions: &["users.read"],
                ..live()
            },
            Live {
                permissions: &["users.impersonate"],
                ..live()
            },
            Live {
                permissions: &["roles.manage.more"],
                ..live()
            },
            Live {
                permissions: &["roles.manage", "audit.read"],
                ..live()
            },
        ] {
            assert_eq!(
                g.check_use(&mut table, bad, 1, 45, |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        let mut other = TenantSessions::new(8).unwrap();
        assert_eq!(
            check(&mut g, &mut other, live(), 45),
            Err(Denial::Forbidden)
        );
        assert_eq!(check(&mut g, &mut table, live(), 15), Ok(()));
    }

    #[test]
    fn only_matching_direct_principals_can_act() {
        let identity = (id(1), Generation(3));
        let actor = Actor {
            identity,
            domain: Some(7),
            direct: true,
        };
        assert_eq!(actor.require_direct_user(7, identity), Ok(()));
        for bad in [
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                domain: Some(8),
                ..actor
            },
            Actor {
                direct: false,
                ..actor
            },
            Actor {
                identity: (id(2), identity.1),
                ..actor
            },
            Actor {
                identity: (id(1), Generation(2)),
                ..actor
            },
        ] {
            assert_eq!(bad.require_direct_user(7, identity), Err(Denial::Forbidden));
        }
        let zero = Actor {
            identity: (id(2), Generation(0)),
            ..actor
        };
        assert_eq!(
            zero.require_direct_user(7, zero.identity),
            Err(Denial::Forbidden)
        );
    }

    fn authority<'a>(
        who: i64,
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        let identity = (id(who), Generation(3));
        Authority {
            actor: Actor {
                identity,
                domain: Some(7),
                direct: true,
            },
            identity,
            admin_scope: Some(7),
            unconfined: true,
            roles: &[11],
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn approval_requires_a_different_actor_and_exact_security_authority() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from([APPROVE.into(), "users.read".into()]);
        let valid = || authority(2, &classes, &permissions);
        let approve = |a: Authority<'_>| a.authorize(binding(), Purpose::Approve, |_| false);
        assert_eq!(approve(valid()), Ok(()));
        assert_eq!(
            approve(authority(1, &classes, &permissions)),
            Err(Denial::SelfApproval)
        );
        assert_eq!(
            valid().authorize(binding(), Purpose::Request(live()), |_| true),
            Err(Denial::Forbidden)
        );
        for bad in [
            Authority {
                admin_scope: Some(8),
                ..valid()
            },
            Authority {
                identity: (id(2), Generation(4)),
                ..valid()
            },
            Authority {
                unconfined: false,
                ..valid()
            },
            Authority {
                roles: &[],
                ..valid()
            },
            Authority {
                classes: None,
                ..valid()
            },
            Authority {
                classes: Some(&BTreeSet::new()),
                ..valid()
            },
            Authority {
                classes: Some(&BTreeSet::from(["audit".into()])),
                ..valid()
            },
            Authority {
                classes: Some(&BTreeSet::from(["security".into(), "system".into()])),
                ..valid()
            },
        ] {
            assert_eq!(approve(bad), Err(Denial::Forbidden));
        }
        for keys in [
            ["approvals.manage.extra", "users.read"],
            ["roles.manage", "approvals.view"],
            [APPROVE, "users.impersonate"],
            [APPROVE, "audit.read"],
        ] {
            assert_eq!(
                approve(authority(
                    2,
                    &classes,
                    &BTreeSet::from(keys.map(String::from))
                )),
                Err(Denial::Forbidden)
            );
        }
        for scope in [None, Some(7)] {
            let mixed = || Authority {
                admin_scope: scope,
                roles: &[11, 12],
                ..valid()
            };
            assert_eq!(approve(mixed()), Err(Denial::Forbidden));
            assert_eq!(
                mixed().authorize(binding(), Purpose::Approve, |keys| keys == [APPROVE]),
                Ok(())
            );
        }
        assert_eq!(
            approve(Authority {
                admin_scope: None,
                ..valid()
            }),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn use_requires_the_active_role_and_every_permission_in_scope() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["roles.manage".into(), "users.read".into()]);
        let actor = || authority(1, &classes, &permissions);
        let dormant = || Authority {
            roles: &[12],
            ..actor()
        };
        assert_eq!(
            dormant().authorize(binding(), Purpose::Request(live()), |_| false),
            Ok(())
        );
        let usage = Purpose::Use(live());
        assert_eq!(
            dormant().authorize(binding(), usage, |_| true),
            Err(Denial::Forbidden)
        );
        assert_eq!(actor().authorize(binding(), usage, |_| false), Ok(()));
        let mixed = || Authority {
            roles: &[11, 12],
            ..actor()
        };
        assert_eq!(
            mixed().authorize(binding(), usage, |keys| keys == ["users.read"]),
            Err(Denial::Forbidden)
        );
        assert_eq!(mixed().authorize(binding(), usage, |_| true), Ok(()));
    }

    #[test]
    fn approval_binds_the_whole_proposal_without_retaining_free_text() {
        let (mut g, mut table) = ready();
        let r = request();
        for changed in [
            Request {
                binding: Binding {
                    actor_id: id(2),
                    ..binding()
                },
                ..r
            },
            Request {
                role: Role::new("audit", &["users.read"]).unwrap(),
                ..r
            },
            Request { session_id: 2, ..r },
            Request { issued_at: 11, ..r },
            Request { ttl_secs: 29, ..r },
            Request {
                ticket: "CHG-43",
                ..r
            },
            Request {
                justification: "Repair permissions",
                ..r
            },
        ] {
            assert_eq!(
                g.open(&mut table, live(), r, changed, 20, |_| unreachable!()),
                Err(Denial::RequestMismatch)
            );
        }
        assert_eq!(
            g.open(&mut table, live(), r, r, 20, |_| Err(Denial::SelfApproval)),
            Err(Denial::SelfApproval)
        );
        assert_eq!(table.last_now, 0);
        assert_eq!(g.last_session_id, 0);
        assert!(table.entries.is_empty());
    }

    #[test]
    fn single_line_fields_reject_controls_fillers_and_invisible_changes() {
        let r = request();
        for ch in (0..=31)
            .chain(127..=159)
            .chain(0xfe00..=0xfe0f)
            .chain(0xe0100..=0xe01ef)
            .chain([
                0xa0, 0xad, 0x34f, 0x61c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180e, 0x200b, 0x200d,
                0x2028, 0x2029, 0x202e, 0x2067, 0x2800, 0x3000, 0x3164, 0xfeff, 0xffa0,
            ])
        {
            let field = format!("A{}Z", char::from_u32(ch).unwrap());
            assert_eq!(
                Request {
                    ticket: &field,
                    ..r
                }
                .reason_digest()
                .err(),
                Some(Denial::InvalidTicket)
            );
            assert_eq!(
                Request {
                    justification: &field,
                    ..r
                }
                .reason_digest()
                .err(),
                Some(Denial::InvalidJustification)
            );
        }
        for ticket in [
            "",
            " ",
            "_a",
            "a-",
            "a/b",
            "a b",
            "a@b",
            &"X".repeat(MAX_TICKET_BYTES + 1),
        ] {
            assert_eq!(
                Request { ticket, ..r }.reason_digest().err(),
                Some(Denial::InvalidTicket)
            );
        }
        for justification in [
            "",
            " ",
            "---",
            " x",
            "x ",
            &"x".repeat(MAX_JUSTIFICATION_BYTES + 1),
        ] {
            assert_eq!(
                Request { justification, ..r }.reason_digest().err(),
                Some(Denial::InvalidJustification)
            );
        }
        assert!(Request {
            ticket: &"A".repeat(MAX_TICKET_BYTES),
            justification: &"x".repeat(MAX_JUSTIFICATION_BYTES),
            ..r
        }
        .reason_digest()
        .is_ok());
        assert!(Request {
            justification: "恢复访问权限",
            ..r
        }
        .reason_digest()
        .is_ok());
    }

    #[test]
    fn ttl_and_issue_time_have_exact_exclusive_bounds() {
        assert_eq!(MAX_TTL_SECS, 28_800);
        let r = request();
        let mut snapshot = live();
        snapshot.policy.max_ttl_secs = MAX_TTL_SECS;
        for ttl_secs in [i64::MIN, -1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            let bad = Request { ttl_secs, ..r };
            assert_eq!(
                bad.deadline(r.role, snapshot, bad, 10),
                Err(Denial::InvalidTtl)
            );
        }
        let max = Request {
            ttl_secs: MAX_TTL_SECS,
            issued_at: 0,
            ..r
        };
        assert_eq!(max.deadline(r.role, snapshot, max, 0), Ok(MAX_TTL_SECS));
        assert_eq!(
            max.deadline(r.role, live(), max, 0),
            Err(Denial::InvalidTtl)
        );
        for (issued_at, now) in [
            (-1, 10),
            (11, 10),
            (10, 40),
            (i64::MAX, 10),
            (MAX_UNIX_SECONDS, MAX_UNIX_SECONDS),
        ] {
            let bad = Request { issued_at, ..r };
            assert_eq!(
                bad.deadline(r.role, snapshot, bad, now),
                Err(Denial::InvalidTime)
            );
        }
    }

    #[test]
    fn invalid_policy_clock_and_actor_cannot_poison_the_table() {
        let (mut g, mut table) = active();
        for (max_ttl_secs, max_concurrent) in [
            (0, 2),
            (61, 2),
            (MAX_TTL_SECS + 1, 2),
            (60, 0),
            (60, 3),
            (60, MAX_CONCURRENT + 1),
        ] {
            let policy = Policy {
                max_ttl_secs,
                max_concurrent,
            };
            let bad = Live { policy, ..live() };
            assert_eq!(
                check(&mut g, &mut table, bad, 99),
                Err(Denial::InvalidPolicy)
            );
            if !(1..=MAX_TTL_SECS).contains(&max_ttl_secs)
                || !(1..=MAX_CONCURRENT).contains(&max_concurrent)
            {
                assert_eq!(
                    Guard::new(binding(), request().role, policy).err(),
                    Some(Denial::InvalidPolicy)
                );
            }
        }
        for now in [-1, 14, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                check(&mut g, &mut table, live(), now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            g.check_use(&mut table, live(), 1, 99, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(table.last_now, 15);
        assert_eq!(check(&mut g, &mut table, live(), 15), Ok(()));
    }

    #[test]
    fn shorter_live_ttl_cannot_reopen_and_expiry_frees_capacity() {
        let (mut g, mut table) = active();
        let mut shorter = live();
        shorter.policy.max_ttl_secs = 10;
        assert_eq!(check(&mut g, &mut table, shorter, 19), Ok(()));
        assert_eq!(check(&mut g, &mut table, live(), 20), Err(Denial::Inactive));
        assert!(table.entries.is_empty());
        assert_eq!(
            check(&mut g, &mut table, live(), 19),
            Err(Denial::InvalidTime)
        );
        let r = request();
        assert_eq!(
            g.open(&mut table, live(), r, r, 21, |_| Ok(())),
            Err(Denial::Replay)
        );
    }

    #[test]
    fn concurrency_counts_actor_across_roles_but_replay_is_per_binding() {
        let (mut g, mut table) = active();
        let r = Request {
            session_id: 2,
            issued_at: 15,
            ..request()
        };
        assert_eq!(
            g.open(&mut table, live(), r, r, 15, |_| Ok(())),
            Ok(Activated { expires_at: 45 })
        );
        let mut one = live();
        one.policy.max_concurrent = 1;
        assert_eq!(
            check(&mut g, &mut table, one, 16),
            Err(Denial::ConcurrentLimit)
        );
        let mut other = live();
        other.evidence.binding.role_id = 12;
        other.evidence.binding.generation = Generation(4);
        let b = other.evidence.binding;
        let mut second = Guard::new(b, r.role, other.policy).unwrap();
        let next = Request {
            binding: b,
            session_id: 1,
            issued_at: 16,
            ..r
        };
        assert_eq!(
            second.open(&mut table, other, next, next, 16, |_| Ok(())),
            Err(Denial::ConcurrentLimit)
        );
        assert_eq!(
            check(&mut second, &mut table, other, 16),
            Err(Denial::Inactive)
        );
        let mut independent = live();
        independent.evidence.binding.actor_id = id(2);
        let b = independent.evidence.binding;
        let mut third = Guard::new(b, r.role, independent.policy).unwrap();
        let fresh = Request { binding: b, ..next };
        assert!(third
            .open(&mut table, independent, fresh, fresh, 16, |_| Ok(()))
            .is_ok());
        assert_eq!(
            second.open(&mut table, other, next, next, 40, |_| Ok(())),
            Ok(Activated { expires_at: 46 })
        );
        assert_eq!(table.entries.len(), 3);
        assert_eq!(check(&mut g, &mut table, live(), 40), Err(Denial::Inactive));
    }

    #[test]
    fn full_tenant_reclaims_expired_slots_before_refusing_admission() {
        let (mut g, mut table) = ready();
        for i in 0..MAX_SESSIONS_PER_TENANT {
            table.entries.push(Session {
                binding: Binding {
                    actor_id: id(i64::try_from(i).unwrap() + 2),
                    ..binding()
                },
                id: 1,
                issued_at: 0,
                expires_at: 20,
            });
        }
        let r = request();
        assert_eq!(
            g.open(&mut table, live(), r, r, 19, |_| Ok(())),
            Err(Denial::Capacity)
        );
        assert_eq!(
            g.open(&mut table, live(), r, r, 20, |_| Ok(())),
            Ok(Activated { expires_at: 40 })
        );
        assert_eq!(table.entries.len(), 1);
    }

    #[test]
    fn binding_first_then_terminal_evidence_before_every_other_gate() {
        let (mut g, mut table) = active();
        let mut bad = live();
        bad.evidence.state = State::Revoked;
        bad.policy.max_ttl_secs = 0;
        bad.domain_scope = None;
        let b = binding();
        let foreign = [
            Binding { tenant_id: 8, ..b },
            Binding {
                actor_id: id(2),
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
        for binding in foreign {
            let event = Evidence {
                binding,
                compromised: true,
                ..bad.evidence
            };
            assert_eq!(g.observe(&mut table, event), Err(Denial::Forbidden));
        }
        assert_eq!(check(&mut g, &mut table, live(), 15), Ok(()));
        assert_eq!(
            g.check_use(&mut table, bad, 0, -1, |_| unreachable!()),
            Err(Denial::Revoked)
        );
        assert!(table.entries.is_empty());
        assert_eq!(
            check(&mut g, &mut table, live(), i64::MAX),
            Err(Denial::Revoked)
        );
        bad.evidence.compromised = true;
        assert_eq!(
            g.observe(&mut table, bad.evidence),
            Err(Denial::Compromised)
        );
        let mut transient = live();
        transient.evidence.state = State::Quarantined;
        assert_eq!(
            check(&mut g, &mut table, transient, -1),
            Err(Denial::Compromised)
        );
        for binding in foreign {
            assert_eq!(
                g.observe(
                    &mut table,
                    Evidence {
                        binding,
                        ..bad.evidence
                    }
                ),
                Err(Denial::Forbidden)
            );
        }
        let (mut fresh, mut table) = ready();
        let r = request();
        assert_eq!(
            fresh.open(&mut table, bad, r, r, i64::MAX, |_| unreachable!()),
            Err(Denial::Compromised)
        );
        assert_eq!(
            fresh.observe(&mut table, live().evidence),
            Err(Denial::Compromised)
        );
        assert_eq!(table.last_now, 0);
    }

    #[test]
    fn quarantine_and_ineligibility_deny_only_while_present() {
        let (mut g, mut table) = active();
        for state in [State::Quarantined, State::Ineligible] {
            let mut unavailable = live();
            unavailable.evidence.state = state;
            assert_eq!(
                check(&mut g, &mut table, unavailable, 99),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(check(&mut g, &mut table, live(), 16), Ok(()));
    }
}
