//! Serialize emergency invocations per account across generations. Provision
//! one guard per binding from trusted state. Persist its observations, clock,
//! policy and consumed approvals across restarts, including on denial.
//!
//! The writer verifies account designation, session ownership, ticket approval
//! and authenticated alert delivery. Commit audit and consumption atomically
//! before releasing access. Recheck each use and evict on expiry or retirement.
//! Never log the inputs or expose the internal denial reason to clients.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_TTL_SECS: i64 = 3600;
pub const MAX_TICKET_BYTES: usize = 128;
pub const MAX_RECORDS: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MANAGE: &str = "access.policy_write";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    InvalidTicket,
    AuditRequired,
    InvalidAlert,
    AlreadyActive,
    Inactive,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: ActorId,
    pub generation: Generation,
}

impl Binding {
    fn require_direct_user(self, user: &UserPrincipal) -> Result<(), Denial> {
        if user.domain_id() != Some(self.tenant_id)
            || user.user() != self.account_id
            || user.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
    /// Bit i admits the server-configured alert sink at index i.
    pub allowed_sinks: u64,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_ttl_secs).contains(&self.max_ttl_secs)
            || self.allowed_sinks == 0
            || self.allowed_sinks & !ceiling.allowed_sinks != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub struct Evidence {
    /// Current emergency designation and eligibility for this operation.
    pub eligible: bool,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub evidence: Evidence,
    pub policy: Policy,
    pub audit_enabled: bool,
}

/// Resolve the session ID from the authenticated session on every call.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub session_id: i64,
    pub ttl_secs: i64,
    pub ticket: &'a str,
}

/// Immutable approval from the ticket authority. The bypass starts at
/// issued_at, even if delivery is delayed. All times are Unix seconds.
pub struct Approval {
    pub binding: Binding,
    pub session_id: i64,
    /// SHA-256 of the exact, case-sensitive ASCII ticket identifier.
    pub ticket_digest: CtOutput<Sha256>,
    pub ttl_secs: i64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub sink: u8,
}

impl Approval {
    /// Commitment for the delivery verifier. Authenticate the receipt from
    /// the designated sink separately. A challenge alone proves no delivery.
    pub fn alert_pin(&self) -> Result<CtOutput<Sha256>, Denial> {
        if self.ticket_digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidTicket);
        }
        let mut hash = Sha256::new();
        hash.update(b"setjoin.authz.breakglass.alert.v1\0");
        hash.update(self.binding.tenant_id.to_be_bytes());
        hash.update(self.binding.account_id.get().to_be_bytes());
        hash.update(self.binding.generation.0.to_be_bytes());
        hash.update(self.session_id.to_be_bytes());
        hash.update(self.ticket_digest.clone().into_bytes());
        hash.update(self.ttl_secs.to_be_bytes());
        hash.update(self.issued_at.to_be_bytes());
        hash.update(self.expires_at.to_be_bytes());
        hash.update([self.sink]);
        let pin = CtOutput::new(hash.finalize());
        if pin == CtOutput::<Sha256>::new([0; 32].into()) {
            return Err(Denial::InvalidAlert);
        }
        Ok(pin)
    }
}

/// Read under the account's admission lock. Count all active sessions across
/// generations. Only a verified, durable delivery may supply the acknowledgment.
pub struct Inventory {
    pub active_sessions: usize,
    pub approval: Approval,
    pub alert_ack: Option<CtOutput<Sha256>>,
}

pub enum Action<'a> {
    /// None on missing, ambiguous or unavailable inventory.
    Open(Option<&'a Inventory>),
    Check,
}

struct Authority<'a> {
    identity: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    has_global_grants: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn authorize(&self, binding: Binding, user: &UserPrincipal) -> Result<(), Denial> {
        binding.require_direct_user(user)?;
        let tenant = binding.tenant_id;
        let classes = self.classes.ok_or(Denial::Forbidden)?;
        // The union of multiple roles cannot prove that the permission
        // itself is unconfined. One role can also have several assignments.
        if self.identity != (user.user(), user.generation())
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.has_global_grants
            || classes.len() != 1
            || !classes.contains("security")
            || self.permissions.len() > MAX_SCOPES
            || !self.permissions.contains(MANAGE)
            || perm_sod_classes(MANAGE) != ["security"]
            || self.permissions.iter().any(|p| {
                p.len() > MAX_SCOPE_BYTES
                    || p == "users.impersonate"
                    || !perm_sod_classes(p).contains(&"security")
            })
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn ticket_digest(ticket: &str) -> Result<CtOutput<Sha256>, Denial> {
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

struct Session {
    session_id: i64,
    ticket: CtOutput<Sha256>,
    sink_bit: u64,
    issued_at: i64,
    ttl_secs: i64,
    ticket_expires_at: i64,
}

impl Session {
    fn deadline(&self, floor: Policy) -> Result<i64, Denial> {
        self.issued_at
            .checked_add(self.ttl_secs.min(floor.max_ttl_secs))
            .filter(|end| *end <= self.ticket_expires_at)
            .ok_or(Denial::InvalidTime)
    }
}

pub struct AuthzBreakglassAuditPinGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    sessions: Vec<Session>,
}

impl AuthzBreakglassAuditPinGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy {
            max_ttl_secs: MAX_TTL_SECS,
            allowed_sinks: u64::MAX,
        })?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
            sessions: Vec::new(),
        })
    }

    /// Clockless terminal observations only. Success grants no authority.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.terminal = [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.revoked, Denial::Revoked),
            (evidence.disabled, Denial::Disabled),
        ]
        .into_iter()
        .find_map(|(set, reason)| (set || self.terminal == Some(reason)).then_some(reason));
        self.terminal.map_or(Ok(()), Err)
    }

    /// Return the exclusive deadline for this session. Never cache the
    /// result as permission to skip a subsequent check.
    pub fn apply(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        action: Action<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        self.attempt(live, request, action, now, || {
            Authority {
                identity: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                has_global_grants: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(live.binding, user)
        })
    }

    fn attempt(
        &mut self,
        live: Live,
        request: Request<'_>,
        action: Action<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<i64, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.binding, live.evidence)?;
        authorize()?;
        if !live.evidence.eligible {
            return Err(Denial::Forbidden);
        }
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        let floor = Policy {
            max_ttl_secs: self.held_floor.max_ttl_secs.min(live.policy.max_ttl_secs),
            allowed_sinks: self.held_floor.allowed_sinks & live.policy.allowed_sinks,
        };
        floor.validate(self.ceiling)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }

        // Only authenticated, valid observations can tighten the floor.
        // Advance time before reclaiming approvals to prevent resurrection.
        self.held_floor = floor;
        self.last_now = now;
        self.sessions.retain(|s| now < s.ticket_expires_at);
        if !live.audit_enabled {
            return Err(Denial::AuditRequired);
        }
        if request.session_id <= 0 {
            return Err(Denial::Forbidden);
        }
        let ticket = ticket_digest(request.ticket)?;
        for session in &self.sessions {
            let deadline = session.deadline(floor)?;
            if now >= deadline {
                continue;
            }
            if matches!(action, Action::Open(_)) {
                return Err(Denial::AlreadyActive);
            }
            if session.session_id != request.session_id
                || session.ticket != ticket
                || session.ttl_secs != request.ttl_secs
                || session.sink_bit & floor.allowed_sinks == 0
            {
                return Err(Denial::Inactive);
            }
            return Ok(deadline);
        }
        let rows = match action {
            Action::Open(Some(rows)) => rows,
            Action::Open(None) => return Err(Denial::Forbidden),
            Action::Check => return Err(Denial::Inactive),
        };
        self.open(rows, request, ticket, now)
    }

    fn open(
        &mut self,
        rows: &Inventory,
        request: Request<'_>,
        ticket: CtOutput<Sha256>,
        now: i64,
    ) -> Result<i64, Denial> {
        if rows.active_sessions != 0 {
            return Err(Denial::AlreadyActive);
        }
        let approval = &rows.approval;
        if approval.binding != self.binding
            || approval.session_id != request.session_id
            || approval.ticket_digest != ticket
        {
            return Err(Denial::InvalidTicket);
        }
        if !(1..=self.held_floor.max_ttl_secs).contains(&request.ttl_secs)
            || approval.ttl_secs != request.ttl_secs
        {
            return Err(Denial::InvalidTtl);
        }
        if approval.issued_at < 0
            || approval.issued_at > now
            || approval.expires_at > MAX_UNIX_SECONDS
            || approval
                .expires_at
                .checked_sub(approval.issued_at)
                .is_none_or(|age| !(1..=MAX_TTL_SECS).contains(&age))
        {
            return Err(Denial::InvalidTime);
        }
        let sink_bit = 1u64
            .checked_shl(u32::from(approval.sink))
            .filter(|bit| bit & self.held_floor.allowed_sinks != 0)
            .ok_or(Denial::InvalidAlert)?;
        let session = Session {
            session_id: request.session_id,
            ticket,
            sink_bit,
            issued_at: approval.issued_at,
            ttl_secs: request.ttl_secs,
            ticket_expires_at: approval.expires_at,
        };
        let deadline = session.deadline(self.held_floor)?;
        if now >= deadline {
            return Err(Denial::InvalidTime);
        }
        if self
            .sessions
            .iter()
            .any(|s| s.ticket == session.ticket || s.session_id == session.session_id)
        {
            return Err(Denial::Replay);
        }
        if self.sessions.len() >= MAX_RECORDS {
            return Err(Denial::Capacity);
        }
        if rows.alert_ack.as_ref() != Some(&approval.alert_pin()?) {
            return Err(Denial::InvalidAlert);
        }
        self.sessions.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.sessions.push(session);
        Ok(deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use Denial::*;

    const POLICY: Policy = Policy {
        max_ttl_secs: 60,
        allowed_sinks: 0b11,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            account_id: ActorId::new(11).unwrap(),
            generation: Generation(4),
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            evidence: Evidence {
                eligible: true,
                ..Evidence::default()
            },
            policy: POLICY,
            audit_enabled: true,
        }
    }

    fn guard() -> AuthzBreakglassAuditPinGuard {
        AuthzBreakglassAuditPinGuard::new(binding(), POLICY).unwrap()
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            session_id: 23,
            ttl_secs: 30,
            ticket: "INC-123",
        }
    }

    fn inventory(r: Request<'_>, issued_at: i64) -> Inventory {
        let approval = Approval {
            binding: r.binding,
            session_id: r.session_id,
            ticket_digest: CtOutput::new(Sha256::digest(r.ticket.as_bytes())),
            ttl_secs: r.ttl_secs,
            issued_at,
            expires_at: issued_at + 120,
            sink: 0,
        };
        Inventory {
            active_sessions: 0,
            alert_ack: Some(approval.alert_pin().unwrap()),
            approval,
        }
    }

    fn allow() -> Result<(), Denial> {
        Ok(())
    }

    fn user(domain: Option<i64>, generation: Generation, guest: bool, act: bool) -> UserPrincipal {
        UserPrincipal::new(
            binding().account_id,
            guest,
            domain,
            Default::default(),
            Default::default(),
            generation,
            act.then_some(binding().account_id),
            AuditMeta::new("", ""),
        )
    }

    #[test]
    fn only_direct_account_and_one_unconfined_tenant_security_role() {
        let b = binding();
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from([MANAGE.into(), "users.read".into()]);
        let auth = Authority {
            identity: (b.account_id, b.generation),
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            has_global_grants: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let direct = user(Some(7), b.generation, false, false);
        assert_eq!(auth.authorize(b, &direct), Ok(()));
        for other in [
            user(None, b.generation, false, false),
            user(Some(8), b.generation, false, false),
            user(Some(7), Generation(0), false, false),
            user(Some(7), Generation(5), false, false),
            user(Some(7), b.generation, true, false),
            user(Some(7), b.generation, false, true),
            direct.clone().with_agent_grant_id(Some(String::new())),
        ] {
            assert_eq!(auth.authorize(b, &other), Err(Forbidden));
        }
        let other = ActorId::new(12).unwrap();
        assert_eq!(
            auth.authorize(
                Binding {
                    account_id: other,
                    ..b
                },
                &direct
            ),
            Err(Forbidden)
        );
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let audit = BTreeSet::from(["audit".into()]);
        for bad in [
            Authority {
                identity: (other, b.generation),
                ..auth
            },
            Authority {
                identity: (b.account_id, Generation(5)),
                ..auth
            },
            Authority { roles: 0, ..auth },
            Authority { roles: 2, ..auth },
            Authority {
                has_global_grants: true,
                ..auth
            },
            Authority {
                admin_scope: None,
                ..auth
            },
            Authority {
                admin_scope: Some(8),
                ..auth
            },
            Authority {
                unconfined: false,
                ..auth
            },
            Authority {
                classes: None,
                ..auth
            },
            Authority {
                classes: Some(&mixed),
                ..auth
            },
            Authority {
                classes: Some(&audit),
                ..auth
            },
        ] {
            assert_eq!(bad.authorize(b, &direct), Err(Forbidden));
        }
        for p in [
            "users.impersonate",
            "system.config",
            "audit.read",
            "access.*",
            "security.write.extra",
        ] {
            let grants = BTreeSet::from([MANAGE.into(), p.into()]);
            assert_eq!(
                Authority {
                    permissions: &grants,
                    ..auth
                }
                .authorize(b, &direct),
                Err(Forbidden)
            );
        }
        let missing = BTreeSet::from(["security.write".into()]);
        assert_eq!(
            Authority {
                permissions: &missing,
                ..auth
            }
            .authorize(b, &direct),
            Err(Forbidden)
        );
    }

    #[test]
    fn invalid_provisioning_is_refused() {
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert_eq!(
                AuthzBreakglassAuditPinGuard::new(b, POLICY).err(),
                Some(InvalidBinding)
            );
        }
        for policy in [
            Policy {
                max_ttl_secs: 0,
                ..POLICY
            },
            Policy {
                max_ttl_secs: MAX_TTL_SECS + 1,
                ..POLICY
            },
            Policy {
                allowed_sinks: 0,
                ..POLICY
            },
        ] {
            assert_eq!(
                AuthzBreakglassAuditPinGuard::new(binding(), policy).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn foreign_bindings_cannot_latch_or_disclose_state() {
        let mut g = guard();
        let mut l = live();
        l.evidence.quarantined = true;
        l.evidence.revoked = true;
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                account_id: ActorId::new(12).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(5),
                ..binding()
            },
        ] {
            assert_eq!(g.observe(foreign, l.evidence), Err(WrongBinding));
            assert_eq!(
                g.attempt(
                    Live {
                        binding: foreign,
                        ..l
                    },
                    request(),
                    Action::Check,
                    0,
                    allow
                ),
                Err(WrongBinding)
            );
            let r = Request {
                binding: foreign,
                ..request()
            };
            assert_eq!(g.attempt(l, r, Action::Check, 0, allow), Err(WrongBinding));
            assert_eq!(g.terminal, None);
            assert_eq!(g.observe(binding(), l.evidence), Err(Revoked));
            assert_eq!(g.attempt(l, r, Action::Check, 0, allow), Err(WrongBinding));
            g = guard();
        }
    }

    #[test]
    fn terminal_evidence_is_clockless_persistent_and_upgradable() {
        let mut g = guard();
        let mut l = live();
        l.evidence.disabled = true;
        l.evidence.quarantined = true;
        l.policy.max_ttl_secs = 0;
        assert_eq!(
            g.attempt(l, request(), Action::Check, -1, || panic!()),
            Err(Disabled)
        );
        for (evidence, reason) in [
            (
                Evidence {
                    revoked: true,
                    ..l.evidence
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    revoked: true,
                    ..l.evidence
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..l.evidence
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..l.evidence
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..l.evidence
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(binding(), evidence), Err(reason));
            assert_eq!(g.observe(binding(), live().evidence), Err(reason));
            assert_eq!(g.observe(binding(), l.evidence), Err(reason));
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_inventory() {
        let mut g = guard();
        let mut l = live();
        l.evidence.quarantined = true;
        l.policy.allowed_sinks = 0;
        let r = Request {
            ticket: "",
            ..request()
        };
        assert_eq!(
            g.attempt(l, r, Action::Open(None), -1, || Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            g.attempt(l, r, Action::Open(None), -1, allow),
            Err(Quarantined)
        );
        l.evidence.quarantined = false;
        assert_eq!(
            g.attempt(l, r, Action::Open(None), -1, || Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            g.attempt(live(), r, Action::Check, 50, || Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            g.attempt(live(), request(), Action::Check, 0, allow),
            Err(Inactive)
        );
    }

    #[test]
    fn ticket_alphabet_rejects_invisible_changes_and_bounds_work() {
        for bad in [
            "",
            "_A",
            "A-",
            "-0.0",
            "A B",
            "A\u{c}B",
            "A\u{a0}B",
            "A\u{115f}B",
            "A\u{1160}B",
            "A\u{3164}B",
            "A\u{ffa0}B",
            "A\u{fe00}B",
            "A\u{fe0f}B",
            "A\u{e0100}B",
            "A\u{e01ef}B",
        ] {
            assert_eq!(ticket_digest(bad).err(), Some(InvalidTicket));
        }
        assert!(ticket_digest(&"A".repeat(MAX_TICKET_BYTES)).is_ok());
        assert!(ticket_digest(&"A".repeat(MAX_TICKET_BYTES + 1)).is_err());
    }

    #[test]
    fn neither_ticket_nor_alert_can_be_missing_zero_or_substituted() {
        let mut g = guard();
        let r = request();
        let mut rows = inventory(r, 0);
        assert_eq!(
            g.attempt(live(), r, Action::Open(None), 0, allow),
            Err(Forbidden)
        );
        let mut check = |rows: &Inventory| g.attempt(live(), r, Action::Open(Some(rows)), 0, allow);
        rows.alert_ack = None;
        assert_eq!(check(&rows), Err(InvalidAlert));
        rows.alert_ack = Some(CtOutput::new([0; 32].into()));
        assert_eq!(check(&rows), Err(InvalidAlert));
        rows.alert_ack = inventory(r, 1).alert_ack;
        assert_eq!(check(&rows), Err(InvalidAlert));
        rows.alert_ack = inventory(r, 0).alert_ack;
        rows.approval.sink = 1;
        assert_eq!(check(&rows), Err(InvalidAlert));
        rows.approval.sink = 64;
        assert_eq!(check(&rows), Err(InvalidAlert));
        rows.approval.sink = 0;
        rows.approval.ticket_digest = CtOutput::new([0; 32].into());
        assert_eq!(rows.approval.alert_pin().err(), Some(InvalidTicket));
        assert_eq!(check(&rows), Err(InvalidTicket));
        rows.approval.ticket_digest = ticket_digest("inc-123").unwrap();
        assert_eq!(check(&rows), Err(InvalidTicket));
        rows = inventory(r, 0);
        rows.approval.binding.generation = Generation(5);
        assert_eq!(check(&rows), Err(InvalidTicket));
        rows.approval.binding = binding();
        rows.approval.session_id = 24;
        assert_eq!(check(&rows), Err(InvalidTicket));
        rows = inventory(r, 0);
        rows.active_sessions = 1;
        assert_eq!(check(&rows), Err(AlreadyActive));
        rows.active_sessions = 0;
        assert_eq!(check(&rows), Ok(30));
    }

    #[test]
    fn tightening_sticks_across_denials_without_extending_or_reopening() {
        let mut g = guard();
        let r = request();
        let rows = inventory(r, 0);
        let open = || Action::Open(Some(&rows));
        assert_eq!(g.attempt(live(), r, open(), 5, allow), Ok(30));
        assert_eq!(g.attempt(live(), r, open(), 5, allow), Err(AlreadyActive));
        let mut l = live();
        l.audit_enabled = false;
        l.policy.max_ttl_secs = 10;
        assert_eq!(g.attempt(l, r, Action::Check, 6, allow), Err(AuditRequired));
        for changed in [
            Request {
                ticket: "INC-124",
                ..r
            },
            Request {
                session_id: 24,
                ..r
            },
            Request { ttl_secs: 10, ..r },
        ] {
            assert_eq!(
                g.attempt(live(), changed, Action::Check, 8, allow),
                Err(Inactive)
            );
        }
        assert_eq!(g.attempt(live(), r, Action::Check, 9, allow), Ok(10));
        assert_eq!(
            g.attempt(live(), r, Action::Check, 10, allow),
            Err(Inactive)
        );
        assert_eq!(g.attempt(live(), r, open(), 10, allow), Err(InvalidTtl));
        assert_eq!(
            g.attempt(live(), r, Action::Check, 9, allow),
            Err(InvalidTime)
        );
    }

    #[test]
    fn disjoint_intersection_invalid_policy_and_bad_time_leave_state_untouched() {
        let mut g = guard();
        let mut l = live();
        l.policy.allowed_sinks = 1;
        let r = request();
        let rows = inventory(r, 0);
        assert_eq!(g.attempt(l, r, Action::Open(Some(&rows)), 0, allow), Ok(30));
        for (sinks, ttl, now, denial) in [
            (2, 1, 120, InvalidPolicy),
            (0, 1, 120, InvalidPolicy),
            (5, 1, 120, InvalidPolicy),
            (1, 61, 120, InvalidPolicy),
            (1, 0, 120, InvalidPolicy),
            (1, 1, i64::MAX, InvalidTime),
            (1, 1, -1, InvalidTime),
        ] {
            l.policy = Policy {
                allowed_sinks: sinks,
                max_ttl_secs: ttl,
            };
            assert_eq!(g.attempt(l, r, Action::Check, now, allow), Err(denial));
            assert_eq!(g.last_now, 0);
            assert_eq!(g.held_floor.allowed_sinks, 1);
            assert_eq!(g.held_floor.max_ttl_secs, 60);
            assert_eq!(g.sessions.len(), 1);
        }
        assert_eq!(g.attempt(live(), r, Action::Check, 29, allow), Ok(30));
    }

    #[test]
    fn ttl_and_approval_window_are_bounded_and_exclusive() {
        for ttl_secs in [-1, 0, 61, i64::MAX] {
            let r = Request {
                ttl_secs,
                ..request()
            };
            let rows = inventory(r, 0);
            assert_eq!(
                guard().attempt(live(), r, Action::Open(Some(&rows)), 0, allow),
                Err(InvalidTtl)
            );
        }
        let r = request();
        for (start, end, now) in [
            (-1, 50, 0),
            (1, 50, 0),
            (0, 29, 0),
            (0, 60, 30),
            (0, MAX_TTL_SECS + 1, 1),
            (0, i64::MAX, 0),
        ] {
            let mut rows = inventory(r, start);
            rows.approval.expires_at = end;
            rows.alert_ack = Some(rows.approval.alert_pin().unwrap());
            assert_eq!(
                guard().attempt(live(), r, Action::Open(Some(&rows)), now, allow),
                Err(InvalidTime)
            );
        }
    }

    #[test]
    fn withdrawn_sink_cannot_be_restored_by_policy_rollback() {
        let mut g = guard();
        let r = request();
        let rows = inventory(r, 0);
        let open = || Action::Open(Some(&rows));
        let mut l = live();
        l.audit_enabled = false;
        assert_eq!(g.attempt(l, r, open(), 0, allow), Err(AuditRequired));
        assert_eq!(g.attempt(live(), r, open(), 0, allow), Ok(30));
        l.audit_enabled = true;
        l.policy.allowed_sinks = 2;
        assert_eq!(g.attempt(l, r, Action::Check, 1, allow), Err(Inactive));
        assert_eq!(g.attempt(live(), r, Action::Check, 2, allow), Err(Inactive));
    }

    #[test]
    fn full_cache_preserves_unexpired_records_and_reclaims_at_expiry() {
        let mut g = guard();
        let capacity = i64::try_from(MAX_RECORDS).unwrap();
        for now in 0..capacity {
            let ticket = format!("INC-{now}");
            let r = Request {
                ticket: &ticket,
                session_id: now + 1,
                ttl_secs: 1,
                ..request()
            };
            let mut rows = inventory(r, now);
            rows.approval.expires_at = MAX_TTL_SECS;
            rows.alert_ack = Some(rows.approval.alert_pin().unwrap());
            assert_eq!(
                g.attempt(live(), r, Action::Open(Some(&rows)), now, allow),
                Ok(now + 1)
            );
        }
        let r = Request {
            ticket: "FRESH",
            session_id: capacity + 1,
            ..request()
        };
        let rows = inventory(r, capacity);
        assert_eq!(
            g.attempt(live(), r, Action::Open(Some(&rows)), capacity, allow),
            Err(Capacity)
        );
        assert_eq!(g.sessions.len(), MAX_RECORDS);
        let rows = inventory(r, MAX_TTL_SECS);
        assert_eq!(
            g.attempt(live(), r, Action::Open(Some(&rows)), MAX_TTL_SECS, allow),
            Ok(MAX_TTL_SECS + 30)
        );
        assert_eq!(g.sessions.len(), 1);
    }

    #[test]
    fn replay_is_per_ticket_and_session_until_reclamation() {
        let mut g = guard();
        let r = request();
        let rows = inventory(r, 0);
        assert_eq!(
            g.attempt(live(), r, Action::Open(Some(&rows)), 0, allow),
            Ok(30)
        );
        for reused in [
            Request {
                ticket: "INC-124",
                ..r
            },
            Request {
                session_id: 24,
                ..r
            },
        ] {
            let next = inventory(reused, 30);
            assert_eq!(
                g.attempt(live(), reused, Action::Open(Some(&next)), 30, allow),
                Err(Replay)
            );
        }
        let other = Request {
            ticket: "INC-124",
            session_id: 24,
            ..r
        };
        let next = inventory(other, 30);
        assert_eq!(
            g.attempt(live(), other, Action::Open(Some(&next)), 30, allow),
            Ok(60)
        );
        assert_eq!(
            g.attempt(live(), r, Action::Open(Some(&rows)), 120, allow),
            Err(InvalidTime)
        );
        assert_eq!(g.sessions.len(), 1);
        let fresh = inventory(r, 120);
        assert_eq!(
            g.attempt(live(), r, Action::Open(Some(&fresh)), 120, allow),
            Ok(150)
        );
    }
}
