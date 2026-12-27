//! Serialize grants, sign-ins and lifecycle events for one policy generation.
//! The host supplies authoritative evidence and Unix seconds, persists fences
//! and audits, and restores them before serving again or rotates the binding.
//! A successful check passes only this floor. Never expose internal denials.
#![forbid(unsafe_code)]

pub use crate::legacy_auth_block_guard::MAX_EXCEPTION_TTL_SECS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_EXCEPTIONS: usize = 64;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub max_exceptions: usize,
    pub max_ttl_secs: i64,
}

impl Policy {
    fn tighten(self, live: Self) -> Result<Self, Denial> {
        if live.binding != self.binding
            || !(1..=MAX_EXCEPTIONS).contains(&live.max_exceptions)
            || !(1..=MAX_EXCEPTION_TTL_SECS).contains(&live.max_ttl_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding: self.binding,
            max_exceptions: self.max_exceptions.min(live.max_exceptions),
            max_ttl_secs: self.max_ttl_secs.min(live.max_ttl_secs),
        })
    }
}

/// Independent policy signals can arrive together or out of order.
#[derive(Clone, Copy, Default)]
pub struct Status {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
}

/// Resolve eligibility for the exact sealed target on every grant and use.
/// Missing or unverifiable policy is None. Missing eligibility is false.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Option<Policy>,
    pub breakglass_eligible: bool,
}

/// Classify the negotiated mechanism on the server. Never infer Modern
/// from a client name, a missing credential or a failed negotiation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    BasicSMTP,
    BasicIMAP,
    BasicPOP,
    EASBasic,
    EWSBasic,
    ActiveSyncLegacy,
    Modern,
    Unknown,
}

impl Protocol {
    fn legacy(self) -> Result<bool, Denial> {
        match self {
            Self::BasicSMTP
            | Self::BasicIMAP
            | Self::BasicPOP
            | Self::EASBasic
            | Self::EWSBasic
            | Self::ActiveSyncLegacy => Ok(true),
            Self::Modern => Ok(false),
            Self::Unknown => Err(Denial::Blocked),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub protocol: Protocol,
}

/// Keep the original trusted issue time on retries. Replaying an expired
/// approval cannot start another window after its slot has been reclaimed.
#[derive(Clone, Copy)]
pub struct Breakglass {
    pub request: Request,
    pub issued_at: i64,
    pub ttl_secs: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidTtl,
    Capacity,
    AlreadyActive,
    Blocked,
    AuditRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Granted,
    Used,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditEvent {
    pub action: Action,
    pub protocol: Protocol,
    pub at: i64,
    pub issued_at: i64,
    pub expires_at: i64,
}

pub enum AuditOutcome {
    Committed,
    /// Includes timeouts and unknown commit outcomes.
    Unconfirmed,
}

#[derive(Clone, Copy)]
struct User {
    actor: ActorId,
    generation: Generation,
    domain: Option<i64>,
    direct: bool,
}

impl From<&UserPrincipal> for User {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            actor: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl User {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if !self.direct || self.domain != Some(tenant) || self.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    // Store only a fixed-size account-generation fingerprint in the inventory.
    fn fingerprint(self) -> Result<CtOutput<Sha256>, Denial> {
        let hash = Sha256::new()
            .chain_update(b"ca-legacy-auth/subject/v1")
            .chain_update(self.actor.get().to_be_bytes())
            .chain_update(self.generation.0.to_be_bytes())
            .finalize();
        let digest = CtOutput::new(hash);
        if digest == CtOutput::<Sha256>::new([0; 32].into()) {
            return Err(Denial::Forbidden);
        }
        Ok(digest)
    }
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The parity test includes permissions shared with other classes.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

/// Use sealed principals from the same administrative request.
pub struct Approver<'a> {
    pub writer: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

struct Authority<'a> {
    identity: (ActorId, Generation),
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn authorize(
        &self,
        writer: User,
        target: User,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        writer.require_direct_user(tenant)?;
        let [write] = crate::POLICY_WRITE;
        if self.identity != (writer.actor, writer.generation)
            || writer.actor == target.actor
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=256).contains(&self.roles)
            || !self.classes.is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unconfined role cannot widen an OU-only write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::POLICY_WRITE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Exception {
    subject: CtOutput<Sha256>,
    protocol: Protocol,
    issued_at: i64,
    expires_at: i64,
}

impl Exception {
    fn record(
        &self,
        action: Action,
        now: i64,
        audit: impl FnOnce(AuditEvent) -> AuditOutcome,
    ) -> Result<(), Denial> {
        match audit(AuditEvent {
            action,
            protocol: self.protocol,
            at: now,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        }) {
            AuditOutcome::Committed => Ok(()),
            AuditOutcome::Unconfirmed => Err(Denial::AuditRequired),
        }
    }
}

pub struct CaLegacyAuthBlockGuard {
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    exceptions: Vec<Exception>,
}

impl CaLegacyAuthBlockGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            held_floor: Policy {
                binding,
                max_exceptions: MAX_EXCEPTIONS,
                max_ttl_secs: MAX_EXCEPTION_TTL_SECS,
            },
            last_now: 0,
            terminal: None,
            exceptions: Vec::new(),
        })
    }

    /// Clockless policy events. Only terminal signals latch. Success here
    /// never authorizes use, including while quarantined.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.held_floor.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (status.legal_hold, Denial::LegalHold),
            (status.immutable, Denial::Immutable),
            (status.locked, Denial::Locked),
            (status.compromised, Denial::Compromised),
            (status.revoked, Denial::Revoked),
            (status.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                self.exceptions.clear();
                return Err(reason);
            }
        }
        Ok(())
    }

    fn prepare(
        &mut self,
        request: Request,
        live: Live,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<User, Denial>,
    ) -> Result<User, Denial> {
        if request.binding != self.held_floor.binding || live.binding != request.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.binding, live.status)?;
        let user = authorize(request.binding.tenant_id)?;
        user.require_direct_user(request.binding.tenant_id)?;
        let floor = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }

        // A valid tightening survives rejected requests. Apply it to all
        // original issue times before checking capacity or matching a key.
        self.held_floor = floor;
        self.last_now = now;
        self.exceptions.retain_mut(|entry| {
            let Some(cap) = entry.issued_at.checked_add(floor.max_ttl_secs) else {
                return false;
            };
            entry.expires_at = entry.expires_at.min(cap);
            now < entry.expires_at
        });
        // A transient quarantine must not hide a tighter policy or allow
        // an already expired exception to return when quarantine clears.
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }
        Ok(user)
    }

    /// Commit the exact exception and its audit in the callback. Never
    /// replace a live exception or extend its deadline on retry.
    pub fn grant(
        &mut self,
        approver: Approver<'_>,
        target: &UserPrincipal,
        live: Live,
        grant: Breakglass,
        now: i64,
        audit: impl FnOnce(AuditEvent) -> AuditOutcome,
    ) -> Result<(), Denial> {
        self.issue(
            live,
            grant,
            now,
            |tenant| {
                let admin = approver.admin;
                let target = User::from(target);
                Authority {
                    identity: (admin.actor(), admin.generation()),
                    admin_scope: admin.enforced_domain_scope(),
                    unconfined: admin.is_unconfined(),
                    roles: admin.role_group_ids().len(),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
                .authorize(approver.writer.into(), target, tenant, |keys| {
                    admin.global_any(keys)
                })?;
                Ok(target)
            },
            audit,
        )
    }

    fn issue(
        &mut self,
        live: Live,
        grant: Breakglass,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<User, Denial>,
        audit: impl FnOnce(AuditEvent) -> AuditOutcome,
    ) -> Result<(), Denial> {
        let user = self.prepare(grant.request, live, now, authorize)?;
        let protocol = grant.request.protocol;
        if !protocol.legacy()? || !live.breakglass_eligible {
            return Err(Denial::Blocked);
        }
        if !(1..=self.held_floor.max_ttl_secs).contains(&grant.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        if !(0..=now).contains(&grant.issued_at) {
            return Err(Denial::InvalidClock);
        }
        let expires_at = grant
            .issued_at
            .checked_add(grant.ttl_secs)
            .filter(|end| *end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        if now >= expires_at {
            return Err(Denial::Blocked);
        }
        let subject = user.fingerprint()?;
        if self.find(&subject, protocol).is_some() {
            return Err(Denial::AlreadyActive);
        }
        if self.exceptions.len() >= self.held_floor.max_exceptions {
            return Err(Denial::Capacity);
        }
        self.exceptions
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        let entry = Exception {
            subject,
            protocol,
            issued_at: grant.issued_at,
            expires_at,
        };
        entry.record(Action::Granted, now, audit)?;
        self.exceptions.push(entry);
        Ok(())
    }

    fn find(&self, subject: &CtOutput<Sha256>, protocol: Protocol) -> Option<&Exception> {
        self.exceptions
            .iter()
            .find(|e| e.protocol == protocol && e.subject == *subject)
    }

    /// Require a direct sign-in and a committed audit for each legacy use.
    /// Modern sign-ins still require a valid policy and lifecycle evidence.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        request: Request,
        now: i64,
        audit: impl FnOnce(AuditEvent) -> AuditOutcome,
    ) -> Result<(), Denial> {
        self.check(user, live, request, now, audit)
    }

    fn check(
        &mut self,
        user: impl Into<User>,
        live: Live,
        request: Request,
        now: i64,
        audit: impl FnOnce(AuditEvent) -> AuditOutcome,
    ) -> Result<(), Denial> {
        let user = self.prepare(request, live, now, |_| Ok(user.into()))?;
        if !request.protocol.legacy()? {
            return Ok(());
        }
        // Never choose arbitrary survivors when the count limit falls.
        if !live.breakglass_eligible || self.exceptions.len() > self.held_floor.max_exceptions {
            return Err(Denial::Blocked);
        }
        self.find(&user.fingerprint()?, request.protocol)
            .ok_or(Denial::Blocked)?
            .record(Action::Used, now, audit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        policy_id: 11,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        binding: BINDING,
        max_exceptions: MAX_EXCEPTIONS,
        max_ttl_secs: MAX_EXCEPTION_TTL_SECS,
    };
    const LEGACY: [Protocol; 6] = [
        Protocol::BasicSMTP,
        Protocol::BasicIMAP,
        Protocol::BasicPOP,
        Protocol::EASBasic,
        Protocol::EWSBasic,
        Protocol::ActiveSyncLegacy,
    ];
    const REQUEST: Request = Request {
        binding: BINDING,
        protocol: Protocol::BasicIMAP,
    };
    const GRANT: Breakglass = Breakglass {
        request: REQUEST,
        issued_at: 0,
        ttl_secs: 60,
    };

    fn live() -> Live {
        Live {
            binding: BINDING,
            policy: Some(POLICY),
            status: Status::default(),
            breakglass_eligible: true,
        }
    }

    fn guard() -> CaLegacyAuthBlockGuard {
        CaLegacyAuthBlockGuard::new(BINDING).unwrap()
    }

    fn user(id: i64) -> User {
        User {
            actor: ActorId::new(id).unwrap(),
            generation: Generation(5),
            domain: Some(BINDING.tenant_id),
            direct: true,
        }
    }

    fn committed(_: AuditEvent) -> AuditOutcome {
        AuditOutcome::Committed
    }

    fn unexpected(_: AuditEvent) -> AuditOutcome {
        panic!("unexpected audit")
    }

    fn approve(_: i64) -> Result<User, Denial> {
        Ok(user(1))
    }

    #[test]
    fn binding_precedes_observation_authorization_and_all_latches() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                policy_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                CaLegacyAuthBlockGuard::new(bad),
                Err(Denial::BindingMismatch)
            ));
        }
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                policy_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let mut evidence = live();
            evidence.status.compromised = true;
            evidence.status.quarantined = true;
            let request = Request {
                binding: foreign,
                ..REQUEST
            };
            let mismatch = Err(Denial::BindingMismatch);
            for latched in [false, true] {
                assert_eq!(g.observe(foreign, evidence.status), mismatch);
                assert_eq!(
                    g.issue(
                        evidence,
                        Breakglass { request, ..GRANT },
                        0,
                        |_| panic!("foreign approval"),
                        unexpected
                    ),
                    mismatch
                );
                assert_eq!(g.check(user(1), evidence, request, 0, unexpected), mismatch);
                assert_eq!(
                    g.check(
                        user(1),
                        Live {
                            binding: foreign,
                            ..evidence
                        },
                        REQUEST,
                        0,
                        unexpected
                    ),
                    mismatch
                );
                assert_eq!(g.terminal.is_some(), latched);
                assert_eq!(
                    g.observe(BINDING, evidence.status),
                    Err(Denial::Compromised)
                );
            }
        }
    }

    #[test]
    fn terminal_priority_survives_outages_and_upgrades_without_clock() {
        let mut g = guard();
        g.issue(live(), GRANT, 0, approve, committed).unwrap();
        let mut evidence = Live {
            policy: None,
            ..live()
        };
        for (status, reason) in [
            (
                Status {
                    disabled: true,
                    ..Status::default()
                },
                Denial::Disabled,
            ),
            (
                Status {
                    revoked: true,
                    ..Status::default()
                },
                Denial::Revoked,
            ),
            (
                Status {
                    compromised: true,
                    revoked: true,
                    ..Status::default()
                },
                Denial::Compromised,
            ),
            (
                Status {
                    locked: true,
                    ..Status::default()
                },
                Denial::Locked,
            ),
            (
                Status {
                    immutable: true,
                    ..Status::default()
                },
                Denial::Immutable,
            ),
            (
                Status {
                    legal_hold: true,
                    ..Status::default()
                },
                Denial::LegalHold,
            ),
        ] {
            evidence.status = Status {
                quarantined: true,
                ..status
            };
            assert_eq!(
                g.issue(
                    evidence,
                    GRANT,
                    i64::MAX,
                    |_| panic!("terminal approval"),
                    unexpected
                ),
                Err(reason)
            );
            assert!(g.exceptions.is_empty());
            assert_eq!(g.observe(BINDING, Status::default()), Err(reason));
            assert_eq!(
                g.check(user(1), live(), REQUEST, 0, unexpected),
                Err(reason)
            );
        }
        assert_eq!(
            g.observe(
                BINDING,
                Status {
                    compromised: true,
                    ..Status::default()
                }
            ),
            Err(Denial::LegalHold)
        );
    }

    #[test]
    fn authorization_precedes_transient_denials_and_cannot_advance_state_on_failure() {
        let mut g = guard();
        let mut evidence = live();
        evidence.status.quarantined = true;
        let denied = Err(Denial::Forbidden);
        for snapshot in [
            evidence,
            Live {
                policy: None,
                ..live()
            },
            live(),
        ] {
            assert_eq!(
                g.issue(
                    snapshot,
                    GRANT,
                    i64::MAX,
                    |_| Err(Denial::Forbidden),
                    unexpected
                ),
                denied
            );
            for bad in [
                User {
                    direct: false,
                    ..user(1)
                },
                User {
                    domain: None,
                    ..user(1)
                },
                User {
                    domain: Some(8),
                    ..user(1)
                },
                User {
                    generation: Generation(0),
                    ..user(1)
                },
            ] {
                assert_eq!(g.check(bad, snapshot, REQUEST, -1, unexpected), denied);
                assert_eq!(
                    g.issue(snapshot, GRANT, 10, |_| Ok(bad), unexpected),
                    denied
                );
            }
        }
        assert_eq!(
            g.issue(evidence, GRANT, 0, approve, unexpected),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            g.check(user(1), evidence, REQUEST, 0, unexpected),
            Err(Denial::Quarantined)
        );
        assert_eq!(g.last_now, 0);
        assert!(g.exceptions.is_empty());
        assert_eq!(g.issue(live(), GRANT, 0, approve, committed), Ok(()));
    }

    #[test]
    fn quarantine_recovers_but_cannot_restore_a_shortened_window() {
        let mut g = guard();
        g.issue(live(), GRANT, 0, approve, committed).unwrap();
        let mut snapshot = live();
        snapshot.status.quarantined = true;
        snapshot.policy = Some(Policy {
            max_ttl_secs: 10,
            ..POLICY
        });
        assert_eq!(
            g.issue(snapshot, GRANT, 9, |_| Err(Denial::Forbidden), unexpected),
            Err(Denial::Forbidden)
        );
        assert_eq!(g.last_now, 0);
        assert_eq!(g.held_floor.max_ttl_secs, MAX_EXCEPTION_TTL_SECS);
        assert_eq!(
            g.check(user(1), snapshot, REQUEST, 9, unexpected),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            g.check(user(1), live(), REQUEST, 8, unexpected),
            Err(Denial::InvalidClock)
        );
        assert_eq!(g.check(user(1), live(), REQUEST, 9, committed), Ok(()));
        assert_eq!(
            g.check(user(1), live(), REQUEST, 10, unexpected),
            Err(Denial::Blocked)
        );
    }

    #[test]
    fn exceptions_are_exact_per_subject_generation_and_protocol() {
        for protocol in LEGACY {
            let mut g = guard();
            let request = Request {
                protocol,
                ..REQUEST
            };
            let blocked = Err(Denial::Blocked);
            assert_eq!(g.check(user(1), live(), request, 0, unexpected), blocked);
            let grant = Breakglass { request, ..GRANT };
            let ineligible = Live {
                breakglass_eligible: false,
                ..live()
            };
            assert_eq!(g.issue(ineligible, grant, 0, approve, unexpected), blocked);
            g.issue(live(), grant, 0, approve, committed).unwrap();
            assert_eq!(
                g.check(user(1), ineligible, request, 0, unexpected),
                blocked
            );
            for wrong in [
                user(2),
                User {
                    generation: Generation(6),
                    ..user(1)
                },
            ] {
                assert_eq!(g.check(wrong, live(), request, 0, unexpected), blocked);
            }
            for other in LEGACY {
                if other != protocol {
                    assert_eq!(
                        g.check(
                            user(1),
                            live(),
                            Request {
                                protocol: other,
                                ..REQUEST
                            },
                            0,
                            unexpected
                        ),
                        blocked
                    );
                }
            }
            assert_eq!(g.check(user(1), live(), request, 0, committed), Ok(()));
            assert_eq!(g.check(user(1), live(), request, 59, committed), Ok(()));
            assert_eq!(g.check(user(1), live(), request, 60, unexpected), blocked);
            assert_eq!(g.issue(live(), grant, 60, approve, unexpected), blocked);
            assert_eq!(
                g.check(user(1), live(), request, 59, unexpected),
                Err(Denial::InvalidClock)
            );
        }
    }

    #[test]
    fn only_known_modern_signins_pass_without_an_exception() {
        let mut g = guard();
        for protocol in [Protocol::Modern, Protocol::Unknown] {
            let request = Request {
                protocol,
                ..REQUEST
            };
            assert_eq!(
                g.issue(
                    live(),
                    Breakglass { request, ..GRANT },
                    0,
                    approve,
                    unexpected
                ),
                Err(Denial::Blocked)
            );
            let expected = if protocol == Protocol::Modern {
                Ok(())
            } else {
                Err(Denial::Blocked)
            };
            assert_eq!(g.check(user(1), live(), request, 0, unexpected), expected);
        }
    }

    #[test]
    fn grant_and_use_require_confirmed_audit_and_never_refresh_the_window() {
        let mut g = guard();
        let unconfirmed = |_| AuditOutcome::Unconfirmed;
        assert_eq!(
            g.issue(live(), GRANT, 0, approve, unconfirmed),
            Err(Denial::AuditRequired)
        );
        assert_eq!(
            g.check(user(1), live(), REQUEST, 0, unexpected),
            Err(Denial::Blocked)
        );
        g.issue(live(), GRANT, 1, approve, |event| {
            assert_eq!(
                event,
                AuditEvent {
                    action: Action::Granted,
                    protocol: REQUEST.protocol,
                    issued_at: 0,
                    at: 1,
                    expires_at: 60,
                }
            );
            AuditOutcome::Committed
        })
        .unwrap();
        assert_eq!(
            g.check(user(1), live(), REQUEST, 2, unconfirmed),
            Err(Denial::AuditRequired)
        );
        assert_eq!(
            g.issue(
                live(),
                Breakglass {
                    issued_at: 5,
                    ..GRANT
                },
                5,
                approve,
                unexpected
            ),
            Err(Denial::AlreadyActive)
        );
        g.check(user(1), live(), REQUEST, 10, |event| {
            assert_eq!(
                event,
                AuditEvent {
                    action: Action::Used,
                    protocol: REQUEST.protocol,
                    issued_at: 0,
                    at: 10,
                    expires_at: 60,
                }
            );
            AuditOutcome::Committed
        })
        .unwrap();
    }

    #[test]
    fn malformed_policy_and_clock_cannot_poison_either_fence() {
        let mut g = guard();
        g.issue(live(), GRANT, 0, approve, committed).unwrap();
        let tight = Policy {
            max_exceptions: 1,
            max_ttl_secs: 1,
            ..POLICY
        };
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    policy_id: 12,
                    ..BINDING
                },
                ..tight
            }),
            Some(Policy {
                max_exceptions: 0,
                ..tight
            }),
            Some(Policy {
                max_exceptions: MAX_EXCEPTIONS + 1,
                ..tight
            }),
            Some(Policy {
                max_exceptions: usize::MAX,
                ..tight
            }),
            Some(Policy {
                max_ttl_secs: 0,
                ..tight
            }),
            Some(Policy {
                max_ttl_secs: MAX_EXCEPTION_TTL_SECS + 1,
                ..tight
            }),
            Some(Policy {
                max_ttl_secs: i64::MAX,
                ..tight
            }),
        ] {
            assert_eq!(
                g.check(user(1), Live { policy, ..live() }, REQUEST, 80, unexpected),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MIN, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let snapshot = Live {
                policy: Some(tight),
                ..live()
            };
            assert_eq!(
                g.issue(snapshot, GRANT, now, approve, unexpected),
                Err(Denial::InvalidClock)
            );
            assert_eq!(
                g.check(user(1), snapshot, REQUEST, now, unexpected),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(g.held_floor.max_ttl_secs, MAX_EXCEPTION_TTL_SECS);
        assert_eq!(g.held_floor.max_exceptions, MAX_EXCEPTIONS);
        assert_eq!(g.last_now, 0);
        assert_eq!(g.check(user(1), live(), REQUEST, 59, committed), Ok(()));
    }

    #[test]
    fn rejects_invalid_grant_windows_without_clamping() {
        let mut g = guard();
        for ttl_secs in [i64::MIN, -1, 0, MAX_EXCEPTION_TTL_SECS + 1, i64::MAX] {
            assert_eq!(
                g.issue(
                    live(),
                    Breakglass { ttl_secs, ..GRANT },
                    0,
                    approve,
                    unexpected
                ),
                Err(Denial::InvalidTtl)
            );
        }
        for issued_at in [-1, 1, i64::MAX] {
            assert_eq!(
                g.issue(
                    live(),
                    Breakglass { issued_at, ..GRANT },
                    0,
                    approve,
                    unexpected
                ),
                Err(Denial::InvalidClock)
            );
        }
        let last = MAX_UNIX_SECONDS - MAX_EXCEPTION_TTL_SECS;
        let grant = Breakglass {
            issued_at: last,
            ttl_secs: MAX_EXCEPTION_TTL_SECS,
            ..GRANT
        };
        assert_eq!(
            g.issue(
                live(),
                Breakglass {
                    issued_at: last + 1,
                    ..grant
                },
                last + 1,
                approve,
                unexpected
            ),
            Err(Denial::InvalidClock)
        );
        g.issue(live(), grant, last + 1, approve, committed)
            .unwrap();
        assert_eq!(
            g.check(user(1), live(), REQUEST, MAX_UNIX_SECONDS, unexpected),
            Err(Denial::Blocked)
        );
    }

    #[test]
    fn tightening_on_a_denied_request_survives_relaxation_and_reclaims_only_expired_keys() {
        let mut g = guard();
        g.issue(live(), GRANT, 0, approve, committed).unwrap();
        let second = Breakglass {
            issued_at: 5,
            ..GRANT
        };
        g.issue(live(), second, 5, |_| Ok(user(2)), committed)
            .unwrap();
        let tight = Live {
            policy: Some(Policy {
                max_exceptions: 1,
                max_ttl_secs: 10,
                ..POLICY
            }),
            ..live()
        };
        let blocked = Err(Denial::Blocked);
        assert_eq!(g.check(user(1), tight, REQUEST, 6, unexpected), blocked);
        assert_eq!(g.check(user(2), live(), REQUEST, 9, unexpected), blocked);
        assert_eq!(g.check(user(1), live(), REQUEST, 10, unexpected), blocked);
        g.check(user(2), live(), REQUEST, 10, |event| {
            assert_eq!(event.expires_at, 15);
            AuditOutcome::Committed
        })
        .unwrap();
        assert_eq!(
            g.issue(live(), GRANT, 10, approve, unexpected),
            Err(Denial::InvalidTtl)
        );
        let new = Breakglass {
            issued_at: 10,
            ttl_secs: 10,
            ..GRANT
        };
        assert_eq!(
            g.issue(live(), new, 10, approve, unexpected),
            Err(Denial::Capacity)
        );
        assert_eq!(g.check(user(2), live(), REQUEST, 15, unexpected), blocked);
        assert_eq!(g.issue(live(), new, 15, approve, committed), Ok(()));
        assert_eq!(g.check(user(1), live(), REQUEST, 20, unexpected), blocked);
    }

    #[test]
    fn full_inventory_never_evicts_live_entries_or_confuses_protocols() {
        let mut g = guard();
        let smtp = Request {
            protocol: Protocol::BasicSMTP,
            ..REQUEST
        };
        let grant = Breakglass {
            request: smtp,
            ttl_secs: 1,
            ..GRANT
        };
        g.issue(live(), grant, 0, approve, committed).unwrap();
        for id in 1..MAX_EXCEPTIONS {
            g.issue(
                live(),
                GRANT,
                0,
                |_| Ok(user(i64::try_from(id).unwrap())),
                committed,
            )
            .unwrap();
        }
        assert_eq!(g.exceptions.len(), MAX_EXCEPTIONS);
        assert_eq!(
            g.issue(live(), GRANT, 0, |_| Ok(user(1000)), unexpected),
            Err(Denial::Capacity)
        );
        assert_eq!(
            g.issue(live(), GRANT, 0, approve, unexpected),
            Err(Denial::AlreadyActive)
        );
        assert_eq!(
            g.check(user(1), live(), smtp, 1, unexpected),
            Err(Denial::Blocked)
        );
        assert_eq!(g.check(user(1), live(), REQUEST, 1, committed), Ok(()));
        assert_eq!(
            g.issue(live(), GRANT, 1, |_| Ok(user(1000)), committed),
            Ok(())
        );
    }

    #[test]
    fn security_permissions_match_the_complete_canonical_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS);
    }

    #[test]
    fn only_a_distinct_direct_security_writer_with_exact_scope_can_grant() {
        let writer = user(2);
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["access.policy_write".into()]);
        let base = Authority {
            identity: (writer.actor, writer.generation),
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let denied = Err(Denial::Forbidden);
        assert_eq!(base.authorize(writer, user(1), 7, |_| false), Ok(()));
        assert_eq!(base.authorize(writer, writer, 7, |_| true), denied);
        for bad in [
            user(3),
            User {
                domain: None,
                ..writer
            },
            User {
                domain: Some(8),
                ..writer
            },
            User {
                direct: false,
                ..writer
            },
            User {
                generation: Generation(4),
                ..writer
            },
            User {
                generation: Generation(0),
                ..writer
            },
        ] {
            assert_eq!(base.authorize(bad, user(1), 7, |_| true), denied);
        }
        for invalid in [
            Authority {
                admin_scope: Some(8),
                ..base
            },
            Authority {
                unconfined: false,
                ..base
            },
            Authority { roles: 0, ..base },
            Authority { roles: 257, ..base },
            Authority {
                classes: None,
                ..base
            },
        ] {
            assert_eq!(invalid.authorize(writer, user(1), 7, |_| true), denied);
        }
        for scoped in [
            Authority {
                admin_scope: None,
                ..base
            },
            Authority { roles: 2, ..base },
        ] {
            assert_eq!(scoped.authorize(writer, user(1), 7, |_| false), denied);
            assert_eq!(
                scoped.authorize(writer, user(1), 7, |keys| keys == crate::POLICY_WRITE),
                Ok(())
            );
        }
        for wrong in [
            BTreeSet::new(),
            BTreeSet::from(["Security".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            let auth = Authority {
                classes: Some(&wrong),
                ..base
            };
            assert_eq!(auth.authorize(writer, user(1), 7, |_| true), denied);
        }
        for wrong in [
            BTreeSet::from(["security.write".into()]),
            BTreeSet::from(["access.policy_write".into(), "users.impersonate".into()]),
            BTreeSet::from(["access.policy_write".into(), "audit.read".into()]),
            BTreeSet::from([
                "access.policy_write".into(),
                "access.policy_write.extra".into(),
            ]),
        ] {
            let auth = Authority {
                permissions: &wrong,
                ..base
            };
            assert_eq!(auth.authorize(writer, user(1), 7, |_| true), denied);
        }
        let all = SECURITY_PERMISSIONS
            .iter()
            .copied()
            .map(String::from)
            .collect();
        let auth = Authority {
            permissions: &all,
            ..base
        };
        assert_eq!(auth.authorize(writer, user(1), 7, |_| false), Ok(()));
    }
}
