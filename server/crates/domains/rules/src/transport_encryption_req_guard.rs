//! Offline admission for a complete replacement of one rule's encryption action.
//! Serialize checks with lifecycle changes under the publication lock. Restore
//! the guard's restrictions, fences, clock and replay history before reuse.
//! Publish only the checked replacement against the same locked revision, with
//! durable audit and a new generation. Never merge independently checked edits.
//!
//! Supply the stored mandate and independent approvals from trusted storage.
//! At delivery enforce every required layer without opportunistic fallback.
//! Exceptions apply only to exact final recipient domains, never an entire
//! mixed envelope. This guard does not verify sockets or recipient certificates.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
pub use crate::transport_tls_route_pin_guard::{TLS_1_2, TLS_1_3};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;
use std::net::IpAddr;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_REPLAYS: usize = 256;

// Each bit denotes a complete plan. Permitting either layer individually
// does not implicitly approve a third plan or a plaintext fallback.
pub const TLS_ONLY: u8 = 1;
pub const SMIME_ONLY: u8 = 2;
pub const TLS_AND_SMIME: u8 = 4;

// TLS families refer to authenticated AEAD suites only. CBC compatibility
// is confined to S/MIME, as in encrypt_policy_gate.
pub const AES_256_GCM: u8 = 1;
pub const CHACHA20_POLY1305: u8 = 2;
pub const AES_256_CBC: u8 = 4;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub allowed_modes: u8,
    pub allowed_tls_ciphers: u8,
    pub allowed_smime_ciphers: u8,
    pub minimum_tls_version: u16,
    pub allow_plaintext_bypass: bool,
    pub max_bypass_domains: usize,
    pub max_ttl_seconds: i64,
}

fn nonempty_subset(mask: u8, allowed: u8) -> bool {
    mask != 0 && mask & !allowed == 0
}

impl Limits {
    /// Hard bounds. Both cipher policies must be specified even when one
    /// layer is currently unused.
    pub const MAX: Self = Self {
        allowed_modes: TLS_ONLY | SMIME_ONLY | TLS_AND_SMIME,
        allowed_tls_ciphers: AES_256_GCM | CHACHA20_POLY1305,
        allowed_smime_ciphers: AES_256_GCM | AES_256_CBC,
        minimum_tls_version: TLS_1_2,
        allow_plaintext_bypass: true,
        max_bypass_domains: MAX_DOMAINS,
        max_ttl_seconds: 86_400,
    };

    fn validate(self, ceiling: Self) -> Result<Self, Denial> {
        if !nonempty_subset(self.allowed_modes, ceiling.allowed_modes)
            || !nonempty_subset(self.allowed_tls_ciphers, ceiling.allowed_tls_ciphers)
            || !nonempty_subset(self.allowed_smime_ciphers, ceiling.allowed_smime_ciphers)
            || !matches!(self.minimum_tls_version, TLS_1_2 | TLS_1_3)
            || self.minimum_tls_version < ceiling.minimum_tls_version
            || (self.allow_plaintext_bypass && !ceiling.allow_plaintext_bypass)
            || self.max_bypass_domains > ceiling.max_bypass_domains
            || !(1..=ceiling.max_ttl_seconds).contains(&self.max_ttl_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, other: Self) -> Result<Self, Denial> {
        Self {
            allowed_modes: self.allowed_modes & other.allowed_modes,
            allowed_tls_ciphers: self.allowed_tls_ciphers & other.allowed_tls_ciphers,
            allowed_smime_ciphers: self.allowed_smime_ciphers & other.allowed_smime_ciphers,
            minimum_tls_version: self.minimum_tls_version.max(other.minimum_tls_version),
            allow_plaintext_bypass: self.allow_plaintext_bypass && other.allow_plaintext_bypass,
            max_bypass_domains: self.max_bypass_domains.min(other.max_bypass_domains),
            max_ttl_seconds: self.max_ttl_seconds.min(other.max_ttl_seconds),
        }
        .validate(self)
    }
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub limits: Limits,
    /// Independent approvals, never inferred from the rule. Start with
    /// an empty list only when bypass is off. To suspend existing approvals
    /// within a generation, turn off the switch while retaining the list.
    pub approved_bypass_domains: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Tls {
    pub minimum_version: u16,
    pub ciphers: u8,
}

/// Some always means mandatory. Signing alone and opportunistic STARTTLS
/// confer no protection here. Reject unknown actions before projection.
#[derive(Clone, Copy)]
pub struct Requirement {
    pub enabled: bool,
    pub tls: Option<Tls>,
    pub smime_ciphers: Option<u8>,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy<'a>>,
    pub current: Option<Requirement>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub proposed: Requirement,
    /// Complete replacement list and independent pre-filter count.
    pub bypass_domains: &'a [&'a str],
    pub bypass_count: usize,
    /// Server-issued digest bound to this revision, session, exact change
    /// and immutable validity interval. Times are UTC Unix seconds.
    pub operation_sha256: [u8; 32],
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    pub at: i64,
    pub mode: u8,
    pub bypass_count: usize,
}

pub enum AuditOutcome {
    Confirmed,
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Disabled,
    Revoked,
    Forbidden,
    Quarantined,
    InvalidClock,
    InvalidPolicy,
    InvalidInventory,
    InvalidRequest,
    Downgrade,
    BypassDenied,
    Replay,
    Capacity,
    AuditRequired,
}

// System column (including shared reads) of admin-identity's private
// PERM_CLASSES. The parity test checks this subset against the issuer.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_pipeline: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        let [permission] = PIPELINE;
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            // Do not splice an OU-only grant onto another unrestricted role.
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_pipeline
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global_pipeline: admin.global_any(&PIPELINE),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

fn contains(domains: &[&str], name: &str) -> bool {
    domains.iter().any(|d| d.eq_ignore_ascii_case(name))
}

fn valid_domains(tenant: i64, domains: &[&str]) -> bool {
    if domains.len() > MAX_DOMAINS {
        return false;
    }
    for (i, &name) in domains.iter().enumerate() {
        // Exclude literal and mapped IPv4 first. The shared ASCII DNS
        // grammar excludes IPv6, numeric aliases, escapes and invisible
        // characters before authz applies url::Host::parse semantics.
        if name.len() > 253
            || name
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.to_canonical().is_ipv4())
            || DomainPolicy::new(tenant, &[DomainRule::Exact(name)], &[], &[]).is_err()
            || domains.iter().take(i).any(|d| d.eq_ignore_ascii_case(name))
        {
            return false;
        }
    }
    true
}

impl Policy<'_> {
    fn validate(self, binding: Binding, ceiling: Limits) -> Result<(), Denial> {
        self.limits.validate(ceiling)?;
        if self.binding != binding
            || (self.limits.allow_plaintext_bypass && self.approved_bypass_domains.is_empty())
            || !valid_domains(binding.tenant_id, self.approved_bypass_domains)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

struct Floor<'a> {
    limits: Limits,
    domains: Vec<&'a str>,
}

impl Floor<'_> {
    fn tighten(&mut self, live: Policy<'_>, ceiling: Policy<'_>) -> Result<(), Denial> {
        live.validate(ceiling.binding, ceiling.limits)?;
        let limits = self.limits.intersect(live.limits)?;
        let approved = live.approved_bypass_domains;
        // Reject accidental loss of the complete approval set, even when
        // the same snapshot also switches bypass off.
        if approved
            .iter()
            .any(|d| !contains(ceiling.approved_bypass_domains, d))
            || (!self.domains.is_empty() && !self.domains.iter().any(|d| contains(approved, d)))
        {
            return Err(Denial::InvalidPolicy);
        }
        self.domains.retain(|d| contains(approved, d));
        self.limits = limits;
        Ok(())
    }

    fn check_bypasses(&self, request: &Request<'_>) -> Result<(), Denial> {
        if request.bypass_count != request.bypass_domains.len() {
            return Err(Denial::InvalidInventory);
        }
        if request.bypass_count > self.limits.max_bypass_domains
            || (request.bypass_count != 0 && !self.limits.allow_plaintext_bypass)
            || !valid_domains(request.binding.tenant_id, request.bypass_domains)
            || request
                .bypass_domains
                .iter()
                .any(|d| !contains(&self.domains, d))
        {
            return Err(Denial::BypassDenied);
        }
        Ok(())
    }
}

impl Requirement {
    fn mode(self, limits: Limits) -> Option<u8> {
        let mode = match (self.tls, self.smime_ciphers) {
            (Some(_), Some(_)) => TLS_AND_SMIME,
            (Some(_), None) => TLS_ONLY,
            (None, Some(_)) => SMIME_ONLY,
            (None, None) => return None,
        };
        if !self.enabled
            || mode & limits.allowed_modes == 0
            || self.tls.is_some_and(|tls| {
                !matches!(tls.minimum_version, TLS_1_2 | TLS_1_3)
                    || tls.minimum_version < limits.minimum_tls_version
                    || !nonempty_subset(tls.ciphers, limits.allowed_tls_ciphers)
            })
            || self
                .smime_ciphers
                .is_some_and(|c| !nonempty_subset(c, limits.allowed_smime_ciphers))
        {
            return None;
        }
        Some(mode)
    }

    fn check_replacement(self, current: Requirement, limits: Limits) -> Result<u8, Denial> {
        // A new floor may require remediation of the stored rule. Validate
        // its shape independently, then preserve every existing mandate.
        current.mode(Limits::MAX).ok_or(Denial::InvalidInventory)?;
        let mode = self.mode(limits).ok_or(Denial::Downgrade)?;
        if let Some(old) = current.tls {
            let new = self.tls.ok_or(Denial::Downgrade)?;
            if new.minimum_version < old.minimum_version
                || !nonempty_subset(new.ciphers, old.ciphers)
            {
                return Err(Denial::Downgrade);
            }
        }
        if let Some(old) = current.smime_ciphers {
            if !self
                .smime_ciphers
                .is_some_and(|new| nonempty_subset(new, old))
            {
                return Err(Denial::Downgrade);
            }
        }
        Ok(mode)
    }
}

struct Replay {
    key: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct Guard<'a> {
    ceiling: Policy<'a>,
    held_floor: Floor<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    replays: Vec<Replay>,
}

impl<'a> Guard<'a> {
    pub fn new(binding: Binding, ceiling: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(binding, Limits::MAX)?;
        let mut domains = Vec::new();
        domains
            .try_reserve_exact(ceiling.approved_bypass_domains.len())
            .map_err(|_| Denial::Capacity)?;
        domains.extend_from_slice(ceiling.approved_bypass_domains);
        Ok(Self {
            ceiling,
            held_floor: Floor {
                limits: ceiling.limits,
                domains,
            },
            terminal: None,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Clockless lifecycle feed. A stronger stop supersedes any earlier
    /// stop. Quarantine is reversible and visible only after authorization.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.disabled, Denial::Disabled),
            (live.revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply fresh sealed principals from one request and trusted Unix
    /// seconds. An uncertain audit consumes the operation but denies the edit.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        audit: impl FnOnce(Audit) -> AuditOutcome,
    ) -> Result<(), Denial> {
        self.evaluate_with(
            live,
            request,
            now,
            |tenant| authorize(user, admin, tenant),
            audit,
        )
    }

    fn evaluate_with(
        &mut self,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
        audit: impl FnOnce(Audit) -> AuditOutcome,
    ) -> Result<(), Denial> {
        if request.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.ceiling.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        self.held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?, self.ceiling)?;
        // A valid tightening survives a refused edit. Never reclaim a key
        // without committing the clock that made its proof expire.
        self.last_now = now;
        self.replays.retain(|r| r.expires_at > now);

        let limits = self.held_floor.limits;
        let key = CtOutput::<Sha256>::new(request.operation_sha256.into());
        if key == CtOutput::new([0; 32].into())
            || !(0..=now).contains(&request.issued_at)
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
            || request
                .expires_at
                .checked_sub(request.issued_at)
                .is_none_or(|ttl| ttl > limits.max_ttl_seconds)
        {
            return Err(Denial::InvalidRequest);
        }
        let current = live.current.ok_or(Denial::InvalidInventory)?;
        let mode = request.proposed.check_replacement(current, limits)?;
        self.held_floor.check_bypasses(&request)?;
        if self.replays.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push(Replay {
            key,
            expires_at: request.expires_at,
        });
        match audit(Audit {
            at: now,
            mode,
            bypass_count: request.bypass_count,
        }) {
            AuditOutcome::Confirmed => Ok(()),
            AuditOutcome::Unconfirmed => Err(Denial::AuditRequired),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const TARGET: Binding = Binding {
        tenant_id: 7,
        rule_id: 11,
        generation: Generation(4),
    };
    const POLICY: Policy<'static> = Policy {
        binding: TARGET,
        limits: Limits::MAX,
        approved_bypass_domains: &["a.example", "b.example", "c.example"],
    };
    const TLS: Tls = Tls {
        minimum_version: TLS_1_3,
        ciphers: AES_256_GCM,
    };
    const BOTH: Requirement = Requirement {
        enabled: true,
        tls: Some(TLS),
        smime_ciphers: Some(AES_256_GCM),
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: TARGET,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: Some(POLICY),
        current: Some(BOTH),
    };
    const REQUEST: Request<'static> = Request {
        binding: TARGET,
        proposed: BOTH,
        bypass_domains: &[],
        bypass_count: 0,
        operation_sha256: [1; 32],
        issued_at: 0,
        expires_at: 10,
    };

    fn check(
        g: &mut Guard<'_>,
        live: Snapshot<'_>,
        req: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.evaluate_with(
            &live,
            req,
            now,
            |tenant| {
                assert_eq!(tenant, TARGET.tenant_id);
                Ok(())
            },
            |_| AuditOutcome::Confirmed,
        )
    }

    fn with_policy(policy: Policy<'_>) -> Snapshot<'_> {
        Snapshot {
            policy: Some(policy),
            ..LIVE
        }
    }

    fn bypass<'a>(domains: &'a [&'a str]) -> Request<'a> {
        Request {
            bypass_count: domains.len(),
            bypass_domains: domains,
            ..REQUEST
        }
    }

    #[test]
    fn bindings_precede_all_latches_and_foreign_requests_cannot_install_one() -> Result<(), Denial>
    {
        for bad in [
            Binding {
                tenant_id: -1,
                ..TARGET
            },
            Binding {
                rule_id: 0,
                ..TARGET
            },
            Binding {
                generation: Generation(0),
                ..TARGET
            },
        ] {
            assert_eq!(
                Guard::new(
                    bad,
                    Policy {
                        binding: bad,
                        ..POLICY
                    }
                )
                .err(),
                Some(InvalidBinding)
            );
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..TARGET
            },
            Binding {
                rule_id: 12,
                ..TARGET
            },
            Binding {
                generation: Generation(5),
                ..TARGET
            },
        ] {
            let mut g = Guard::new(TARGET, POLICY)?;
            let stop = Snapshot {
                revoked: true,
                ..LIVE
            };
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(check(&mut g, stop, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                check(&mut g, Snapshot { binding, ..stop }, REQUEST, 0),
                Err(InvalidBinding)
            );
            assert_eq!(
                check(
                    &mut g,
                    Snapshot {
                        quarantined: true,
                        ..LIVE
                    },
                    foreign,
                    0
                ),
                Err(InvalidBinding)
            );
            g.observe(&LIVE)?;
            assert_eq!(g.observe(&stop), Err(Revoked));
            assert_eq!(check(&mut g, LIVE, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                g.observe(&Snapshot {
                    binding,
                    legal_hold: true,
                    ..LIVE
                }),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(&LIVE), Err(Revoked));
        }
        Ok(())
    }

    #[test]
    fn clockless_stops_escalate_even_without_grants_or_policy() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, POLICY)?;
        let unavailable = Snapshot {
            policy: None,
            current: None,
            quarantined: true,
            ..LIVE
        };
        for (live, reason) in [
            (
                Snapshot {
                    revoked: true,
                    ..unavailable
                },
                Revoked,
            ),
            (
                Snapshot {
                    disabled: true,
                    revoked: true,
                    ..unavailable
                },
                Disabled,
            ),
            (
                Snapshot {
                    compromised: true,
                    ..unavailable
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: true,
                    ..unavailable
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..unavailable
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    ..unavailable
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.evaluate_with(&live, REQUEST, -1, |_| unreachable!(), |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
            assert_eq!(
                g.observe(&Snapshot {
                    revoked: true,
                    ..LIVE
                }),
                Err(reason)
            );
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_and_validation() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, POLICY)?;
        for live in [
            Snapshot {
                quarantined: true,
                ..LIVE
            },
            Snapshot {
                policy: None,
                ..LIVE
            },
            Snapshot {
                current: None,
                ..LIVE
            },
            LIVE,
        ] {
            let req = Request {
                bypass_count: usize::MAX,
                ..REQUEST
            };
            for now in [0, -1, i64::MAX] {
                assert_eq!(
                    g.evaluate_with(&live, req, now, |_| Err(Forbidden), |_| unreachable!()),
                    Err(Forbidden)
                );
            }
        }
        let quarantine = Snapshot {
            quarantined: true,
            policy: None,
            ..LIVE
        };
        g.observe(&quarantine)?;
        assert_eq!(check(&mut g, quarantine, REQUEST, -1), Err(Quarantined));
        check(&mut g, LIVE, REQUEST, 0)
    }

    #[test]
    fn mandates_cannot_be_removed_swapped_or_weakened() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, POLICY)?;
        for proposed in [
            Requirement {
                enabled: false,
                ..BOTH
            },
            Requirement {
                tls: None,
                smime_ciphers: None,
                ..BOTH
            },
            Requirement { tls: None, ..BOTH },
            Requirement {
                smime_ciphers: None,
                ..BOTH
            },
            Requirement {
                tls: Some(Tls {
                    minimum_version: TLS_1_2,
                    ..TLS
                }),
                ..BOTH
            },
            Requirement {
                tls: Some(Tls {
                    minimum_version: u16::MAX,
                    ..TLS
                }),
                ..BOTH
            },
            Requirement {
                tls: Some(Tls {
                    ciphers: AES_256_CBC,
                    ..TLS
                }),
                ..BOTH
            },
            Requirement {
                tls: Some(Tls { ciphers: 0, ..TLS }),
                ..BOTH
            },
            Requirement {
                tls: Some(Tls {
                    ciphers: Limits::MAX.allowed_tls_ciphers,
                    ..TLS
                }),
                ..BOTH
            },
            Requirement {
                smime_ciphers: Some(Limits::MAX.allowed_smime_ciphers),
                ..BOTH
            },
            Requirement {
                smime_ciphers: Some(CHACHA20_POLY1305),
                ..BOTH
            },
            Requirement {
                smime_ciphers: Some(0),
                ..BOTH
            },
        ] {
            assert_eq!(
                check(
                    &mut g,
                    LIVE,
                    Request {
                        proposed,
                        ..REQUEST
                    },
                    0
                ),
                Err(Downgrade)
            );
        }
        assert_eq!(
            check(
                &mut g,
                Snapshot {
                    current: None,
                    ..LIVE
                },
                REQUEST,
                0
            ),
            Err(InvalidInventory)
        );
        let tls_only = Requirement {
            smime_ciphers: None,
            ..BOTH
        };
        let smime_only = Requirement { tls: None, ..BOTH };
        for (current, proposed, mode) in [
            (tls_only, smime_only, TLS_ONLY),
            (smime_only, tls_only, SMIME_ONLY),
        ] {
            assert_eq!(
                proposed.check_replacement(current, Limits::MAX),
                Err(Downgrade)
            );
            assert_eq!(current.check_replacement(current, Limits::MAX), Ok(mode));
            assert_eq!(
                BOTH.check_replacement(current, Limits::MAX),
                Ok(TLS_AND_SMIME)
            );
        }
        check(&mut g, LIVE, REQUEST, 0)
    }

    #[test]
    fn only_complete_unique_exact_dns_exceptions() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, POLICY)?;
        for name in [
            "",
            "example",
            "*.example",
            ".example",
            "a.example.",
            "sub.a.example",
            "a.example.evil",
            "a@example",
            "a.example:25",
            "a.0x7f",
            "127.1",
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "a.\u{c}example",
            "a.\u{a0}example",
            "a.\u{3000}example",
            "a.\u{034f}example",
            "a.\u{115f}example",
            "a.\u{1160}example",
            "a.\u{3164}example",
            "a.\u{ffa0}example",
            "a.\u{fe00}example",
            "a.\u{fe0f}example",
            "a.\u{e0100}example",
            "a.\u{e01ef}example",
            &"a".repeat(254),
        ] {
            let names = ["b.example", name];
            assert_eq!(check(&mut g, LIVE, bypass(&names), 0), Err(BypassDenied));
            if !matches!(name, "sub.a.example" | "a.example.evil") {
                let bad = Policy {
                    approved_bypass_domains: &names,
                    ..POLICY
                };
                assert_eq!(Guard::new(TARGET, bad).err(), Some(InvalidPolicy));
            }
        }
        for names in [
            &["a.example", "A.example"][..],
            &["a.example"; MAX_DOMAINS + 1],
        ] {
            assert_eq!(check(&mut g, LIVE, bypass(names), 0), Err(BypassDenied));
            let bad = Policy {
                approved_bypass_domains: names,
                ..POLICY
            };
            assert_eq!(Guard::new(TARGET, bad).err(), Some(InvalidPolicy));
        }
        assert_eq!(
            check(
                &mut g,
                LIVE,
                Request {
                    bypass_count: 1,
                    ..REQUEST
                },
                0
            ),
            Err(InvalidInventory)
        );
        check(&mut g, LIVE, bypass(&["A.Example", "b.example"]), 0)
    }

    const TIGHT: Limits = Limits {
        allowed_modes: TLS_AND_SMIME,
        allowed_tls_ciphers: AES_256_GCM,
        allowed_smime_ciphers: AES_256_GCM,
        minimum_tls_version: TLS_1_3,
        max_bypass_domains: 1,
        allow_plaintext_bypass: true,
        max_ttl_seconds: 10,
    };
    const RESTRICTED: Policy<'static> = Policy {
        limits: TIGHT,
        approved_bypass_domains: &["A.EXAMPLE", "b.example"],
        ..POLICY
    };

    #[test]
    fn no_exceptions_and_partial_approval_overlap_fail_closed() -> Result<(), Denial> {
        let closed = Policy {
            limits: Limits {
                allow_plaintext_bypass: false,
                ..TIGHT
            },
            approved_bypass_domains: &[],
            ..POLICY
        };
        let mut g = Guard::new(TARGET, closed)?;
        assert_eq!(
            check(&mut g, with_policy(closed), bypass(&["a.example"]), 0),
            Err(BypassDenied)
        );
        check(&mut g, with_policy(closed), REQUEST, 0)?;

        let mut g = Guard::new(TARGET, POLICY)?;
        let overlap = Policy {
            approved_bypass_domains: &["B.Example", "c.example"],
            ..POLICY
        };
        assert_eq!(
            check(&mut g, with_policy(RESTRICTED), bypass(&["c.example"]), 0),
            Err(BypassDenied)
        );
        assert_eq!(
            check(&mut g, with_policy(overlap), bypass(&["a.example"]), 0),
            Err(BypassDenied)
        );
        assert_eq!(
            check(&mut g, LIVE, bypass(&["c.example"]), 0),
            Err(BypassDenied)
        );
        check(&mut g, LIVE, bypass(&["b.example"]), 0)
    }

    #[test]
    fn stale_looser_policy_cannot_restore_any_limit_after_refusal() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, POLICY)?;
        assert_eq!(
            check(&mut g, with_policy(RESTRICTED), bypass(&["c.example"]), 1),
            Err(BypassDenied)
        );
        assert_eq!(
            check(&mut g, LIVE, bypass(&["c.example"]), 1),
            Err(BypassDenied)
        );
        assert_eq!(
            check(&mut g, LIVE, bypass(&["a.example", "b.example"]), 1),
            Err(BypassDenied)
        );
        assert_eq!(
            check(
                &mut g,
                LIVE,
                Request {
                    expires_at: 11,
                    ..REQUEST
                },
                1
            ),
            Err(InvalidRequest)
        );
        for proposed in [
            Requirement {
                smime_ciphers: None,
                ..BOTH
            },
            Requirement {
                tls: Some(Tls {
                    minimum_version: TLS_1_2,
                    ..TLS
                }),
                ..BOTH
            },
            Requirement {
                tls: Some(Tls {
                    ciphers: CHACHA20_POLY1305,
                    ..TLS
                }),
                ..BOTH
            },
            Requirement {
                smime_ciphers: Some(AES_256_CBC),
                ..BOTH
            },
        ] {
            let live = Snapshot {
                current: Some(proposed),
                ..LIVE
            };
            assert_eq!(
                check(
                    &mut g,
                    live,
                    Request {
                        proposed,
                        ..REQUEST
                    },
                    1
                ),
                Err(Downgrade)
            );
        }
        assert_eq!(g.held_floor.limits, TIGHT);
        let off = Policy {
            limits: Limits {
                allow_plaintext_bypass: false,
                ..Limits::MAX
            },
            ..POLICY
        };
        assert_eq!(
            check(&mut g, with_policy(off), bypass(&["a.example"]), 1),
            Err(BypassDenied)
        );
        assert_eq!(
            check(&mut g, LIVE, bypass(&["a.example"]), 1),
            Err(BypassDenied)
        );
        assert_eq!(
            g.held_floor.limits,
            Limits {
                allow_plaintext_bypass: false,
                ..TIGHT
            }
        );
        check(&mut g, LIVE, REQUEST, 1)
    }

    #[test]
    fn disjoint_intersections_and_invalid_inputs_preserve_clock_floor_and_replays(
    ) -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, POLICY)?;
        check(&mut g, with_policy(RESTRICTED), REQUEST, 1)?;
        let narrower = Limits {
            max_ttl_seconds: 1,
            max_bypass_domains: 0,
            ..Limits::MAX
        };
        for disjoint in [
            Policy {
                limits: Limits {
                    allow_plaintext_bypass: false,
                    ..narrower
                },
                approved_bypass_domains: &[],
                ..POLICY
            },
            Policy {
                limits: Limits {
                    allowed_modes: TLS_ONLY | SMIME_ONLY,
                    ..narrower
                },
                ..POLICY
            },
            Policy {
                limits: Limits {
                    allowed_tls_ciphers: CHACHA20_POLY1305,
                    ..narrower
                },
                ..POLICY
            },
            Policy {
                limits: Limits {
                    allowed_smime_ciphers: AES_256_CBC,
                    ..narrower
                },
                ..POLICY
            },
            Policy {
                limits: narrower,
                approved_bypass_domains: &["c.example"],
                ..POLICY
            },
        ] {
            disjoint.validate(TARGET, Limits::MAX)?;
            assert_eq!(
                check(&mut g, with_policy(disjoint), REQUEST, 30),
                Err(InvalidPolicy)
            );
        }
        for bad in [
            Limits {
                allowed_modes: 0,
                ..narrower
            },
            Limits {
                allowed_tls_ciphers: AES_256_CBC,
                ..narrower
            },
            Limits {
                allowed_smime_ciphers: 0,
                ..narrower
            },
            Limits {
                minimum_tls_version: 0,
                ..narrower
            },
            Limits {
                max_bypass_domains: usize::MAX,
                ..narrower
            },
            Limits {
                max_ttl_seconds: 0,
                ..narrower
            },
            Limits {
                max_ttl_seconds: i64::MAX,
                ..narrower
            },
        ] {
            let live = with_policy(Policy {
                limits: bad,
                ..POLICY
            });
            assert_eq!(check(&mut g, live, REQUEST, 30), Err(InvalidPolicy));
        }
        for live in [
            Snapshot {
                policy: None,
                ..LIVE
            },
            with_policy(Policy {
                binding: Binding {
                    rule_id: 99,
                    ..TARGET
                },
                ..POLICY
            }),
            with_policy(Policy {
                approved_bypass_domains: &["b.example", "d.example"],
                ..POLICY
            }),
            with_policy(Policy {
                approved_bypass_domains: &[],
                ..POLICY
            }),
        ] {
            assert_eq!(check(&mut g, live, REQUEST, 30), Err(InvalidPolicy));
        }
        for now in [-1, 0, i64::MAX] {
            let live = with_policy(Policy {
                limits: narrower,
                ..POLICY
            });
            assert_eq!(check(&mut g, live, REQUEST, now), Err(InvalidClock));
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(g.held_floor.limits, TIGHT);
        assert_eq!(g.held_floor.domains.len(), 2);
        assert_eq!(check(&mut g, LIVE, REQUEST, 2), Err(Replay));
        check(
            &mut g,
            LIVE,
            Request {
                operation_sha256: [2; 32],
                ..bypass(&["a.example"])
            },
            2,
        )
    }

    #[test]
    fn only_live_nonzero_operation_proofs_and_confirmed_audits() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, POLICY)?;
        for req in [
            Request {
                operation_sha256: [0; 32],
                ..REQUEST
            },
            Request {
                issued_at: -1,
                ..REQUEST
            },
            Request {
                issued_at: 2,
                ..REQUEST
            },
            Request {
                expires_at: 1,
                ..REQUEST
            },
            Request {
                expires_at: i64::MAX,
                ..REQUEST
            },
        ] {
            assert_eq!(
                g.evaluate_with(&LIVE, req, 1, |_| Ok(()), |_| unreachable!()),
                Err(InvalidRequest)
            );
        }
        let req = bypass(&["a.example"]);
        assert_eq!(
            g.evaluate_with(
                &LIVE,
                req,
                1,
                |_| Ok(()),
                |event| {
                    assert_eq!(
                        event,
                        Audit {
                            at: 1,
                            mode: TLS_AND_SMIME,
                            bypass_count: 1
                        }
                    );
                    AuditOutcome::Unconfirmed
                }
            ),
            Err(AuditRequired)
        );
        assert_eq!(check(&mut g, LIVE, req, 1), Err(Replay));
        let other = Request {
            operation_sha256: [2; 32],
            ..REQUEST
        };
        check(&mut g, LIVE, other, 1)?;
        assert_eq!(check(&mut g, LIVE, other, 1), Err(Replay));
        Ok(())
    }

    #[test]
    fn capacity_reclaims_only_expired_keys_without_clock_rollback() -> Result<(), Denial> {
        let mut g = Guard::new(TARGET, POLICY)?;
        for n in 0..MAX_REPLAYS {
            let mut key = [1; 32];
            key[0] = u8::try_from(n).unwrap();
            let req = Request {
                operation_sha256: key,
                expires_at: if n == 0 { 3 } else { 10 },
                ..REQUEST
            };
            check(&mut g, LIVE, req, 1)?;
        }
        let fresh = Request {
            operation_sha256: [9; 32],
            ..REQUEST
        };
        assert_eq!(check(&mut g, LIVE, fresh, 2), Err(Capacity));
        check(&mut g, LIVE, fresh, 3)?;
        assert_eq!(g.replays.len(), MAX_REPLAYS);
        assert_eq!(check(&mut g, LIVE, REQUEST, 3), Err(Replay));
        assert_eq!(check(&mut g, LIVE, REQUEST, 2), Err(InvalidClock));
        Ok(())
    }

    #[test]
    fn only_one_direct_unconfined_tenant_pipeline_role() {
        let actor = ActorId::new(1).unwrap();
        let user = (actor, Generation(2));
        let classes = BTreeSet::from(["system".to_owned()]);
        let grants = BTreeSet::from(["mail.pipeline".to_owned()]);
        let valid = Access {
            user,
            admin: user,
            direct: true,
            domain: Some(7),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global_pipeline: false,
            classes: Some(&classes),
            permissions: &grants,
        };
        assert_eq!(valid.require_direct_user(7), Ok(()));
        let zero = (actor, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..valid
            },
            Access {
                admin: (ActorId::new(2).unwrap(), user.1),
                ..valid
            },
            Access {
                admin: (actor, Generation(3)),
                ..valid
            },
            Access {
                direct: false,
                ..valid
            },
            Access {
                domain: None,
                ..valid
            },
            Access {
                domain: Some(8),
                ..valid
            },
            Access {
                admin_scope: None,
                ..valid
            },
            Access {
                admin_scope: Some(8),
                ..valid
            },
            Access { roles: 0, ..valid },
            Access { roles: 2, ..valid },
            Access {
                unconfined: false,
                ..valid
            },
            Access {
                global_pipeline: true,
                ..valid
            },
            Access {
                classes: None,
                ..valid
            },
        ] {
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        for names in [vec![], vec!["security"], vec!["system", "audit"]] {
            let set = names.into_iter().map(str::to_owned).collect();
            let bad = Access {
                classes: Some(&set),
                ..valid
            };
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        for grants in [
            vec!["users.read"],
            vec!["mail.pipeline", "users.impersonate"],
            vec!["mail.pipeline", "mail.security"],
            vec!["mail.pipeline", "users.read.extra"],
        ] {
            let set = grants.into_iter().map(str::to_owned).collect();
            let bad = Access {
                permissions: &set,
                ..valid
            };
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        let all = SYSTEM_PERMISSIONS
            .iter()
            .copied()
            .map(str::to_owned)
            .collect();
        let full = Access {
            permissions: &all,
            ..valid
        };
        assert_eq!(full.require_direct_user(7), Ok(()));
    }

    #[test]
    fn system_grants_match_issuer_including_shared_reads() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }
}
