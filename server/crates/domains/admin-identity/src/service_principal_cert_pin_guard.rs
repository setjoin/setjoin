//! Serialize changes, credential checks and trusted events through one guard per
//! service principal generation. Start empty only for a new binding. The writer
//! owns durable pins, clock, policy, terminal state and atomic audit, including
//! restoration before serving requests. Map denials to a uniform external error.
//! All times are Unix seconds with exclusive expiry.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_ACTIVE_CERTS: usize = 2;
pub const MAX_CERT_TTL_SECS: i64 = 398 * 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "identity.write";

// Security column of the private roles::PERM_CLASSES, including shared reads.
// Only WRITE confers management authority.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    WRITE,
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub sp_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub cert_only: bool,
    pub max_active_certs: usize,
    pub max_cert_ttl_secs: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_ACTIVE_CERTS).contains(&self.max_active_certs)
            || !(1..=MAX_CERT_TTL_SECS).contains(&self.max_cert_ttl_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Ok(Self {
            cert_only: self.cert_only || live.cert_only,
            max_active_certs: self.max_active_certs.min(live.max_active_certs),
            max_cert_ttl_secs: self.max_cert_ttl_secs.min(live.max_cert_ttl_secs),
        })
    }
}

/// Resolve independently of the request, against the stored target.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// Derive all three values from the same verified certificate. Hash the DER
/// SubjectPublicKeyInfo upstream. Never take the digest from a client claim.
pub struct Certificate {
    pub spki_sha256: CtOutput<Sha256>,
    pub not_before: i64,
    pub not_after: i64,
}

impl Certificate {
    fn lifetime(&self) -> Result<i64, Denial> {
        if self.spki_sha256 == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidPin);
        }
        let ttl = self
            .not_after
            .checked_sub(self.not_before)
            .ok_or(Denial::InvalidTtl)?;
        if self.not_before < 0
            || self.not_after > MAX_UNIX_SECONDS
            || !(1..=MAX_CERT_TTL_SECS).contains(&ttl)
        {
            return Err(Denial::InvalidTtl);
        }
        Ok(ttl)
    }
}

pub enum Change {
    CreateClientSecret,
    /// A second pin starts rotation overlap until retirement or expiry.
    Pin(Certificate),
    Retire(CtOutput<Sha256>),
}

pub enum AuthMethod {
    ClientSecret,
    Certificate(Certificate),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    InvalidPin,
    DuplicatePin,
    PinLimit,
    CertOnly,
    Quarantined,
    Revoked,
    Compromised,
}

struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if tenant <= 0
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        let expected = "security";
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || !self.permissions.iter().all(|p| SECURITY_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unconfined role cannot lift an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[WRITE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct ServicePrincipalCertPinGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    pins: [Option<Certificate>; MAX_ACTIVE_CERTS],
}

impl ServicePrincipalCertPinGuard {
    pub fn new(binding: Binding, floor: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.sp_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        floor.validate()?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: floor,
            last_now: 0,
            pins: [None, None],
        })
    }

    /// Deliver trusted lifecycle evidence even without a clock, policy or
    /// principals. Success here grants no authority.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Quarantined => return Err(Denial::Quarantined),
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn advance(
        &mut self,
        live: Live,
        now: i64,
        certificate: Option<&Certificate>,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let floor = self.held_floor.tighten(live.policy)?;
        let valid = match certificate {
            None => true,
            Some(cert) => {
                cert.lifetime()? <= floor.max_cert_ttl_secs
                    && (cert.not_before..cert.not_after).contains(&now)
            }
        };
        authorize(self.binding.tenant_id)?;
        // Even a refused credential must not resurrect an expired pin on rollback.
        self.held_floor = floor;
        self.last_now = now;
        for slot in &mut self.pins {
            if slot.as_ref().is_some_and(|pin| now >= pin.not_after) {
                *slot = None;
            }
        }
        if !valid {
            return Err(Denial::InvalidTtl);
        }
        Ok(())
    }

    /// Use fresh principals from the same direct session. A secret decision
    /// authorizes creation only. No secret material enters the guard.
    pub fn apply(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        change: Change,
        now: i64,
    ) -> Result<(), Denial> {
        self.apply_with(live, change, now, |tenant| {
            Writer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(tenant, |keys| admin.global_any(keys))
        })
    }

    fn apply_with(
        &mut self,
        live: Live,
        change: Change,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let certificate = match &change {
            Change::Pin(cert) => Some(cert),
            Change::CreateClientSecret | Change::Retire(_) => None,
        };
        self.advance(live, now, certificate, authorize)?;
        match change {
            Change::CreateClientSecret => self.check_secret(),
            Change::Pin(cert) => {
                let mut duplicate = false;
                for pin in self.pins.iter().flatten() {
                    duplicate |= pin.spki_sha256 == cert.spki_sha256;
                }
                if duplicate {
                    return Err(Denial::DuplicatePin);
                }
                if self.pins.iter().flatten().count() >= self.held_floor.max_active_certs {
                    return Err(Denial::PinLimit);
                }
                let slot = self
                    .pins
                    .iter_mut()
                    .find(|p| p.is_none())
                    .ok_or(Denial::PinLimit)?;
                *slot = Some(cert);
                Ok(())
            }
            Change::Retire(digest) => {
                let slot = self
                    .pins
                    .iter_mut()
                    .find(|p| p.as_ref().is_some_and(|pin| pin.spki_sha256 == digest))
                    .ok_or(Denial::InvalidPin)?;
                *slot = None;
                Ok(())
            }
        }
    }

    fn check_secret(&self) -> Result<(), Denial> {
        if self.held_floor.cert_only {
            return Err(Denial::CertOnly);
        }
        self.check_capacity()
    }

    fn check_capacity(&self) -> Result<(), Denial> {
        if self.pins.iter().flatten().count() > self.held_floor.max_active_certs {
            return Err(Denial::PinLimit);
        }
        Ok(())
    }

    /// Additional policy check after proof of possession or secret verification
    /// for this binding. Never fall back to another method after a denial.
    pub fn check_authentication(
        &mut self,
        live: Live,
        method: AuthMethod,
        now: i64,
    ) -> Result<(), Denial> {
        let certificate = match &method {
            AuthMethod::Certificate(cert) => Some(cert),
            AuthMethod::ClientSecret => None,
        };
        self.advance(live, now, certificate, |_| Ok(()))?;
        match method {
            AuthMethod::ClientSecret => self.check_secret(),
            AuthMethod::Certificate(cert) => {
                self.check_capacity()?;
                let mut matched = false;
                for pin in self.pins.iter().flatten() {
                    matched |= (pin.spki_sha256 == cert.spki_sha256)
                        & (pin.not_before == cert.not_before)
                        & (pin.not_after == cert.not_after);
                }
                if !matched {
                    return Err(Denial::InvalidPin);
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        sp_id: 42,
        generation: Generation(3),
    };
    const FLOOR: Policy = Policy {
        cert_only: false,
        max_active_certs: MAX_ACTIVE_CERTS,
        max_cert_ttl_secs: MAX_CERT_TTL_SECS,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: FLOOR,
    };

    fn guard() -> ServicePrincipalCertPinGuard {
        ServicePrincipalCertPinGuard::new(BINDING, FLOOR).unwrap()
    }

    fn digest(byte: u8) -> CtOutput<Sha256> {
        CtOutput::new([byte; 32].into())
    }

    fn cert(byte: u8, not_before: i64, not_after: i64) -> Certificate {
        Certificate {
            spki_sha256: digest(byte),
            not_before,
            not_after,
        }
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    fn writer<'a>(classes: &'a BTreeSet<String>, permissions: &'a BTreeSet<String>) -> Writer<'a> {
        let user = (ActorId::new(5).unwrap(), Generation(9));
        Writer {
            user,
            admin: user,
            domain: Some(BINDING.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(BINDING.tenant_id),
            unconfined: true,
            roles: 1,
            classes: Some(classes),
            permissions,
        }
    }

    fn authorize(tenant: i64) -> Result<(), Denial> {
        writer(&set(&["security"]), &set(&[WRITE])).authorize(tenant, |_| unreachable!())
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
        // As in audit_export_scope_guard, compare both directions against the
        // private table so changes to shared permissions cannot silently drift.
        let (_, source) = include_str!("roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
        assert!(security.iter().all(|p| crate::roles::is_known(p)));
    }

    #[test]
    fn only_direct_same_session_tenant_writers_may_manage_credentials() {
        let classes = set(&["security"]);
        let permissions = set(&[WRITE, "users.read", "compliance.read"]);
        let w = writer(&classes, &permissions);
        let tenant = BINDING.tenant_id;
        assert_eq!(w.authorize(tenant, |_| unreachable!()), Ok(()));
        let zero = (w.user.0, Generation(0));
        for bad in [
            Writer { domain: None, ..w },
            Writer {
                domain: Some(8),
                ..w
            },
            Writer {
                user: zero,
                admin: zero,
                ..w
            },
            Writer {
                admin: (ActorId::new(6).unwrap(), w.user.1),
                ..w
            },
            Writer {
                admin: (w.user.0, Generation(8)),
                ..w
            },
            Writer { guest: true, ..w },
            Writer {
                impersonated: true,
                ..w
            },
            Writer { agent: true, ..w },
            Writer { roles: 0, ..w },
            Writer {
                admin_scope: Some(8),
                ..w
            },
            Writer {
                unconfined: false,
                ..w
            },
            Writer { classes: None, ..w },
        ] {
            assert_eq!(
                bad.authorize(tenant, |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        for invalid in [
            set(&[]),
            set(&["audit"]),
            set(&["security", "system"]),
            set(&["security.extra"]),
        ] {
            assert_eq!(
                writer(&invalid, &permissions).authorize(tenant, |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        for invalid in [
            set(&["security.write"]),
            set(&["identity.write.extra"]),
            set(&[WRITE, "users.impersonate"]),
            set(&[WRITE, "users.create"]),
            set(&[WRITE, "audit.read"]),
            set(&[WRITE, "identity.*"]),
            set(&[WRITE, "users.read.extra"]),
        ] {
            assert_eq!(
                writer(&classes, &invalid).authorize(tenant, |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn unrestricted_role_cannot_lift_an_ou_only_permission() {
        let classes = set(&["security"]);
        let permissions = set(&[WRITE, "security.write"]);
        let w = writer(&classes, &permissions);
        for actor in [
            Writer { roles: 2, ..w },
            Writer {
                admin_scope: None,
                ..w
            },
        ] {
            assert_eq!(
                actor.authorize(7, |keys| keys.contains(&"security.write")),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                actor.authorize(7, |keys| keys == ["identity.write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn reject_bad_reservations_and_check_binding_before_reading_or_setting_latches() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                sp_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                ServicePrincipalCertPinGuard::new(bad, FLOOR),
                Err(Denial::Forbidden)
            ));
        }
        for other in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                sp_id: 43,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            assert_eq!(g.observe(other, State::Revoked), Err(Denial::Forbidden));
            assert_eq!(g.observe(BINDING, State::Active), Ok(()));
            assert_eq!(
                g.observe(BINDING, State::Compromised),
                Err(Denial::Compromised)
            );
            assert_eq!(g.observe(other, State::Active), Err(Denial::Forbidden));
            assert_eq!(
                g.observe(BINDING, State::Quarantined),
                Err(Denial::Compromised)
            );
            let mut independent = ServicePrincipalCertPinGuard::new(other, FLOOR).unwrap();
            assert_eq!(independent.observe(other, State::Active), Ok(()));
        }
    }

    #[test]
    fn terminal_evidence_precedes_time_policy_and_authorization_on_both_paths() {
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::Compromised, Denial::Compromised),
        ] {
            let event = Live {
                state,
                policy: Policy {
                    max_active_certs: 0,
                    ..FLOOR
                },
                ..LIVE
            };
            let mut g = guard();
            assert_eq!(
                g.apply_with(event, Change::CreateClientSecret, -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(
                g.check_authentication(LIVE, AuthMethod::ClientSecret, 1),
                Err(reason)
            );
            let mut g = guard();
            assert_eq!(
                g.check_authentication(event, AuthMethod::ClientSecret, i64::MAX),
                Err(reason)
            );
            assert_eq!(
                g.apply_with(LIVE, Change::Pin(cert(1, 0, 10)), 1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, State::Active), Err(reason));
        }
    }

    #[test]
    fn quarantine_and_failed_authority_do_not_mutate_the_guard() {
        let mut g = guard();
        let live = Live {
            policy: Policy {
                cert_only: true,
                ..FLOOR
            },
            ..LIVE
        };
        assert_eq!(
            g.observe(BINDING, State::Quarantined),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            g.apply_with(live, Change::Pin(cert(1, 0, 20)), 10, |_| Err(
                Denial::Forbidden
            )),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            g.check_authentication(LIVE, AuthMethod::Certificate(cert(1, 0, 20)), 1),
            Err(Denial::InvalidPin)
        );
        assert_eq!(
            g.apply_with(LIVE, Change::CreateClientSecret, 1, authorize),
            Ok(())
        );
    }

    #[test]
    fn secret_ban_applies_to_creation_and_existing_credentials_and_cannot_be_relaxed() {
        let strict = Policy {
            cert_only: true,
            ..FLOOR
        };
        let mut g = guard();
        assert_eq!(
            g.apply_with(LIVE, Change::CreateClientSecret, 0, authorize),
            Ok(())
        );
        assert_eq!(
            g.check_authentication(LIVE, AuthMethod::ClientSecret, 0),
            Ok(())
        );
        assert_eq!(
            g.apply_with(
                Live {
                    policy: strict,
                    ..LIVE
                },
                Change::CreateClientSecret,
                1,
                authorize
            ),
            Err(Denial::CertOnly)
        );
        assert_eq!(
            g.check_authentication(LIVE, AuthMethod::ClientSecret, 2),
            Err(Denial::CertOnly)
        );
        let mut g = ServicePrincipalCertPinGuard::new(BINDING, strict).unwrap();
        assert_eq!(
            g.apply_with(LIVE, Change::CreateClientSecret, 0, authorize),
            Err(Denial::CertOnly)
        );
        assert_eq!(
            g.apply_with(LIVE, Change::Pin(cert(1, 0, 10)), 0, authorize),
            Ok(())
        );
        assert_eq!(
            g.check_authentication(LIVE, AuthMethod::Certificate(cert(1, 0, 10)), 0),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_and_clock_values_cannot_poison_time_or_floor() {
        let mut g = guard();
        let strict = Policy {
            cert_only: true,
            max_active_certs: 1,
            max_cert_ttl_secs: 1,
        };
        for policy in [
            Policy {
                max_active_certs: 0,
                ..strict
            },
            Policy {
                max_active_certs: 3,
                ..strict
            },
            Policy {
                max_cert_ttl_secs: 0,
                ..strict
            },
            Policy {
                max_cert_ttl_secs: -1,
                ..strict
            },
            Policy {
                max_cert_ttl_secs: MAX_CERT_TTL_SECS + 1,
                ..strict
            },
        ] {
            assert!(matches!(
                ServicePrincipalCertPinGuard::new(BINDING, policy),
                Err(Denial::InvalidPolicy)
            ));
            let bad = Live { policy, ..LIVE };
            assert_eq!(
                g.apply_with(bad, Change::CreateClientSecret, 100, |_| unreachable!()),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                g.check_authentication(bad, AuthMethod::ClientSecret, 101),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MIN, i64::MAX] {
            let bad = Live {
                policy: strict,
                ..LIVE
            };
            assert_eq!(
                g.apply_with(bad, Change::CreateClientSecret, now, |_| unreachable!()),
                Err(Denial::InvalidTime)
            );
            assert_eq!(
                g.check_authentication(bad, AuthMethod::ClientSecret, now),
                Err(Denial::InvalidTime)
            );
        }
        assert!(g.held_floor == FLOOR);
        assert_eq!(g.last_now, 0);
        assert_eq!(
            g.apply_with(LIVE, Change::CreateClientSecret, 1, authorize),
            Ok(())
        );
    }

    #[test]
    fn malformed_lifetime_cannot_advance_time_or_policy_before_authorization() {
        let mut g = guard();
        let live = Live {
            policy: Policy {
                cert_only: true,
                ..FLOOR
            },
            ..LIVE
        };
        let overflow = || cert(1, i64::MIN, i64::MAX);
        assert_eq!(
            g.apply_with(live, Change::Pin(overflow()), 100, |_| unreachable!()),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(
            g.check_authentication(live, AuthMethod::Certificate(overflow()), 101),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(g.last_now, 0);
        assert!(g.held_floor == FLOOR);
        assert_eq!(
            g.apply_with(LIVE, Change::CreateClientSecret, 1, authorize),
            Ok(())
        );
    }

    #[test]
    fn validate_full_lifetime_and_exclusive_expiry_with_checked_arithmetic() {
        let mut g = guard();
        for bad in [
            cert(1, -1, 5),
            cert(1, 2, 5),
            cert(1, 1, 1),
            cert(1, 0, 1),
            cert(1, 0, MAX_CERT_TTL_SECS + 1),
            cert(1, i64::MAX, i64::MIN),
        ] {
            assert_eq!(
                g.apply_with(LIVE, Change::Pin(bad), 1, authorize),
                Err(Denial::InvalidTtl)
            );
        }
        assert_eq!(MAX_CERT_TTL_SECS, 398 * 86_400);
        let exact = || cert(1, 1, 1 + MAX_CERT_TTL_SECS);
        assert_eq!(
            g.apply_with(LIVE, Change::Pin(exact()), 1, authorize),
            Ok(())
        );
        let live = Live {
            policy: Policy {
                max_cert_ttl_secs: 10,
                ..FLOOR
            },
            ..LIVE
        };
        assert_eq!(
            g.check_authentication(live, AuthMethod::Certificate(exact()), 2),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(
            g.apply_with(LIVE, Change::Pin(cert(2, 2, 13)), 2, authorize),
            Err(Denial::InvalidTtl)
        );
    }

    #[test]
    fn only_matching_nonzero_pins_and_verified_validity_windows_are_admitted() {
        let mut g = guard();
        assert_eq!(
            g.apply_with(LIVE, Change::Pin(cert(0, 0, 10)), 0, authorize),
            Err(Denial::InvalidPin)
        );
        assert_eq!(
            g.apply_with(LIVE, Change::Pin(cert(1, 0, 10)), 0, authorize),
            Ok(())
        );
        assert_eq!(
            g.apply_with(LIVE, Change::Pin(cert(1, 0, 20)), 0, authorize),
            Err(Denial::DuplicatePin)
        );
        for bad in [
            cert(0, 0, 10),
            cert(2, 0, 10),
            cert(1, 0, 20),
            cert(1, 1, 10),
        ] {
            assert_eq!(
                g.check_authentication(LIVE, AuthMethod::Certificate(bad), 1),
                Err(Denial::InvalidPin)
            );
        }
        assert_eq!(
            g.check_authentication(LIVE, AuthMethod::Certificate(cert(1, 0, 10)), 9),
            Ok(())
        );
        assert_eq!(
            g.check_authentication(LIVE, AuthMethod::Certificate(cert(1, 0, 10)), 10),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(
            g.check_authentication(LIVE, AuthMethod::Certificate(cert(1, 0, 10)), 9),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn rotation_reclaims_expired_slots_and_allows_early_retirement() {
        let mut g = guard();
        let pin = |byte, end| Change::Pin(cert(byte, 0, end));
        assert_eq!(g.apply_with(LIVE, pin(1, 10), 0, authorize), Ok(()));
        assert_eq!(g.apply_with(LIVE, pin(2, 20), 1, authorize), Ok(()));
        assert_eq!(
            g.apply_with(LIVE, pin(3, 30), 2, authorize),
            Err(Denial::PinLimit)
        );
        for active in [cert(1, 0, 10), cert(2, 0, 20)] {
            assert_eq!(
                g.check_authentication(LIVE, AuthMethod::Certificate(active), 9),
                Ok(())
            );
        }
        assert_eq!(g.apply_with(LIVE, pin(3, 30), 10, authorize), Ok(()));
        let live = Live {
            policy: Policy {
                max_active_certs: 1,
                ..FLOOR
            },
            ..LIVE
        };
        assert_eq!(
            g.check_authentication(live, AuthMethod::Certificate(cert(3, 0, 30)), 10),
            Err(Denial::PinLimit)
        );
        for byte in [0, 1] {
            assert_eq!(
                g.apply_with(LIVE, Change::Retire(digest(byte)), 10, authorize),
                Err(Denial::InvalidPin)
            );
        }
        assert_eq!(
            g.apply_with(LIVE, Change::Retire(digest(2)), 10, authorize),
            Ok(())
        );
        assert_eq!(
            g.check_authentication(LIVE, AuthMethod::Certificate(cert(2, 0, 20)), 10),
            Err(Denial::InvalidPin)
        );
        assert_eq!(
            g.check_authentication(LIVE, AuthMethod::Certificate(cert(3, 0, 30)), 10),
            Ok(())
        );
        assert_eq!(
            g.apply_with(LIVE, pin(4, 40), 10, authorize),
            Err(Denial::PinLimit)
        );
    }
}
