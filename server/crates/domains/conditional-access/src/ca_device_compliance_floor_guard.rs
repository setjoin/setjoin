//! Serialize checks, exception replacements and policy lifecycle events through
//! one guard per tenant policy generation. Restore its history before reuse or
//! require a new generation. The host owns verification, persistence and audit.
//! Supply trusted Unix seconds and server snapshots. Never log the inputs.
//! Only a successful evaluation passes this gate.
#![forbid(unsafe_code)]

pub use crate::device_trust_floor_guard::{OsVersion, MAX_ATTESTATION_TTL_SECS};
pub use crate::location_named_range_guard::Binding;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_EXCEPTIONS: usize = 256;
pub const MAX_EXCEPTION_SECS: i64 = 7 * 86_400;
pub const MAX_RECENT_DEVICES: usize = 4096;

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Platform {
    Android = 1,
    Ios = 2,
    MacOs = 4,
    Windows = 8,
    Linux = 16,
}

pub const ALL_PLATFORMS: u8 = Platform::Android as u8
    | Platform::Ios as u8
    | Platform::MacOs as u8
    | Platform::Windows as u8
    | Platform::Linux as u8;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    /// Bitwise union of Platform values. Reject unknown or empty sets.
    pub allowed_platforms: u8,
    /// Numeric major, minor, patch and build, with absent trailing parts zero.
    pub min_os_version: OsVersion,
    pub require_encryption: bool,
    pub require_mdm: bool,
    pub max_attest_age_secs: i64,
    /// Zero disables exceptions.
    pub max_exceptions: usize,
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.binding != binding
            || self.allowed_platforms == 0
            || self.allowed_platforms & !ALL_PLATFORMS != 0
            || self.min_os_version < [1, 0, 0, 0]
            || !self.require_encryption
            || !(1..=MAX_ATTESTATION_TTL_SECS).contains(&self.max_attest_age_secs)
            || self.max_exceptions > MAX_EXCEPTIONS
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        let floor = Self {
            allowed_platforms: self.allowed_platforms & live.allowed_platforms,
            min_os_version: self.min_os_version.max(live.min_os_version),
            require_mdm: self.require_mdm || live.require_mdm,
            max_attest_age_secs: self.max_attest_age_secs.min(live.max_attest_age_secs),
            max_exceptions: self.max_exceptions.min(live.max_exceptions),
            ..self
        };
        // Two individually valid platform sets may have no common member.
        floor.validate(self.binding)?;
        Ok(floor)
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Unknown,
}

/// These stops apply to the policy generation as a whole. Report all known
/// stops independently, even during a policy outage.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub state: State,
    pub policy: Option<Policy>,
}

/// Resolve the enrollment independently of the attestation. The user's
/// credential generation is independent of the policy generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Device {
    pub user_id: ActorId,
    pub user_generation: Generation,
    pub device_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Attestation {
    pub binding: Binding,
    pub device: Device,
    pub attested_at: i64,
    pub platform: Platform,
    pub os_version: OsVersion,
    pub encrypted: bool,
    pub rooted: bool,
    pub jailbroken: bool,
    pub mdm_enrolled: bool,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub device: Device,
    /// None for absent, incomplete, unknown-platform or unverified claims.
    pub attestation: Option<Attestation>,
}

/// A temporary MDM enrollment waiver. No entry can waive the hard posture
/// checks. Resolve each target against the bound tenant on the server.
#[derive(Clone, Copy)]
pub struct Exception {
    pub binding: Binding,
    pub device: Device,
    pub issued_at: i64,
    pub expires_at: i64,
}

pub struct Roster<'a> {
    pub binding: Binding,
    pub entries: &'a [Exception],
}

/// Internal codes only. Give clients a uniform refusal.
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
    InvalidClock,
    InvalidPolicy,
    InvalidException,
    InvalidAttestation,
    StaleAttestation,
    Replay,
    Noncompliant,
    Capacity,
}

#[derive(Clone, Copy)]
struct Actor {
    id: ActorId,
    generation: Generation,
    domain: Option<i64>,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(
        self,
        tenant: i64,
        id: ActorId,
        generation: Generation,
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.id != id
            || self.generation == Generation(0)
            || self.generation != generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// The security column of admin-identity's private roles::PERM_CLASSES.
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

struct Authority<'a> {
    actor: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> From<&'a AdminPrincipal> for Authority<'a> {
    fn from(admin: &'a AdminPrincipal) -> Self {
        Self {
            actor: admin.actor(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }
}

impl Authority<'_> {
    fn authorize(&self, writer: Actor, tenant: i64) -> Result<(), Denial> {
        writer.require_direct_user(tenant, self.actor, self.generation)?;
        let [write] = crate::POLICY_WRITE;
        // Scope, unrestricted reach and policy write must come from one role.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Recent {
    latest: Attestation,
    disputed: bool,
}

pub struct CaDeviceComplianceFloorGuard {
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    exceptions: Vec<Exception>,
    recent: Vec<Recent>,
}

impl CaDeviceComplianceFloorGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(binding)?;
        Ok(Self {
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
            exceptions: Vec::new(),
            recent: Vec::new(),
        })
    }

    /// Clockless authoritative delivery. Success grants no access and says
    /// nothing about quarantine. Stronger evidence supersedes a weaker stop.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::BindingMismatch);
        }
        use Denial::*;
        let stop = [
            (live.legal_hold, LegalHold),
            (live.immutable, Immutable),
            (live.locked, Locked),
            (live.compromised, Compromised),
            (live.revoked, Revoked),
            (live.disabled, Disabled),
        ]
        .into_iter()
        .find(|&(active, reason)| active || self.terminal == Some(reason));
        if let Some((_, reason)) = stop {
            self.terminal = Some(reason);
            return Err(reason);
        }
        Ok(())
    }

    fn advance<T>(
        &mut self,
        binding: Binding,
        live: Live,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<T, Denial>,
    ) -> Result<T, Denial> {
        if binding != self.ceiling.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        let actor = authorize(binding.tenant_id)?;
        match live.state {
            State::Quarantined => return Err(Denial::Quarantined),
            State::Unknown => return Err(Denial::Forbidden),
            State::Active => {}
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(binding)?;
        if self.ceiling.tighten(policy)? != policy {
            return Err(Denial::InvalidPolicy);
        }
        let floor = self.held_floor.tighten(policy)?;

        // Only validated authority can advance time or shorten the lifetime
        // of evidence. A failed posture check cannot undo a tighter policy.
        self.held_floor = floor;
        self.last_now = now;
        self.recent.retain(|r| {
            now.checked_sub(r.latest.attested_at)
                .is_some_and(|age| age < floor.max_attest_age_secs)
        });
        self.exceptions.retain(|e| now < e.expires_at);
        if self.exceptions.len() > floor.max_exceptions {
            self.exceptions.clear();
        }
        Ok(actor)
    }

    /// Replace the entire roster atomically using both sealed principals
    /// from the same administrative request. An empty roster revokes all.
    pub fn set_exceptions(
        &mut self,
        writer: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        roster: Roster<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.install(live, roster, now, |tenant| {
            let authority = Authority::from(admin);
            authority.authorize(writer.into(), tenant)?;
            Ok(authority.actor)
        })
    }

    fn install(
        &mut self,
        live: Live,
        roster: Roster<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<ActorId, Denial>,
    ) -> Result<(), Denial> {
        let writer = self.advance(roster.binding, live, now, authorize)?;
        if roster.entries.len() > self.held_floor.max_exceptions {
            return Err(Denial::Capacity);
        }
        let mut next = Vec::new();
        next.try_reserve(roster.entries.len())
            .map_err(|_| Denial::Capacity)?;
        for entry in roster.entries {
            if entry.binding != roster.binding
                || entry.device.device_id <= 0
                || entry.device.user_generation == Generation(0)
                || entry.device.user_id == writer
                || !(0..=now).contains(&entry.issued_at)
                || entry.expires_at <= now
                || entry.expires_at > MAX_UNIX_SECONDS
                || entry
                    .expires_at
                    .checked_sub(entry.issued_at)
                    .is_none_or(|ttl| ttl > MAX_EXCEPTION_SECS)
                || next.iter().any(|e: &Exception| e.device == entry.device)
            {
                return Err(Denial::InvalidException);
            }
            next.push(*entry);
        }
        self.exceptions = next;
        Ok(())
    }

    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(user, live, request, now)
    }

    fn check(
        &mut self,
        user: impl Into<Actor>,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        let device = request.device;
        self.advance(request.binding, live, now, |tenant| {
            user.into()
                .require_direct_user(tenant, device.user_id, device.user_generation)
        })?;
        let proof = request.attestation.ok_or(Denial::InvalidAttestation)?;
        if proof.binding != request.binding || proof.device != device {
            return Err(Denial::BindingMismatch);
        }
        if device.device_id <= 0 || !(0..=now).contains(&proof.attested_at) {
            return Err(Denial::InvalidAttestation);
        }
        let floor = self.held_floor;
        let age = now
            .checked_sub(proof.attested_at)
            .ok_or(Denial::InvalidClock)?;
        if age >= floor.max_attest_age_secs {
            return Err(Denial::StaleAttestation);
        }
        self.remember(proof)?;
        if proof.rooted
            || proof.jailbroken
            || !proof.encrypted
            || floor.allowed_platforms & proof.platform as u8 == 0
            || proof.os_version < floor.min_os_version
            || (floor.require_mdm
                && !proof.mdm_enrolled
                && !self.exceptions.iter().any(|e| e.device == device))
        {
            return Err(Denial::Noncompliant);
        }
        Ok(())
    }

    // A verified negative report supersedes older positive evidence. An
    // identical snapshot may be reused until expiry. Conflicting reports in
    // the same second require a newer attestation for this device alone.
    fn remember(&mut self, proof: Attestation) -> Result<(), Denial> {
        if let Some(r) = self
            .recent
            .iter_mut()
            .find(|r| r.latest.device == proof.device)
        {
            if proof.attested_at < r.latest.attested_at {
                return Err(Denial::Replay);
            }
            if proof.attested_at == r.latest.attested_at && (r.disputed || proof != r.latest) {
                r.disputed = true;
                return Err(Denial::Replay);
            }
            r.latest = proof;
            r.disputed = false;
        } else {
            if self.recent.len() >= MAX_RECENT_DEVICES {
                return Err(Denial::Capacity);
            }
            self.recent.try_reserve(1).map_err(|_| Denial::Capacity)?;
            self.recent.push(Recent {
                latest: proof,
                disputed: false,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 11,
        policy_id: 12,
        generation: Generation(3),
    };
    const FOREIGN: Binding = Binding {
        policy_id: 13,
        ..BINDING
    };
    const MOBILE: u8 = Platform::Ios as u8 | Platform::Android as u8;
    const POLICY: Policy = Policy {
        binding: BINDING,
        allowed_platforms: MOBILE,
        min_os_version: [12, 10, 1, 2],
        require_encryption: true,
        require_mdm: false,
        max_attest_age_secs: 60,
        max_exceptions: 2,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        revoked: false,
        disabled: false,
        state: State::Active,
        policy: Some(POLICY),
    };

    fn guard() -> CaDeviceComplianceFloorGuard {
        CaDeviceComplianceFloorGuard::new(BINDING, POLICY).unwrap()
    }

    fn user() -> Actor {
        Actor {
            id: ActorId::new(22).unwrap(),
            generation: Generation(5),
            domain: Some(BINDING.tenant_id),
            direct: true,
        }
    }

    fn proof() -> Attestation {
        Attestation {
            binding: BINDING,
            device: Device {
                user_id: user().id,
                user_generation: user().generation,
                device_id: 33,
            },
            attested_at: 100,
            platform: Platform::Ios,
            os_version: POLICY.min_os_version,
            encrypted: true,
            rooted: false,
            jailbroken: false,
            mdm_enrolled: true,
        }
    }

    fn request(p: Attestation) -> Request {
        Request {
            binding: BINDING,
            device: p.device,
            attestation: Some(p),
        }
    }

    fn exception() -> Exception {
        Exception {
            binding: BINDING,
            device: proof().device,
            issued_at: 100,
            expires_at: 110,
        }
    }

    fn roster(entries: &[Exception]) -> Roster<'_> {
        Roster {
            binding: BINDING,
            entries,
        }
    }

    fn writer(tenant: i64) -> Result<ActorId, Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(ActorId::new(44).unwrap())
    }

    #[test]
    fn invalid_bindings_and_ceilings_cannot_start_a_guard() {
        for binding in [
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
                CaDeviceComplianceFloorGuard::new(binding, Policy { binding, ..POLICY }),
                Err(BindingMismatch)
            ));
        }
        for policy in [
            Policy {
                binding: FOREIGN,
                ..POLICY
            },
            Policy {
                min_os_version: [0, 1, 0, 0],
                ..POLICY
            },
            Policy {
                allowed_platforms: 0,
                ..POLICY
            },
            Policy {
                allowed_platforms: ALL_PLATFORMS | 128,
                ..POLICY
            },
            Policy {
                require_encryption: false,
                ..POLICY
            },
            Policy {
                max_attest_age_secs: 0,
                ..POLICY
            },
            Policy {
                max_attest_age_secs: MAX_ATTESTATION_TTL_SECS + 1,
                ..POLICY
            },
            Policy {
                max_exceptions: usize::MAX,
                ..POLICY
            },
        ] {
            assert!(matches!(
                CaDeviceComplianceFloorGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn foreign_requests_neither_observe_nor_probe_stops() {
        let stop = Live {
            revoked: true,
            ..LIVE
        };
        let mut g = guard();
        for binding in [
            FOREIGN,
            Binding {
                tenant_id: 88,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let req = Request {
                binding,
                ..request(proof())
            };
            let foreign = Live { binding, ..stop };
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(g.check(user(), stop, req, 100), Err(BindingMismatch));
            assert_eq!(
                g.install(
                    stop,
                    Roster {
                        binding,
                        entries: &[]
                    },
                    100,
                    writer
                ),
                Err(BindingMismatch)
            );
            assert_eq!(g.check(user(), LIVE, request(proof()), 100), Ok(()));
            assert_eq!(g.observe(stop), Err(Revoked));
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(g.check(user(), LIVE, req, 100), Err(BindingMismatch));
            assert_eq!(
                g.check(user(), foreign, request(proof()), 100),
                Err(BindingMismatch)
            );
            g = guard();
        }
    }

    #[test]
    fn clockless_stops_upgrade_before_authorization_even_during_outages() {
        let mut g = guard();
        let outage = Live {
            state: State::Quarantined,
            policy: None,
            ..LIVE
        };
        for (event, reason) in [
            (
                Live {
                    disabled: true,
                    ..outage
                },
                Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..outage
                },
                Revoked,
            ),
            (
                Live {
                    compromised: true,
                    revoked: true,
                    ..outage
                },
                Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..outage
                },
                Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..outage
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    ..outage
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.install(event, roster(&[]), i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(LIVE), Err(reason));
            assert_eq!(
                g.observe(Live {
                    disabled: true,
                    ..LIVE
                }),
                Err(reason)
            );
            assert_eq!(g.check(user(), LIVE, request(proof()), -1), Err(reason));
        }
        let mut g = guard();
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Revoked)
        );
        assert_eq!(
            g.observe(Live {
                compromised: true,
                ..LIVE
            }),
            Err(Compromised)
        );
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Compromised)
        );
    }

    #[test]
    fn direct_auth_precedes_quarantine_clock_policy_and_inventory() {
        let mut g = guard();
        let req = request(proof());
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let entries = [exception(); MAX_EXCEPTIONS + 1];
        for live in [
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            for bad in [
                Actor {
                    domain: None,
                    ..user()
                },
                Actor {
                    domain: Some(12),
                    ..user()
                },
                Actor {
                    id: ActorId::new(99).unwrap(),
                    ..user()
                },
                Actor {
                    generation: Generation(0),
                    ..user()
                },
                Actor {
                    generation: Generation(6),
                    ..user()
                },
                Actor {
                    direct: false,
                    ..user()
                },
            ] {
                assert_eq!(g.check(bad, live, req, i64::MAX), Err(Forbidden));
            }
            for now in [100, i64::MAX] {
                assert_eq!(
                    g.install(live, roster(&entries), now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(g.check(user(), quarantine, req, 150), Err(Quarantined));
        assert_eq!(
            g.check(
                user(),
                Live {
                    state: State::Unknown,
                    ..LIVE
                },
                req,
                150
            ),
            Err(Forbidden)
        );
        assert_eq!(g.check(user(), LIVE, req, 100), Ok(()));
    }

    #[test]
    fn security_grants_match_the_complete_canonical_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn writes_require_one_unconfined_tenant_role_and_exact_security_sod() {
        let tenant = BINDING.tenant_id;
        let classes = BTreeSet::from(["security".into()]);
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let auth = Authority {
            actor: user().id,
            generation: user().generation,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &all,
        };
        assert_eq!(auth.authorize(user(), tenant), Ok(()));
        let write = BTreeSet::from(["access.policy_write".into()]);
        assert_eq!(
            Authority {
                permissions: &write,
                ..auth
            }
            .authorize(user(), tenant),
            Ok(())
        );
        for bad in [
            Authority {
                actor: ActorId::new(45).unwrap(),
                ..auth
            },
            Authority {
                generation: Generation(0),
                ..auth
            },
            Authority {
                generation: Generation(6),
                ..auth
            },
            Authority {
                admin_scope: None,
                ..auth
            },
            Authority {
                admin_scope: Some(12),
                ..auth
            },
            Authority { roles: 0, ..auth },
            Authority { roles: 2, ..auth },
            Authority {
                unconfined: false,
                ..auth
            },
            Authority {
                global: true,
                ..auth
            },
            Authority {
                classes: None,
                ..auth
            },
        ] {
            assert_eq!(bad.authorize(user(), tenant), Err(Forbidden));
        }
        for wrong in [
            BTreeSet::new(),
            BTreeSet::from(["Security".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            let bad = Authority {
                classes: Some(&wrong),
                ..auth
            };
            assert_eq!(bad.authorize(user(), tenant), Err(Forbidden));
        }
        for key in [
            "users.impersonate",
            "audit.read",
            "users.create",
            "*",
            "access.policy_write.x",
        ] {
            let mut mixed = write.clone();
            mixed.insert(key.into());
            let bad = Authority {
                permissions: &mixed,
                ..auth
            };
            assert_eq!(bad.authorize(user(), tenant), Err(Forbidden));
        }
        let read = BTreeSet::from(["access.policy_read".into()]);
        assert_eq!(
            Authority {
                permissions: &read,
                ..auth
            }
            .authorize(user(), tenant),
            Err(Forbidden)
        );
    }

    #[test]
    fn disjoint_live_platforms_leave_floor_clock_roster_and_replay_intact() {
        let ios = Policy {
            allowed_platforms: Platform::Ios as u8,
            require_mdm: true,
            ..POLICY
        };
        let android = Policy {
            allowed_platforms: Platform::Android as u8,
            min_os_version: [99, 0, 0, 0],
            max_attest_age_secs: 1,
            max_exceptions: 0,
            ..POLICY
        };
        let mut g = guard();
        let req = request(Attestation {
            mdm_enrolled: false,
            ..proof()
        });
        g.install(
            Live {
                policy: Some(ios),
                ..LIVE
            },
            roster(&[exception()]),
            100,
            writer,
        )
        .unwrap();
        assert_eq!(g.check(user(), LIVE, req, 100), Ok(()));
        let disjoint = Live {
            policy: Some(android),
            ..LIVE
        };
        assert_eq!(g.check(user(), disjoint, req, 200), Err(InvalidPolicy));
        assert_eq!(
            g.install(disjoint, roster(&[]), 200, writer),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == ios);
        assert_eq!(
            (g.last_now, g.recent.len(), g.exceptions.len()),
            (100, 1, 1)
        );
        let older = request(Attestation {
            attested_at: 99,
            ..proof()
        });
        assert_eq!(g.check(user(), LIVE, older, 101), Err(Replay));
        assert_eq!(g.check(user(), LIVE, req, 101), Ok(()));
    }

    #[test]
    fn malformed_and_out_of_ceiling_policy_or_clock_cannot_advance_state() {
        let mut g = guard();
        let req = request(proof());
        let tight = Policy {
            min_os_version: [14, 0, 0, 0],
            ..POLICY
        };
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let live = Live {
                policy: Some(tight),
                ..LIVE
            };
            assert_eq!(g.check(user(), live, req, now), Err(InvalidClock));
            assert_eq!(g.install(live, roster(&[]), now, writer), Err(InvalidClock));
        }
        for policy in [
            None,
            Some(Policy {
                binding: FOREIGN,
                ..tight
            }),
            Some(Policy {
                require_encryption: false,
                ..tight
            }),
            Some(Policy {
                allowed_platforms: 0,
                ..tight
            }),
            Some(Policy {
                allowed_platforms: ALL_PLATFORMS,
                ..tight
            }),
            Some(Policy {
                min_os_version: [12, 10, 1, 1],
                ..tight
            }),
            Some(Policy {
                max_attest_age_secs: 0,
                ..tight
            }),
            Some(Policy {
                max_attest_age_secs: 61,
                ..tight
            }),
            Some(Policy {
                max_exceptions: 3,
                ..tight
            }),
        ] {
            let live = Live { policy, ..LIVE };
            assert_eq!(g.check(user(), live, req, 200), Err(InvalidPolicy));
            assert_eq!(
                g.install(live, roster(&[]), 200, writer),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 0);
        assert!(g.held_floor == POLICY);
        assert!(g.recent.is_empty());
        assert_eq!(g.check(user(), LIVE, req, 100), Ok(()));
    }

    #[test]
    fn independent_floors_survive_denials_and_later_relaxation() {
        let mut g = guard();
        let tightened = Policy {
            min_os_version: [13, 0, 0, 1],
            allowed_platforms: Platform::Ios as u8,
            require_mdm: true,
            max_exceptions: 0,
            max_attest_age_secs: 10,
            ..POLICY
        };
        let live = Live {
            policy: Some(tightened),
            ..LIVE
        };
        let missing = Request {
            attestation: None,
            ..request(proof())
        };
        assert_eq!(g.check(user(), live, missing, 100), Err(InvalidAttestation));
        assert_eq!(
            g.check(user(), LIVE, request(proof()), 100),
            Err(Noncompliant)
        );
        let good = Attestation {
            os_version: tightened.min_os_version,
            attested_at: 101,
            ..proof()
        };
        assert_eq!(g.check(user(), LIVE, request(good), 110), Ok(()));
        assert_eq!(
            g.check(user(), LIVE, request(good), 111),
            Err(StaleAttestation)
        );
        let bad = Attestation {
            platform: Platform::Android,
            attested_at: 111,
            ..good
        };
        assert_eq!(g.check(user(), LIVE, request(bad), 111), Err(Noncompliant));
        let unmanaged = Attestation {
            mdm_enrolled: false,
            attested_at: 112,
            ..good
        };
        assert_eq!(
            g.check(user(), LIVE, request(unmanaged), 112),
            Err(Noncompliant)
        );
        assert_eq!(
            g.install(LIVE, roster(&[exception()]), 112, writer),
            Err(Capacity)
        );
        assert!(g.held_floor == tightened);
    }

    #[test]
    fn time_is_monotonic_and_age_has_an_exclusive_deadline() {
        let mut g = guard();
        for attested_at in [i64::MIN, -1, 101, i64::MAX] {
            let bad = request(Attestation {
                attested_at,
                ..proof()
            });
            assert_eq!(g.check(user(), LIVE, bad, 100), Err(InvalidAttestation));
        }
        let req = request(proof());
        assert_eq!(g.check(user(), LIVE, req, 159), Ok(()));
        assert_eq!(g.check(user(), LIVE, req, 160), Err(StaleAttestation));
        assert_eq!(g.check(user(), LIVE, req, 159), Err(InvalidClock));
        let mut g = guard();
        for now in [0, MAX_UNIX_SECONDS] {
            let fresh = request(Attestation {
                attested_at: now,
                ..proof()
            });
            assert_eq!(g.check(user(), LIVE, fresh, now), Ok(()));
        }
    }

    #[test]
    fn proof_must_match_the_authenticated_enrollment() {
        let mut g = guard();
        let req = request(proof());
        let device = req.device;
        for foreign in [
            Device {
                user_id: ActorId::new(99).unwrap(),
                ..device
            },
            Device {
                user_generation: Generation(9),
                ..device
            },
            Device {
                device_id: 34,
                ..device
            },
        ] {
            let other = Attestation {
                device: foreign,
                ..proof()
            };
            let bad = Request {
                attestation: Some(other),
                ..req
            };
            assert_eq!(g.check(user(), LIVE, bad, 100), Err(BindingMismatch));
        }
        let other = request(Attestation {
            binding: FOREIGN,
            ..proof()
        });
        assert_eq!(g.check(user(), LIVE, other, 100), Err(BindingMismatch));
        let bad = request(Attestation {
            device: Device {
                device_id: 0,
                ..device
            },
            ..proof()
        });
        assert_eq!(g.check(user(), LIVE, bad, 100), Err(InvalidAttestation));
        assert!(g.recent.is_empty());
    }

    #[test]
    fn replay_and_conflicting_evidence_are_isolated_and_recover_on_renewal() {
        let mut g = guard();
        let req = request(proof());
        let newer = Attestation {
            rooted: true,
            attested_at: 101,
            ..proof()
        };
        assert_eq!(g.check(user(), LIVE, req, 100), Ok(()));
        assert_eq!(
            g.check(user(), LIVE, request(newer), 101),
            Err(Noncompliant)
        );
        assert_eq!(g.check(user(), LIVE, req, 101), Err(Replay));
        let conflict = request(Attestation {
            rooted: false,
            ..newer
        });
        assert_eq!(g.check(user(), LIVE, conflict, 101), Err(Replay));
        assert_eq!(g.check(user(), LIVE, request(newer), 101), Err(Replay));
        let second = Device {
            device_id: 34,
            ..req.device
        };
        let other = request(Attestation {
            device: second,
            ..proof()
        });
        assert_eq!(g.check(user(), LIVE, other, 101), Ok(()));
        let repaired = request(Attestation {
            attested_at: 102,
            ..proof()
        });
        assert_eq!(g.check(user(), LIVE, repaired, 102), Ok(()));
        assert_eq!(g.check(user(), LIVE, repaired, 160), Ok(()));
        assert_eq!(g.recent.len(), 1);
    }

    #[test]
    fn capacity_never_evicts_live_replay_records() {
        let mut g = guard();
        for index in 1..=MAX_RECENT_DEVICES {
            let device = Device {
                device_id: i64::try_from(index).unwrap(),
                ..proof().device
            };
            g.remember(Attestation { device, ..proof() }).unwrap();
        }
        let device = Device {
            device_id: i64::MAX,
            ..proof().device
        };
        let another = request(Attestation {
            device,
            attested_at: 159,
            ..proof()
        });
        assert_eq!(g.check(user(), LIVE, another, 159), Err(Capacity));
        assert_eq!(g.recent.len(), MAX_RECENT_DEVICES);
        assert_eq!(g.check(user(), LIVE, request(proof()), 159), Ok(()));
        assert_eq!(g.check(user(), LIVE, another, 160), Ok(()));
        assert_eq!(g.recent.len(), 1);
    }

    #[test]
    fn exception_never_waives_hard_posture_or_freshness() {
        let live = Live {
            policy: Some(Policy {
                require_mdm: true,
                ..POLICY
            }),
            ..LIVE
        };
        let unmanaged = Attestation {
            mdm_enrolled: false,
            ..proof()
        };
        for bad in [
            Attestation {
                rooted: true,
                ..unmanaged
            },
            Attestation {
                jailbroken: true,
                ..unmanaged
            },
            Attestation {
                encrypted: false,
                ..unmanaged
            },
            Attestation {
                os_version: [12, 9, 99, 99],
                ..unmanaged
            },
            Attestation {
                os_version: [12, 10, 1, 1],
                ..unmanaged
            },
            Attestation {
                platform: Platform::Windows,
                ..unmanaged
            },
        ] {
            let mut g = guard();
            g.install(live, roster(&[exception()]), 100, writer)
                .unwrap();
            assert_eq!(g.check(user(), live, request(bad), 100), Err(Noncompliant));
        }
        let mut g = guard();
        g.install(live, roster(&[exception()]), 100, writer)
            .unwrap();
        let stale = request(Attestation {
            attested_at: 40,
            ..unmanaged
        });
        assert_eq!(g.check(user(), live, stale, 100), Err(StaleAttestation));
        let device = Device {
            device_id: 34,
            ..unmanaged.device
        };
        let other = request(Attestation {
            device,
            ..unmanaged
        });
        assert_eq!(g.check(user(), live, other, 100), Err(Noncompliant));
        assert_eq!(g.check(user(), live, request(unmanaged), 109), Ok(()));
        assert_eq!(
            g.check(user(), live, request(unmanaged), 110),
            Err(Noncompliant)
        );
        assert!(g.exceptions.is_empty());
    }

    #[test]
    fn bounded_replacement_rejects_duplicates_self_grants_and_bad_windows_atomically() {
        let mut g = guard();
        let e = exception();
        let second = Device {
            device_id: 34,
            ..e.device
        };
        let other = Exception {
            device: second,
            ..e
        };
        g.install(LIVE, roster(&[e]), 100, writer).unwrap();
        for invalid in [
            other,
            Exception {
                binding: FOREIGN,
                ..e
            },
            Exception {
                device: Device {
                    device_id: 0,
                    ..e.device
                },
                ..e
            },
            Exception {
                device: Device {
                    user_generation: Generation(0),
                    ..e.device
                },
                ..e
            },
            Exception {
                device: Device {
                    user_id: writer(11).unwrap(),
                    ..e.device
                },
                ..e
            },
            Exception { issued_at: -1, ..e },
            Exception {
                issued_at: 101,
                ..e
            },
            Exception {
                expires_at: 100,
                ..e
            },
            Exception {
                expires_at: 101 + MAX_EXCEPTION_SECS,
                ..e
            },
            Exception {
                expires_at: i64::MAX,
                ..e
            },
        ] {
            assert_eq!(
                g.install(LIVE, roster(&[other, invalid]), 100, writer),
                Err(InvalidException)
            );
            assert_eq!(g.exceptions.len(), 1);
            assert!(g.exceptions.iter().all(|x| x.device == e.device));
        }
        assert_eq!(g.install(LIVE, roster(&[e; 3]), 100, writer), Err(Capacity));
        assert_eq!(g.install(LIVE, roster(&[e, other]), 100, writer), Ok(()));
        assert_eq!(g.exceptions.len(), 2);
        let smaller = Live {
            policy: Some(Policy {
                max_exceptions: 1,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(g.check(user(), smaller, request(proof()), 100), Ok(()));
        assert!(g.exceptions.is_empty());
        assert_eq!(
            g.install(LIVE, roster(&[e, other]), 100, writer),
            Err(Capacity)
        );
        assert_eq!(g.install(LIVE, roster(&[e]), 100, writer), Ok(()));
        assert_eq!(g.install(LIVE, roster(&[]), 100, writer), Ok(()));
        assert!(g.exceptions.is_empty());
    }
}
