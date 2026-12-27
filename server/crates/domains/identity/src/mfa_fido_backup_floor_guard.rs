//! Serialize removals under the identity fence, one guard per owner generation.
//! The caller verifies a fresh, operation- and target-bound possession grant
//! (or admin step-up), reads the complete inventory under the same lock, and
//! commits proof consumption, deletion and generation changes atomically.
//! Keep terminal evidence and tightened limits even on denial. Reconcile
//! uncertain commits with durable state before admitting further operations.
#![forbid(unsafe_code)]

use crate::passkey_challenge_ttl_guard::MAX_TTL_SECS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;
use subtle::{Choice, ConstantTimeEq};

pub const MAX_FACTORS: usize = 128;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
type Pin = CtOutput<Sha256>;

/// Internal only. Map every failure to the same refusal at the wire boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Compromised,
    Locked,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidProof,
    Replay,
    InvalidInventory,
    LastStrongFactor,
    BelowFloor,
    Capacity,
}

fn pin(bytes: [u8; 32]) -> Option<Pin> {
    let value = Pin::new(bytes.into());
    (value != Pin::new([0; 32].into())).then_some(value)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, user_id: ActorId, generation: Generation) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
        })
    }
}

/// Only FIDO registrations with user verification qualify as phishing-resistant.
/// Map recovery codes, email, SMS and unverified methods to Other.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Method {
    DeviceBoundFido = 1,
    SyncedPasskey = 2,
    Totp = 4,
    NumberMatchingPush = 8,
    Other = 0,
}

const RESISTANT: u8 = Method::DeviceBoundFido as u8 | Method::SyncedPasskey as u8;
pub const STRONG_METHODS: u8 = RESISTANT | Method::Totp as u8 | Method::NumberMatchingPush as u8;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub min_factors: usize,
    pub min_phishing_resistant: usize,
    /// Bitwise union of approved strong Method values.
    pub allowed_methods: u8,
    pub allow_admin_reset: bool,
    pub proof_ttl_secs: i64,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<Self, Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_FACTORS).contains(&self.min_factors)
            || self.min_phishing_resistant > self.min_factors
            || self.allowed_methods == 0
            || self.allowed_methods & !STRONG_METHODS != 0
            || (self.min_phishing_resistant > 0 && self.allowed_methods & RESISTANT == 0)
            || !(1..=MAX_TTL_SECS).contains(&self.proof_ttl_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        Self {
            tenant_id: self.tenant_id,
            min_factors: self.min_factors.max(live.min_factors),
            min_phishing_resistant: self.min_phishing_resistant.max(live.min_phishing_resistant),
            allowed_methods: self.allowed_methods & live.allowed_methods,
            allow_admin_reset: self.allow_admin_reset && live.allow_admin_reset,
            proof_ttl_secs: self.proof_ttl_secs.min(live.proof_ttl_secs),
        }
        .validate(self.tenant_id)
    }
}

/// Use a server-derived digest of the stable registration identity. Mark
/// usable only for confirmed, active, uncompromised and unexpired factors.
#[derive(Clone, Copy)]
pub struct Factor {
    pub binding: Binding,
    pub id_sha256: [u8; 32],
    pub method: Method,
    pub usable: bool,
}

/// Trusted account state. Supply None for a missing or malformed policy.
/// The inventory must include the target and every remaining registration.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub compromised: bool,
    pub locked: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
    pub inventory: &'a [Factor],
}

/// Server-resolved target and verified grant. Preserve the original issuance
/// time and proof fingerprint on retries. Never accept client-supplied hashes.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub target_sha256: [u8; 32],
    pub proof_sha256: [u8; 32],
    pub issued_at: i64,
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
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

#[derive(Clone, Copy)]
struct Admin<'a> {
    id: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    id: ActorId,
    generation: Generation,
    direct: bool,
}

impl Actor {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if !self.direct || self.domain != Some(tenant) || self.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding, admin: Option<Admin<'_>>) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        self.require_direct_user(tenant)?;
        let Some(admin) = admin else {
            if self.id != binding.user_id || self.generation != binding.generation {
                return Err(Denial::Forbidden);
            }
            return Ok(());
        };
        // A union of role grants cannot prove the reach of identity.write.
        if self.id == binding.user_id
            || self.id != admin.id
            || self.generation != admin.generation
            || admin.admin_scope != Some(tenant)
            || admin.roles != 1
            || !admin.unconfined
            || admin.global
            || admin
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || admin.permissions.len() > SECURITY_PERMISSIONS.len()
            || !admin.permissions.contains("identity.write")
            || admin.permissions.contains("users.impersonate")
            || admin
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Spent {
    proof: Pin,
    until: i64,
}

pub struct Guard {
    binding: Binding,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    spent: Vec<Spent>,
    removed: Vec<Pin>,
}

impl Guard {
    pub fn new(binding: Binding, initial: Policy) -> Result<Self, Denial> {
        Ok(Self {
            binding,
            held_floor: initial.validate(binding.tenant_id)?,
            terminal: None,
            last_now: 0,
            spent: Vec::new(),
            removed: Vec::new(),
        })
    }

    /// Clockless authoritative evidence only. Success grants no access.
    /// Quarantine is reversible and visible only after authorization.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.compromised, Denial::Compromised),
            (live.locked, Denial::Locked),
            (live.revoked, Denial::Revoked),
            (live.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Pass both sealed principals from the same admission for a tenant
    /// admin reset. Self-service requires the owner principal alone. Supply
    /// trusted Unix seconds. Success reserves this proof and target once.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: Option<&AdminPrincipal>,
        live: Live<'_>,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, now, || {
            let actor = Actor {
                domain: user.domain_id(),
                id: user.user(),
                generation: user.generation(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
            };
            let admin = admin.map(|admin| Admin {
                id: admin.actor(),
                generation: admin.generation(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            });
            (actor, admin)
        })
    }

    fn check_with<'a>(
        &mut self,
        live: Live<'_>,
        request: Request,
        now: i64,
        principals: impl FnOnce() -> (Actor, Option<Admin<'a>>),
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        let (actor, admin) = principals();
        actor.authorize(self.binding, admin)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        self.held_floor = floor;
        self.last_now = now;
        self.spent.retain(|entry| entry.until > now);

        if admin.is_some() && !floor.allow_admin_reset {
            return Err(Denial::Forbidden);
        }
        let proof = pin(request.proof_sha256).ok_or(Denial::InvalidProof)?;
        let until = request
            .issued_at
            .checked_add(floor.proof_ttl_secs)
            .ok_or(Denial::InvalidProof)?;
        if request.issued_at < 0 || request.issued_at > now || now >= until {
            return Err(Denial::InvalidProof);
        }
        let mut replay = Choice::from(0);
        for entry in &self.spent {
            replay |= entry.proof.ct_eq(&proof);
        }
        if bool::from(replay) {
            return Err(Denial::Replay);
        }
        let target = pin(request.target_sha256).ok_or(Denial::InvalidInventory)?;
        self.check_inventory(live.inventory, &target)?;

        // Proofs expire. Deleted registrations stay excluded for the entire
        // generation, even if an older inventory is supplied after expiry.
        if self.removed.len() >= MAX_FACTORS {
            return Err(Denial::Capacity);
        }
        self.removed.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.removed.push(target);
        self.spent.push(Spent { proof, until });
        Ok(())
    }

    fn check_inventory(&self, inventory: &[Factor], target: &Pin) -> Result<(), Denial> {
        if !(1..=MAX_FACTORS).contains(&inventory.len()) {
            return Err(Denial::InvalidInventory);
        }
        let mut found = Choice::from(0);
        let mut invalid = Choice::from(0);
        let mut remaining = 0usize;
        let mut resistant = 0usize;
        for (index, factor) in inventory.iter().enumerate() {
            if factor.binding != self.binding {
                return Err(Denial::InvalidInventory);
            }
            let id = pin(factor.id_sha256).ok_or(Denial::InvalidInventory)?;
            for previous in inventory.iter().take(index) {
                invalid |= id.ct_eq(&Pin::new(previous.id_sha256.into()));
            }
            for removed in &self.removed {
                invalid |= id.ct_eq(removed);
            }
            let selected = id.ct_eq(target);
            found |= selected;
            let allowed = factor.method as u8 & self.held_floor.allowed_methods;
            if factor.usable && allowed != 0 {
                let count = usize::from((!selected).unwrap_u8());
                remaining = remaining
                    .checked_add(count)
                    .ok_or(Denial::InvalidInventory)?;
                if allowed & RESISTANT != 0 {
                    resistant = resistant
                        .checked_add(count)
                        .ok_or(Denial::InvalidInventory)?;
                }
            }
        }
        if bool::from(invalid | !found) {
            return Err(Denial::InvalidInventory);
        }
        if remaining == 0 {
            return Err(Denial::LastStrongFactor);
        }
        if remaining < self.held_floor.min_factors
            || resistant < self.held_floor.min_phishing_resistant
        {
            return Err(Denial::BelowFloor);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::Method::*;
    use super::*;

    const BASE: Policy = Policy {
        tenant_id: 1,
        min_factors: 1,
        min_phishing_resistant: 0,
        allowed_methods: STRONG_METHODS,
        allow_admin_reset: true,
        proof_ttl_secs: MAX_TTL_SECS,
    };

    fn binding() -> Binding {
        Binding::new(1, ActorId::new(2).unwrap(), Generation(3)).unwrap()
    }

    fn guard() -> Guard {
        Guard::new(binding(), BASE).unwrap()
    }

    fn owner() -> Actor {
        Actor {
            domain: Some(1),
            id: binding().user_id,
            generation: Generation(3),
            direct: true,
        }
    }

    fn factor(id: u8, method: Method) -> Factor {
        Factor {
            binding: binding(),
            id_sha256: [id; 32],
            method,
            usable: true,
        }
    }

    fn live(inventory: &[Factor]) -> Live<'_> {
        Live {
            binding: binding(),
            legal_hold: false,
            immutable: false,
            compromised: false,
            locked: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Some(BASE),
            inventory,
        }
    }

    fn request(target: u8) -> Request {
        Request {
            binding: binding(),
            target_sha256: [target; 32],
            proof_sha256: [99; 32],
            issued_at: 0,
        }
    }

    fn check(g: &mut Guard, state: Live<'_>, req: Request, now: i64) -> Result<(), Denial> {
        g.check_with(state, req, now, || (owner(), None))
    }

    #[test]
    fn every_binding_dimension_precedes_terminal_and_quarantine() {
        let b = binding();
        for tenant in [-1, 0] {
            assert!(Binding::new(tenant, b.user_id, b.generation).is_err());
        }
        assert!(Binding::new(1, b.user_id, Generation(0)).is_err());
        for foreign in [
            Binding { tenant_id: 2, ..b },
            Binding {
                user_id: ActorId::new(4).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut g = guard();
            let evidence = Live {
                compromised: true,
                quarantined: true,
                ..live(&[])
            };
            let bad = Request {
                binding: foreign,
                ..request(1)
            };
            let other = Live {
                binding: foreign,
                ..evidence
            };
            for expected in [None, Some(Revoked)] {
                assert_eq!(g.observe(other), Err(InvalidBinding));
                assert_eq!(check(&mut g, other, request(1), 0), Err(InvalidBinding));
                assert_eq!(check(&mut g, evidence, bad, 0), Err(InvalidBinding));
                assert_eq!(
                    check(
                        &mut g,
                        Live {
                            quarantined: true,
                            ..live(&[])
                        },
                        bad,
                        0
                    ),
                    Err(InvalidBinding)
                );
                assert_eq!(g.terminal, expected);
                assert_eq!(
                    g.observe(Live {
                        revoked: true,
                        ..live(&[])
                    }),
                    Err(Revoked)
                );
            }
        }
    }

    #[test]
    fn clockless_evidence_upgrades_even_on_unauthorized_calls() {
        let mut g = guard();
        let state = Live {
            policy: None,
            quarantined: true,
            ..live(&[])
        };
        assert_eq!(g.observe(state), Ok(()));
        for (update, reason) in [
            (
                Live {
                    disabled: true,
                    ..state
                },
                Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..state
                },
                Revoked,
            ),
            (
                Live {
                    locked: true,
                    revoked: true,
                    ..state
                },
                Locked,
            ),
            (
                Live {
                    compromised: true,
                    locked: true,
                    ..state
                },
                Compromised,
            ),
            (
                Live {
                    immutable: true,
                    compromised: true,
                    ..state
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    immutable: true,
                    ..state
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check_with(update, request(1), i64::MAX, || unreachable!()),
                Err(reason)
            );
            assert_eq!(
                g.observe(Live {
                    disabled: true,
                    ..state
                }),
                Err(reason)
            );
            assert_eq!(g.observe(live(&[])), Err(reason));
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let quarantine = Live {
            quarantined: true,
            policy: None,
            ..live(&[])
        };
        for bad in [
            Actor {
                direct: false,
                ..owner()
            },
            Actor {
                domain: None,
                ..owner()
            },
            Actor {
                domain: Some(2),
                ..owner()
            },
            Actor {
                generation: Generation(0),
                ..owner()
            },
            Actor {
                generation: Generation(4),
                ..owner()
            },
            Actor {
                id: ActorId::new(5).unwrap(),
                ..owner()
            },
        ] {
            for state in [
                quarantine,
                Live {
                    quarantined: false,
                    ..quarantine
                },
                live(&[]),
            ] {
                assert_eq!(
                    g.check_with(state, request(0), -1, || (bad, None)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(check(&mut g, quarantine, request(0), -1), Err(Quarantined));
        let factors = [factor(1, Totp), factor(2, DeviceBoundFido)];
        assert_eq!(check(&mut g, live(&factors), request(1), 0), Ok(()));
    }

    #[test]
    fn admin_reset_requires_one_direct_tenant_security_role() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let full: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            full,
            SECURITY_PERMISSIONS
                .iter()
                .copied()
                .map(String::from)
                .collect()
        );
        let actor = Actor {
            id: ActorId::new(7).unwrap(),
            generation: Generation(8),
            ..owner()
        };
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["identity.write".to_owned()]);
        let admin = Admin {
            id: actor.id,
            generation: actor.generation,
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let quarantine = Live {
            quarantined: true,
            policy: None,
            ..live(&[])
        };
        for bad in [
            Admin {
                id: owner().id,
                ..admin
            },
            Admin {
                generation: Generation(3),
                ..admin
            },
            Admin {
                admin_scope: None,
                ..admin
            },
            Admin {
                admin_scope: Some(2),
                ..admin
            },
            Admin { roles: 0, ..admin },
            Admin { roles: 2, ..admin },
            Admin {
                unconfined: false,
                ..admin
            },
            Admin {
                global: true,
                ..admin
            },
            Admin {
                classes: None,
                ..admin
            },
            Admin {
                classes: Some(&mixed),
                ..admin
            },
        ] {
            assert_eq!(
                guard().check_with(quarantine, request(1), -1, || (actor, Some(bad))),
                Err(Forbidden)
            );
        }
        for invalid in [
            Actor {
                direct: false,
                ..actor
            },
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                domain: Some(2),
                ..actor
            },
            owner(),
        ] {
            let matching = Admin {
                id: invalid.id,
                generation: invalid.generation,
                ..admin
            };
            assert_eq!(invalid.authorize(binding(), Some(matching)), Err(Forbidden));
        }
        for grants in [
            vec!["users.password_reset"],
            vec!["identity.write", "users.impersonate"],
            vec!["identity.write", "audit.export"],
            vec!["identity.write.extra"],
            vec!["*"],
        ] {
            let permissions = grants.into_iter().map(String::from).collect();
            let bad = Admin {
                permissions: &permissions,
                ..admin
            };
            assert_eq!(actor.authorize(binding(), Some(bad)), Err(Forbidden));
        }
        let factors = [factor(1, Totp), factor(2, DeviceBoundFido)];
        for permissions in [&permissions, &full] {
            let reset = || {
                (
                    actor,
                    Some(Admin {
                        permissions,
                        ..admin
                    }),
                )
            };
            assert_eq!(
                guard().check_with(live(&factors), request(1), 0, reset),
                Ok(())
            );
            assert_eq!(
                guard().check_with(live(&factors), request(2), 0, reset),
                Ok(())
            );
            assert_eq!(
                guard().check_with(live(&factors[..1]), request(1), 0, reset),
                Err(LastStrongFactor)
            );
            let mut g = guard();
            let off = Policy {
                allow_admin_reset: false,
                ..BASE
            };
            let strict = Live {
                policy: Some(off),
                ..live(&factors)
            };
            for state in [strict, live(&factors)] {
                assert_eq!(g.check_with(state, request(1), 0, reset), Err(Forbidden));
            }
        }
    }

    #[test]
    fn counts_only_distinct_usable_allowed_backups_after_removal() {
        let target = factor(1, DeviceBoundFido);
        for backup in [
            factor(2, Other),
            Factor {
                usable: false,
                ..factor(2, DeviceBoundFido)
            },
            factor(2, Totp),
        ] {
            let policy = Policy {
                allowed_methods: RESISTANT,
                ..BASE
            };
            let mut g = Guard::new(binding(), policy).unwrap();
            assert_eq!(
                check(&mut g, live(&[target, backup]), request(1), 0),
                Err(LastStrongFactor)
            );
        }
        let factors = [target, factor(2, Totp), factor(3, SyncedPasskey)];
        let policy = Policy {
            min_factors: 2,
            min_phishing_resistant: 1,
            ..BASE
        };
        let mut g = Guard::new(binding(), policy).unwrap();
        assert_eq!(
            check(&mut g, live(&factors[..2]), request(2), 0),
            Err(BelowFloor)
        );
        assert_eq!(
            check(
                &mut g,
                live(&[target, factor(2, Totp), factor(3, NumberMatchingPush)]),
                request(1),
                0
            ),
            Err(BelowFloor)
        );
        assert_eq!(check(&mut g, live(&factors), request(1), 0), Ok(()));
    }

    #[test]
    fn missing_duplicate_foreign_zero_or_oversize_inventory_fails_closed() {
        let target = factor(1, Totp);
        let backup = factor(2, DeviceBoundFido);
        let foreign = Factor {
            binding: Binding {
                tenant_id: 9,
                ..binding()
            },
            ..backup
        };
        let mut g = guard();
        for factors in [
            vec![],
            vec![backup],
            vec![target, backup, target],
            vec![target, backup, factor(2, Totp)],
            vec![target, backup, foreign],
            vec![target, backup, factor(0, Totp)],
        ] {
            assert_eq!(
                check(&mut g, live(&factors), request(1), 0),
                Err(InvalidInventory)
            );
        }
        let mut factors: Vec<_> = (1..=MAX_FACTORS)
            .map(|id| factor(u8::try_from(id).unwrap(), Totp))
            .collect();
        assert_eq!(
            check(&mut g, live(&factors), request(0), 0),
            Err(InvalidInventory)
        );
        factors.push(factor(255, Totp));
        assert_eq!(
            check(&mut g, live(&factors), request(1), 0),
            Err(InvalidInventory)
        );
        factors.pop();
        assert_eq!(check(&mut g, live(&factors), request(1), 0), Ok(()));
    }

    #[test]
    fn tighter_limits_survive_denial_and_stale_looser_policy() {
        let strict = Policy {
            min_factors: 2,
            min_phishing_resistant: 1,
            allowed_methods: Method::DeviceBoundFido as u8 | Method::Totp as u8,
            allow_admin_reset: false,
            proof_ttl_secs: 5,
            ..BASE
        };
        let mut g = guard();
        let target = factor(1, SyncedPasskey);
        let key = factor(2, DeviceBoundFido);
        let pair = [target, key];
        let state = Live {
            policy: Some(strict),
            ..live(&pair)
        };
        assert_eq!(check(&mut g, state, request(1), 1), Err(BelowFloor));
        for backups in [
            [key, factor(3, SyncedPasskey)],
            [factor(2, Totp), factor(3, Totp)],
        ] {
            let factors = [target, backups[0], backups[1]];
            assert_eq!(
                check(&mut g, live(&factors), request(1), 2),
                Err(BelowFloor)
            );
        }
        let factors = [target, key, factor(3, Totp)];
        assert_eq!(
            check(&mut g, live(&factors), request(1), 5),
            Err(InvalidProof)
        );
        assert!(g.held_floor == strict);
        let fresh = Request {
            issued_at: 1,
            ..request(1)
        };
        assert_eq!(check(&mut g, live(&factors), fresh, 5), Ok(()));
    }

    #[test]
    fn disjoint_or_impossible_intersections_never_mutate_state() {
        let initial = Policy {
            min_phishing_resistant: 1,
            allowed_methods: DeviceBoundFido as u8 | Totp as u8,
            ..BASE
        };
        let mut g = Guard::new(binding(), initial).unwrap();
        let factors = [factor(1, Totp), factor(2, DeviceBoundFido), factor(3, Totp)];
        assert_eq!(check(&mut g, live(&factors), request(1), 1), Ok(()));
        for mask in [SyncedPasskey as u8, Totp as u8] {
            let policy = Policy {
                allowed_methods: mask,
                proof_ttl_secs: 1,
                ..BASE
            };
            assert!(policy.validate(1).is_ok());
            let state = Live {
                policy: Some(policy),
                ..live(&factors[1..])
            };
            assert_eq!(
                check(&mut g, state, request(3), MAX_TTL_SECS),
                Err(InvalidPolicy)
            );
            assert!(g.held_floor == initial);
            assert_eq!(g.last_now, 1);
            assert_eq!(g.spent.len(), 1);
            assert_eq!(g.removed.len(), 1);
        }
        assert_eq!(
            check(&mut g, live(&factors[1..]), request(3), 2),
            Err(Replay)
        );
    }

    #[test]
    fn malformed_live_policy_and_invalid_time_cannot_poison_state() {
        let mut g = guard();
        for invalid in [
            Policy {
                tenant_id: 2,
                ..BASE
            },
            Policy {
                min_factors: 0,
                ..BASE
            },
            Policy {
                min_factors: MAX_FACTORS + 1,
                ..BASE
            },
            Policy {
                min_phishing_resistant: 2,
                ..BASE
            },
            Policy {
                allowed_methods: 0,
                ..BASE
            },
            Policy {
                allowed_methods: u8::MAX,
                ..BASE
            },
            Policy {
                min_phishing_resistant: 1,
                allowed_methods: Totp as u8,
                ..BASE
            },
            Policy {
                proof_ttl_secs: 0,
                ..BASE
            },
            Policy {
                proof_ttl_secs: i64::MAX,
                ..BASE
            },
        ] {
            assert_eq!(Guard::new(binding(), invalid).err(), Some(InvalidPolicy));
            let state = Live {
                policy: Some(invalid),
                ..live(&[])
            };
            assert_eq!(check(&mut g, state, request(1), 55), Err(InvalidPolicy));
        }
        let missing = Live {
            policy: None,
            ..live(&[])
        };
        assert_eq!(check(&mut g, missing, request(1), 55), Err(InvalidPolicy));
        let strict = Policy {
            min_factors: MAX_FACTORS,
            ..BASE
        };
        for now in [-1, i64::MAX] {
            let state = Live {
                policy: Some(strict),
                ..live(&[])
            };
            assert_eq!(check(&mut g, state, request(1), now), Err(InvalidClock));
        }
        assert!(g.held_floor == BASE);
        assert_eq!(g.last_now, 0);
        for issued_at in [-1, 3, i64::MAX] {
            let req = Request {
                issued_at,
                ..request(1)
            };
            assert_eq!(check(&mut g, live(&[]), req, 2), Err(InvalidProof));
        }
        let zero = Request {
            proof_sha256: [0; 32],
            ..request(1)
        };
        assert_eq!(check(&mut g, live(&[]), zero, 2), Err(InvalidProof));
        assert_eq!(check(&mut g, live(&[]), request(1), 1), Err(InvalidClock));
        assert!(g.spent.is_empty() && g.removed.is_empty());
    }

    #[test]
    fn spent_proofs_expire_but_deleted_factors_cannot_return_as_backups() {
        let mut g = guard();
        let factors = [
            factor(1, Totp),
            factor(2, DeviceBoundFido),
            factor(3, SyncedPasskey),
        ];
        assert_eq!(check(&mut g, live(&factors), request(1), 0), Ok(()));
        let current = live(&factors[1..]);
        assert_eq!(check(&mut g, current, request(2), 1), Err(Replay));
        let other = Request {
            proof_sha256: [98; 32],
            issued_at: MAX_TTL_SECS,
            ..request(2)
        };
        assert_eq!(
            check(&mut g, live(&factors), other, MAX_TTL_SECS),
            Err(InvalidInventory)
        );
        assert!(g.spent.is_empty());
        assert_eq!(check(&mut g, current, other, MAX_TTL_SECS), Ok(()));
        assert_eq!(g.spent.len(), 1);
        assert_eq!(g.removed.len(), 2);
    }

    #[test]
    fn proof_and_target_history_are_local_to_one_generation() {
        let mut first = guard();
        let factors = [factor(1, Totp), factor(2, DeviceBoundFido)];
        assert_eq!(check(&mut first, live(&factors), request(1), 0), Ok(()));
        let next = Binding {
            generation: Generation(4),
            ..binding()
        };
        let mut second = Guard::new(next, BASE).unwrap();
        let updated = factors.map(|factor| Factor {
            binding: next,
            ..factor
        });
        let state = Live {
            binding: next,
            ..live(&updated)
        };
        let req = Request {
            binding: next,
            ..request(1)
        };
        let actor = Actor {
            generation: next.generation,
            ..owner()
        };
        assert_eq!(second.check_with(state, req, 0, || (actor, None)), Ok(()));
        assert_eq!(
            check(&mut first, live(&factors), request(1), 0),
            Err(Replay)
        );
    }
}
