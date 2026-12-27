//! Serialize one guard per registered credential under the identity fence.
//! The caller verifies the signature, ceremony type, framing, cross-origin
//! constraints and live key ownership. Supply fields from that same assertion.
//! Persist terminal evidence and tightened policy even on refusal. Commit the
//! count and one-time challenge claim together. On state loss invalidate
//! outstanding ceremonies and restore durable restrictions before use.
#![forbid(unsafe_code)]

use crate::passkey_challenge_ttl_guard::MAX_TTL_SECS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use std::net::IpAddr;
use subtle::{Choice, ConstantTimeEq};

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const ED: u8 = 0x80;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_ORIGIN_BYTES: usize = 8 + 253 + 6;
const MAX_ORIGINS: usize = 32;
const MAX_SPENT: usize = 64;

type Pin = CtOutput<Sha256>;

fn pin(bytes: [u8; 32]) -> Option<Pin> {
    let digest = Pin::new(bytes.into());
    (digest != Pin::new([0; 32].into())).then_some(digest)
}

/// Internal only. Map every denial to the same external refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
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
    RpMismatch,
    OriginDenied,
    InvalidChallenge,
    Replay,
    InvalidFlags,
    UserVerificationRequired,
    ZeroCounterDenied,
    Cloned,
    Capacity,
    Unavailable,
}

#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
    credential: Pin,
}

impl Binding {
    /// Use the server-computed SHA-256 of the decoded registration ID.
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        generation: Generation,
        credential_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
            credential: pin(credential_sha256).ok_or(Denial::InvalidBinding)?,
        })
    }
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

    fn authorize(self, binding: &Binding, admin: Option<Admin<'_>>) -> Result<(), Denial> {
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

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl<'a> From<&'a AdminPrincipal> for Admin<'a> {
    fn from(admin: &'a AdminPrincipal) -> Self {
        Self {
            id: admin.actor(),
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

/// Trusted tenant policy. Supply a registrable RP domain approved upstream
/// and exact HTTPS origins in canonical ASCII serialization.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub rp_id: &'a str,
    pub allowed_origins: &'a [&'a str],
    pub require_uv: bool,
    pub allow_zero_counter: bool,
    pub allow_admin_reset: bool,
    pub ttl_secs: i64,
}

fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && !name.ends_with(".localhost")
        && name.parse::<IpAddr>().map(|ip| ip.to_canonical()).is_err()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host == name)
}

fn origin_pin(origin: &str, rp: &str) -> Result<Pin, Denial> {
    if origin.len() > MAX_ORIGIN_BYTES || !origin.is_ascii() || !origin.starts_with("https://") {
        return Err(Denial::InvalidPolicy);
    }
    let url = url::Url::parse(origin).map_err(|_| Denial::InvalidPolicy)?;
    let host = url.domain().ok_or(Denial::InvalidPolicy)?;
    if !dns_name(host)
        || !(host == rp
            || host
                .strip_suffix(rp)
                .is_some_and(|prefix| prefix.ends_with('.')))
        || url.port() == Some(0)
        || url.origin().ascii_serialization() != origin
    {
        return Err(Denial::InvalidPolicy);
    }
    pin(Sha256::digest(origin).into()).ok_or(Denial::InvalidPolicy)
}

struct Floor {
    rp_hash: Pin,
    origins: Vec<Pin>,
    require_uv: bool,
    allow_zero_counter: bool,
    allow_admin_reset: bool,
    ttl_secs: i64,
}

impl Floor {
    fn validate(tenant: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        if policy.tenant_id != tenant
            || !(1..=MAX_TTL_SECS).contains(&policy.ttl_secs)
            || !(1..=MAX_ORIGINS).contains(&policy.allowed_origins.len())
            || !dns_name(policy.rp_id)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut origins = Vec::new();
        origins
            .try_reserve_exact(policy.allowed_origins.len())
            .map_err(|_| Denial::Unavailable)?;
        for origin in policy.allowed_origins {
            let digest = origin_pin(origin, policy.rp_id)?;
            if origins.contains(&digest) {
                return Err(Denial::InvalidPolicy);
            }
            origins.push(digest);
        }
        Ok(Self {
            rp_hash: pin(Sha256::digest(policy.rp_id).into()).ok_or(Denial::InvalidPolicy)?,
            origins,
            require_uv: policy.require_uv,
            allow_zero_counter: policy.allow_zero_counter,
            allow_admin_reset: policy.allow_admin_reset,
            ttl_secs: policy.ttl_secs,
        })
    }

    fn intersect(&self, mut live: Self) -> Result<Self, Denial> {
        live.origins.retain(|origin| self.origins.contains(origin));
        if self.rp_hash != live.rp_hash || live.origins.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        live.require_uv |= self.require_uv;
        live.allow_zero_counter &= self.allow_zero_counter;
        live.allow_admin_reset &= self.allow_admin_reset;
        live.ttl_secs = self.ttl_secs.min(live.ttl_secs);
        Ok(live)
    }
}

/// Original server ceremony bound to this registration and operation.
/// Never refresh the issuance time on retry.
#[derive(Clone, Copy)]
pub struct Challenge {
    pub sha256: [u8; 32],
    pub issued_at: i64,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<Policy<'a>>,
    pub challenge: Option<Challenge>,
}

/// Signed authenticator data and client data. Hash the decoded challenge
/// server-side, independently of the expected ceremony digest.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    pub rp_id_hash: [u8; 32],
    pub origin: &'a str,
    pub challenge_sha256: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
}

struct Spent {
    digest: Pin,
    issued_at: i64,
}

pub struct Guard {
    binding: Binding,
    held_floor: Floor,
    backup_eligible: bool,
    sign_count: u32,
    terminal: Option<Denial>,
    last_now: i64,
    spent: Vec<Spent>,
}

impl Guard {
    /// Start with the registration's approved policy, BE bit and durable count.
    pub fn new(
        binding: Binding,
        initial: Policy<'_>,
        backup_eligible: bool,
        sign_count: u32,
    ) -> Result<Self, Denial> {
        Ok(Self {
            held_floor: Floor::validate(binding.tenant_id, initial)?,
            binding,
            backup_eligible,
            sign_count,
            terminal: None,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Clockless, authoritative status only. Success grants no access.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != &self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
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

    fn admit(
        &mut self,
        binding: &Binding,
        live: Live<'_>,
        actor: Actor,
        admin: Option<Admin<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        actor.authorize(&self.binding, admin)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let floor = self
            .held_floor
            .intersect(Floor::validate(binding.tenant_id, policy)?)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }

        // Expiry follows the tightest TTL, including for earlier claims.
        let cutoff = now
            .checked_sub(floor.ttl_secs)
            .ok_or(Denial::InvalidClock)?;
        self.held_floor = floor;
        self.last_now = now;
        self.spent.retain(|entry| entry.issued_at > cutoff);
        // A transient quarantine cannot discard a valid policy tightening.
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        Ok(())
    }

    /// Retire the credential after an independent, target-bound admin step-up.
    /// The caller commits that proof, revocation and generation bump together.
    /// Reset never authenticates the owner or clears a counter for reuse.
    pub fn admin_reset(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        target: &Binding,
        now: i64,
    ) -> Result<(), Denial> {
        self.reset_for(user.into(), admin.into(), live, target, now)
    }

    fn reset_for(
        &mut self,
        actor: Actor,
        admin: Admin<'_>,
        live: Live<'_>,
        target: &Binding,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit(target, live, actor, Some(admin), now)?;
        if !self.held_floor.allow_admin_reset {
            return Err(Denial::Forbidden);
        }
        self.terminal = Some(Denial::Revoked);
        Ok(())
    }

    /// Supply trusted Unix seconds. Return the count to persist on acceptance.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<u32, Denial> {
        self.check_for(user.into(), live, request, now)
    }

    fn check_for(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<u32, Denial> {
        self.admit(request.binding, live, actor, None, now)?;
        if pin(request.rp_id_hash).as_ref() != Some(&self.held_floor.rp_hash) {
            return Err(Denial::RpMismatch);
        }
        // Only exact bytes of a prevalidated, canonical origin may match.
        if request.origin.len() > MAX_ORIGIN_BYTES
            || !self
                .held_floor
                .origins
                .contains(&Pin::new(Sha256::digest(request.origin)))
        {
            return Err(Denial::OriginDenied);
        }
        let claim = self.check_challenge(live.challenge, request.challenge_sha256, now)?;
        self.check_flags(request.flags)?;

        // A duplicate challenge is a replay, not independent clone evidence.
        // A fresh assertion cannot return to zero after a positive count.
        if self.sign_count != 0 && request.sign_count <= self.sign_count {
            self.terminal = Some(Denial::Compromised);
            return Err(Denial::Cloned);
        }
        if request.sign_count == 0 && !self.held_floor.allow_zero_counter {
            return Err(Denial::ZeroCounterDenied);
        }
        if self.spent.len() >= MAX_SPENT {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Unavailable)?;
        self.spent.push(claim);
        self.sign_count = request.sign_count;
        Ok(self.sign_count)
    }

    fn check_challenge(
        &self,
        challenge: Option<Challenge>,
        presented: [u8; 32],
        now: i64,
    ) -> Result<Spent, Denial> {
        let challenge = challenge.ok_or(Denial::InvalidChallenge)?;
        let digest = pin(challenge.sha256).ok_or(Denial::InvalidChallenge)?;
        if pin(presented).as_ref() != Some(&digest) || !(0..=now).contains(&challenge.issued_at) {
            return Err(Denial::InvalidChallenge);
        }
        if challenge
            .issued_at
            .checked_add(self.held_floor.ttl_secs)
            .is_none_or(|end| end <= now || end > MAX_UNIX_SECONDS)
        {
            return Err(Denial::InvalidChallenge);
        }
        let mut replay = Choice::from(0);
        for entry in &self.spent {
            replay |= entry.digest.ct_eq(&digest);
        }
        if bool::from(replay) {
            return Err(Denial::Replay);
        }
        Ok(Spent {
            digest,
            issued_at: challenge.issued_at,
        })
    }

    fn check_flags(&self, flags: u8) -> Result<(), Denial> {
        // Reserved bits and attested credential data are invalid in assertions.
        let eligible = flags & BE != 0;
        if flags & !(UP | UV | BE | BS | ED) != 0
            || flags & UP == 0
            || eligible != self.backup_eligible
            || (flags & BS != 0 && !eligible)
        {
            return Err(Denial::InvalidFlags);
        }
        if self.held_floor.require_uv && flags & UV == 0 {
            return Err(Denial::UserVerificationRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const FIRST: &str = "https://login.example.test";
    const SECOND: &str = "https://example.test:8443";
    const BASE: Policy<'static> = Policy {
        tenant_id: 1,
        rp_id: "example.test",
        allowed_origins: &[FIRST, SECOND],
        require_uv: false,
        allow_zero_counter: true,
        allow_admin_reset: true,
        ttl_secs: MAX_TTL_SECS,
    };

    fn binding(key: u8) -> Binding {
        Binding::new(1, ActorId::new(2).unwrap(), Generation(3), [key; 32]).unwrap()
    }

    fn guard(b: &Binding) -> Guard {
        Guard::new(b.clone(), BASE, false, 0).unwrap()
    }

    fn owner() -> Actor {
        Actor {
            domain: Some(1),
            id: ActorId::new(2).unwrap(),
            generation: Generation(3),
            direct: true,
        }
    }

    fn ceremony(b: &Binding, nonce: u8, issued_at: i64) -> (Live<'_>, Request<'_>) {
        let live = Live {
            binding: b,
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Some(BASE),
            challenge: Some(Challenge {
                sha256: [nonce; 32],
                issued_at,
            }),
        };
        let request = Request {
            binding: b,
            rp_id_hash: Sha256::digest(BASE.rp_id).into(),
            origin: FIRST,
            challenge_sha256: [nonce; 32],
            flags: UP | UV,
            sign_count: 1,
        };
        (live, request)
    }

    #[test]
    fn foreign_requests_cannot_read_or_set_any_latch() {
        let b = binding(1);
        for (tenant, generation, key) in [(0, 3, 1), (-1, 3, 1), (1, 0, 1), (1, 3, 0)] {
            assert!(matches!(
                Binding::new(tenant, b.user_id, Generation(generation), [key; 32]),
                Err(InvalidBinding)
            ));
        }
        let (mut live, req) = ceremony(&b, 1, 0);
        live.quarantined = true;
        live.revoked = true;
        for other in [
            Binding {
                tenant_id: 2,
                ..b.clone()
            },
            Binding {
                user_id: ActorId::new(7).unwrap(),
                ..b.clone()
            },
            Binding {
                generation: Generation(2),
                ..b.clone()
            },
            binding(2),
        ] {
            let mut g = guard(&b);
            let foreign = Request {
                binding: &other,
                ..req
            };
            let wrong_live = Live {
                binding: &other,
                ..live
            };
            assert_eq!(g.check_for(owner(), live, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                g.check_for(owner(), wrong_live, req, 0),
                Err(InvalidBinding)
            );
            assert_eq!(g.terminal, None);
            let transient = Live {
                revoked: false,
                ..live
            };
            assert_eq!(
                g.check_for(owner(), transient, foreign, 0),
                Err(InvalidBinding)
            );
            assert_eq!(g.check_for(owner(), transient, req, 0), Err(Quarantined));
            assert_eq!(g.observe(live), Err(Revoked));
            assert_eq!(g.observe(wrong_live), Err(InvalidBinding));
            assert_eq!(g.check_for(owner(), live, foreign, 0), Err(InvalidBinding));
        }
    }

    #[test]
    fn clockless_status_upgrades_in_priority_order_before_authorization() {
        let b = binding(1);
        let mut g = guard(&b);
        let (mut live, req) = ceremony(&b, 1, 0);
        live.policy = None;
        live.quarantined = true;
        let actor = Actor {
            direct: false,
            ..owner()
        };
        for (status, reason) in [
            (
                Live {
                    disabled: true,
                    ..live
                },
                Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..live
                },
                Revoked,
            ),
            (
                Live {
                    revoked: true,
                    compromised: true,
                    ..live
                },
                Compromised,
            ),
            (
                Live {
                    compromised: true,
                    locked: true,
                    ..live
                },
                Locked,
            ),
            (
                Live {
                    locked: true,
                    immutable: true,
                    ..live
                },
                Immutable,
            ),
            (
                Live {
                    immutable: true,
                    legal_hold: true,
                    ..live
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.check_for(actor, status, req, i64::MAX), Err(reason));
            assert_eq!(g.observe(live), Err(reason));
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn direct_owner_precedes_quarantine_policy_clock_and_proof() {
        let b = binding(1);
        let mut g = guard(&b);
        let (mut live, req) = ceremony(&b, 0, 0);
        live.policy = None;
        for actor in [
            Actor {
                domain: None,
                ..owner()
            },
            Actor {
                domain: Some(9),
                ..owner()
            },
            Actor {
                id: ActorId::new(7).unwrap(),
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
                direct: false,
                ..owner()
            },
        ] {
            for quarantined in [false, true] {
                assert_eq!(
                    g.check_for(
                        actor,
                        Live {
                            quarantined,
                            ..live
                        },
                        req,
                        -1
                    ),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.check_for(owner(), live, req, 0), Err(InvalidPolicy));
        let (clean, req) = ceremony(&b, 1, 0);
        assert_eq!(g.check_for(owner(), clean, req, 0), Ok(1));
    }

    #[test]
    fn admin_reset_checks_exact_security_subset_and_own_session_then_retires_key() {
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

        let b = binding(1);
        let (live, req) = ceremony(&b, 1, 0);
        let actor = Actor {
            id: ActorId::new(5).unwrap(),
            generation: Generation(8),
            ..owner()
        };
        let classes = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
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
        let mut g = guard(&b);
        let hidden = Live {
            quarantined: true,
            policy: None,
            ..live
        };
        for bad in [
            Admin {
                id: owner().id,
                ..admin
            },
            Admin {
                generation: b.generation,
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
            assert_eq!(g.reset_for(actor, bad, hidden, &b, -1), Err(Forbidden));
        }
        for invalid in [
            owner(),
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                direct: false,
                ..actor
            },
            Actor {
                generation: Generation(0),
                ..actor
            },
        ] {
            let matching = Admin {
                id: invalid.id,
                generation: invalid.generation,
                ..admin
            };
            assert_eq!(
                g.reset_for(invalid, matching, hidden, &b, -1),
                Err(Forbidden)
            );
        }
        for grants in [
            vec!["users.password_reset"],
            vec!["identity.write", "users.impersonate"],
            vec!["identity.write", "audit.read"],
            vec!["identity.write", "unknown"],
        ] {
            let permissions = grants.into_iter().map(String::from).collect();
            assert_eq!(
                g.reset_for(
                    actor,
                    Admin {
                        permissions: &permissions,
                        ..admin
                    },
                    hidden,
                    &b,
                    -1
                ),
                Err(Forbidden)
            );
        }
        assert_eq!(g.reset_for(actor, admin, hidden, &b, 0), Err(InvalidPolicy));
        let quarantined = Live {
            quarantined: true,
            ..live
        };
        assert_eq!(
            g.reset_for(actor, admin, quarantined, &b, 0),
            Err(Quarantined)
        );
        assert_eq!(
            g.reset_for(actor, admin, live, &binding(2), 0),
            Err(InvalidBinding)
        );
        assert_eq!(g.check_for(actor, live, req, 0), Err(Forbidden));
        let off = Live {
            policy: Some(Policy {
                allow_admin_reset: false,
                ..BASE
            }),
            ..live
        };
        for state in [off, live] {
            assert_eq!(g.reset_for(actor, admin, state, &b, 0), Err(Forbidden));
        }
        for permissions in [&permissions, &full] {
            let mut g = guard(&b);
            assert_eq!(g.check_for(owner(), live, req, 0), Ok(1));
            assert_eq!(
                g.reset_for(
                    actor,
                    Admin {
                        permissions,
                        ..admin
                    },
                    live,
                    &b,
                    0
                ),
                Ok(())
            );
            assert_eq!(g.sign_count, 1);
            assert_eq!(g.check_for(owner(), live, req, 0), Err(Revoked));
        }
    }

    #[test]
    fn stale_looser_policy_cannot_undo_any_tightening_even_after_denial() {
        let b = binding(1);
        let mut g = guard(&b);
        let (live, mut req) = ceremony(&b, 1, 0);
        let strict = Policy {
            allowed_origins: &[FIRST],
            require_uv: true,
            allow_zero_counter: false,
            allow_admin_reset: false,
            ttl_secs: 5,
            ..BASE
        };
        req.flags = UP;
        for policy in [strict, BASE] {
            assert_eq!(
                g.check_for(
                    owner(),
                    Live {
                        policy: Some(policy),
                        ..live
                    },
                    req,
                    0
                ),
                Err(UserVerificationRequired)
            );
        }
        req.flags |= UV;
        assert_eq!(
            g.check_for(
                owner(),
                live,
                Request {
                    origin: SECOND,
                    ..req
                },
                1
            ),
            Err(OriginDenied)
        );
        assert_eq!(
            g.check_for(
                owner(),
                live,
                Request {
                    sign_count: 0,
                    ..req
                },
                2
            ),
            Err(ZeroCounterDenied)
        );
        assert_eq!(g.check_for(owner(), live, req, 5), Err(InvalidChallenge));
        assert!(!g.held_floor.allow_admin_reset);
        assert_eq!(g.check_for(owner(), live, req, 4), Err(InvalidClock));
        let (fresh, req) = ceremony(&b, 2, 5);
        assert_eq!(g.check_for(owner(), fresh, req, 9), Ok(1));
    }

    #[test]
    fn disjoint_intersection_bad_policy_and_invalid_clock_preserve_state() {
        let b = binding(1);
        let mut g = guard(&b);
        let (mut live, mut req) = ceremony(&b, 1, 0);
        let first = Policy {
            allowed_origins: &[FIRST],
            ..BASE
        };
        live.policy = Some(first);
        req.flags = UP;
        assert_eq!(g.check_for(owner(), live, req, 1), Ok(1));
        let strict = Policy {
            require_uv: true,
            ttl_secs: 1,
            ..BASE
        };
        for policy in [
            Policy {
                allowed_origins: &[SECOND],
                ..strict
            },
            Policy {
                rp_id: "login.example.test",
                allowed_origins: &[FIRST],
                ..strict
            },
            Policy {
                tenant_id: 2,
                ..strict
            },
            Policy {
                ttl_secs: 0,
                ..strict
            },
            Policy {
                ttl_secs: MAX_TTL_SECS + 1,
                ..strict
            },
            Policy {
                ttl_secs: i64::MAX,
                ..strict
            },
            Policy {
                allowed_origins: &[],
                ..strict
            },
            Policy {
                allowed_origins: &[FIRST, FIRST],
                ..strict
            },
            Policy {
                allowed_origins: &[FIRST; MAX_ORIGINS + 1],
                ..strict
            },
        ] {
            assert_eq!(
                g.check_for(
                    owner(),
                    Live {
                        policy: Some(policy),
                        ..live
                    },
                    req,
                    MAX_TTL_SECS
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check_for(
                    owner(),
                    Live {
                        policy: Some(strict),
                        ..live
                    },
                    req,
                    now
                ),
                Err(InvalidClock)
            );
        }
        assert_eq!((g.last_now, g.spent.len(), g.sign_count), (1, 1, 1));
        assert_eq!(g.check_for(owner(), live, req, 2), Err(Replay));
        let (fresh, mut next) = ceremony(&b, 2, 0);
        next.flags = UP;
        next.sign_count = 2;
        assert_eq!(
            g.check_for(
                owner(),
                fresh,
                Request {
                    origin: SECOND,
                    ..next
                },
                2
            ),
            Err(OriginDenied)
        );
        assert_eq!(g.check_for(owner(), fresh, next, 2), Ok(2));
    }

    #[test]
    fn origins_must_be_canonical_https_and_within_the_approved_domain() {
        for rp in [
            "127.0.0.1",
            "127.1",
            "0x7f.1",
            "::ffff:127.0.0.1",
            "localhost",
            "test.localhost",
            "EXAMPLE.test",
            "example.test.",
            "bad..test",
        ] {
            assert!(!dns_name(rp));
        }
        for origin in [
            "http://example.test",
            "https://badexample.test",
            "https://example.test.invalid",
            "https://user@example.test",
            "https://example.test/",
            "https://example.test:443",
            "https://example.test:0",
            "https://EXAMPLE.test",
            "https://example.test?q",
            "https://example.test#fragment",
            "https://example.test\u{c}",
            "https://example.test\u{a0}",
            "https://\u{115f}.example.test",
            "https://\u{1160}.example.test",
            "https://\u{3164}.example.test",
            "https://\u{ffa0}.example.test",
            "https://\u{fe00}.example.test",
            "https://\u{fe0f}.example.test",
            "https://\u{e0100}.example.test",
            "https://\u{e01ef}.example.test",
        ] {
            assert!(matches!(origin_pin(origin, BASE.rp_id), Err(InvalidPolicy)));
        }
        let long = "a".repeat(MAX_ORIGIN_BYTES + 1);
        assert!(matches!(origin_pin(&long, BASE.rp_id), Err(InvalidPolicy)));
    }

    #[test]
    fn only_bound_fresh_evidence_can_affect_the_counter() {
        let b = binding(1);
        let mut g = Guard::new(b.clone(), BASE, false, 8).unwrap();
        let (live, req) = ceremony(&b, 1, 0);
        for digest in [[0; 32], [8; 32]] {
            assert_eq!(
                g.check_for(
                    owner(),
                    live,
                    Request {
                        rp_id_hash: digest,
                        ..req
                    },
                    0
                ),
                Err(RpMismatch)
            );
            assert_eq!(
                g.check_for(
                    owner(),
                    live,
                    Request {
                        challenge_sha256: digest,
                        ..req
                    },
                    0
                ),
                Err(InvalidChallenge)
            );
        }
        for challenge in [
            None,
            Some(Challenge {
                sha256: [0; 32],
                issued_at: 0,
            }),
        ] {
            assert_eq!(
                g.check_for(
                    owner(),
                    Live { challenge, ..live },
                    Request {
                        challenge_sha256: [0; 32],
                        ..req
                    },
                    0
                ),
                Err(InvalidChallenge)
            );
        }
        for issued_at in [-1, 1, i64::MAX] {
            let (state, req) = ceremony(&b, 2, issued_at);
            assert_eq!(g.check_for(owner(), state, req, 0), Err(InvalidChallenge));
        }
        assert_eq!(
            g.check_for(owner(), live, req, MAX_TTL_SECS),
            Err(InvalidChallenge)
        );
        assert_eq!((g.sign_count, g.spent.len(), g.terminal), (8, 0, None));
    }

    #[test]
    fn presence_is_mandatory_and_registration_backup_eligibility_is_pinned() {
        let b = binding(1);
        let (live, req) = ceremony(&b, 1, 0);
        let mut g = guard(&b);
        for flags in [0, UV, UP | BS, UP | BE, UP | 2, UP | 0x20, UP | 0x40] {
            assert_eq!(
                g.check_for(owner(), live, Request { flags, ..req }, 0),
                Err(InvalidFlags)
            );
        }
        assert_eq!(
            g.check_for(owner(), live, Request { flags: UP, ..req }, 0),
            Ok(1)
        );
        let mut eligible = Guard::new(b.clone(), BASE, true, 0).unwrap();
        assert_eq!(eligible.check_for(owner(), live, req, 0), Err(InvalidFlags));
        let flags = UP | UV | BE | BS | ED;
        assert_eq!(
            eligible.check_for(owner(), live, Request { flags, ..req }, 0),
            Ok(1)
        );
    }

    #[test]
    fn replay_is_distinct_from_a_fresh_signed_regression_including_zero() {
        let b = binding(1);
        for sign_count in [0, 1, 2] {
            let mut g = guard(&b);
            for (nonce, count) in [(1, 0), (2, 0), (3, 2)] {
                let (live, mut req) = ceremony(&b, nonce, 0);
                req.sign_count = count;
                assert_eq!(g.check_for(owner(), live, req, 0), Ok(count));
                assert_eq!(g.check_for(owner(), live, req, 0), Err(Replay));
            }
            let (live, req) = ceremony(&b, 4, 0);
            assert_eq!(
                g.check_for(owner(), live, Request { sign_count, ..req }, 1),
                Err(Cloned)
            );
            assert_eq!(g.sign_count, 2);
            assert_eq!(
                g.observe(Live {
                    revoked: true,
                    ..live
                }),
                Err(Compromised)
            );
            assert_eq!(
                g.check_for(
                    owner(),
                    live,
                    Request {
                        sign_count: 3,
                        ..req
                    },
                    2
                ),
                Err(Compromised)
            );
        }
        let mut g = Guard::new(b.clone(), BASE, false, u32::MAX - 1).unwrap();
        let (live, req) = ceremony(&b, 1, 0);
        assert_eq!(
            g.check_for(
                owner(),
                live,
                Request {
                    sign_count: u32::MAX,
                    ..req
                },
                0
            ),
            Ok(u32::MAX)
        );
        let (live, req) = ceremony(&b, 2, 0);
        assert_eq!(g.check_for(owner(), live, req, 0), Err(Cloned));
    }

    #[test]
    fn tightening_during_quarantine_expires_only_old_claims() {
        let b = binding(1);
        let mut g = guard(&b);
        let (old, first) = ceremony(&b, 1, 0);
        let (recent, mut second) = ceremony(&b, 2, 1);
        second.sign_count = 2;
        assert_eq!(g.check_for(owner(), old, first, 0), Ok(1));
        assert_eq!(g.check_for(owner(), recent, second, 1), Ok(2));
        let restricted = Live {
            policy: Some(Policy {
                ttl_secs: 2,
                ..BASE
            }),
            quarantined: true,
            ..recent
        };
        assert_eq!(
            g.check_for(owner(), restricted, second, 2),
            Err(Quarantined)
        );
        assert_eq!(g.spent.len(), 1);
        assert_eq!(g.check_for(owner(), old, first, 2), Err(InvalidChallenge));
        assert_eq!(g.check_for(owner(), recent, second, 2), Err(Replay));
        assert_eq!(
            g.check_for(owner(), recent, second, 3),
            Err(InvalidChallenge)
        );
        assert!(g.spent.is_empty());
    }

    #[test]
    fn replay_capacity_is_per_credential_and_reclaimed_only_on_expiry() {
        let a = binding(1);
        let b = binding(2);
        let mut g = guard(&a);
        for nonce in 1..=u8::try_from(MAX_SPENT).unwrap() {
            let (live, req) = ceremony(&a, nonce, 0);
            assert_eq!(
                g.check_for(
                    owner(),
                    live,
                    Request {
                        sign_count: 0,
                        ..req
                    },
                    0
                ),
                Ok(0)
            );
        }
        let (live, req) = ceremony(&a, 255, 1);
        assert_eq!(g.check_for(owner(), live, req, 1), Err(Capacity));
        assert_eq!(g.sign_count, 0);
        let (duplicate, repeated) = ceremony(&a, 1, 0);
        assert_eq!(g.check_for(owner(), duplicate, repeated, 1), Err(Replay));
        let (other, independent) = ceremony(&b, 1, 0);
        assert_eq!(guard(&b).check_for(owner(), other, independent, 1), Ok(1));
        assert_eq!(g.check_for(owner(), live, req, MAX_TTL_SECS), Ok(1));
        assert_eq!(g.spent.len(), 1);
    }
}
