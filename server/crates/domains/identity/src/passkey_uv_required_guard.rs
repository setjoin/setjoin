//! One assertion guard per registered credential under the identity fence.
//! The caller verifies origin, framing (including extensions), signature and
//! challenge ownership. Supply all assertion fields from that same ceremony.
//! Serialize checks, preserve terminal and policy restrictions even on denial,
//! and commit the advancing count with the durable one-time challenge claim.
//! State loss invalidates outstanding ceremonies. Never reset a key on retry.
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
const MAX_SPENT: usize = 64;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

type Pin = CtOutput<Sha256>;

/// Internal only. Collapse all denials to one uniform external refusal.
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
    RpMismatch,
    InvalidFlags,
    UserVerificationRequired,
    BackupDenied,
    InvalidChallenge,
    Replay,
    CounterNotAdvanced,
    AtCapacity,
    Unavailable,
}

fn nonzero(pin: Pin) -> Option<Pin> {
    (pin != Pin::new([0; 32].into())).then_some(pin)
}

/// Server-resolved owner generation and fingerprint of the verifying key.
/// Compute the digest over the decoded credential ID on the server.
#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
    credential: Pin,
}

impl Binding {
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
            credential: nonzero(Pin::new(credential_sha256.into()))
                .ok_or(Denial::InvalidBinding)?,
        })
    }
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    id: ActorId,
    generation: Generation,
    direct: bool,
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

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// Unknown permissions, including users.impersonate, are outside this subset.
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

struct Writer<'a> {
    id: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn authorize(&self, actor: Actor, tenant: i64) -> Result<(), Denial> {
        actor.require_direct_user(tenant, self.id, self.generation)?;
        // A separate unrestricted grant cannot lift an OU-scoped write.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("identity.write")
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

/// Supply an approved registrable domain in canonical lower-case ASCII.
#[derive(Clone, Copy)]
pub struct PolicySpec<'a> {
    pub tenant_id: i64,
    pub rp_id: &'a str,
    pub require_uv: bool,
    pub device_bound_only: bool,
    pub ttl_secs: i64,
}

/// Immutable tenant snapshot, reusable across registrations for this RP.
#[derive(Clone)]
pub struct Policy {
    tenant_id: i64,
    rp_hash: Pin,
    require_uv: bool,
    device_bound_only: bool,
    ttl_secs: i64,
}

impl Policy {
    /// Only a direct tenant security administrator can issue policy.
    pub fn authorize(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        spec: PolicySpec<'_>,
    ) -> Result<Self, Denial> {
        Writer {
            id: admin.actor(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .authorize(user.into(), spec.tenant_id)?;
        Self::validate(spec)
    }

    fn validate(spec: PolicySpec<'_>) -> Result<Self, Denial> {
        let name = spec.rp_id;
        if spec.tenant_id <= 0
            || !(1..=MAX_TTL_SECS).contains(&spec.ttl_secs)
            || name.len() > 253
            || name.parse::<IpAddr>().map(|ip| ip.to_canonical()).is_ok()
            || !name.contains('.')
            || name.ends_with(".localhost")
            || !name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            || !matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host == name)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id: spec.tenant_id,
            rp_hash: nonzero(Pin::new(Sha256::digest(name))).ok_or(Denial::InvalidPolicy)?,
            require_uv: spec.require_uv,
            device_bound_only: spec.device_bound_only,
            ttl_secs: spec.ttl_secs,
        })
    }

    fn intersect(&self, live: &Self) -> Result<Self, Denial> {
        // The allowed RP set is a singleton. A different pin has no overlap.
        if self.tenant_id != live.tenant_id || self.rp_hash != live.rp_hash {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id: self.tenant_id,
            rp_hash: self.rp_hash.clone(),
            require_uv: self.require_uv || live.require_uv,
            device_bound_only: self.device_bound_only || live.device_bound_only,
            ttl_secs: self.ttl_secs.min(live.ttl_secs),
        })
    }
}

/// Fresh authoritative evidence. Pass None if policy loading failed.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub policy: Option<&'a Policy>,
    pub legal_hold: bool,
    pub immutable: bool,
    pub compromised: bool,
    pub locked: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
}

/// Signed authenticator fields plus the server's original challenge digest
/// and issuance time. Never refresh the issuance time on a retry.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub challenge_sha256: [u8; 32],
    pub issued_at: i64,
}

struct Spent {
    digest: Pin,
    until: i64,
}

pub struct Guard {
    binding: Binding,
    held_floor: Policy,
    backup_eligible: bool,
    sign_count: u32,
    terminal: Option<Denial>,
    last_now: i64,
    spent: Vec<Spent>,
}

impl Guard {
    /// Start from the registration's approved policy, verified BE and durable
    /// counter. This strict profile requires an advancing counter on every use.
    pub fn new(
        binding: Binding,
        initial: Policy,
        backup_eligible: bool,
        sign_count: u32,
    ) -> Result<Self, Denial> {
        if initial.tenant_id != binding.tenant_id {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            held_floor: initial,
            backup_eligible,
            sign_count,
            terminal: None,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Clockless status updates grant no access. Stronger evidence upgrades
    /// a previous denial. Quarantine is transient and checked after authorization.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != &self.binding {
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

    /// Use trusted Unix seconds. Return the counter to persist on success.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<u32, Denial> {
        self.check_with(live, request, now, |binding| {
            Actor::from(user).require_direct_user(
                binding.tenant_id,
                binding.user_id,
                binding.generation,
            )
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(&Binding) -> Result<(), Denial>,
    ) -> Result<u32, Denial> {
        if request.binding != &self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(&self.binding)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // Valid restrictions survive a refused assertion or stale policy read.
        self.held_floor = floor;
        self.last_now = now;
        self.spent.retain(|entry| entry.until > now);

        if Pin::new(request.rp_id_hash.into()) != self.held_floor.rp_hash {
            return Err(Denial::RpMismatch);
        }
        self.check_flags(request.flags)?;
        let digest =
            nonzero(Pin::new(request.challenge_sha256.into())).ok_or(Denial::InvalidChallenge)?;
        let until = request
            .issued_at
            .checked_add(self.held_floor.ttl_secs)
            .ok_or(Denial::InvalidChallenge)?;
        if request.issued_at < 0
            || now < request.issued_at
            || now >= until
            || until > MAX_UNIX_SECONDS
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
        if request.sign_count <= self.sign_count {
            return Err(Denial::CounterNotAdvanced);
        }
        if self.spent.len() >= MAX_SPENT {
            return Err(Denial::AtCapacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Unavailable)?;
        self.spent.push(Spent { digest, until });
        self.sign_count = request.sign_count;
        Ok(self.sign_count)
    }

    fn check_flags(&self, flags: u8) -> Result<(), Denial> {
        let eligible = flags & BE != 0;
        // Assertions cannot contain attested credential data or reserved bits.
        // BS may change only on a key registered as backup eligible.
        if flags & !(UP | UV | BE | BS | ED) != 0
            || flags & UP == 0
            || (flags & BS != 0 && !eligible)
            || eligible != self.backup_eligible
        {
            return Err(Denial::InvalidFlags);
        }
        if self.held_floor.require_uv && flags & UV == 0 {
            return Err(Denial::UserVerificationRequired);
        }
        if self.held_floor.device_bound_only && eligible {
            return Err(Denial::BackupDenied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const SPEC: PolicySpec<'static> = PolicySpec {
        tenant_id: 1,
        rp_id: "login.example.test",
        require_uv: false,
        device_bound_only: false,
        ttl_secs: MAX_TTL_SECS,
    };

    fn actor() -> Actor {
        Actor {
            domain: Some(1),
            id: ActorId::new(2).unwrap(),
            generation: Generation(3),
            direct: true,
        }
    }

    fn key() -> Binding {
        Binding::new(1, actor().id, Generation(3), [4; 32]).unwrap()
    }

    fn guard(binding: &Binding) -> Guard {
        Guard::new(binding.clone(), Policy::validate(SPEC).unwrap(), false, 0).unwrap()
    }

    fn live<'a>(binding: &'a Binding, policy: &'a Policy) -> Live<'a> {
        Live {
            binding,
            policy: Some(policy),
            legal_hold: false,
            immutable: false,
            compromised: false,
            locked: false,
            revoked: false,
            disabled: false,
            quarantined: false,
        }
    }

    fn request(binding: &Binding) -> Request<'_> {
        Request {
            binding,
            rp_id_hash: Sha256::digest(SPEC.rp_id).into(),
            flags: UP | UV,
            sign_count: 1,
            challenge_sha256: [5; 32],
            issued_at: 0,
        }
    }

    fn check(g: &mut Guard, state: Live<'_>, proof: Request<'_>, now: i64) -> Result<u32, Denial> {
        g.check_with(state, proof, now, |b| {
            actor().require_direct_user(b.tenant_id, b.user_id, b.generation)
        })
    }

    #[test]
    fn owner_key_and_policy_bounds() {
        let b = key();
        for (tenant, generation, digest) in [
            (0, b.generation, [1; 32]),
            (-1, b.generation, [1; 32]),
            (1, Generation(0), [1; 32]),
            (1, b.generation, [0; 32]),
        ] {
            assert_eq!(
                Binding::new(tenant, b.user_id, generation, digest).err(),
                Some(InvalidBinding)
            );
        }
        for ttl_secs in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert_eq!(
                Policy::validate(PolicySpec { ttl_secs, ..SPEC }).err(),
                Some(InvalidPolicy)
            );
        }
        let other = Policy::validate(PolicySpec {
            tenant_id: 2,
            ..SPEC
        })
        .unwrap();
        assert_eq!(Guard::new(b, other, false, 0).err(), Some(InvalidPolicy));
    }

    #[test]
    fn exact_lowercase_dns_pin_only() {
        for rp_id in [
            "",
            "localhost",
            "login.localhost",
            "Login.example.test",
            "a..test",
            "-a.test",
            "a-.test",
            "a.test.",
            "https://a.test",
            "a.test:443",
            "a%2etest",
            "a.test\u{c}",
            "a.test\u{a0}",
            "a\u{115f}.test",
            "a\u{1160}.test",
            "a\u{3164}.test",
            "a\u{ffa0}.test",
            "a\u{fe0f}.test",
            "a\u{e0100}.test",
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "0xC0.0.2.1",
            "example.1",
            &format!("{}.test", "a".repeat(64)),
            &"a.".repeat(128),
        ] {
            assert_eq!(
                Policy::validate(PolicySpec { rp_id, ..SPEC }).err(),
                Some(InvalidPolicy)
            );
        }
        let b = key();
        let p = Policy::validate(SPEC).unwrap();
        let mut g = guard(&b);
        for rp_id_hash in [
            [0; 32],
            Sha256::digest("example.test").into(),
            Sha256::digest("Login.example.test").into(),
            Sha256::digest("login.example.test.evil").into(),
        ] {
            let bad = Request {
                rp_id_hash,
                ..request(&b)
            };
            assert_eq!(check(&mut g, live(&b, &p), bad, 0), Err(RpMismatch));
        }
        assert_eq!(check(&mut g, live(&b, &p), request(&b), 0), Ok(1));
    }

    #[test]
    fn every_flag_byte_respects_registration_presence_verification_and_backup() {
        let b = key();
        for registered in [false, true] {
            for require_uv in [false, true] {
                for device_bound_only in [false, true] {
                    let p = Policy::validate(PolicySpec {
                        require_uv,
                        device_bound_only,
                        ..SPEC
                    })
                    .unwrap();
                    let g = Guard::new(b.clone(), p, registered, 0).unwrap();
                    for flags in 0..=u8::MAX {
                        // ED can accompany any otherwise valid parsed assertion.
                        let valid = match flags & 0x7f {
                            0x01 => !registered && !require_uv,
                            0x05 => !registered,
                            0x09 | 0x19 => registered && !device_bound_only && !require_uv,
                            0x0d | 0x1d => registered && !device_bound_only,
                            _ => false,
                        };
                        assert_eq!(g.check_flags(flags).is_ok(), valid, "flags={flags:#04x}");
                    }
                }
            }
        }
    }

    #[test]
    fn foreign_request_or_live_binding_cannot_probe_or_set_a_latch() {
        let b = key();
        let p = Policy::validate(SPEC).unwrap();
        let alert = Live {
            compromised: true,
            ..live(&b, &p)
        };
        for other in [
            Binding::new(2, b.user_id, b.generation, [4; 32]).unwrap(),
            Binding::new(1, ActorId::new(9).unwrap(), b.generation, [4; 32]).unwrap(),
            Binding::new(1, b.user_id, Generation(4), [4; 32]).unwrap(),
            Binding::new(1, b.user_id, b.generation, [6; 32]).unwrap(),
        ] {
            let mut g = guard(&b);
            let foreign = Live {
                binding: &other,
                ..alert
            };
            for latched in [false, true] {
                if latched {
                    assert_eq!(g.observe(alert), Err(Compromised));
                }
                assert_eq!(g.observe(foreign), Err(InvalidBinding));
                for (state, proof) in [
                    (alert, request(&other)),
                    (foreign, request(&b)),
                    (
                        Live {
                            quarantined: true,
                            ..live(&b, &p)
                        },
                        request(&other),
                    ),
                ] {
                    assert_eq!(
                        g.check_with(state, proof, -1, |_| unreachable!()),
                        Err(InvalidBinding)
                    );
                }
                assert_eq!(g.terminal, latched.then_some(Compromised));
            }
        }
    }

    #[test]
    fn terminal_evidence_upgrades_without_actor_policy_or_clock() {
        let b = key();
        let p = Policy::validate(SPEC).unwrap();
        let clear = Live {
            policy: None,
            ..live(&b, &p)
        };
        let mut g = guard(&b);
        for (state, reason) in [
            (
                Live {
                    disabled: true,
                    ..clear
                },
                Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..clear
                },
                Revoked,
            ),
            (
                Live {
                    locked: true,
                    ..clear
                },
                Locked,
            ),
            (
                Live {
                    compromised: true,
                    locked: true,
                    revoked: true,
                    ..clear
                },
                Compromised,
            ),
            (
                Live {
                    immutable: true,
                    ..clear
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    ..clear
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check_with(state, request(&b), -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(clear), Err(reason));
            assert_eq!(
                g.observe(Live {
                    disabled: true,
                    ..clear
                }),
                Err(reason)
            );
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_replay() {
        let b = key();
        let p = Policy::validate(SPEC).unwrap();
        let mut g = guard(&b);
        let state = live(&b, &p);
        let quarantine = Live {
            quarantined: true,
            ..state
        };
        assert_eq!(g.observe(quarantine), Ok(()));
        assert_eq!(check(&mut g, quarantine, request(&b), 0), Err(Quarantined));
        assert_eq!(check(&mut g, state, request(&b), 1), Ok(1));
        for invalid in [
            Actor {
                domain: None,
                ..actor()
            },
            Actor {
                domain: Some(9),
                ..actor()
            },
            Actor {
                id: ActorId::new(9).unwrap(),
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(4),
                ..actor()
            },
            Actor {
                direct: false,
                ..actor()
            },
        ] {
            for (evidence, now) in [
                (quarantine, 2),
                (
                    Live {
                        policy: None,
                        ..state
                    },
                    -1,
                ),
                (state, 2),
            ] {
                let denied = g.check_with(evidence, request(&b), now, |binding| {
                    invalid.require_direct_user(
                        binding.tenant_id,
                        binding.user_id,
                        binding.generation,
                    )
                });
                assert_eq!(denied, Err(Forbidden));
            }
        }
        assert_eq!((g.last_now, g.sign_count, g.spent.len()), (1, 1, 1));
    }

    #[test]
    fn policy_writer_needs_exact_security_subset_and_one_tenant_role() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS.iter().copied().collect());
        let permissions = BTreeSet::from(["identity.write".to_owned()]);
        let classes = BTreeSet::from(["security".to_owned()]);
        let writer = Writer {
            id: actor().id,
            generation: actor().generation,
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(writer.authorize(actor(), 1), Ok(()));
        let full = expected.into_iter().map(str::to_owned).collect();
        assert_eq!(
            Writer {
                permissions: &full,
                ..writer
            }
            .authorize(actor(), 1),
            Ok(())
        );
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        for bad in [
            Writer { roles: 2, ..writer },
            Writer { roles: 0, ..writer },
            Writer {
                admin_scope: None,
                ..writer
            },
            Writer {
                admin_scope: Some(2),
                ..writer
            },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                global: true,
                ..writer
            },
            Writer {
                generation: Generation(4),
                ..writer
            },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&mixed),
                ..writer
            },
            Writer {
                permissions: &BTreeSet::new(),
                ..writer
            },
        ] {
            assert_eq!(bad.authorize(actor(), 1), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "users.create",
            "identity.write.extra",
        ] {
            let mixed = BTreeSet::from(["identity.write".to_owned(), extra.to_owned()]);
            assert_eq!(
                Writer {
                    permissions: &mixed,
                    ..writer
                }
                .authorize(actor(), 1),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn registration_floor_and_counter_apply_before_first_success() {
        let b = key();
        let initial = Policy::validate(PolicySpec {
            require_uv: true,
            ..SPEC
        })
        .unwrap();
        let stale = Policy::validate(SPEC).unwrap();
        let mut g = Guard::new(b.clone(), initial, false, 7).unwrap();
        let state = live(&b, &stale);
        let mut proof = Request {
            flags: UP,
            sign_count: 8,
            ..request(&b)
        };
        assert_eq!(
            check(&mut g, state, proof, 0),
            Err(UserVerificationRequired)
        );
        proof.flags |= UV;
        proof.sign_count = 7;
        assert_eq!(check(&mut g, state, proof, 0), Err(CounterNotAdvanced));
        proof.sign_count = 8;
        assert_eq!(check(&mut g, state, proof, 0), Ok(8));
    }

    #[test]
    fn stale_policy_cannot_undo_even_a_denied_tightening() {
        let b = key();
        let loose = Policy::validate(SPEC).unwrap();
        let strict = Policy::validate(PolicySpec {
            require_uv: true,
            device_bound_only: true,
            ttl_secs: 2,
            ..SPEC
        })
        .unwrap();
        let mut g = guard(&b);
        let no_uv = Request {
            flags: UP,
            ..request(&b)
        };
        for p in [&strict, &loose] {
            assert_eq!(
                check(&mut g, live(&b, p), no_uv, 1),
                Err(UserVerificationRequired)
            );
        }
        assert_eq!(
            check(&mut g, live(&b, &loose), request(&b), 2),
            Err(InvalidChallenge)
        );
        let fresh = Request {
            issued_at: 2,
            ..request(&b)
        };
        assert_eq!(check(&mut g, live(&b, &loose), fresh, 2), Ok(1));

        let mut synced = Guard::new(b.clone(), Policy::validate(SPEC).unwrap(), true, 0).unwrap();
        for p in [&strict, &loose] {
            for flags in [UP | UV | BE, UP | UV | BE | BS] {
                let proof = Request {
                    flags,
                    ..request(&b)
                };
                assert_eq!(check(&mut synced, live(&b, p), proof, 1), Err(BackupDenied));
            }
        }
    }

    #[test]
    fn disjoint_rp_missing_policy_and_bad_clocks_leave_all_watermarks_intact() {
        let b = key();
        let loose = Policy::validate(SPEC).unwrap();
        let spec = PolicySpec {
            require_uv: true,
            device_bound_only: true,
            ttl_secs: 1,
            ..SPEC
        };
        let strict = Policy::validate(spec).unwrap();
        let disjoint = Policy::validate(PolicySpec {
            rp_id: "other.example.test",
            ..spec
        })
        .unwrap();
        let foreign = Policy::validate(PolicySpec {
            tenant_id: 2,
            ..spec
        })
        .unwrap();
        let mut g = guard(&b);
        let state = live(&b, &loose);
        assert_eq!(check(&mut g, state, request(&b), 10), Ok(1));
        for policy in [None, Some(&disjoint), Some(&foreign)] {
            assert_eq!(
                check(&mut g, Live { policy, ..state }, request(&b), MAX_TTL_SECS),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                check(&mut g, live(&b, &strict), request(&b), now),
                Err(InvalidClock)
            );
        }
        assert_eq!((g.last_now, g.sign_count, g.spent.len()), (10, 1, 1));
        assert!(!g.held_floor.device_bound_only);
        assert_eq!(check(&mut g, state, request(&b), 11), Err(Replay));
        let next = Request {
            flags: UP,
            sign_count: 2,
            challenge_sha256: [6; 32],
            ..request(&b)
        };
        assert_eq!(check(&mut g, state, next, 11), Ok(2));
    }

    #[test]
    fn counters_are_strict_and_challenges_are_single_use_per_key() {
        let b = key();
        let other = Binding::new(1, b.user_id, b.generation, [9; 32]).unwrap();
        let p = Policy::validate(SPEC).unwrap();
        let state = live(&b, &p);
        let mut g = guard(&b);
        let mut proof = request(&b);
        proof.sign_count = 0;
        assert_eq!(check(&mut g, state, proof, 0), Err(CounterNotAdvanced));
        proof.sign_count = 5;
        assert_eq!(check(&mut g, state, proof, 0), Ok(5));
        proof.sign_count = 6;
        assert_eq!(check(&mut g, state, proof, 0), Err(Replay));
        assert_eq!(
            check(&mut guard(&other), live(&other, &p), request(&other), 0),
            Ok(1)
        );
        proof.challenge_sha256 = [6; 32];
        for sign_count in [5, 4, 0] {
            assert_eq!(
                check(
                    &mut g,
                    state,
                    Request {
                        sign_count,
                        ..proof
                    },
                    0
                ),
                Err(CounterNotAdvanced)
            );
        }
        proof.sign_count = u32::MAX;
        assert_eq!(check(&mut g, state, proof, 0), Ok(u32::MAX));
        proof.challenge_sha256 = [7; 32];
        assert_eq!(check(&mut g, state, proof, 0), Err(CounterNotAdvanced));
    }

    #[test]
    fn challenge_time_and_cache_are_bounded_and_expired_entries_are_reclaimed() {
        let b = key();
        let p = Policy::validate(SPEC).unwrap();
        let state = live(&b, &p);
        let mut g = guard(&b);
        let mut proof = request(&b);
        for issued_at in [-1, 1, i64::MAX] {
            assert_eq!(
                check(&mut g, state, Request { issued_at, ..proof }, 0),
                Err(InvalidChallenge)
            );
        }
        proof.challenge_sha256 = [0; 32];
        assert_eq!(check(&mut g, state, proof, 0), Err(InvalidChallenge));
        for n in 1..=u8::try_from(MAX_SPENT).unwrap() {
            proof.challenge_sha256 = [n; 32];
            proof.sign_count = u32::from(n);
            assert_eq!(check(&mut g, state, proof, 0), Ok(proof.sign_count));
        }
        proof.challenge_sha256 = [255; 32];
        proof.sign_count += 1;
        assert_eq!(check(&mut g, state, proof, 0), Err(AtCapacity));
        assert_eq!(
            check(&mut g, state, proof, MAX_TTL_SECS),
            Err(InvalidChallenge)
        );
        assert!(g.spent.is_empty());
        proof.issued_at = MAX_TTL_SECS;
        assert_eq!(
            check(&mut g, state, proof, MAX_TTL_SECS),
            Ok(proof.sign_count)
        );
    }
}
