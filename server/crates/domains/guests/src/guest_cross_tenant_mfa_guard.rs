//! Serialize checks and lifecycle events through one guard per guest generation.
//! Enroll from committed host policy. Pin rotation or loss of the in-memory
//! fences requires a new generation. The host verifies signatures, audience,
//! subject mapping, session validity and actual MFA ceremonies. It also owns
//! DNS, TLS and durable revocation. This check grants no resource permissions.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_authz::ssrf;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_MFA_AGE_SECS: i64 = setjoin_authz::session_step_up_guard::MAX_AGE_SECS;
const MAX_UTC_SECS: i64 = 253_402_300_799;
const MAX_ORIGIN_BYTES: usize = "https://".len() + 253 + ":443".len();

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub guest_id: ActorId,
    pub home_tenant_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    /// Explicit trust for this binding's home tenant only. None requires local
    /// MFA. Use the exact HTTPS origin, without a path, on the default port.
    pub trusted_home_issuer: Option<&'a str>,
    pub max_mfa_age_secs: i64,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    LegalHold,
    Immutable,
    Locked,
}

/// Fresh directory and session evidence resolved independently of the proof.
#[derive(Clone, Copy)]
pub struct LiveGuest<'a> {
    pub binding: Binding,
    pub state: State,
    pub domain_blocked: bool,
    pub sponsor_revoked: bool,
    /// Includes permanent disablement, wipe, clone and replay evidence.
    pub revoked: bool,
    /// Unknown policy fails closed even for a local ceremony.
    pub policy: Option<Policy<'a>>,
}

/// Positive ceremony evidence only. Use the original MFA time in Unix seconds,
/// never token refresh time. Only the host can attest a local ceremony.
#[derive(Clone, Copy)]
pub enum Proof<'a> {
    Missing,
    Local { mfa_at: i64 },
    Home { issuer: &'a str, mfa_at: i64 },
}

/// Obtain this binding independently from the verified subject and session.
#[derive(Clone, Copy)]
pub struct Claims<'a> {
    pub binding: Binding,
    pub proof: Proof<'a>,
}

/// Internal only. Expose a generic refusal or local challenge to the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    LocalMfaRequired,
    DomainBlocked,
    SponsorRevoked,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
}

use Denial::{Forbidden, InvalidPolicy, InvalidTime, LocalMfaRequired};

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

fn public_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    match url::Host::parse(host) {
        Ok(url::Host::Domain(name)) => {
            name.eq_ignore_ascii_case(host)
                && name.contains('.')
                && name != "home.arpa"
                && ![".localhost", ".local", ".internal", ".home.arpa"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
                && name.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && (label.get(2..4) != Some("--") || label.starts_with("xn--"))
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
        Ok(url::Host::Ipv4(ip)) => {
            // Host also accepts abbreviated, hexadecimal and octal spellings.
            host.parse::<std::net::Ipv4Addr>() == Ok(ip)
                && ip.octets() != [168, 63, 129, 16]
                && !ssrf::blocked(ip.into())
        }
        Ok(url::Host::Ipv6(ip)) => {
            // Global unicast only. Exclude mapped addresses, special protocol
            // assignments, 6to4 and the additional documentation range.
            let [first, second, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second),
                    (0x2001, 0..=0x1ff) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
                && !ssrf::blocked(ip.into())
        }
        Err(_) => false,
    }
}

type Pin = CtOutput<Sha256>;

fn issuer_pin(origin: &str) -> Result<Pin, Denial> {
    if origin.len() > MAX_ORIGIN_BYTES || !origin.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(InvalidPolicy);
    }
    let authority = origin.strip_prefix("https://").ok_or(InvalidPolicy)?;
    if !public_host(authority.strip_suffix(":443").unwrap_or(authority)) {
        return Err(InvalidPolicy);
    }
    let pin = Pin::new(Sha256::digest(origin.as_bytes()));
    if pin == Pin::new(Default::default()) {
        return Err(InvalidPolicy);
    }
    Ok(pin)
}

impl Policy<'_> {
    fn validate(self, binding: Binding, ceiling: i64) -> Result<Option<Pin>, Denial> {
        if self.binding != binding || !(1..=ceiling).contains(&self.max_mfa_age_secs) {
            return Err(InvalidPolicy);
        }
        self.trusted_home_issuer.map(issuer_pin).transpose()
    }
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    id: ActorId,
    generation: Generation,
    guest: bool,
    delegated: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || self.delegated
            || !valid_generation(self.generation)
        {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn require_guest(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        if !self.guest || self.id != binding.guest_id || self.generation != binding.generation {
            return Err(Forbidden);
        }
        Ok(())
    }
}

// Exact security column of admin-identity's private PERM_CLASSES, including
// shared reads. Keep the mirror covered by the catalog parity test.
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

struct Grant<'a> {
    principal: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Grant<'_> {
    fn require_enrollment(
        &self,
        actor: Actor,
        binding: Binding,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        actor.require_direct_user(binding)?;
        let tenant = binding.tenant_id;
        let expected = "security";
        if actor.guest
            || actor.id == binding.guest_id
            || (actor.id, actor.generation) != self.principal
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        // Never borrow unrestricted reach from a different assignment.
        let local = self.roles == 1 && self.admin_scope == Some(tenant);
        ["security.write", "sharing.manage"]
            .iter()
            .any(|&key| self.permissions.contains(key) && (local || global_any(&[key])))
            .then_some(())
            .ok_or(Forbidden)
    }
}

struct Floor {
    max_mfa_age_secs: i64,
    local_only: bool,
}

/// Fixed space per binding. No issuer string, email or credential is retained.
pub struct GuestCrossTenantMfaGuard {
    binding: Binding,
    pin: Option<Pin>,
    ceiling: i64,
    held_floor: Floor,
    last_now: i64,
    terminal: Option<Denial>,
}

impl GuestCrossTenantMfaGuard {
    /// Enroll once with a direct host security administrator. The admin's
    /// session generation is independent of the guest's generation.
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        binding: Binding,
        approved: Policy<'_>,
    ) -> Result<Self, Denial> {
        Self::enroll(binding, approved, || {
            Grant {
                principal: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_enrollment(user.into(), binding, |keys| admin.global_any(keys))
        })
    }

    fn enroll(
        binding: Binding,
        approved: Policy<'_>,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.home_tenant_id <= 0
            || binding.tenant_id == binding.home_tenant_id
            || !valid_generation(binding.generation)
        {
            return Err(Forbidden);
        }
        authorize()?;
        let pin = approved.validate(binding, MAX_MFA_AGE_SECS)?;
        Ok(Self {
            binding,
            held_floor: Floor {
                max_mfa_age_secs: approved.max_mfa_age_secs,
                local_only: pin.is_none(),
            },
            pin,
            ceiling: approved.max_mfa_age_secs,
            last_now: 0,
            terminal: None,
        })
    }

    /// Record trusted lifecycle evidence without a clock, actor or policy.
    /// A successful observation alone never grants access.
    pub fn observe(&mut self, live: LiveGuest<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Forbidden);
        }
        // Later notifications can raise the priority, never clear a fence.
        self.terminal = match self.terminal {
            Some(Denial::DomainBlocked) => self.terminal,
            _ if live.domain_blocked => Some(Denial::DomainBlocked),
            Some(Denial::SponsorRevoked) => self.terminal,
            _ if live.sponsor_revoked => Some(Denial::SponsorRevoked),
            Some(Denial::LegalHold | Denial::Immutable | Denial::Locked) => self.terminal,
            _ => match live.state {
                State::LegalHold => Some(Denial::LegalHold),
                State::Immutable => Some(Denial::Immutable),
                State::Locked => Some(Denial::Locked),
                _ if live.revoked => Some(Denial::Revoked),
                _ => self.terminal,
            },
        };
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        matches!(live.state, State::Active)
            .then_some(())
            .ok_or(Forbidden)
    }

    /// Check every use with the direct guest principal and trusted Unix time.
    /// Withdrawal of trust or expiry of a pinned home ceremony requires local
    /// MFA for the rest of this generation. Refresh cannot undo that decision.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        live: LiveGuest<'_>,
        claims: Claims<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, claims, now, || user.into())
    }

    fn check(
        &mut self,
        live: LiveGuest<'_>,
        claims: Claims<'_>,
        now: i64,
        actor: impl FnOnce() -> Actor,
    ) -> Result<(), Denial> {
        // A foreign claim can neither suppress a directory event nor probe it.
        let observed = self.observe(live);
        if claims.binding != self.binding {
            return Err(Forbidden);
        }
        observed?;
        actor().require_guest(self.binding)?;
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(InvalidTime);
        }
        let age = match claims.proof {
            Proof::Missing => None,
            Proof::Local { mfa_at } | Proof::Home { mfa_at, .. } => {
                if !(0..=now).contains(&mfa_at) {
                    return Err(InvalidTime);
                }
                Some(now.checked_sub(mfa_at).ok_or(InvalidTime)?)
            }
        };
        let policy = live.policy.ok_or(InvalidPolicy)?;
        let pin = policy.validate(self.binding, self.ceiling)?;
        if pin.is_some() && pin != self.pin {
            return Err(InvalidPolicy);
        }
        let mut local_only = self.held_floor.local_only || pin.is_none();
        let max_mfa_age_secs = self
            .held_floor
            .max_mfa_age_secs
            .min(policy.max_mfa_age_secs);
        // Same exclusive expiry as the local session step-up guard.
        let fresh = age.is_some_and(|age| age < max_mfa_age_secs);
        if let Proof::Home { issuer, .. } = claims.proof {
            if !local_only && Some(issuer_pin(issuer).map_err(|_| Forbidden)?) != self.pin {
                return Err(Forbidden);
            }
            local_only |= !fresh;
        }

        // A valid tightening survives stale proofs and subsequent policy rollback.
        self.last_now = now;
        self.held_floor = Floor {
            max_mfa_age_secs,
            local_only,
        };
        if !fresh || (local_only && !matches!(claims.proof, Proof::Local { .. })) {
            return Err(LocalMfaRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "https://login.example.test";

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: ActorId::new(41).unwrap(),
            home_tenant_id: 11,
            generation: Generation(3),
        }
    }

    fn policy() -> Policy<'static> {
        Policy {
            binding: binding(),
            trusted_home_issuer: Some(ISSUER),
            max_mfa_age_secs: 60,
        }
    }

    fn live() -> LiveGuest<'static> {
        LiveGuest {
            binding: binding(),
            state: State::Active,
            domain_blocked: false,
            sponsor_revoked: false,
            revoked: false,
            policy: Some(policy()),
        }
    }

    fn guest() -> Actor {
        Actor {
            domain: Some(7),
            id: binding().guest_id,
            generation: Generation(3),
            guest: true,
            delegated: false,
        }
    }

    fn guard() -> GuestCrossTenantMfaGuard {
        GuestCrossTenantMfaGuard::enroll(binding(), policy(), || Ok(())).unwrap()
    }

    fn home(mfa_at: i64) -> Claims<'static> {
        Claims {
            binding: binding(),
            proof: Proof::Home {
                issuer: ISSUER,
                mfa_at,
            },
        }
    }

    fn local(mfa_at: i64) -> Claims<'static> {
        Claims {
            binding: binding(),
            proof: Proof::Local { mfa_at },
        }
    }

    fn unexpected() -> Actor {
        panic!("unexpected principal lookup")
    }

    #[test]
    fn binding_must_be_external_positive_and_representable_before_enrollment() {
        let key = binding();
        for invalid in [
            Binding {
                tenant_id: 0,
                ..key
            },
            Binding {
                tenant_id: -1,
                ..key
            },
            Binding {
                home_tenant_id: 0,
                ..key
            },
            Binding {
                home_tenant_id: -1,
                ..key
            },
            Binding {
                home_tenant_id: 7,
                ..key
            },
            Binding {
                generation: Generation(0),
                ..key
            },
            Binding {
                generation: Generation(u64::MAX),
                ..key
            },
        ] {
            assert!(matches!(
                GuestCrossTenantMfaGuard::enroll(invalid, policy(), || panic!(
                    "unexpected grant lookup"
                )),
                Err(Forbidden)
            ));
        }
        for max_mfa_age_secs in [-1, 0, MAX_MFA_AGE_SECS + 1, i64::MAX] {
            let bad = Policy {
                max_mfa_age_secs,
                ..policy()
            };
            assert!(matches!(
                GuestCrossTenantMfaGuard::enroll(key, bad, || Ok(())),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn all_four_fields_isolate_events_claims_and_policy() {
        let key = binding();
        let revoked = LiveGuest {
            revoked: true,
            ..live()
        };
        for other in [
            Binding {
                tenant_id: 8,
                ..key
            },
            Binding {
                guest_id: ActorId::new(42).unwrap(),
                ..key
            },
            Binding {
                home_tenant_id: 12,
                ..key
            },
            Binding {
                generation: Generation(4),
                ..key
            },
        ] {
            let mut g = guard();
            let foreign_event = LiveGuest {
                binding: other,
                ..revoked
            };
            let foreign_claim = Claims {
                binding: other,
                ..home(1)
            };
            let foreign_policy = Policy {
                binding: other,
                ..policy()
            };
            assert_eq!(g.observe(foreign_event), Err(Forbidden));
            assert_eq!(
                g.check(live(), foreign_claim, 10, unexpected),
                Err(Forbidden)
            );
            assert_eq!(
                g.check(
                    LiveGuest {
                        policy: Some(foreign_policy),
                        ..live()
                    },
                    local(1),
                    10,
                    guest
                ),
                Err(InvalidPolicy)
            );
            assert_eq!(g.check(live(), home(0), 0, guest), Ok(()));
            // A matching revocation survives a foreign assertion without leaking its reason.
            assert_eq!(
                g.check(revoked, foreign_claim, -1, unexpected),
                Err(Forbidden)
            );
            assert_eq!(
                g.check(live(), foreign_claim, 10, unexpected),
                Err(Forbidden)
            );
            assert_eq!(g.observe(foreign_event), Err(Forbidden));
            assert_eq!(g.observe(live()), Err(Denial::Revoked));
        }
    }

    #[test]
    fn clockless_fences_precede_actor_time_policy_and_quarantine() {
        use Denial::{DomainBlocked, Immutable, LegalHold, Locked, Revoked, SponsorRevoked};
        let revoked = LiveGuest {
            revoked: true,
            state: State::Quarantined,
            policy: None,
            ..live()
        };
        let sponsor = LiveGuest {
            sponsor_revoked: true,
            ..revoked
        };
        let blocked = LiveGuest {
            domain_blocked: true,
            ..sponsor
        };
        let transient = LiveGuest {
            state: State::Quarantined,
            ..live()
        };
        for (event, reason) in [
            (revoked, Revoked),
            (
                LiveGuest {
                    sponsor_revoked: true,
                    ..live()
                },
                SponsorRevoked,
            ),
            (
                LiveGuest {
                    domain_blocked: true,
                    ..live()
                },
                DomainBlocked,
            ),
            (sponsor, SponsorRevoked),
            (blocked, DomainBlocked),
            (
                LiveGuest {
                    state: State::LegalHold,
                    ..revoked
                },
                LegalHold,
            ),
            (
                LiveGuest {
                    state: State::Immutable,
                    ..revoked
                },
                Immutable,
            ),
            (
                LiveGuest {
                    state: State::Locked,
                    ..revoked
                },
                Locked,
            ),
        ] {
            let mut g = guard();
            assert_eq!(g.check(event, home(0), i64::MAX, unexpected), Err(reason));
            assert_eq!(g.check(transient, local(0), -1, unexpected), Err(reason));
            assert_eq!(g.observe(live()), Err(reason));
            assert_eq!(g.check(live(), local(0), 1, unexpected), Err(reason));
        }
        let mut g = guard();
        assert_eq!(g.check(transient, home(0), 12, unexpected), Err(Forbidden));
        assert_eq!(g.check(live(), home(0), 1, guest), Ok(()));
        assert_eq!(g.observe(revoked), Err(Revoked));
        assert_eq!(g.observe(sponsor), Err(SponsorRevoked));
        assert_eq!(g.observe(blocked), Err(DomainBlocked));
        assert_eq!(g.observe(revoked), Err(DomainBlocked));
        assert_eq!(guard().check(live(), home(0), 1, guest), Ok(()));
    }

    #[test]
    fn direct_guest_requires_sealed_tenant_identity_and_generation() {
        let actor = guest();
        let mut g = guard();
        for bad in [
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                domain: Some(11),
                ..actor
            },
            Actor {
                id: ActorId::new(42).unwrap(),
                ..actor
            },
            Actor {
                generation: Generation(0),
                ..actor
            },
            Actor {
                generation: Generation(4),
                ..actor
            },
            Actor {
                guest: false,
                ..actor
            },
            Actor {
                delegated: true,
                ..actor
            },
        ] {
            let restricted = Policy {
                trusted_home_issuer: None,
                ..policy()
            };
            assert_eq!(
                g.check(
                    LiveGuest {
                        policy: Some(restricted),
                        ..live()
                    },
                    local(1),
                    10,
                    || bad
                ),
                Err(Forbidden)
            );
        }
        assert_eq!(g.check(live(), home(0), 1, guest), Ok(()));
    }

    #[test]
    fn security_catalog_matches_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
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
    }

    #[test]
    fn admin_requires_direct_scoped_security_role_and_exact_permission() {
        let actor = Actor {
            id: ActorId::new(9).unwrap(),
            guest: false,
            generation: Generation(4),
            ..guest()
        };
        let security = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["users.read".into(), "security.write".into()]);
        let grant = Grant {
            principal: (actor.id, actor.generation),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
            permissions: &permissions,
        };
        let never = |_: &[&str]| panic!("unexpected global permission lookup");
        assert_eq!(grant.require_enrollment(actor, binding(), never), Ok(()));
        for invalid in [
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                domain: Some(11),
                ..actor
            },
            Actor {
                guest: true,
                ..actor
            },
            Actor {
                delegated: true,
                ..actor
            },
            Actor {
                generation: Generation(0),
                ..actor
            },
            Actor {
                generation: Generation(3),
                ..actor
            },
            Actor {
                id: ActorId::new(10).unwrap(),
                ..actor
            },
        ] {
            assert_eq!(
                grant.require_enrollment(invalid, binding(), never),
                Err(Forbidden)
            );
        }
        for invalid in [
            Grant {
                admin_scope: Some(11),
                ..grant
            },
            Grant { roles: 0, ..grant },
            Grant {
                unconfined: false,
                ..grant
            },
            Grant {
                classes: None,
                ..grant
            },
            Grant {
                classes: Some(&BTreeSet::new()),
                ..grant
            },
            Grant {
                classes: Some(&BTreeSet::from(["audit".into()])),
                ..grant
            },
            Grant {
                classes: Some(&BTreeSet::from(["security".into(), "system".into()])),
                ..grant
            },
            Grant {
                permissions: &BTreeSet::from(["sharing.read".into()]),
                ..grant
            },
        ] {
            assert_eq!(
                invalid.require_enrollment(actor, binding(), never),
                Err(Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "security.write.more",
            "sharing.manage_all",
            "audit.read",
        ] {
            let bad = BTreeSet::from(["security.write".into(), extra.into()]);
            let invalid = Grant {
                permissions: &bad,
                ..grant
            };
            assert_eq!(
                invalid.require_enrollment(actor, binding(), never),
                Err(Forbidden)
            );
        }
        for scoped in [
            Grant { roles: 2, ..grant },
            Grant {
                admin_scope: None,
                ..grant
            },
        ] {
            assert_eq!(
                scoped.require_enrollment(actor, binding(), |keys| keys == ["sharing.manage"]),
                Err(Forbidden)
            );
            assert_eq!(
                scoped.require_enrollment(actor, binding(), |keys| keys == ["security.write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn pins_require_bounded_https_origins_and_public_canonical_hosts() {
        for origin in [
            ISSUER,
            "https://login.example.test:443",
            "https://8.8.8.8",
            "https://[2606:4700:4700::1111]",
        ] {
            assert!(issuer_pin(origin).is_ok());
        }
        for origin in [
            "",
            "http://login.example.test",
            "https://",
            "https://login.example.test:8443",
            "https://login.example.test:0443",
            "https://login.example.test:443:443",
            "https://login.example.test/",
            "https://login.example.test/../",
            "https://login.example.test?x",
            "https://login.example.test#x",
            "https://user@login.example.test",
            "https://login.example.test\\x",
            "https://%6cogin.example.test",
            "https://login..test",
            "https://login.example.test.",
            "https://-login.example.test",
            "https://xn--.test",
            "https://localhost",
            "https://idp.LOCALHOST",
            "https://idp.local",
            "https://idp.internal",
            "https://home.arpa",
            "https://name.home.arpa",
            "https://127.0.0.1",
            "https://0.0.0.0",
            "https://169.254.169.254",
            "https://192.0.2.1",
            "https://100.64.0.1",
            "https://224.0.0.1",
            "https://8.8.2056",
            "https://0x08080808",
            "https://134744072",
            "https://010.010.010.010",
            "https://[::1]",
            "https://[::ffff:8.8.8.8]",
            "https://[::ffff:808:808]",
            "https://[fc00::1]",
            "https://[fe80::1]",
            "https://[64:ff9b::808:808]",
            "https://[2001:db8::1]",
            "https://[2001:2::1]",
            "https://[2002:808:808::1]",
            "https://[3fff::1]",
        ] {
            assert!(matches!(issuer_pin(origin), Err(InvalidPolicy)));
        }
        for c in [
            '\t',
            '\n',
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{202e}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe0f}',
            '\u{e0100}',
        ] {
            assert!(issuer_pin(&format!("https://id{c}p.example.test")).is_err());
        }
        for len in [64, MAX_ORIGIN_BYTES + 1] {
            assert!(issuer_pin(&format!("https://{}.test", "a".repeat(len))).is_err());
        }
    }

    #[test]
    fn neither_claim_nor_live_policy_can_replace_the_exact_pin() {
        let mut g = guard();
        for issuer in [
            "https://login.example.test.evil.test",
            "https://LOGIN.example.test",
            "https://login.example.test:443",
            "https://localhost",
        ] {
            let claims = Claims {
                proof: Proof::Home { issuer, mfa_at: 1 },
                ..home(1)
            };
            assert_eq!(g.check(live(), claims, 20, guest), Err(Forbidden));
            let changed = Policy {
                trusted_home_issuer: Some(issuer),
                max_mfa_age_secs: 1,
                ..policy()
            };
            assert_eq!(
                g.check(
                    LiveGuest {
                        policy: Some(changed),
                        ..live()
                    },
                    claims,
                    20,
                    guest
                ),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.check(live(), home(0), 10, guest), Ok(()));
    }

    #[test]
    fn missing_or_withdrawn_home_trust_requires_local_mfa_even_after_rollback() {
        let restricted = Policy {
            trusted_home_issuer: None,
            ..policy()
        };
        let local_only = LiveGuest {
            policy: Some(restricted),
            ..live()
        };
        let mut g = guard();
        let missing = Claims {
            proof: Proof::Missing,
            ..home(0)
        };
        assert_eq!(g.check(live(), missing, 1, guest), Err(LocalMfaRequired));
        assert_eq!(g.check(live(), home(1), 2, guest), Ok(()));
        assert_eq!(
            g.check(local_only, home(2), 3, guest),
            Err(LocalMfaRequired)
        );
        assert_eq!(g.check(live(), home(3), 4, guest), Err(LocalMfaRequired));
        assert_eq!(g.check(live(), local(4), 5, guest), Ok(()));
        assert_eq!(g.check(live(), home(6), 6, guest), Err(LocalMfaRequired));

        let mut untrusted =
            GuestCrossTenantMfaGuard::enroll(binding(), restricted, || Ok(())).unwrap();
        assert_eq!(
            untrusted.check(local_only, home(1), 1, guest),
            Err(LocalMfaRequired)
        );
        assert_eq!(
            untrusted.check(live(), home(1), 2, guest),
            Err(InvalidPolicy)
        );
        assert_eq!(untrusted.check(local_only, local(1), 1, guest), Ok(()));
    }

    #[test]
    fn age_is_exclusive_for_both_sources_and_tightening_survives_stale_claims() {
        let mut g = guard();
        let strict = Policy {
            max_mfa_age_secs: 5,
            ..policy()
        };
        assert_eq!(g.check(live(), home(0), 59, guest), Ok(()));
        assert_eq!(g.check(live(), home(0), 60, guest), Err(LocalMfaRequired));
        let non_guest = || Actor {
            guest: false,
            ..guest()
        };
        assert_eq!(g.check(live(), home(0), 59, non_guest), Err(Forbidden));
        assert_eq!(g.check(live(), home(0), 59, guest), Err(InvalidTime));
        assert_eq!(g.check(live(), home(60), 60, guest), Err(LocalMfaRequired));

        let mut g = guard();
        assert_eq!(
            g.check(
                LiveGuest {
                    policy: Some(strict),
                    ..live()
                },
                home(60),
                65,
                guest
            ),
            Err(LocalMfaRequired)
        );
        assert_eq!(g.check(live(), home(60), 66, guest), Err(LocalMfaRequired));
        assert_eq!(g.check(live(), local(61), 66, guest), Err(LocalMfaRequired));
        assert_eq!(g.check(live(), local(62), 66, guest), Ok(()));
        assert_eq!(g.check(live(), home(64), 68, guest), Err(LocalMfaRequired));
    }

    #[test]
    fn fresh_home_claims_keep_the_shortest_valid_window() {
        let mut g = guard();
        let tighter = LiveGuest {
            policy: Some(Policy {
                max_mfa_age_secs: 5,
                ..policy()
            }),
            ..live()
        };
        assert_eq!(g.check(tighter, home(1), 4, guest), Ok(()));
        assert_eq!(g.check(live(), home(1), 5, guest), Ok(()));
        assert_eq!(g.check(live(), home(1), 6, guest), Err(LocalMfaRequired));
        assert_eq!(g.check(live(), home(6), 6, guest), Err(LocalMfaRequired));
        assert_eq!(g.check(live(), local(6), 6, guest), Ok(()));
    }

    #[test]
    fn invalid_inputs_cannot_poison_clock_or_floor() {
        let mut g = guard();
        let tight = Policy {
            max_mfa_age_secs: 1,
            trusted_home_issuer: None,
            ..policy()
        };
        let restricted = LiveGuest {
            policy: Some(tight),
            ..live()
        };
        let non_guest = || Actor {
            guest: false,
            ..guest()
        };
        for now in [i64::MIN, -1, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(
                g.check(restricted, home(0), now, non_guest),
                Err(Forbidden)
            );
            assert_eq!(g.check(restricted, home(0), now, guest), Err(InvalidTime));
        }
        for at in [i64::MIN, -1, 101, i64::MAX] {
            assert_eq!(g.check(restricted, local(at), 100, guest), Err(InvalidTime));
            assert_eq!(g.check(restricted, home(at), 100, guest), Err(InvalidTime));
        }
        for max_mfa_age_secs in [i64::MIN, 0, 61, MAX_MFA_AGE_SECS + 1, i64::MAX] {
            let invalid = Policy {
                max_mfa_age_secs,
                ..tight
            };
            assert_eq!(
                g.check(
                    LiveGuest {
                        policy: Some(invalid),
                        ..live()
                    },
                    local(100),
                    100,
                    guest
                ),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            g.check(
                LiveGuest {
                    policy: None,
                    ..live()
                },
                local(100),
                100,
                guest
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(g.last_now, 0);
        assert!(!g.held_floor.local_only);
        assert_eq!(g.held_floor.max_mfa_age_secs, 60);
        assert_eq!(g.check(live(), home(0), 59, guest), Ok(()));
        assert_eq!(
            g.check(live(), home(MAX_UTC_SECS), MAX_UTC_SECS, guest),
            Ok(())
        );
    }
}
