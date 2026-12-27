//! Serialize one guard per server-reserved binding against one shared tenant
//! table. Rotation replaces the credential immediately, keeping the actor's
//! generation and advancing a separate key revision. Never recreate a consumed
//! binding. The writer owns durable uniqueness, atomic audit and restoration
//! of the table, history and terminal evidence, including changes on refusal.
//! Use trusted Unix seconds and return one uniform external refusal.
#![forbid(unsafe_code)]

use crate::{just_in_time_approval_guard::Role, roles::ALL_PERMISSIONS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::{collections::BTreeSet, net::IpAddr};

pub use crate::api_key_rotation_guard::{MAX_KEYS_PER_TENANT, MAX_LIFETIME_SECS as MAX_TTL_SECS};
pub const MAX_REVISIONS_PER_KEY: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const CLASS: &str = "security";
const WRITE: &str = crate::api_key_rotation_guard::ROTATE_PERMISSION;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub key_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

/// Independently resolved lifecycle evidence. Report confirmed clone or
/// replay as compromise, even when revocation has already been recorded.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
    pub max_active_keys: usize,
    pub require_ip_pin: bool,
}

/// Fresh tenant policy and complete delegable scope set for this binding.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence,
    pub policy: Policy,
    pub granted_scopes: &'a [&'a str],
}

pub struct Principal<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

#[derive(Clone, Copy)]
pub struct Terms<'a> {
    pub ttl_secs: i64,
    pub cidr: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub enum Action<'a> {
    Issue(Terms<'a>),
    Rotate {
        expected_revision: usize,
        next: Terms<'a>,
    },
    /// Supply the verified transport peer and the route's exact permissions.
    Check {
        peer: IpAddr,
    },
}

/// Compute the SHA-256 verifier upstream over the entire freshly generated
/// or presented credential. Never accept a digest as a bearer credential.
pub struct Request<'a> {
    pub binding: Binding,
    pub verifier: &'a CtOutput<Sha256>,
    pub scopes: &'a [&'a str],
    pub action: Action<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Receipt {
    pub revision: usize,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    InvalidScopes,
    InvalidPin,
    InvalidVerifier,
    Capacity,
    Replay,
    Inactive,
    Quarantined,
    Revoked,
    Compromised,
}

// Role::new validates exact names and duplicates against the parity-tested
// mirror of roles::PERM_CLASSES. Store only process-local catalog positions.
#[derive(Clone, Copy)]
struct Scopes(u64);

impl Scopes {
    fn parse(names: &[&str]) -> Result<Self, Denial> {
        if Role::new(CLASS, names).is_err() || names.contains(&"users.impersonate") {
            return Err(Denial::InvalidScopes);
        }
        let mut bits = 0;
        for &name in names {
            let bit = ALL_PERMISSIONS
                .iter()
                .position(|&known| known == name)
                .and_then(|i| u32::try_from(i).ok())
                .and_then(|i| 1u64.checked_shl(i))
                .ok_or(Denial::InvalidScopes)?;
            bits |= bit;
        }
        Ok(Self(bits))
    }

    fn subset_of(self, granted: Self) -> bool {
        self.0 & granted.0 == self.0
    }

    fn requested(requested: &[&str], granted: &[&str]) -> Result<Self, Denial> {
        let ceiling = Self::parse(granted)?;
        let scopes = Self::parse(requested)?;
        if requested.len() > granted.len() || !scopes.subset_of(ceiling) {
            return Err(Denial::Forbidden);
        }
        Ok(scopes)
    }
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=256).contains(&self.roles)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        binding: Binding,
        scopes: &[&str],
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let expected = CLASS;
        if self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > ALL_PERMISSIONS.len()
            || self
                .permissions
                .iter()
                .any(|p| Role::new(expected, &[p.as_str()]).is_err())
        {
            return Err(Denial::Forbidden);
        }
        // One unrestricted assignment cannot lift another role's OU-only grant.
        if scopes.len() > ALL_PERMISSIONS.len() {
            return Err(Denial::Forbidden);
        }
        let require_global = self.roles > 1 || self.admin_scope.is_none();
        for permission in std::iter::once(WRITE).chain(scopes.iter().copied()) {
            if !self.permissions.contains(permission)
                || (require_global && !global_any(&[permission]))
            {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

impl Principal<'_> {
    fn authorize(self, binding: Binding, scopes: &[&str]) -> Result<(), Denial> {
        let Self { user, admin } = self;
        Authority {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .authorize(binding, scopes, |keys| admin.global_any(keys))?;
        if admin.refused_for_scope(scopes) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Pin {
    network: IpAddr,
    host_mask: u128,
}

fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_bits()),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

impl Pin {
    fn parse(raw: &str) -> Result<Self, Denial> {
        // IpAddr rejects short, octal, integer and padded IPv4 literals.
        if raw.len() > 49 {
            return Err(Denial::InvalidPin);
        }
        let (host, bits) = raw.split_once('/').ok_or(Denial::InvalidPin)?;
        if bits.len() > 3 || bits.starts_with('0') || !bits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Denial::InvalidPin);
        }
        let ip = host.parse::<IpAddr>().map_err(|_| Denial::InvalidPin)?;
        let network = ip.to_canonical();
        let mut prefix = bits.parse::<u32>().map_err(|_| Denial::InvalidPin)?;
        if ip != network {
            prefix = prefix.checked_sub(96).ok_or(Denial::InvalidPin)?;
        }
        let width = if network.is_ipv6() {
            u128::BITS
        } else {
            u32::BITS
        };
        if !(1..=width).contains(&prefix) {
            return Err(Denial::InvalidPin);
        }
        let host_bits = width.checked_sub(prefix).ok_or(Denial::InvalidPin)?;
        let host_mask = 1u128
            .checked_shl(host_bits)
            .and_then(|n| n.checked_sub(1))
            .ok_or(Denial::InvalidPin)?;
        if number(network) & host_mask != 0 {
            return Err(Denial::InvalidPin);
        }
        Ok(Self { network, host_mask })
    }

    fn contains(self, ip: IpAddr) -> bool {
        self.network.is_ipv6() == ip.is_ipv6()
            && (number(ip) & !self.host_mask) == number(self.network)
    }

    fn covers(self, next: Option<Self>) -> bool {
        next.is_some_and(|pin| pin.host_mask <= self.host_mask && self.contains(pin.network))
    }
}

struct Active {
    binding: Binding,
    verifier: CtOutput<Sha256>,
    scopes: Scopes,
    pin: Option<Pin>,
    issued_at: i64,
    expires_at: i64,
}

/// Only active keys consume shared slots. The strictest authenticated TTL
/// applies to all tenant keys from their original issue times.
pub struct TenantKeys {
    tenant_id: i64,
    ceiling: Policy,
    held_floor: i64,
    last_now: i64,
    entries: Vec<Active>,
}

impl TenantKeys {
    pub fn new(tenant_id: i64, ceiling: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_TTL_SECS).contains(&ceiling.max_ttl_secs)
            || !(1..=MAX_KEYS_PER_TENANT).contains(&ceiling.max_active_keys)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            ceiling,
            held_floor: ceiling.max_ttl_secs,
            last_now: 0,
            entries: Vec::new(),
        })
    }

    fn validate(&self, policy: Policy, now: i64) -> Result<(), Denial> {
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if !(1..=self.ceiling.max_ttl_secs).contains(&policy.max_ttl_secs)
            || !(1..=self.ceiling.max_active_keys).contains(&policy.max_active_keys)
            || (self.ceiling.require_ip_pin && !policy.require_ip_pin)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn advance(&mut self, policy: Policy, now: i64) {
        self.held_floor = self.held_floor.min(policy.max_ttl_secs);
        self.last_now = now;
        self.entries.retain_mut(|entry| {
            let Some(limit) = entry.issued_at.checked_add(self.held_floor) else {
                return false;
            };
            entry.expires_at = entry.expires_at.min(limit);
            now < entry.expires_at
        });
    }

    fn install(&mut self, active: Active, rotating: bool, cap: usize) -> Result<(), Denial> {
        if self.entries.len() > cap {
            return Err(Denial::Capacity);
        }
        if rotating {
            // The previous key may have expired during reclamation.
            let old = self
                .entries
                .iter_mut()
                .find(|entry| entry.binding == active.binding)
                .ok_or(Denial::Inactive)?;
            *old = active;
        } else {
            if self.entries.len() == cap {
                return Err(Denial::Capacity);
            }
            if self
                .entries
                .iter()
                .any(|e| e.binding.key_id == active.binding.key_id)
            {
                return Err(Denial::Replay);
            }
            self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
            self.entries.push(active);
        }
        Ok(())
    }
}

/// Keep this state per binding, independently of active-slot reclamation.
pub struct AdminApiKeyScopeCapGuard {
    binding: Binding,
    terminal: Option<Denial>,
    history: Vec<CtOutput<Sha256>>,
}

impl AdminApiKeyScopeCapGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.key_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            history: Vec::new(),
        })
    }

    /// Feed trusted evidence without a principal, policy or clock. Success
    /// alone grants no authority. Compromise can upgrade a prior revocation.
    pub fn observe(&mut self, tenant: &mut TenantKeys, evidence: Evidence) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if evidence.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if self.terminal.is_none() && matches!(evidence.state, State::Revoked) {
            self.terminal = Some(Denial::Revoked);
        }
        if tenant.tenant_id != self.binding.tenant_id {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.terminal {
            tenant.entries.retain(|entry| entry.binding != self.binding);
            return Err(reason);
        }
        if matches!(evidence.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        Ok(())
    }

    /// Require live direct authority for issuance, replacement and every use.
    pub fn admit(
        &mut self,
        tenant: &mut TenantKeys,
        live: Live<'_>,
        actor: Principal<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Receipt, Denial> {
        self.admit_with(tenant, live, request, now, |binding, scopes| {
            actor.authorize(binding, scopes)
        })
    }

    fn current<'a>(&self, tenant: &'a TenantKeys, scopes: Scopes) -> Result<&'a Active, Denial> {
        let active = tenant
            .entries
            .iter()
            .find(|entry| entry.binding == self.binding)
            .ok_or(Denial::Inactive)?;
        if self.history.last() != Some(&active.verifier) || !scopes.subset_of(active.scopes) {
            return Err(Denial::Forbidden);
        }
        Ok(active)
    }

    fn check(
        &self,
        tenant: &mut TenantKeys,
        policy: Policy,
        scopes: Scopes,
        verifier: &CtOutput<Sha256>,
        peer: IpAddr,
        now: i64,
    ) -> Result<Receipt, Denial> {
        let peer = peer.to_canonical();
        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
            || self.history.last() != Some(verifier)
        {
            return Err(Denial::Forbidden);
        }
        let active = self.current(tenant, scopes)?;
        if (policy.require_ip_pin && active.pin.is_none())
            || active.pin.is_some_and(|pin| !pin.contains(peer))
        {
            return Err(Denial::Forbidden);
        }
        // Only an authenticated check may advance the tenant clock. Resolve
        // the slot again after applying the tighter deadline and reclaiming.
        tenant.advance(policy, now);
        let active = self.current(tenant, scopes)?;
        if tenant.entries.len() > policy.max_active_keys {
            return Err(Denial::Capacity);
        }
        Ok(Receipt {
            revision: self.history.len(),
            expires_at: active.expires_at,
        })
    }

    fn admit_with(
        &mut self,
        tenant: &mut TenantKeys,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding, &[&str]) -> Result<(), Denial>,
    ) -> Result<Receipt, Denial> {
        let observation = self.observe(tenant, live.evidence);
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if matches!(
            observation,
            Err(Denial::Compromised | Denial::Revoked | Denial::Forbidden)
        ) {
            return Err(observation.unwrap_err());
        }
        authorize(self.binding, request.scopes)?;
        observation?;
        tenant.validate(live.policy, now)?;
        let scopes = Scopes::requested(request.scopes, live.granted_scopes)?;
        if request.verifier == &CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidVerifier);
        }

        let (terms, rotating) = match request.action {
            Action::Check { peer } => {
                return self.check(tenant, live.policy, scopes, request.verifier, peer, now);
            }
            Action::Issue(terms) => {
                if !self.history.is_empty() {
                    return Err(Denial::Replay);
                }
                (terms, false)
            }
            Action::Rotate {
                expected_revision,
                next,
            } => {
                if expected_revision == 0 || expected_revision != self.history.len() {
                    return Err(Denial::Replay);
                }
                (next, true)
            }
        };
        let revision = self
            .history
            .len()
            .checked_add(1)
            .filter(|&n| n <= MAX_REVISIONS_PER_KEY)
            .ok_or(Denial::Capacity)?;
        let pin = terms.cidr.map(Pin::parse).transpose()?;
        if live.policy.require_ip_pin && pin.is_none() {
            return Err(Denial::InvalidPin);
        }
        if !(1..=MAX_TTL_SECS).contains(&terms.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let expires_at = now
            .checked_add(terms.ttl_secs)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;

        if rotating {
            let old = self.current(tenant, scopes)?;
            if old.pin.is_some_and(|p| !p.covers(pin)) {
                return Err(Denial::Forbidden);
            }
        }
        let mut reused = false;
        for prior in self
            .history
            .iter()
            .chain(tenant.entries.iter().map(|e| &e.verifier))
        {
            reused |= prior == request.verifier;
        }
        if reused {
            return Err(Denial::InvalidVerifier);
        }
        // Retain verified policy tightening even when the proposed TTL fails.
        tenant.advance(live.policy, now);
        if terms.ttl_secs > tenant.held_floor {
            return Err(Denial::InvalidTtl);
        }
        let active = Active {
            binding: self.binding,
            verifier: request.verifier.clone(),
            scopes,
            pin,
            issued_at: now,
            expires_at,
        };
        self.history.try_reserve(1).map_err(|_| Denial::Capacity)?;
        tenant.install(active, rotating, live.policy.max_active_keys)?;
        self.history.push(request.verifier.clone());
        Ok(Receipt {
            revision,
            expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_ttl_secs: 60,
        max_active_keys: 2,
        require_ip_pin: false,
    };
    const TERMS: Terms<'static> = Terms {
        ttl_secs: 30,
        cidr: None,
    };
    const GRANTED: &[&str] = &["users.read", "users.suspend"];
    const READ: &[&str] = &["users.read"];

    fn binding(key_id: i64) -> Binding {
        Binding {
            tenant_id: 7,
            key_id,
            actor_id: ActorId::new(11).unwrap(),
            generation: Generation(3),
        }
    }

    fn live(binding: Binding) -> Live<'static> {
        Live {
            evidence: Evidence {
                binding,
                state: State::Active,
                compromised: false,
            },
            policy: POLICY,
            granted_scopes: GRANTED,
        }
    }

    fn fixture() -> (AdminApiKeyScopeCapGuard, TenantKeys) {
        (
            AdminApiKeyScopeCapGuard::new(binding(1)).unwrap(),
            TenantKeys::new(7, POLICY).unwrap(),
        )
    }

    fn check(ip: &str) -> Action<'static> {
        Action::Check {
            peer: ip.parse().unwrap(),
        }
    }

    fn run(
        guard: &mut AdminApiKeyScopeCapGuard,
        tenant: &mut TenantKeys,
        live: Live<'_>,
        action: Action<'_>,
        scopes: &[&str],
        byte: u8,
        now: i64,
    ) -> Result<Receipt, Denial> {
        let request = Request {
            binding: guard.binding,
            verifier: &CtOutput::new([byte; 32].into()),
            scopes,
            action,
        };
        guard.admit_with(tenant, live, request, now, |_, _| Ok(()))
    }

    #[test]
    fn invalid_reservations_and_out_of_range_caps_fail_closed() {
        let b = binding(1);
        for invalid in [
            Binding { tenant_id: 0, ..b },
            binding(-1),
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(AdminApiKeyScopeCapGuard::new(invalid).is_err());
        }
        assert!(TenantKeys::new(-1, POLICY).is_err());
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
                max_active_keys: 0,
                ..POLICY
            },
            Policy {
                max_active_keys: MAX_KEYS_PER_TENANT + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                TenantKeys::new(7, policy),
                Err(Denial::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn exact_security_class_and_inclusive_subset_on_both_inputs() {
        assert!(Scopes::requested(GRANTED, GRANTED).is_ok());
        assert!(Scopes::requested(READ, GRANTED).is_ok());
        assert!(Scopes::requested(GRANTED, READ).is_err());
        assert!(Scopes::requested(&["users.suspend"], READ).is_err());
        assert!(Scopes::requested(
            &["exchange.assessment.read"],
            &["exchange.assessment.read", "compliance.read"]
        )
        .is_ok());
        let invalid: &[&[&str]] = &[
            &[],
            &["*"],
            &["users.*"],
            &["users.impersonate"],
            &["users.read", "users.read"],
            &["users.read", "audit.read"],
            &["users.suspend", "users.create"],
            &["users.read.more"],
            &["users.read "],
            &["mail.export"],
            &["users.read\u{c}"],
            &["users.read\u{200b}"],
            &["users.read\u{3164}"],
            &["users.read\u{e0100}"],
            &["users.read"; 65],
        ];
        for names in invalid {
            assert!(matches!(
                Scopes::requested(names, GRANTED),
                Err(Denial::InvalidScopes)
            ));
            assert!(matches!(
                Scopes::requested(READ, names),
                Err(Denial::InvalidScopes)
            ));
        }
    }

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().copied().map(String::from).collect()
    }

    #[test]
    fn same_direct_actor_in_tenant_and_single_enforced_class_are_required() {
        let b = binding(1);
        let identity = (b.actor_id, b.generation);
        let classes = set(&[CLASS]);
        let permissions = set(&[WRITE, "users.read"]);
        let actor = Authority {
            user: identity,
            admin: identity,
            direct: true,
            domain: Some(7),
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(actor.authorize(b, READ, |_| false), Ok(()));
        assert_eq!(
            actor.authorize(b, GRANTED, |_| true),
            Err(Denial::Forbidden)
        );
        for invalid in [
            Authority {
                domain: None,
                ..actor
            },
            Authority {
                domain: Some(8),
                ..actor
            },
            Authority {
                admin_scope: Some(8),
                ..actor
            },
            Authority {
                user: (b.actor_id, Generation(0)),
                ..actor
            },
            Authority {
                admin: (b.actor_id, Generation(4)),
                ..actor
            },
            Authority {
                direct: false,
                ..actor
            },
            Authority {
                unconfined: false,
                ..actor
            },
            Authority { roles: 0, ..actor },
            Authority {
                classes: None,
                ..actor
            },
            Authority {
                classes: Some(&set(&[])),
                ..actor
            },
            Authority {
                classes: Some(&set(&["system"])),
                ..actor
            },
            Authority {
                classes: Some(&set(&[CLASS, "audit"])),
                ..actor
            },
            Authority {
                permissions: &set(READ),
                ..actor
            },
            Authority {
                permissions: &set(&[WRITE, "users.read", "users.impersonate"]),
                ..actor
            },
            Authority {
                permissions: &set(&[WRITE, "users.read", "audit.export"]),
                ..actor
            },
        ] {
            assert_eq!(invalid.authorize(b, READ, |_| true), Err(Denial::Forbidden));
        }
        for mixed in [
            Authority { roles: 2, ..actor },
            Authority {
                admin_scope: None,
                ..actor
            },
        ] {
            assert_eq!(
                mixed.authorize(b, READ, |keys| keys == [WRITE]),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                mixed.authorize(b, READ, |keys| keys == READ),
                Err(Denial::Forbidden)
            );
            assert_eq!(mixed.authorize(b, READ, |keys| keys.len() == 1), Ok(()));
        }
    }

    #[test]
    fn matching_evidence_precedes_bad_clock_policy_request_and_auth() {
        let (mut g, mut t) = fixture();
        let b = g.binding;
        let mut facts = live(b);
        let _ = run(&mut g, &mut t, facts, Action::Issue(TERMS), READ, 1, 2).unwrap();
        facts.evidence.state = State::Quarantined;
        assert_eq!(g.observe(&mut t, facts.evidence), Err(Denial::Quarantined));
        assert_eq!(g.observe(&mut t, live(b).evidence), Ok(()));
        assert_eq!(t.entries.len(), 1);
        facts.policy.max_active_keys = 0;
        facts.evidence.state = State::Revoked;
        let bad = Request {
            binding: binding(2),
            verifier: &CtOutput::new([0; 32].into()),
            scopes: &[],
            action: Action::Issue(TERMS),
        };
        assert_eq!(
            g.admit_with(&mut t, facts, bad, -1, |_, _| unreachable!()),
            Err(Denial::Forbidden)
        );
        assert!(t.entries.is_empty());
        let matching_revoked = Request {
            binding: b,
            ..bad
        };
        assert_eq!(
            g.admit_with(&mut t, facts, matching_revoked, -1, |_, _| unreachable!()),
            Err(Denial::Revoked)
        );
        for other in [
            binding(2),
            Binding {
                actor_id: ActorId::new(12).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
            Binding { tenant_id: 8, ..b },
        ] {
            let foreign = Evidence {
                binding: other,
                compromised: true,
                ..facts.evidence
            };
            assert_eq!(g.observe(&mut t, foreign), Err(Denial::Forbidden));
        }
        facts.evidence.state = State::Quarantined;
        assert_eq!(
            run(
                &mut g,
                &mut t,
                facts,
                Action::Issue(TERMS),
                READ,
                2,
                i64::MAX
            ),
            Err(Denial::Revoked)
        );
        facts.evidence.state = State::Revoked;
        facts.evidence.compromised = true;
        assert_eq!(g.observe(&mut t, facts.evidence), Err(Denial::Compromised));
        assert_eq!(
            g.observe(&mut t, live(b).evidence),
            Err(Denial::Compromised)
        );
        let mut fresh = AdminApiKeyScopeCapGuard::new(b).unwrap();
        let mut ft = TenantKeys::new(7, POLICY).unwrap();
        let mut q = live(b);
        q.evidence.state = State::Quarantined;
        q.policy.max_active_keys = 0;
        let zero_req = Request {
            binding: b,
            verifier: &CtOutput::new([0; 32].into()),
            scopes: READ,
            action: Action::Issue(TERMS),
        };
        assert_eq!(
            fresh.admit_with(&mut ft, q, zero_req, -1, |_, _| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        let mut open = live(b);
        open.granted_scopes = &[];
        assert_eq!(
            fresh.admit_with(&mut ft, open, zero_req, -1, |_, _| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!((t.last_now, t.held_floor), (2, 60));
        let mut other = AdminApiKeyScopeCapGuard::new(binding(2)).unwrap();
        let simultaneous = Evidence {
            binding: other.binding,
            ..facts.evidence
        };
        assert_eq!(
            other.observe(&mut t, simultaneous),
            Err(Denial::Compromised)
        );
    }

    #[test]
    fn bad_inputs_cannot_advance_clock_or_floor() {
        let (mut g, mut t) = fixture();
        let mut facts = live(g.binding);
        let issue = Action::Issue(TERMS);
        facts.policy.max_ttl_secs = 2;
        for (ttl, cap) in [(0, 1), (61, 1), (2, 0), (2, 3), (2, usize::MAX)] {
            let mut invalid = facts;
            invalid.policy.max_ttl_secs = ttl;
            invalid.policy.max_active_keys = cap;
            assert_eq!(
                run(&mut g, &mut t, invalid, issue, READ, 1, 50),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS] {
            assert_eq!(
                run(&mut g, &mut t, facts, issue, READ, 1, now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            run(&mut g, &mut t, facts, issue, READ, 0, 50),
            Err(Denial::InvalidVerifier)
        );
        assert_eq!(
            run(&mut g, &mut t, facts, issue, &[WRITE], 1, 50),
            Err(Denial::Forbidden)
        );
        let req = Request {
            binding: g.binding,
            verifier: &CtOutput::new([1; 32].into()),
            scopes: READ,
            action: issue,
        };
        assert_eq!(
            g.admit_with(&mut t, facts, req, 50, |_, _| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!((t.last_now, t.held_floor), (0, 60));
        assert!(t.entries.is_empty());
        assert!(g.history.is_empty());
    }

    #[test]
    fn canonical_cidrs_reject_host_bits_ambiguous_literals_and_default_routes() {
        for raw in [
            "",
            "192.0.2.1",
            "192.0.2.1/24",
            "192.0.2.0/024",
            "192.0.2.0/+24",
            "192.0.2.0/33",
            "192.0.2.0/24\n",
            "192.00.2.0/24",
            "192.2/16",
            "0xc0000200/24",
            "3221225984/24",
            "0.0.0.0/0",
            "::/0",
            "::ffff:0:0/96",
            "::ffff:0:0/95",
            "2001:db8::1/64",
            "2001:db8::/129",
            "fe80::%1/64",
            "192.0.2.0/24/24",
            "192.0.2.0/\u{a0}24",
            "2001:db8::/0000000000000000000000000000000000000064",
        ] {
            assert!(matches!(Pin::parse(raw), Err(Denial::InvalidPin)));
        }
        let v4 = Pin::parse("192.0.2.0/24").unwrap();
        assert!(v4 == Pin::parse("::ffff:c000:200/120").unwrap());
        assert!(v4.contains("192.0.2.255".parse().unwrap()));
        assert!(!v4.contains("::c000:201".parse().unwrap()));
        let v6 = Pin::parse("2001:0DB8::/32").unwrap();
        assert!(v6.covers(Some(Pin::parse("2001:db8::1/128").unwrap())));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        assert!(!v6.covers(Some(v4)));
    }

    #[test]
    fn wrong_peer_or_unissued_scope_cannot_age_other_keys() {
        let (mut g, mut t) = fixture();
        let mut facts = live(g.binding);
        let pinned = Terms {
            cidr: Some("2001:db8::/64"),
            ..TERMS
        };
        let _ = run(&mut g, &mut t, facts, Action::Issue(pinned), READ, 1, 0).unwrap();
        facts.policy.max_ttl_secs = 1;
        for (peer, scopes) in [("2001:db8:0:1::1", READ), ("2001:db8::1", GRANTED)] {
            assert_eq!(
                run(&mut g, &mut t, facts, check(peer), scopes, 1, 50),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!((t.last_now, t.held_floor), (0, 60));
        facts.policy = POLICY;
        assert!(run(&mut g, &mut t, facts, check("2001:db8::1"), READ, 1, 2).is_ok());
    }

    #[test]
    fn refused_ttl_keeps_valid_tightening_but_bad_live_policy_cannot_evict_a_key() {
        let (mut g, mut t) = fixture();
        let mut facts = live(g.binding);
        let issue = Action::Issue(TERMS);
        let _ = run(&mut g, &mut t, facts, issue, READ, 1, 2).unwrap();
        let use_key = check("192.0.2.1");
        facts.policy.max_ttl_secs = 1;
        facts.policy.max_active_keys = 3;
        assert_eq!(
            run(&mut g, &mut t, facts, use_key, READ, 1, 100),
            Err(Denial::InvalidPolicy)
        );
        facts.policy.max_active_keys = 2;
        assert_eq!(
            run(&mut g, &mut t, facts, use_key, READ, 1, i64::MAX),
            Err(Denial::InvalidTime)
        );
        assert_eq!((t.last_now, t.held_floor, t.entries.len()), (2, 60, 1));
        let rotate = Action::Rotate {
            expected_revision: 1,
            next: TERMS,
        };
        facts.policy.max_ttl_secs = 10;
        assert_eq!(
            run(&mut g, &mut t, facts, rotate, READ, 2, 4),
            Err(Denial::InvalidTtl)
        );
        facts.policy = POLICY;
        assert_eq!(
            run(&mut g, &mut t, facts, use_key, READ, 1, 5),
            Ok(Receipt {
                revision: 1,
                expires_at: 12
            })
        );
    }

    #[test]
    fn optional_pin_is_enforced_and_mapped_peers_use_the_ipv4_network() {
        let (mut g, mut t) = fixture();
        let mut facts = live(g.binding);
        facts.policy.require_ip_pin = true;
        assert_eq!(
            run(&mut g, &mut t, facts, Action::Issue(TERMS), READ, 1, 1),
            Err(Denial::InvalidPin)
        );
        let pinned = Terms {
            cidr: Some("::ffff:192.0.2.0/120"),
            ..TERMS
        };
        let _ = run(&mut g, &mut t, facts, Action::Issue(pinned), READ, 1, 1).unwrap();
        facts.policy.require_ip_pin = false;
        for peer in ["192.0.2.1", "::ffff:192.0.2.1"] {
            assert!(run(&mut g, &mut t, facts, check(peer), READ, 1, 2).is_ok());
        }
        for peer in ["192.0.3.1", "2001:db8::1", "::ffff:192.0.3.1", "0.0.0.0"] {
            assert_eq!(
                run(&mut g, &mut t, facts, check(peer), READ, 1, 3),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn tightening_shortens_existing_lifetimes_and_survives_a_later_relaxation() {
        let (mut g, mut t) = fixture();
        let facts = live(g.binding);
        let issue = Action::Issue(TERMS);
        let use_key = check("192.0.2.1");
        assert_eq!(
            run(&mut g, &mut t, facts, issue, READ, 1, 3)
                .unwrap()
                .expires_at,
            33
        );
        let mut tighter = facts;
        tighter.policy.max_ttl_secs = 5;
        assert_eq!(
            run(&mut g, &mut t, tighter, use_key, READ, 2, 99),
            Err(Denial::Forbidden)
        );
        assert_eq!((t.last_now, t.held_floor), (3, 60));
        assert_eq!(
            run(&mut g, &mut t, tighter, use_key, READ, 1, 4)
                .unwrap()
                .expires_at,
            8
        );
        assert_eq!(
            run(&mut g, &mut t, facts, use_key, READ, 1, 7)
                .unwrap()
                .expires_at,
            8
        );
        assert_eq!(
            run(&mut g, &mut t, facts, use_key, READ, 1, 8),
            Err(Denial::Inactive)
        );
        assert_eq!(
            run(&mut g, &mut t, facts, use_key, READ, 1, 7),
            Err(Denial::InvalidTime)
        );
        assert!(t.entries.is_empty());
        let mut other = AdminApiKeyScopeCapGuard::new(binding(2)).unwrap();
        assert_eq!(
            run(&mut other, &mut t, live(binding(2)), issue, READ, 2, 9),
            Err(Denial::InvalidTtl)
        );
        assert_eq!(t.held_floor, 5);
    }

    #[test]
    fn rotation_is_atomic_at_capacity_and_cannot_broaden_or_reuse() {
        let (mut g, mut t) = fixture();
        let mut facts = live(g.binding);
        facts.policy.max_active_keys = 1;
        let terms = Terms {
            cidr: Some("192.0.2.0/24"),
            ..TERMS
        };
        let issue = Action::Issue(terms);
        let rotate = |expected_revision, cidr| Action::Rotate {
            expected_revision,
            next: Terms { cidr, ..TERMS },
        };
        let peer = check("192.0.2.1");
        assert_eq!(
            run(&mut g, &mut t, facts, issue, GRANTED, 1, 0)
                .unwrap()
                .revision,
            1
        );
        for pin in [None, Some("192.0.0.0/16"), Some("192.0.3.0/24")] {
            assert_eq!(
                run(&mut g, &mut t, facts, rotate(1, pin), READ, 2, 1),
                Err(Denial::Forbidden)
            );
        }
        assert!(run(&mut g, &mut t, facts, peer, GRANTED, 1, 1).is_ok());
        let host = Some("192.0.2.1/32");
        assert_eq!(
            run(&mut g, &mut t, facts, rotate(1, host), READ, 2, 2),
            Ok(Receipt {
                revision: 2,
                expires_at: 32
            })
        );
        assert_eq!(t.entries.len(), 1);
        assert_eq!(
            run(&mut g, &mut t, facts, peer, READ, 1, 3),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            run(&mut g, &mut t, facts, peer, GRANTED, 2, 3),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            run(&mut g, &mut t, facts, rotate(2, host), GRANTED, 3, 3),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            run(&mut g, &mut t, facts, rotate(1, host), READ, 3, 3),
            Err(Denial::Replay)
        );
        for byte in [0, 1, 2] {
            assert_eq!(
                run(&mut g, &mut t, facts, rotate(2, host), READ, byte, 3),
                Err(Denial::InvalidVerifier)
            );
        }
        assert!(run(&mut g, &mut t, facts, peer, READ, 2, 3).is_ok());
        assert_eq!(
            run(&mut g, &mut t, facts, rotate(2, host), READ, 3, 32),
            Err(Denial::Inactive)
        );
    }

    #[test]
    fn expiry_and_revocation_free_slots_without_resetting_per_key_history() {
        let (mut a, mut t) = fixture();
        let mut b = AdminApiKeyScopeCapGuard::new(binding(2)).unwrap();
        let mut c = AdminApiKeyScopeCapGuard::new(binding(3)).unwrap();
        let first = live(a.binding);
        let second = live(b.binding);
        let third = live(c.binding);
        let issue = Action::Issue(TERMS);
        let _ = run(&mut a, &mut t, first, issue, READ, 1, 0).unwrap();
        assert_eq!(
            run(&mut b, &mut t, second, issue, READ, 1, 1),
            Err(Denial::InvalidVerifier)
        );
        let _ = run(&mut b, &mut t, second, issue, READ, 2, 1).unwrap();
        assert_eq!(
            run(&mut c, &mut t, third, issue, READ, 3, 29),
            Err(Denial::Capacity)
        );
        assert!(run(&mut c, &mut t, third, issue, READ, 3, 30).is_ok());
        assert_eq!(t.entries.len(), 2);
        assert_eq!(
            run(&mut a, &mut t, first, issue, READ, 4, 30),
            Err(Denial::Replay)
        );
        let revoked = Evidence {
            state: State::Revoked,
            ..second.evidence
        };
        assert_eq!(b.observe(&mut t, revoked), Err(Denial::Revoked));
        assert_eq!(t.entries.len(), 1);
        assert!(run(&mut c, &mut t, third, check("2001:db8::1"), READ, 3, 30).is_ok());
        let mut wrong = TenantKeys::new(8, POLICY).unwrap();
        assert_eq!(
            run(&mut c, &mut wrong, third, issue, READ, 4, 30),
            Err(Denial::Forbidden)
        );
        assert_eq!(wrong.last_now, 0);
    }
}
