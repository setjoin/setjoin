//! Create-only SCIM/LDAP admission under one connector lease. A UPN, email,
//! proxy or DN never selects an existing account. Supply the complete tenant
//! reservation snapshot (including local aliases and tombstones), verified
//! domain pins and timestamps independently of the directory payload.
//!
//! Success spends every proposed key together. Recheck reach, generation and
//! uniqueness across connectors at atomic insert. Never upsert on conflict.
//! Persist fences and floors even on denial. Reconcile after state loss before
//! resuming under a new generation. No directory text in state or diagnostics.
#![forbid(unsafe_code)]

use crate::ad_diff_planner::{MAX_ADDRESS_BYTES, MAX_PROXIES_PER_USER, MAX_TOTAL_PROXIES};
pub use crate::dirsync_anchor_immutable_pin_guard::{Binding, Fence, Protection};
pub use crate::dirsync_delta_cursor_guard::MAX_TTL_SECONDS;
pub use crate::upn_suffix_allow_guard::MAX_DOMAINS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Current tenant verification, including the independently stored SHA-256
/// of the lowercase ASCII DNS name. No implicit subdomains or wildcards.
#[derive(Clone, Copy)]
pub struct VerifiedDomain<'a> {
    pub tenant_id: i64,
    pub name: &'a str,
    pub verified: bool,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub verified_domains: &'a [VerifiedDomain<'a>],
    /// Zero permits only the UPN and optional mail address.
    pub max_proxies: usize,
    pub max_inventory_keys: usize,
    /// Even when true every additional domain needs its own verification.
    pub allow_cross_domain: bool,
    /// Exclusive lifetime of a proposal and its reservations in Unix seconds.
    pub ttl_seconds: i64,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub protection: Option<Protection>,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Trusted immutable source event time, stable across retries.
    pub issued_at: i64,
    pub upn: &'a str,
    pub mail: Option<&'a str>,
    /// Bare addresses or SMTP-prefixed values. All keys must be distinct.
    pub proxy_addresses: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Inventory<'a> {
    pub binding: Binding,
    /// Complete set of existing login and mail keys across all sources.
    /// None means unavailable or incomplete. Only Some(&[]) certifies empty.
    pub reserved: Option<&'a [&'a str]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Fenced(Fence),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidInventory,
    InvalidAddress,
    UnverifiedDomain,
    ProxyLimit,
    Expired,
    Replay,
    HistoryFull,
    AllocationFailed,
}

use Denial::*;

#[derive(Eq, PartialEq)]
struct Key(CtOutput<Sha256>);

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.clone().into_bytes().hash(state);
    }
}

impl Key {
    fn digest(canonical: &str) -> Result<Self, Denial> {
        let key = CtOutput::<Sha256>::new(Sha256::digest(canonical.as_bytes()));
        if key == CtOutput::new([0; 32].into()) {
            return Err(InvalidAddress);
        }
        Ok(Self(key))
    }
}

fn lowercase(raw: &str) -> Result<String, Denial> {
    if raw.len() > MAX_ADDRESS_BYTES || !raw.is_ascii() {
        return Err(InvalidAddress);
    }
    let mut value = String::new();
    value
        .try_reserve_exact(raw.len())
        .map_err(|_| AllocationFailed)?;
    value.push_str(raw);
    value.make_ascii_lowercase();
    Ok(value)
}

// Lowercase LDH labels only. Reject IDNA aliases and every WHATWG numeric
// ending (including legacy short, octal and hexadecimal IPv4 spellings).
fn dns_name(name: &str) -> bool {
    if setjoin_http_wire::input::domain(name).is_err() {
        return false;
    }
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    !name.split('.').any(|label| label.starts_with("xn--"))
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .is_some_and(|suffix| suffix.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl VerifiedDomain<'_> {
    fn pin(self, tenant: i64) -> Result<Key, Denial> {
        if self.tenant_id != tenant
            || !self.verified
            || self.name.len() > 253
            || !self.name.is_ascii()
        {
            return Err(InvalidPolicy);
        }
        let name = lowercase(self.name)?;
        if name.parse::<IpAddr>().map(|ip| ip.to_canonical()).is_ok() || !dns_name(&name) {
            return Err(InvalidPolicy);
        }
        // HTTPS uses url::Host::parse semantics through the existing authz
        // dependency. Only validated DNS names reach it. No network I/O.
        let prefix = "https://";
        let mut url = String::new();
        url.try_reserve_exact(prefix.len().checked_add(name.len()).ok_or(InvalidPolicy)?)
            .map_err(|_| AllocationFailed)?;
        url.push_str(prefix);
        url.push_str(&name);
        if !setjoin_authz::ssrf::valid_url(&url) {
            return Err(InvalidPolicy);
        }
        let key = Key::digest(&name).map_err(|_| InvalidPolicy)?;
        let pin = CtOutput::<Sha256>::new(self.sha256.into());
        if (pin == CtOutput::new([0; 32].into())) | (pin != key.0) {
            return Err(InvalidPolicy);
        }
        Ok(key)
    }
}

struct Floor {
    domains: HashSet<Key>,
    max_proxies: usize,
    max_inventory_keys: usize,
    allow_cross_domain: bool,
    ttl_seconds: i64,
}

impl Floor {
    fn new(tenant: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        if !(1..=MAX_DOMAINS).contains(&policy.verified_domains.len())
            || policy.max_proxies > MAX_PROXIES_PER_USER
            || !(1..=MAX_TOTAL_PROXIES).contains(&policy.max_inventory_keys)
            || !(1..=MAX_TTL_SECONDS).contains(&policy.ttl_seconds)
        {
            return Err(InvalidPolicy);
        }
        let mut domains = HashSet::new();
        domains
            .try_reserve(policy.verified_domains.len())
            .map_err(|_| AllocationFailed)?;
        for domain in policy.verified_domains {
            if !domains.insert(domain.pin(tenant)?) {
                return Err(InvalidPolicy);
            }
        }
        Ok(Self {
            domains,
            max_proxies: policy.max_proxies,
            max_inventory_keys: policy.max_inventory_keys,
            allow_cross_domain: policy.allow_cross_domain,
            ttl_seconds: policy.ttl_seconds,
        })
    }

    fn tighten(&self, tenant: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        let mut next = Self::new(tenant, policy)?;
        next.domains.retain(|pin| self.domains.contains(pin));
        if next.domains.is_empty() {
            return Err(InvalidPolicy);
        }
        next.max_proxies = self.max_proxies.min(next.max_proxies);
        next.max_inventory_keys = self.max_inventory_keys.min(next.max_inventory_keys);
        next.allow_cross_domain &= self.allow_cross_domain;
        next.ttl_seconds = self.ttl_seconds.min(next.ttl_seconds);
        Ok(next)
    }
}

// One namespace for all login and mail fields. No trimming, list parsing,
// Unicode mapping, plus stripping or non-SMTP proxy fallback.
struct Address {
    key: Key,
    domain: Key,
}

enum Field {
    Upn,
    Mail,
    Proxy,
    Reserved,
}

impl Address {
    fn parse(raw: &str, field: Field) -> Result<Self, Denial> {
        let canonical = lowercase(raw)?;
        let tagged = canonical.strip_prefix("smtp:");
        let (value, smtp) = match field {
            Field::Upn => (canonical.as_str(), false),
            Field::Mail => (canonical.as_str(), true),
            Field::Proxy => (tagged.unwrap_or(&canonical), true),
            Field::Reserved => (tagged.unwrap_or(&canonical), tagged.is_some()),
        };
        if smtp && !crate::proxy_addresses::is_plain_smtp(value) {
            return Err(InvalidAddress);
        }
        let (local, domain) = value.split_once('@').ok_or(InvalidAddress)?;
        if local.len() > 64
            || local.split('.').any(|part| {
                part.is_empty()
                    || !part.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'\'')
                    })
            })
            || !dns_name(domain)
        {
            return Err(InvalidAddress);
        }
        Ok(Self {
            key: Key::digest(value)?,
            domain: Key::digest(domain)?,
        })
    }
}

impl Floor {
    fn claims(
        &self,
        request: Request<'_>,
        inventory: Inventory<'_>,
    ) -> Result<HashSet<Key>, Denial> {
        if request.proxy_addresses.len() > self.max_proxies {
            return Err(ProxyLimit);
        }
        let reserved = inventory.reserved.ok_or(InvalidInventory)?;
        if reserved.len() > self.max_inventory_keys {
            return Err(InvalidInventory);
        }
        let mut claims = HashSet::new();
        let capacity = request
            .proxy_addresses
            .len()
            .checked_add(2)
            .ok_or(ProxyLimit)?;
        claims.try_reserve(capacity).map_err(|_| AllocationFailed)?;
        let upn = Address::parse(request.upn, Field::Upn)?;
        if !self.domains.contains(&upn.domain) {
            return Err(UnverifiedDomain);
        }
        claims.insert(upn.key);
        let mail = request.mail.into_iter().map(|raw| (raw, Field::Mail));
        let proxies = request
            .proxy_addresses
            .iter()
            .map(|&raw| (raw, Field::Proxy));
        for (raw, field) in mail.chain(proxies) {
            let address = Address::parse(raw, field)?;
            if !self.domains.contains(&address.domain)
                || (!self.allow_cross_domain && address.domain != upn.domain)
            {
                return Err(UnverifiedDomain);
            }
            if !claims.insert(address.key) {
                return Err(Quarantined);
            }
        }
        // Stream the trusted snapshot. It can contain unrelated domains,
        // and no owner, including the caller, gets a collision exception.
        for raw in reserved {
            let address = Address::parse(raw, Field::Reserved).map_err(|err| match err {
                InvalidAddress => InvalidInventory,
                other => other,
            })?;
            if claims.contains(&address.key) {
                return Err(Quarantined);
            }
        }
        Ok(claims)
    }
}

// Exact security column of admin-identity's private roles::PERM_CLASSES,
// including shared reads. A parity test guards against catalog drift.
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

// Private projection of the fresh sealed principals.
struct Approver<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    global_write: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Approver<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        let [write] = crate::IDENTITY_WRITE;
        // Reach and identity.write must come from one tenant assignment.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_write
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
            return Err(Forbidden);
        }
        Ok(())
    }
}

pub struct DirSyncUpnCollisionBanGuard {
    binding: Binding,
    terminal: Option<Fence>,
    held_floor: Floor,
    last_now: i64,
    spent: HashMap<Key, i64>,
}

impl DirSyncUpnCollisionBanGuard {
    pub fn new(binding: Binding, floor: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Floor::new(binding.tenant_id, floor)?,
            last_now: 0,
            spent: HashMap::new(),
        })
    }

    /// Clockless observation grants no access. Quarantine is transient and
    /// reported only to an authorized caller of check.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        let observed = match live.protection {
            Some(Protection::LegalHold) => Some(Fence::LegalHold),
            Some(Protection::Immutable) => Some(Fence::Immutable),
            Some(Protection::Locked) => Some(Fence::Locked),
            None if live.compromised => Some(Fence::Compromised),
            None if live.disabled => Some(Fence::Disabled),
            None if live.revoked => Some(Fence::Revoked),
            None => None,
        };
        self.terminal = self.terminal.max(observed);
        match self.terminal {
            Some(reason) => Err(Fenced(reason)),
            None => Ok(()),
        }
    }

    /// Check a single create with fresh sealed principals and trusted Unix
    /// seconds. Quarantine the entire proposal on any address collision.
    /// Success authorizes no merge, overwrite or change of account owner.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        inventory: Inventory<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, inventory, now, |tenant| {
            Approver {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                global_write: admin.global_any(&crate::IDENTITY_WRITE),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(tenant)
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        inventory: Inventory<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || inventory.binding != self.binding {
            return Err(InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        let floor = self
            .held_floor
            .tighten(self.binding.tenant_id, live.policy)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(InvalidClock);
        }
        let expired_through = now.checked_sub(floor.ttl_seconds).ok_or(InvalidClock)?;

        // Commit only a valid clock and a nonempty policy intersection.
        // A refused proposal cannot undo a tightening or revive expired keys.
        if now != self.last_now || floor.ttl_seconds != self.held_floor.ttl_seconds {
            self.spent
                .retain(|_, issued_at| *issued_at > expired_through);
        }
        self.held_floor = floor;
        self.last_now = now;
        if live.quarantined {
            return Err(Quarantined);
        }
        if !(0..=now).contains(&request.issued_at) {
            return Err(InvalidClock);
        }
        if request.issued_at <= expired_through {
            return Err(Expired);
        }
        let claims = self.held_floor.claims(request, inventory)?;
        if claims.iter().any(|key| self.spent.contains_key(key)) {
            return Err(Replay);
        }
        if self
            .spent
            .len()
            .checked_add(claims.len())
            .ok_or(HistoryFull)?
            > MAX_TOTAL_PROXIES
        {
            return Err(HistoryFull);
        }
        self.spent
            .try_reserve(claims.len())
            .map_err(|_| AllocationFailed)?;
        for key in claims {
            self.spent.insert(key, request.issued_at);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DirSyncUpnCollisionBanGuard as Guard;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        connector_id: 11,
        generation: Generation(5),
    };
    const DOMAIN: VerifiedDomain<'static> = VerifiedDomain {
        tenant_id: 7,
        name: "Example.Test",
        verified: true,
        sha256: [
            155, 38, 63, 188, 181, 137, 133, 49, 55, 179, 61, 220, 175, 165, 188, 197, 64, 52, 100,
            234, 212, 218, 118, 109, 15, 129, 147, 72, 191, 141, 71, 44,
        ],
    };
    const PARTNER: VerifiedDomain<'static> = VerifiedDomain {
        name: "partner.test",
        sha256: [
            34, 34, 183, 145, 241, 101, 164, 45, 19, 72, 93, 114, 45, 102, 148, 161, 70, 197, 79,
            30, 197, 175, 204, 230, 36, 146, 198, 99, 195, 81, 68, 204,
        ],
        ..DOMAIN
    };
    const POLICY: Policy<'static> = Policy {
        verified_domains: &[DOMAIN, PARTNER],
        max_proxies: 3,
        max_inventory_keys: 5,
        allow_cross_domain: true,
        ttl_seconds: 60,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        protection: None,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: POLICY,
    };
    const EMPTY: Inventory<'static> = Inventory {
        binding: BINDING,
        reserved: Some(&[]),
    };
    const NEW: Request<'static> = Request {
        binding: BINDING,
        issued_at: 0,
        upn: "Login@EXAMPLE.test",
        mail: None,
        proxy_addresses: &[],
    };
    const FULL: Request<'static> = Request {
        mail: Some("Mail@example.test"),
        proxy_addresses: &["SMTP:alias@EXAMPLE.test", "smtp:alias@partner.test"],
        ..NEW
    };
    const STRICT: Policy<'static> = Policy {
        max_proxies: 1,
        max_inventory_keys: 1,
        allow_cross_domain: false,
        ttl_seconds: 10,
        ..POLICY
    };

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn check(
        g: &mut Guard,
        live: Live<'_>,
        request: Request<'_>,
        inventory: Inventory<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.check_with(live, request, inventory, now, |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn binding_precedes_all_observations_and_disclosures() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                connector_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(bad, POLICY), Err(InvalidBinding)));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                connector_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(6),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let hold = Live {
                protection: Some(Protection::LegalHold),
                quarantined: true,
                ..LIVE
            };
            for (live, request, inventory) in [
                (Live { binding, ..hold }, NEW, EMPTY),
                (hold, Request { binding, ..NEW }, EMPTY),
                (hold, NEW, Inventory { binding, ..EMPTY }),
            ] {
                assert_eq!(
                    g.check_with(live, request, inventory, -1, |_| unreachable!()),
                    Err(InvalidBinding)
                );
                assert_eq!(g.observe(LIVE), Ok(()));
            }
            assert_eq!(g.observe(hold), Err(Fenced(Fence::LegalHold)));
            assert_eq!(g.observe(Live { binding, ..LIVE }), Err(InvalidBinding));
            assert_eq!(
                check(&mut g, LIVE, Request { binding, ..NEW }, EMPTY, 0),
                Err(InvalidBinding)
            );
            assert_eq!(
                check(&mut g, LIVE, NEW, Inventory { binding, ..EMPTY }, 0),
                Err(InvalidBinding)
            );
        }
    }

    #[test]
    fn clockless_terminal_evidence_upgrades_even_before_authorization() {
        let mut g = guard();
        let paused = Live {
            quarantined: true,
            ..LIVE
        };
        assert_eq!(g.observe(paused), Ok(()));
        assert_eq!(check(&mut g, paused, NEW, EMPTY, 0), Err(Quarantined));
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 0), Ok(()));
        let revoked = Live {
            revoked: true,
            policy: Policy {
                ttl_seconds: 0,
                ..POLICY
            },
            ..paused
        };
        let disabled = Live {
            disabled: true,
            ..revoked
        };
        let compromised = Live {
            compromised: true,
            ..disabled
        };
        for (event, fence) in [
            (revoked, Fence::Revoked),
            (disabled, Fence::Disabled),
            (compromised, Fence::Compromised),
            (
                Live {
                    protection: Some(Protection::Locked),
                    ..compromised
                },
                Fence::Locked,
            ),
            (
                Live {
                    protection: Some(Protection::Immutable),
                    ..compromised
                },
                Fence::Immutable,
            ),
            (
                Live {
                    protection: Some(Protection::LegalHold),
                    ..compromised
                },
                Fence::LegalHold,
            ),
        ] {
            assert_eq!(
                g.check_with(event, NEW, EMPTY, i64::MAX, |_| unreachable!()),
                Err(Fenced(fence))
            );
            assert_eq!(g.observe(revoked), Err(Fenced(fence)));
            assert_eq!(g.observe(LIVE), Err(Fenced(fence)));
        }
    }

    #[test]
    fn authorization_precedes_transient_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        for live in [
            Live {
                quarantined: true,
                ..LIVE
            },
            Live {
                policy: Policy {
                    verified_domains: &[],
                    ..POLICY
                },
                ..LIVE
            },
            Live {
                policy: STRICT,
                ..LIVE
            },
        ] {
            let unavailable = Inventory {
                reserved: None,
                ..EMPTY
            };
            assert_eq!(
                g.check_with(live, FULL, unavailable, i64::MAX, |_| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(
                g.check_with(live, FULL, EMPTY, 50, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(check(&mut g, LIVE, FULL, EMPTY, 0), Ok(()));
    }

    #[test]
    fn every_field_collides_with_every_existing_address_kind_without_partial_claims() {
        for existing in [
            "smtp:LOGIN@example.test",
            "MAIL@example.test",
            "Alias@example.test",
            "SmTp:ALIAS@partner.TEST",
        ] {
            let mut g = guard();
            let keys = ["other@external.test", existing];
            let inventory = Inventory {
                reserved: Some(&keys),
                ..EMPTY
            };
            assert_eq!(check(&mut g, LIVE, FULL, inventory, 0), Err(Quarantined));
            assert!(g.spent.is_empty());
            assert_eq!(check(&mut g, LIVE, FULL, EMPTY, 1), Ok(()));
            assert_eq!(g.spent.len(), 4);
        }
    }

    #[test]
    fn duplicate_candidate_keys_quarantine_only_this_proposal() {
        let mut g = guard();
        for request in [
            Request {
                mail: Some("LOGIN@example.test"),
                ..NEW
            },
            Request {
                proxy_addresses: &["sMtP:login@example.test"],
                ..NEW
            },
            Request {
                proxy_addresses: &["MAIL@example.test"],
                ..FULL
            },
            Request {
                proxy_addresses: &["smtp:a@example.test", "A@example.test"],
                ..NEW
            },
        ] {
            assert_eq!(check(&mut g, LIVE, request, EMPTY, 0), Err(Quarantined));
        }
        assert_eq!(check(&mut g, LIVE, FULL, EMPTY, 0), Ok(()));
    }

    #[test]
    fn exact_verified_domain_required_for_each_key() {
        for request in [
            Request {
                upn: "x@sub.example.test",
                ..NEW
            },
            Request {
                mail: Some("x@example.test.other"),
                ..NEW
            },
            Request {
                proxy_addresses: &["smtp:x@other.test"],
                ..NEW
            },
        ] {
            assert_eq!(
                check(&mut guard(), LIVE, request, EMPTY, 0),
                Err(UnverifiedDomain)
            );
        }
        let mut g = guard();
        let narrowed = Policy {
            verified_domains: &[DOMAIN],
            ..POLICY
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: narrowed,
                    ..LIVE
                },
                FULL,
                EMPTY,
                0
            ),
            Err(UnverifiedDomain)
        );
        assert_eq!(check(&mut g, LIVE, FULL, EMPTY, 0), Err(UnverifiedDomain));
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 0), Ok(()));
    }

    #[test]
    fn stale_policy_cannot_relax_any_limit_after_a_refusal() {
        let mut g = guard();
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: STRICT,
                    ..LIVE
                },
                FULL,
                EMPTY,
                1
            ),
            Err(ProxyLimit)
        );
        assert_eq!(check(&mut g, LIVE, FULL, EMPTY, 1), Err(ProxyLimit));
        let cross_domain = Request {
            mail: Some("a@partner.test"),
            ..NEW
        };
        assert_eq!(
            check(&mut g, LIVE, cross_domain, EMPTY, 1),
            Err(UnverifiedDomain)
        );
        let two = Inventory {
            reserved: Some(&["a@example.test", "b@example.test"]),
            ..EMPTY
        };
        assert_eq!(check(&mut g, LIVE, NEW, two, 1), Err(InvalidInventory));
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 10), Err(Expired));
        let fresh = Request {
            issued_at: 1,
            proxy_addresses: &["smtp:a@example.test"],
            ..NEW
        };
        assert_eq!(check(&mut g, LIVE, fresh, EMPTY, 10), Ok(()));
    }

    #[test]
    fn disjoint_intersection_is_atomic_even_when_live_policy_is_valid() {
        let mut g = guard();
        let only_first = Policy {
            verified_domains: &[DOMAIN],
            ..POLICY
        };
        let only_second = Policy {
            verified_domains: &[PARTNER],
            ..STRICT
        };
        assert!(Guard::new(BINDING, only_second).is_ok());
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: only_first,
                    ..LIVE
                },
                NEW,
                EMPTY,
                2
            ),
            Ok(())
        );
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: only_second,
                    ..LIVE
                },
                NEW,
                EMPTY,
                80
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(g.last_now, 2);
        assert_eq!(g.spent.len(), 1);
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 12), Err(Replay));
        let another = Request {
            upn: "b@example.test",
            proxy_addresses: &["c@example.test", "d@example.test"],
            ..NEW
        };
        assert_eq!(check(&mut g, LIVE, another, EMPTY, 12), Ok(()));
        assert_eq!(check(&mut g, LIVE, FULL, EMPTY, 12), Err(UnverifiedDomain));
    }

    #[test]
    fn invalid_policy_or_clock_cannot_advance_or_tighten_state() {
        let mut g = guard();
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 1), Ok(()));
        for now in [-1, 0, i64::MAX] {
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        policy: STRICT,
                        ..LIVE
                    },
                    FULL,
                    EMPTY,
                    now
                ),
                Err(InvalidClock)
            );
        }
        for policy in [
            Policy {
                max_proxies: usize::MAX,
                ..STRICT
            },
            Policy {
                max_inventory_keys: 0,
                ..STRICT
            },
            Policy {
                max_inventory_keys: usize::MAX,
                ..STRICT
            },
            Policy {
                ttl_seconds: 0,
                ..STRICT
            },
            Policy {
                ttl_seconds: i64::MAX,
                ..STRICT
            },
            Policy {
                verified_domains: &[],
                ..STRICT
            },
            Policy {
                verified_domains: &[
                    DOMAIN,
                    VerifiedDomain {
                        name: "example.test",
                        ..DOMAIN
                    },
                ],
                ..STRICT
            },
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..LIVE }, FULL, EMPTY, 100),
                Err(InvalidPolicy)
            );
        }
        for bad in [
            VerifiedDomain {
                tenant_id: 8,
                ..DOMAIN
            },
            VerifiedDomain {
                verified: false,
                ..DOMAIN
            },
            VerifiedDomain {
                sha256: [0; 32],
                ..DOMAIN
            },
            VerifiedDomain {
                sha256: PARTNER.sha256,
                ..DOMAIN
            },
        ] {
            let verified_domains = [PARTNER, bad];
            let policy = Policy {
                verified_domains: &verified_domains,
                ..STRICT
            };
            assert_eq!(
                check(&mut g, Live { policy, ..LIVE }, NEW, EMPTY, 100),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 11), Err(Replay));
        let fresh = Request {
            upn: "other@example.test",
            ..FULL
        };
        assert_eq!(check(&mut g, LIVE, fresh, EMPTY, 11), Ok(()));
    }

    #[test]
    fn replay_is_per_canonical_key_atomic_and_reclaimed_at_exact_expiry() {
        let mut g = guard();
        let other = Request {
            upn: "other@example.test",
            issued_at: 5,
            ..NEW
        };
        assert_eq!(check(&mut g, LIVE, FULL, EMPTY, 0), Ok(()));
        for raw in [
            "aLias@PARTNER.test",
            "mail@example.test",
            "smtp:LOGIN@example.test",
        ] {
            let proxy_addresses = [raw];
            let overlapping = Request {
                proxy_addresses: &proxy_addresses,
                ..other
            };
            assert_eq!(check(&mut g, LIVE, overlapping, EMPTY, 5), Err(Replay));
        }
        assert_eq!(check(&mut g, LIVE, other, EMPTY, 5), Ok(()));
        let strict = Live {
            policy: STRICT,
            ..LIVE
        };
        assert_eq!(check(&mut g, strict, NEW, EMPTY, 9), Err(Replay));
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 10), Err(Expired));
        assert_eq!(g.spent.len(), 1);
        assert_eq!(check(&mut g, LIVE, other, EMPTY, 10), Err(Replay));
        assert_eq!(
            check(
                &mut g,
                LIVE,
                Request {
                    issued_at: 10,
                    ..NEW
                },
                EMPTY,
                10
            ),
            Ok(())
        );
    }

    #[test]
    fn malformed_inputs_never_become_empty_evidence() {
        let mut g = guard();
        for reserved in [
            None,
            Some(["bad"].as_slice()),
            Some(["smtp:"].as_slice()),
            Some(["SMTP:IMCEAEX-bad@example.test"].as_slice()),
        ] {
            assert_eq!(
                check(&mut g, LIVE, NEW, Inventory { reserved, ..EMPTY }, 0),
                Err(InvalidInventory)
            );
        }
        for issued_at in [-1, 1, i64::MAX] {
            assert_eq!(
                check(&mut g, LIVE, Request { issued_at, ..NEW }, EMPTY, 0),
                Err(InvalidClock)
            );
        }
        for upn in [
            "",
            "@example.test",
            "x@",
            "x@@example.test",
            ".x@example.test",
            "x.@example.test",
            "x..y@example.test",
            "smtp:x@example.test",
            "x@example.test ",
            " x@example.test",
            "x@example.test:443",
            "x@example.test.",
            "x@example..test",
            "x@%65xample.test",
            &format!("{}@example.test", "a".repeat(65)),
            &"x".repeat(MAX_ADDRESS_BYTES + 1),
        ] {
            assert_eq!(
                check(&mut g, LIVE, Request { upn, ..NEW }, EMPTY, 0),
                Err(InvalidAddress)
            );
        }
        for proxy in [
            "smtp:",
            "SMTP:SMTP:x@example.test",
            "SMTP:IMCEAEX-bad@example.test",
            "imceaex-bad@example.test",
            "X500:CN=example",
            "sip:x@example.test",
        ] {
            let proxies = [proxy];
            let request = Request {
                proxy_addresses: &proxies,
                ..NEW
            };
            assert_eq!(check(&mut g, LIVE, request, EMPTY, 0), Err(InvalidAddress));
        }
        let request = Request {
            mail: Some("IMCEAEX-bad@example.test"),
            ..NEW
        };
        assert_eq!(check(&mut g, LIVE, request, EMPTY, 0), Err(InvalidAddress));
        assert!(g.spent.is_empty());
    }

    #[test]
    fn smtp_length_limit_does_not_reclassify_bare_login_keys() {
        let label = "a".repeat(63);
        let long = format!("{}@{label}.{label}.{}", "x".repeat(64), "b".repeat(62));
        assert_eq!(long.len(), 255);
        assert!(Address::parse(&long, Field::Upn).is_ok());
        assert!(Address::parse(&long, Field::Reserved).is_ok());
        for field in [Field::Mail, Field::Proxy] {
            assert!(matches!(Address::parse(&long, field), Err(InvalidAddress)));
        }
        assert!(matches!(
            Address::parse(&format!("smtp:{long}"), Field::Reserved),
            Err(InvalidAddress)
        ));
    }

    #[test]
    fn inclusive_limits_and_zero_proxy_floor_hold_at_the_clock_boundary() {
        let mut g = guard();
        let now = MAX_UNIX_SECONDS;
        let login = format!("{}@example.test", "a".repeat(64));
        let request = Request {
            upn: &login,
            issued_at: now,
            ..NEW
        };
        let inventory = Inventory {
            reserved: Some(&["other@example.test"]),
            ..EMPTY
        };
        let policy = Policy {
            max_proxies: 0,
            ..STRICT
        };
        let alias = Request {
            proxy_addresses: &["alias@example.test"],
            ..request
        };
        assert_eq!(
            check(&mut g, Live { policy, ..LIVE }, alias, inventory, now),
            Err(ProxyLimit)
        );
        assert_eq!(check(&mut g, LIVE, alias, inventory, now), Err(ProxyLimit));
        assert_eq!(check(&mut g, LIVE, request, inventory, now), Ok(()));
        assert_eq!(check(&mut g, LIVE, request, inventory, now), Err(Replay));
    }

    #[test]
    fn reject_ip_url_and_idna_aliases_even_with_matching_pins() {
        for name in [
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "[::1]",
            "0x7f.1",
            "0177.01",
            "a.0xff",
            "a.0x",
            "single",
            "a.test.",
            "a.test/path",
            "a.test:443",
            "a.test@other.test",
            "*.test",
            "xn--bcher-kva.test",
            "a.-test",
            "a.test-",
            &format!("{}.test", "x".repeat(64)),
        ] {
            let domain = VerifiedDomain {
                name,
                sha256: Sha256::digest(name.as_bytes()).into(),
                ..DOMAIN
            };
            assert!(matches!(domain.pin(7), Err(InvalidPolicy)));
        }
    }

    #[test]
    fn reject_controls_bidi_whitespace_fillers_and_variation_selectors_before_folding() {
        let invalid = ('\0'..='\u{20}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{c}',
            '\u{a0}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ]);
        for c in invalid {
            for raw in [format!("x{c}@example.test"), format!("x@exam{c}ple.test")] {
                assert!(matches!(
                    Address::parse(&raw, Field::Upn),
                    Err(InvalidAddress)
                ));
                assert!(matches!(
                    Address::parse(&format!("smtp:{raw}"), Field::Proxy),
                    Err(InvalidAddress)
                ));
            }
        }
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|s| (*s).to_owned()).collect()
    }

    fn approver<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Approver<'a> {
        let session = (ActorId::new(8).unwrap(), Generation(2));
        Approver {
            user: session,
            admin: session,
            domain: Some(BINDING.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(BINDING.tenant_id),
            unconfined: true,
            roles: 1,
            global_write: false,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn requires_direct_session_and_one_tenant_role_without_splicing() {
        let classes = set(&["security"]);
        let permissions = set(&["users.read", "identity.write"]);
        let valid = approver(&classes, &permissions);
        let tenant = BINDING.tenant_id;
        assert_eq!(valid.authorize(tenant), Ok(()));
        let stale = (valid.user.0, Generation(0));
        for bad in [
            Approver {
                user: stale,
                admin: stale,
                ..valid
            },
            Approver {
                admin: (valid.user.0, Generation(1)),
                ..valid
            },
            Approver {
                admin: (ActorId::new(9).unwrap(), valid.user.1),
                ..valid
            },
            Approver {
                domain: None,
                ..valid
            },
            Approver {
                domain: Some(3),
                ..valid
            },
            Approver {
                guest: true,
                ..valid
            },
            Approver {
                impersonated: true,
                ..valid
            },
            Approver {
                agent: true,
                ..valid
            },
            Approver {
                admin_scope: Some(8),
                ..valid
            },
            Approver {
                admin_scope: None,
                ..valid
            },
            Approver { roles: 0, ..valid },
            Approver { roles: 2, ..valid },
            Approver {
                global_write: true,
                ..valid
            },
            Approver {
                unconfined: false,
                ..valid
            },
            Approver {
                classes: None,
                ..valid
            },
        ] {
            assert_eq!(bad.authorize(tenant), Err(Forbidden));
        }
    }

    #[test]
    fn security_class_and_permission_subset_are_exact() {
        let security = set(&["security"]);
        let all = set(SECURITY_PERMISSIONS);
        let tenant = BINDING.tenant_id;
        assert_eq!(approver(&security, &all).authorize(tenant), Ok(()));
        assert_eq!(
            approver(&security, &set(&crate::IDENTITY_WRITE)).authorize(tenant),
            Ok(())
        );
        for classes in [set(&[]), set(&["system"]), set(&["security", "audit"])] {
            assert_eq!(approver(&classes, &all).authorize(tenant), Err(Forbidden));
        }
        for grants in [
            set(&["users.read"]),
            set(&["identity.write", "users.impersonate"]),
            set(&["identity.write", "audit.read"]),
            set(&["identity.write", "users.delete"]),
            set(&["identity.write", "identity.write.extra"]),
        ] {
            assert_eq!(
                approver(&security, &grants).authorize(tenant),
                Err(Forbidden)
            );
        }
        for invalid in [
            '\u{c}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let grants = set(&["identity.write", &format!("users.read{invalid}")]);
            assert_eq!(
                approver(&security, &grants).authorize(tenant),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn permissions_match_the_security_column_of_perm_classes() {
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
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }
}
