//! All-or-nothing SMTP proxy preflight under one connector lease. Supply raw
//! proxyAddresses before normalization, authenticated immutable object GUIDs,
//! trusted issue times and a complete independent tenant snapshot. An address
//! never selects an owner. Even a simultaneous swap cannot transfer a claim.
//!
//! Persist floors and fences on refusal. Success spends the proposed keys
//! together. Recheck reach, generation and tenant-wide uniqueness at atomic
//! apply. Reconcile under a fresh generation after loss of guard state.
#![forbid(unsafe_code)]

use crate::ad_diff_planner::{
    ObjectGuid, MAX_ADDRESS_BYTES, MAX_PROXIES_PER_USER, MAX_ROWS, MAX_TOTAL_PROXIES,
};
pub use crate::dirsync_delta_cursor_guard::{Binding, Protection, MAX_TTL_SECONDS};
pub use crate::dirsync_upn_collision_ban_guard::VerifiedDomain;
use crate::proxy_addresses::{is_imceaex, MAX_SMTP_BYTES};
pub use crate::upn_suffix_allow_guard::MAX_DOMAINS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub accepted_domains: &'a [VerifiedDomain<'a>],
    /// Applied separately to the snapshot and the proposal.
    pub max_objects: usize,
    pub max_proxies_per_object: usize,
    /// Count addresses across both inputs before folding.
    pub max_total_proxies: usize,
    /// Aliases may use another independently verified domain.
    pub allow_cross_domain: bool,
    /// Exclusive lifetime of each proposal and its reservations.
    pub ttl_seconds: i64,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub protection: Option<Protection>,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Object<'a> {
    pub object_guid: ObjectGuid,
    /// Complete set, with exactly one SMTP: primary and only smtp: aliases.
    pub proxy_addresses: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Immutable source event time in Unix seconds, stable across retries.
    pub issued_at: i64,
    pub objects: &'a [Object<'a>],
}

#[derive(Clone, Copy)]
pub struct Inventory<'a> {
    pub binding: Binding,
    /// Include unchanged objects, disabled owners and reserved aliases.
    /// Only Some(&[]) certifies an empty inventory.
    pub objects: Option<&'a [Object<'a>]>,
}

/// Increasing precedence, including when multiple conditions arrive together.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Fence {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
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
    InvalidObject,
    ProxyLimit,
    InvalidAddress,
    InvalidPrimaryCount,
    UnverifiedDomain,
    Expired,
    Replay,
    HistoryFull,
    AllocationFailed,
}

use Denial::*;

// Only nonzero digests survive a check. Equality uses CtOutput, including
// comparison with the independently stored domain pin.
#[derive(Eq, PartialEq)]
struct Key(CtOutput<Sha256>);

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.clone().into_bytes().hash(state);
    }
}

impl Key {
    fn digest(canonical: &str) -> Result<Self, Denial> {
        let digest = CtOutput::<Sha256>::new(Sha256::digest(canonical.as_bytes()));
        if digest == CtOutput::new([0; 32].into()) {
            return Err(InvalidAddress);
        }
        Ok(Self(digest))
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

fn domain_pin(domain: VerifiedDomain<'_>, tenant: i64) -> Result<Key, Denial> {
    if domain.tenant_id != tenant
        || !domain.verified
        || domain.name.len() > 253
        || !domain.name.is_ascii()
    {
        return Err(InvalidPolicy);
    }
    let name = lowercase(domain.name)?;
    if name.parse::<IpAddr>().map(|ip| ip.to_canonical()).is_ok()
        || setjoin_http_wire::input::domain(&name).is_err()
    {
        return Err(InvalidPolicy);
    }
    // Exclude IDNA aliases and all WHATWG numeric endings, including legacy
    // short, octal and hex IP spellings, before parsing the HTTPS authority.
    let (_, last) = name.rsplit_once('.').ok_or(InvalidPolicy)?;
    if name.split('.').any(|label| label.starts_with("xn--"))
        || last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(InvalidPolicy);
    }
    // Authz exposes the special-host parser used by url::Host::parse via
    // HTTPS URL validation. No network access or authority repair here.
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
    let pin = CtOutput::<Sha256>::new(domain.sha256.into());
    if (pin == CtOutput::new([0; 32].into())) | (pin != key.0) {
        return Err(InvalidPolicy);
    }
    Ok(key)
}

struct Floor {
    domains: HashSet<Key>,
    max_objects: usize,
    max_proxies_per_object: usize,
    max_total_proxies: usize,
    allow_cross_domain: bool,
    ttl_seconds: i64,
}

impl Floor {
    fn new(tenant: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        if !(1..=MAX_DOMAINS).contains(&policy.accepted_domains.len())
            || !(1..=MAX_ROWS).contains(&policy.max_objects)
            || !(1..=MAX_PROXIES_PER_USER).contains(&policy.max_proxies_per_object)
            || !(1..=MAX_TOTAL_PROXIES).contains(&policy.max_total_proxies)
            || !(1..=MAX_TTL_SECONDS).contains(&policy.ttl_seconds)
        {
            return Err(InvalidPolicy);
        }
        let mut domains = HashSet::new();
        domains
            .try_reserve(policy.accepted_domains.len())
            .map_err(|_| AllocationFailed)?;
        for domain in policy.accepted_domains {
            if !domains.insert(domain_pin(*domain, tenant)?) {
                return Err(InvalidPolicy);
            }
        }
        Ok(Self {
            domains,
            max_objects: policy.max_objects,
            max_proxies_per_object: policy.max_proxies_per_object,
            max_total_proxies: policy.max_total_proxies,
            allow_cross_domain: policy.allow_cross_domain,
            ttl_seconds: policy.ttl_seconds,
        })
    }

    fn tighten(&self, tenant: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        let mut next = Self::new(tenant, policy)?;
        next.domains.retain(|key| self.domains.contains(key));
        if next.domains.is_empty() {
            return Err(InvalidPolicy);
        }
        next.max_objects = next.max_objects.min(self.max_objects);
        next.max_proxies_per_object = next.max_proxies_per_object.min(self.max_proxies_per_object);
        next.max_total_proxies = next.max_total_proxies.min(self.max_total_proxies);
        next.allow_cross_domain &= self.allow_cross_domain;
        next.ttl_seconds = next.ttl_seconds.min(self.ttl_seconds);
        Ok(next)
    }

    fn proxy(&self, raw: &str) -> Result<(bool, Key, Key), Denial> {
        if raw.len() > MAX_ADDRESS_BYTES {
            return Err(InvalidAddress);
        }
        // Preserve prefix case until the role is known. Never trim or repair.
        let (prefix, address) = raw.split_once(':').ok_or(InvalidAddress)?;
        let primary = match prefix {
            "SMTP" => true,
            "smtp" => false,
            _ => return Err(InvalidAddress),
        };
        let canonical = lowercase(address)?;
        let (local, domain) = canonical.split_once('@').ok_or(InvalidAddress)?;
        if address.len() > MAX_SMTP_BYTES
            || is_imceaex(address)
            || local.len() > 64
            || local.split('.').any(|part| {
                part.is_empty()
                    || !part.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'\'')
                    })
            })
            || setjoin_http_wire::input::domain(domain).is_err()
        {
            return Err(InvalidAddress);
        }
        let domain = Key::digest(domain)?;
        if !self.domains.contains(&domain) {
            return Err(UnverifiedDomain);
        }
        Ok((primary, Key::digest(&canonical)?, domain))
    }

    fn index(
        &self,
        objects: &[Object<'_>],
        remaining: &mut usize,
    ) -> Result<HashMap<Key, ObjectGuid>, Denial> {
        if objects.len() > self.max_objects {
            return Err(ProxyLimit);
        }
        let mut owners = HashMap::new();
        let mut seen = HashSet::new();
        seen.try_reserve(objects.len())
            .map_err(|_| AllocationFailed)?;
        for object in objects {
            if object.object_guid == [0; 16] || !seen.insert(object.object_guid) {
                return Err(InvalidObject);
            }
            let count = object.proxy_addresses.len();
            if count > self.max_proxies_per_object {
                return Err(ProxyLimit);
            }
            *remaining = remaining.checked_sub(count).ok_or(ProxyLimit)?;
            owners.try_reserve(count).map_err(|_| AllocationFailed)?;
            let mut has_primary = false;
            let mut first_domain = None;
            for raw in object.proxy_addresses {
                let (primary, key, domain) = self.proxy(raw)?;
                if primary && has_primary {
                    return Err(InvalidPrimaryCount);
                }
                has_primary |= primary;
                if !self.allow_cross_domain && first_domain.as_ref().is_some_and(|d| d != &domain) {
                    return Err(UnverifiedDomain);
                }
                first_domain.get_or_insert(domain);
                if owners.insert(key, object.object_guid).is_some() {
                    return Err(Quarantined);
                }
            }
            if !has_primary {
                return Err(InvalidPrimaryCount);
            }
        }
        Ok(owners)
    }

    fn claims(
        &self,
        request: Request<'_>,
        inventory: Inventory<'_>,
    ) -> Result<HashMap<Key, ObjectGuid>, Denial> {
        let current = inventory.objects.ok_or(InvalidInventory)?;
        if request.objects.is_empty() {
            return Err(InvalidObject);
        }
        let mut remaining = self.max_total_proxies;
        let claims = self.index(request.objects, &mut remaining)?;
        let existing = self
            .index(current, &mut remaining)
            .map_err(|err| match err {
                AllocationFailed | ProxyLimit | Quarantined => err,
                _ => InvalidInventory,
            })?;
        for (key, guid) in &claims {
            if existing.get(key).is_some_and(|owner| owner != guid) {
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

pub struct DirSyncProxyAddrDupBanGuard {
    binding: Binding,
    terminal: Option<Fence>,
    held_floor: Floor,
    last_now: i64,
    spent: HashMap<Key, i64>,
}

impl DirSyncProxyAddrDupBanGuard {
    pub fn new(binding: Binding, policy: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Floor::new(binding.tenant_id, policy)?,
            last_now: 0,
            spent: HashMap::new(),
        })
    }

    /// Record terminal owner evidence without a clock or an admission.
    /// Transient quarantine is disclosed only by an authorized check.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        let observed = match live.protection {
            Some(Protection::LegalHold) => Some(Fence::LegalHold),
            Some(Protection::Immutable) => Some(Fence::Immutable),
            Some(Protection::Locked) => Some(Fence::Locked),
            None if live.compromised => Some(Fence::Compromised),
            None if live.revoked => Some(Fence::Revoked),
            None if live.disabled => Some(Fence::Disabled),
            None => None,
        };
        self.terminal = self.terminal.max(observed);
        match self.terminal {
            Some(reason) => Err(Fenced(reason)),
            None => Ok(()),
        }
    }

    /// Check the complete proposal against the current snapshot. Supply
    /// fresh sealed principals and trusted Unix seconds under the lease.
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
        if !(0..=MAX_UNIX_SECONDS).contains(&now)
            || now < self.last_now
            || !(0..=now).contains(&request.issued_at)
        {
            return Err(InvalidClock);
        }
        let expired_through = now.checked_sub(floor.ttl_seconds).ok_or(InvalidClock)?;

        // Only a valid intersection and clock may change replay state.
        // Keep tightenings even when the proposal itself is refused.
        if now != self.last_now || floor.ttl_seconds != self.held_floor.ttl_seconds {
            self.spent.retain(|_, issued| *issued > expired_through);
        }
        self.held_floor = floor;
        self.last_now = now;
        if live.quarantined {
            return Err(Quarantined);
        }
        if request.issued_at <= expired_through {
            return Err(Expired);
        }
        let claims = self.held_floor.claims(request, inventory)?;
        if claims.keys().any(|key| self.spent.contains_key(key)) {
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
        for key in claims.into_keys() {
            self.spent.insert(key, request.issued_at);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DirSyncProxyAddrDupBanGuard as Guard;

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
        accepted_domains: &[DOMAIN, PARTNER],
        max_objects: 4,
        max_proxies_per_object: 4,
        max_total_proxies: 10,
        allow_cross_domain: true,
        ttl_seconds: 60,
    };
    const STRICT: Policy<'static> = Policy {
        max_objects: 1,
        max_proxies_per_object: 2,
        max_total_proxies: 3,
        allow_cross_domain: false,
        ttl_seconds: 10,
        ..POLICY
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        protection: None,
        compromised: false,
        revoked: false,
        disabled: false,
        quarantined: false,
        policy: POLICY,
    };
    const EMPTY: Inventory<'static> = Inventory {
        binding: BINDING,
        objects: Some(&[]),
    };
    const A: Object<'static> = Object {
        object_guid: [1; 16],
        proxy_addresses: &["smtp:Alias@EXAMPLE.test", "SMTP:First@example.test"],
    };
    const B: Object<'static> = Object {
        object_guid: [2; 16],
        proxy_addresses: &["SMTP:Second@example.test", "smtp:other@Example.test"],
    };
    const NEW: Request<'static> = Request {
        binding: BINDING,
        issued_at: 0,
        objects: &[A],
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

    fn submit(g: &mut Guard, proxies: &[&str]) -> Result<(), Denial> {
        let objects = [Object {
            proxy_addresses: proxies,
            ..A
        }];
        check(
            g,
            LIVE,
            Request {
                objects: &objects,
                ..NEW
            },
            EMPTY,
            0,
        )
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
    fn terminal_evidence_upgrades_without_a_clock_or_authorization() {
        let mut g = guard();
        let disabled = Live {
            disabled: true,
            quarantined: true,
            policy: Policy {
                ttl_seconds: 0,
                ..POLICY
            },
            ..LIVE
        };
        let revoked = Live {
            revoked: true,
            ..disabled
        };
        let compromised = Live {
            compromised: true,
            ..revoked
        };
        for (event, reason) in [
            (disabled, Fence::Disabled),
            (revoked, Fence::Revoked),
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
            assert_eq!(guard().observe(event), Err(Fenced(reason)));
            assert_eq!(
                g.check_with(event, NEW, EMPTY, i64::MAX, |_| unreachable!()),
                Err(Fenced(reason))
            );
            assert_eq!(g.observe(disabled), Err(Fenced(reason)));
            assert_eq!(g.observe(LIVE), Err(Fenced(reason)));
        }
    }

    #[test]
    fn authorize_before_policy_clock_size_inventory_or_quarantine() {
        let mut g = guard();
        let paused = Live {
            quarantined: true,
            ..LIVE
        };
        let missing = Inventory {
            objects: None,
            ..EMPTY
        };
        let large = Request {
            objects: &[A, B],
            ..NEW
        };
        assert_eq!(g.observe(paused), Ok(()));
        for event in [
            paused,
            Live {
                policy: STRICT,
                ..LIVE
            },
            Live {
                policy: Policy {
                    accepted_domains: &[],
                    ..POLICY
                },
                ..LIVE
            },
        ] {
            assert_eq!(
                g.check_with(event, large, missing, -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(
                g.check_with(event, large, EMPTY, 5, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(check(&mut g, paused, NEW, EMPTY, 0), Err(Quarantined));
        assert_eq!(check(&mut g, LIVE, large, EMPTY, 0), Ok(()));
    }

    #[test]
    fn exactly_one_primary_per_object_even_when_aliases_come_first() {
        let mut g = guard();
        for proxies in [
            &[][..],
            &["smtp:alias@example.test"],
            &["SMTP:a@example.test", "SMTP:b@example.test"],
            &["SMTP:x@example.test", "SMTP:X@EXAMPLE.test"],
        ] {
            assert_eq!(submit(&mut g, proxies), Err(InvalidPrimaryCount));
        }
        let batch = Request {
            objects: &[
                A,
                Object {
                    proxy_addresses: &["smtp:other@example.test"],
                    ..B
                },
            ],
            ..NEW
        };
        assert_eq!(
            check(&mut g, LIVE, batch, EMPTY, 0),
            Err(InvalidPrimaryCount)
        );
        assert!(g.spent.is_empty());
        assert_eq!(
            check(
                &mut g,
                LIVE,
                Request {
                    objects: &[A, B],
                    ..NEW
                },
                EMPTY,
                0
            ),
            Ok(())
        );
        assert_eq!(g.spent.len(), 4);
    }

    #[test]
    fn accepted_alias_domains_are_independent_of_the_primary_position() {
        let mut g = guard();
        let proxies = &["smtp:Alias@PARTNER.test", "SMTP:alias@example.test"];
        assert_eq!(submit(&mut g, proxies), Ok(()));
        assert_eq!(g.spent.len(), 2);
        assert_eq!(submit(&mut g, &["SMTP:alias@partner.test"]), Err(Replay));
        assert_eq!(submit(&mut g, &["SMTP:ALIAS@example.test"]), Err(Replay));
    }

    #[test]
    fn collisions_cover_every_role_and_owner_without_partial_spends() {
        let mut g = guard();
        for proxies in [
            &["SMTP:FIRST@EXAMPLE.test"][..],
            &["SMTP:ALIAS@example.test"],
            &["SMTP:other@example.test", "smtp:first@EXAMPLE.test"],
            &["SMTP:other@example.test", "smtp:alias@example.test"],
        ] {
            let other = Object {
                proxy_addresses: proxies,
                ..B
            };
            let batch = [A, other];
            let current = [other];
            let inventory = Inventory {
                objects: Some(&current),
                ..EMPTY
            };
            assert_eq!(
                check(
                    &mut g,
                    LIVE,
                    Request {
                        objects: &batch,
                        ..NEW
                    },
                    EMPTY,
                    0
                ),
                Err(Quarantined)
            );
            assert_eq!(check(&mut g, LIVE, NEW, inventory, 0), Err(Quarantined));
        }
        assert_eq!(
            submit(&mut g, &["SMTP:x@example.test", "smtp:X@EXAMPLE.test"]),
            Err(Quarantined)
        );
        let current = Inventory {
            objects: Some(&[A, B]),
            ..EMPTY
        };
        let swap = Request {
            objects: &[
                Object {
                    proxy_addresses: B.proxy_addresses,
                    ..A
                },
                Object {
                    proxy_addresses: A.proxy_addresses,
                    ..B
                },
            ],
            ..NEW
        };
        assert_eq!(check(&mut g, LIVE, swap, current, 0), Err(Quarantined));
        assert!(g.spent.is_empty());
        assert_eq!(check(&mut g, LIVE, NEW, current, 0), Ok(()));
    }

    #[test]
    fn missing_or_ambiguous_ownership_fails_closed() {
        let mut g = guard();
        for objects in [
            &[][..],
            &[A, A],
            &[Object {
                object_guid: [0; 16],
                ..A
            }],
        ] {
            assert_eq!(
                check(&mut g, LIVE, Request { objects, ..NEW }, EMPTY, 0),
                Err(InvalidObject)
            );
        }
        for objects in [
            None,
            Some([B, B].as_slice()),
            Some(
                [Object {
                    proxy_addresses: &["smtp:x@example.test"],
                    ..B
                }]
                .as_slice(),
            ),
            Some(
                [Object {
                    proxy_addresses: &["SMTP:bad"],
                    ..B
                }]
                .as_slice(),
            ),
        ] {
            assert_eq!(
                check(&mut g, LIVE, NEW, Inventory { objects, ..EMPTY }, 0),
                Err(InvalidInventory)
            );
        }
        let conflict = Inventory {
            objects: Some(&[
                A,
                Object {
                    proxy_addresses: A.proxy_addresses,
                    ..B
                },
            ]),
            ..EMPTY
        };
        assert_eq!(check(&mut g, LIVE, NEW, conflict, 0), Err(Quarantined));
        assert!(g.spent.is_empty());
    }

    #[test]
    fn smtp_claims_exclude_encapsulated_names_and_oversized_mailboxes() -> Result<(), Denial> {
        let mut g = guard();
        let primary = "SMTP:user@example.test";
        assert_eq!(
            submit(&mut g, &["SMTP:iMcEaEx-bad@example.test"]),
            Err(InvalidAddress)
        );
        assert_eq!(
            submit(&mut g, &[primary, "smtp:IMCEAEX-bad@example.test"]),
            Err(InvalidAddress)
        );
        assert!(g.spent.is_empty());
        assert_eq!(submit(&mut g, &[primary]), Ok(()));

        let label = "b".repeat(63);
        let host = format!("{label}.{label}.{}", "c".repeat(62));
        let domain = VerifiedDomain {
            name: &host,
            sha256: Sha256::digest(host.as_bytes()).into(),
            ..DOMAIN
        };
        let policy = Policy {
            accepted_domains: &[domain],
            ..POLICY
        };
        let floor = Floor::new(BINDING.tenant_id, policy)?;
        let address = |n| format!("SMTP:{}@{host}", "x".repeat(n));
        assert!(floor.proxy(&address(63)).is_ok());
        assert!(matches!(floor.proxy(&address(64)), Err(InvalidAddress)));
        Ok(())
    }

    #[test]
    fn strict_ascii_smtp_syntax_only() {
        let mut g = guard();
        for raw in [
            "",
            "smtp:",
            "x@example.test",
            "Smtp:x@example.test",
            "sMtP:x@example.test",
            "SIP:x@example.test",
            "X500:CN=fixture",
            " SMTP:x@example.test",
            "SMTP:SMTP:x@example.test",
            "SMTP:x@example.test ",
            "SMTP:@example.test",
            "SMTP:x@",
            "SMTP:x@@example.test",
            "SMTP:x..y@example.test",
            "SMTP:.x@example.test",
            "SMTP:x.@example.test",
            "SMTP:x y@example.test",
            "SMTP:x@sub..example.test",
            "SMTP:x@example.test.",
            "SMTP:x@-example.test",
            "SMTP:x@example.test:80",
            "SMTP:x@%65xample.test",
            "SMTP:x@example.test,y@example.test",
            &format!("SMTP:{}@example.test", "x".repeat(65)),
            &"x".repeat(MAX_ADDRESS_BYTES + 1),
        ] {
            assert_eq!(submit(&mut g, &[raw]), Err(InvalidAddress));
        }
        assert_eq!(
            submit(&mut g, &["SMTP:x@sub.example.test"]),
            Err(UnverifiedDomain)
        );
        assert_eq!(
            submit(&mut g, &["SMTP:x@example.test", "smtp:x@other.test"]),
            Err(UnverifiedDomain)
        );
        let local = "a".repeat(64);
        assert_eq!(
            submit(
                &mut g,
                &[
                    &format!("SMTP:{local}@example.test"),
                    "smtp:a.b+tag@example.test"
                ]
            ),
            Ok(())
        );
    }

    #[test]
    fn rejects_controls_whitespace_bidi_fillers_and_variation_selectors() {
        let invalid = ('\0'..='\u{20}')
            .chain('\u{7f}'..='\u{a0}')
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{034f}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}', '\u{200b}', '\u{2028}',
                '\u{2029}', '\u{3000}', '\u{feff}',
            ]);
        let floor = guard().held_floor;
        for c in invalid {
            for raw in [
                format!("SM{c}TP:x@example.test"),
                format!("SMTP:x{c}@example.test"),
                format!("smtp:x@exam{c}ple.test"),
            ] {
                assert!(matches!(floor.proxy(&raw), Err(InvalidAddress)));
            }
        }
    }

    #[test]
    fn accepted_domain_pins_are_verified_unique_and_tenant_bound() {
        for domain in [
            VerifiedDomain {
                verified: false,
                ..DOMAIN
            },
            VerifiedDomain {
                tenant_id: 8,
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
            assert!(matches!(domain_pin(domain, 7), Err(InvalidPolicy)));
        }
        for name in [
            "test",
            "*.test",
            ".test",
            "invalid..test",
            "example.test.",
            "xn--abc.test",
            "example.123",
            "example.0x",
            "example.0xff",
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "0x7f.1",
            "example.test:80",
            "exam\u{115f}ple.test",
            "example.test\u{c}",
            &format!("{}.test", "x".repeat(64)),
        ] {
            let domain = VerifiedDomain {
                name,
                sha256: Sha256::digest(name.as_bytes()).into(),
                ..DOMAIN
            };
            assert!(matches!(domain_pin(domain, 7), Err(InvalidPolicy)));
        }
        let duplicate = [
            DOMAIN,
            VerifiedDomain {
                name: "example.test",
                ..DOMAIN
            },
        ];
        let too_many = [DOMAIN; MAX_DOMAINS + 1];
        for accepted_domains in [&[][..], &duplicate, &too_many] {
            assert!(matches!(
                Guard::new(
                    BINDING,
                    Policy {
                        accepted_domains,
                        ..POLICY
                    }
                ),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn stale_policy_cannot_restore_any_limit_after_a_denial() {
        let mut g = guard();
        let strict = Live {
            policy: STRICT,
            ..LIVE
        };
        let batch = Request {
            objects: &[A, B],
            ..NEW
        };
        assert_eq!(check(&mut g, strict, batch, EMPTY, 0), Err(ProxyLimit));
        let single = Object {
            proxy_addresses: &["SMTP:second@example.test"],
            ..B
        };
        let two = [
            Object {
                proxy_addresses: &["SMTP:a@example.test"],
                ..A
            },
            single,
        ];
        assert_eq!(
            check(
                &mut g,
                LIVE,
                Request {
                    objects: &two,
                    ..NEW
                },
                EMPTY,
                0
            ),
            Err(ProxyLimit)
        );
        assert_eq!(
            submit(
                &mut g,
                &[
                    "SMTP:a@example.test",
                    "smtp:b@example.test",
                    "smtp:c@example.test"
                ]
            ),
            Err(ProxyLimit)
        );
        let both = Inventory {
            objects: Some(&[B]),
            ..EMPTY
        };
        assert_eq!(check(&mut g, LIVE, NEW, both, 0), Err(ProxyLimit));
        assert_eq!(
            submit(&mut g, &["smtp:a@partner.test", "SMTP:b@example.test"]),
            Err(UnverifiedDomain)
        );
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 10), Err(Expired));
        let rows = [single];
        let at_limit = Inventory {
            objects: Some(&rows),
            ..EMPTY
        };
        assert_eq!(
            check(
                &mut g,
                LIVE,
                Request {
                    issued_at: 1,
                    ..NEW
                },
                at_limit,
                10
            ),
            Ok(())
        );
    }

    #[test]
    fn disjoint_valid_policy_cannot_change_floor_clock_or_reservations() {
        let mut g = guard();
        let first = Live {
            policy: Policy {
                accepted_domains: &[DOMAIN],
                ..POLICY
            },
            ..LIVE
        };
        let second = Live {
            policy: Policy {
                accepted_domains: &[PARTNER],
                ..STRICT
            },
            ..LIVE
        };
        assert!(Guard::new(BINDING, second.policy).is_ok());
        assert_eq!(check(&mut g, first, NEW, EMPTY, 2), Ok(()));
        assert_eq!(check(&mut g, second, NEW, EMPTY, 100), Err(InvalidPolicy));
        assert_eq!(g.last_now, 2);
        assert_eq!(g.spent.len(), 2);
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 12), Err(Replay));
        let removed = Request {
            objects: &[Object {
                proxy_addresses: &["SMTP:x@partner.test"],
                ..B
            }],
            ..NEW
        };
        assert_eq!(
            check(&mut g, LIVE, removed, EMPTY, 12),
            Err(UnverifiedDomain)
        );
        let rows = [
            B,
            Object {
                object_guid: [3; 16],
                proxy_addresses: &["SMTP:d@example.test"],
            },
        ];
        assert_eq!(
            check(
                &mut g,
                LIVE,
                Request {
                    objects: &rows,
                    ..NEW
                },
                EMPTY,
                12
            ),
            Ok(())
        );
    }

    #[test]
    fn bad_policy_and_clock_never_poison_state() {
        let mut g = guard();
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 1), Ok(()));
        for policy in [
            Policy {
                max_objects: 0,
                ..STRICT
            },
            Policy {
                max_objects: MAX_ROWS + 1,
                ..STRICT
            },
            Policy {
                max_total_proxies: 0,
                ..STRICT
            },
            Policy {
                max_total_proxies: usize::MAX,
                ..STRICT
            },
            Policy {
                max_proxies_per_object: 0,
                ..STRICT
            },
            Policy {
                max_proxies_per_object: MAX_PROXIES_PER_USER + 1,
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
                accepted_domains: &[],
                ..STRICT
            },
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..LIVE }, NEW, EMPTY, 100),
                Err(InvalidPolicy)
            );
        }
        let tight = Live {
            policy: STRICT,
            ..LIVE
        };
        for (now, issued_at) in [
            (-1, 0),
            (0, 0),
            (i64::MAX, 0),
            (2, -1),
            (2, 3),
            (2, i64::MAX),
        ] {
            assert_eq!(
                check(&mut g, tight, Request { issued_at, ..NEW }, EMPTY, now),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(g.spent.len(), 2);
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 10), Err(Replay));
        let fresh = Request {
            issued_at: MAX_UNIX_SECONDS,
            ..NEW
        };
        assert_eq!(check(&mut g, LIVE, fresh, EMPTY, MAX_UNIX_SECONDS), Ok(()));
    }

    #[test]
    fn per_address_replay_is_atomic_and_expires_at_tightened_ttl() {
        let mut g = guard();
        let next = Request {
            issued_at: 5,
            objects: &[B],
            ..NEW
        };
        let overlap = Request {
            objects: &[Object {
                proxy_addresses: &["SMTP:second@example.test", "smtp:FIRST@Example.test"],
                ..B
            }],
            ..next
        };
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 0), Ok(()));
        assert_eq!(check(&mut g, LIVE, overlap, EMPTY, 5), Err(Replay));
        assert_eq!(check(&mut g, LIVE, next, EMPTY, 5), Ok(()));
        assert_eq!(check(&mut g, LIVE, NEW, EMPTY, 10), Err(Replay));
        let tight = Live {
            policy: STRICT,
            ..LIVE
        };
        assert_eq!(check(&mut g, tight, NEW, EMPTY, 10), Err(Expired));
        assert_eq!(g.spent.len(), 2);
        assert_eq!(check(&mut g, LIVE, next, EMPTY, 10), Err(Replay));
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
        assert_eq!(check(&mut g, LIVE, next, EMPTY, 15), Err(Expired));
        assert_eq!(g.spent.len(), 2);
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
