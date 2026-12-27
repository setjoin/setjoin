//! Preflight a complete SMTP proxy replacement under the tenant directory lock.
//! Keep one guard across admins and retries for the mailbox generation. Rotate
//! the generation if the primary changes or guard state is lost. The reducer
//! must recheck reach, generation and uniqueness and commit the replay receipt
//! with the replacement. Map all denials to a uniform external refusal.
#![forbid(unsafe_code)]

pub use crate::mailbox_alias_collision_guard::{
    Domain, MailboxProxies, MAX_ALIASES, MAX_DOMAINS, MAX_TENANT_ADDRESSES,
};
pub use crate::mailbox_quota_warning_pin_guard::{Binding, Hold, State};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};

const MAX_TIME: i64 = 253_402_300_799; // Last UTC Unix second of year 9999.
pub const MAX_REPLAYS: usize = 1024;

// System column of admin-identity's private PERM_CLASSES, including shared reads.
// The catalog parity test guards against drift.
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
pub struct Policy<'a> {
    pub binding: Binding,
    /// Excludes the sole primary.
    pub max_aliases: usize,
    pub require_verified_domain: bool,
    /// Exact tenant-owned names. Primaries always require verification.
    /// Only aliases may use a pending name when the policy permits it.
    pub tenant_domains: &'a [Domain<'a>],
}

/// Trusted evidence. Forward known protections even on partial reads. Supply
/// None for incomplete inventory and include disabled mailboxes in full reads.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: Option<State>,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy<'a>>,
    pub other_mailboxes: Option<&'a [MailboxProxies<'a>]>,
}

/// Only proxies are client data. Bind the stable server-issued operation key
/// and exclusive expiry to this exact replacement and mailbox generation.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub proxies: &'a [&'a str],
    pub operation_sha256: [u8; 32],
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InvalidAddress,
    InvalidPrimary,
    UnverifiedDomain,
    DuplicateAddress,
    AliasLimit,
    TenantLimit,
    InvalidDigest,
    Replay,
    Capacity,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        let [write] = crate::USERS_CREATE;
        // The actor and session must match each other. The mailbox has its own
        // generation. A second role could supply reach for a confined grant.
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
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
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: !admin.global_permissions().is_empty(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

struct Floor {
    max_aliases: usize,
    require_verified_domain: bool,
    domains: HashMap<String, bool>,
}

impl Policy<'_> {
    fn intersect(self, binding: Binding, held: Option<&Floor>) -> Result<Floor, Denial> {
        if self.binding != binding
            || !(1..=MAX_ALIASES).contains(&self.max_aliases)
            || !(1..=MAX_DOMAINS).contains(&self.tenant_domains.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut domains = HashMap::new();
        domains
            .try_reserve(self.tenant_domains.len())
            .map_err(|_| Denial::Capacity)?;
        for domain in self.tenant_domains {
            if domain.tenant_id != binding.tenant_id {
                return Err(Denial::InvalidPolicy);
            }
            let name = checked_domain(domain.name)?;
            if domains.insert(name, domain.verified).is_some() {
                return Err(Denial::InvalidPolicy);
            }
        }
        let mut max_aliases = self.max_aliases;
        let mut require_verified_domain = self.require_verified_domain;
        if let Some(previous) = held {
            max_aliases = max_aliases.min(previous.max_aliases);
            require_verified_domain |= previous.require_verified_domain;
            domains.retain(|name, verified| {
                let Some(was_verified) = previous.domains.get(name) else {
                    return false;
                };
                *verified &= *was_verified;
                true
            });
        }
        // Even a shared pending domain cannot rescue disjoint verified sets.
        if !domains.values().any(|verified| *verified) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Floor {
            max_aliases,
            require_verified_domain,
            domains,
        })
    }
}

type Pin = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Pin, Denial> {
    let pin = Pin::new(bytes.into());
    if pin == Pin::new([0; 32].into()) {
        return Err(Denial::InvalidDigest);
    }
    Ok(pin)
}

pub struct MailboxAliasLimitPinGuard {
    binding: Binding,
    primary: Pin,
    terminal: Option<Denial>,
    held_floor: Option<Floor>,
    last_now: i64,
    used: Vec<(Pin, i64)>,
}

impl MailboxAliasLimitPinGuard {
    /// Provision the current SMTP: primary from the trusted directory, never
    /// from a proposed list. Keep only its case-folded address digest.
    pub fn new(binding: Binding, primary_smtp: &str) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        let primary = primary_smtp
            .strip_prefix("SMTP:")
            .ok_or(Denial::InvalidPrimary)?;
        let primary = folded_address(primary)?;
        checked_domain(address_domain(&primary)?)?;
        Ok(Self {
            binding,
            primary: nonzero(Sha256::digest(primary).into())?,
            terminal: None,
            held_floor: None,
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless evidence only. A stronger fence may supersede a previous one.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == Some(State::Compromised), Denial::Compromised),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals and trusted UTC Unix seconds. Success
    /// consumes the operation key until expiry and reserves no addresses.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| authorize(user, admin, tenant))
    }

    fn check(
        &mut self,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        if !(self.last_now..=MAX_TIME).contains(&now)
            || request.expires_at <= now
            || request.expires_at > MAX_TIME
        {
            return Err(Denial::InvalidTime);
        }
        let floor = live
            .policy
            .ok_or(Denial::InvalidPolicy)?
            .intersect(self.binding, self.held_floor.as_ref())?;

        // Commit valid restrictions even on a rejected replacement. Eviction
        // and the clock advance together only after validating the intersection.
        self.last_now = now;
        self.used.retain(|(_, expiry)| *expiry > now);
        let floor = self.held_floor.insert(floor);
        let key = nonzero(request.operation_sha256)?;
        let mut replay = false;
        for (spent, _) in &self.used {
            replay |= *spent == key;
        }
        if replay {
            return Err(Denial::Replay);
        }
        let others = live.other_mailboxes.ok_or(Denial::Unavailable)?;
        floor.check_replacement(self.binding, &self.primary, request.proxies, others)?;
        if self.used.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push((key, request.expires_at));
        Ok(())
    }
}

impl Floor {
    fn check_replacement(
        &self,
        binding: Binding,
        primary: &Pin,
        proxies: &[&str],
        others: &[MailboxProxies<'_>],
    ) -> Result<(), Denial> {
        check_count(proxies.len(), self.max_aliases)?;
        if others.len() > MAX_TENANT_ADDRESSES {
            return Err(Denial::TenantLimit);
        }
        let mut total = proxies.len();
        for row in others {
            if row.tenant_id != binding.tenant_id || row.mailbox_id == binding.mailbox_id {
                return Err(Denial::Forbidden);
            }
            check_count(row.proxies.len(), MAX_ALIASES)?;
            total = total
                .checked_add(row.proxies.len())
                .filter(|&n| n <= MAX_TENANT_ADDRESSES)
                .ok_or(Denial::TenantLimit)?;
        }
        let mut claimed = HashSet::new();
        claimed.try_reserve(total).map_err(|_| Denial::Capacity)?;
        let mut seen = HashSet::new();
        seen.try_reserve(others.len())
            .map_err(|_| Denial::Capacity)?;
        self.claim(proxies, Some(primary), &mut claimed)?;
        for row in others {
            if !seen.insert(row.mailbox_id) {
                return Err(Denial::Unavailable);
            }
            self.claim(row.proxies, None, &mut claimed)?;
        }
        Ok(())
    }

    fn claim(
        &self,
        proxies: &[&str],
        pinned: Option<&Pin>,
        claimed: &mut HashSet<String>,
    ) -> Result<(), Denial> {
        let mut found_primary = false;
        for proxy in proxies {
            let (primary, raw) = if let Some(value) = proxy.strip_prefix("SMTP:") {
                if found_primary {
                    return Err(Denial::InvalidPrimary);
                }
                found_primary = true;
                (true, value)
            } else {
                (
                    false,
                    proxy.strip_prefix("smtp:").ok_or(Denial::InvalidAddress)?,
                )
            };
            let address = folded_address(raw)?;
            let domain = address_domain(&address)?;
            let verified = self.domains.get(domain).ok_or(Denial::UnverifiedDomain)?;
            if !verified && (primary || self.require_verified_domain) {
                return Err(Denial::UnverifiedDomain);
            }
            if primary {
                if let Some(pin) = pinned {
                    if nonzero(Sha256::digest(&address).into())? != *pin {
                        return Err(Denial::InvalidPrimary);
                    }
                }
            }
            if !claimed.insert(address) {
                return Err(Denial::DuplicateAddress);
            }
        }
        if !found_primary {
            return Err(Denial::InvalidPrimary);
        }
        Ok(())
    }
}

fn check_count(count: usize, limit: usize) -> Result<(), Denial> {
    if count.checked_sub(1).ok_or(Denial::InvalidPrimary)? > limit {
        return Err(Denial::AliasLimit);
    }
    Ok(())
}

fn folded(value: &str) -> Result<String, Denial> {
    let mut key = String::new();
    key.try_reserve_exact(value.len())
        .map_err(|_| Denial::Capacity)?;
    key.push_str(value);
    key.make_ascii_lowercase();
    Ok(key)
}

// Directory dot-atoms only. Preserve tags and dots. Exact policy membership
// applies the DNS checks to every proxy without reparsing hosts per row.
fn folded_address(raw: &str) -> Result<String, Denial> {
    if raw.len() > 254 || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Denial::InvalidAddress);
    }
    folded(raw)
}

fn address_domain(raw: &str) -> Result<&str, Denial> {
    let (local, domain) = raw.split_once('@').ok_or(Denial::InvalidAddress)?;
    if local.len() > 64
        || domain.is_empty()
        || domain.contains('@')
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return Err(Denial::InvalidAddress);
    }
    Ok(domain)
}

fn checked_domain(name: &str) -> Result<String, Denial> {
    setjoin_http_wire::input::domain(name).map_err(|_| Denial::InvalidPolicy)?;
    let name = folded(name)?;
    let (_, last) = name.rsplit_once('.').ok_or(Denial::InvalidPolicy)?;
    // Authz uses the same HTTPS host parser as url::Host::parse. Exclude
    // numeric endings before its public-IP exception and reject A-labels.
    if name.split('.').any(|label| label.starts_with("xn--"))
        || last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidPolicy);
    }
    let mut url = String::new();
    let size = "https://"
        .len()
        .checked_add(name.len())
        .ok_or(Denial::Capacity)?;
    url.try_reserve_exact(size).map_err(|_| Denial::Capacity)?;
    url.push_str("https://");
    url.push_str(&name);
    if !setjoin_authz::ssrf::valid_url(&url) {
        return Err(Denial::InvalidPolicy);
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::MailboxId;
    use Denial::*;

    const DOMAIN: Domain<'static> = Domain {
        tenant_id: 7,
        name: "Example.test",
        verified: true,
    };
    const SECOND: Domain<'static> = Domain {
        name: "second.test",
        ..DOMAIN
    };
    const PENDING: Domain<'static> = Domain {
        name: "pending.test",
        verified: false,
        ..DOMAIN
    };
    const PRIMARY: &str = "SMTP:Primary@example.test";
    const ALIAS: &str = "smtp:first.last+tag@example.test";
    const PROXIES: &[&str] = &[ALIAS, PRIMARY];

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(42).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> MailboxAliasLimitPinGuard {
        MailboxAliasLimitPinGuard::new(binding(), PRIMARY).unwrap()
    }

    fn policy() -> Policy<'static> {
        Policy {
            binding: binding(),
            max_aliases: 2,
            require_verified_domain: false,
            tenant_domains: &[DOMAIN, SECOND, PENDING],
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: binding(),
            state: Some(State::Active),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(policy()),
            other_mailboxes: Some(&[]),
        }
    }

    fn request(key: u8) -> Request<'static> {
        Request {
            binding: binding(),
            proxies: PROXIES,
            operation_sha256: [key; 32],
            expires_at: 50,
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    #[test]
    fn catalog_matches_system_column_including_shared_reads() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, rows) = source.split_once("const PERM_CLASSES:").unwrap();
        let (rows, _) = rows.split_once("];").unwrap();
        let canonical: BTreeSet<_> = rows
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "system"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical.len(), SYSTEM_PERMISSIONS.len());
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_single_role_and_sealed_session_independent_of_mailbox_generation() {
        let actor = ActorId::new(1).unwrap();
        let session = (actor, Generation(12));
        let classes = BTreeSet::from(["system".to_owned()]);
        let permissions = BTreeSet::from(["users.create".to_owned()]);
        let access = Access {
            user: session,
            admin: session,
            direct: true,
            domain: Some(7),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(
            guard().check(&live(), request(1), 0, |t| access.require_direct_user(t)),
            Ok(())
        );
        let full = SYSTEM_PERMISSIONS
            .iter()
            .copied()
            .map(String::from)
            .collect();
        assert_eq!(
            Access {
                permissions: &full,
                ..access
            }
            .require_direct_user(7),
            Ok(())
        );
        let mixed = BTreeSet::from(["system".into(), "audit".into()]);
        let wrong = BTreeSet::from(["security".into()]);
        let zero = (actor, Generation(0));
        for bad in [
            Access {
                direct: false,
                ..access
            },
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (actor, Generation(3)),
                ..access
            },
            Access {
                admin: (ActorId::new(2).unwrap(), session.1),
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                global: true,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&mixed),
                ..access
            },
            Access {
                classes: Some(&wrong),
                ..access
            },
        ] {
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        for permissions in [
            BTreeSet::from(["users.read".into()]),
            BTreeSet::from(["users.create".into(), "users.impersonate".into()]),
            BTreeSet::from(["users.create".into(), "audit.read".into()]),
            BTreeSet::from(["users.create".into(), "users.future".into()]),
        ] {
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..access
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn foreign_requests_and_snapshots_neither_read_nor_set_fences() {
        let b = binding();
        for invalid in [
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding { tenant_id: 0, ..b },
        ] {
            assert_eq!(
                MailboxAliasLimitPinGuard::new(invalid, PRIMARY).err(),
                Some(Forbidden)
            );
        }
        let mut g = guard();
        let held = Snapshot {
            hold: Some(Hold::Discovery),
            ..live()
        };
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                generation: Generation(4),
                ..b
            },
            Binding {
                mailbox_id: MailboxId::new(43).unwrap(),
                ..b
            },
        ] {
            let wrong = Request {
                binding: foreign,
                ..request(1)
            };
            let other = Snapshot {
                binding: foreign,
                ..held
            };
            assert_eq!(g.check(&held, wrong, 0, allow), Err(Forbidden));
            assert_eq!(g.observe(&other), Err(Forbidden));
            assert_eq!(g.observe(&live()), Ok(()));
            let mut latched = guard();
            assert_eq!(latched.observe(&held), Err(LegalHold));
            assert_eq!(latched.check(&live(), wrong, 0, allow), Err(Forbidden));
            assert_eq!(latched.check(&other, request(1), 0, allow), Err(Forbidden));
            let quarantined = Snapshot {
                state: Some(State::Quarantined),
                ..live()
            };
            assert_eq!(g.check(&quarantined, wrong, 0, allow), Err(Forbidden));
        }
    }

    #[test]
    fn partial_clockless_observations_only_escalate_before_authorization() {
        let mut g = guard();
        let partial = Snapshot {
            state: None,
            policy: None,
            hold: None,
            locked: None,
            immutable: None,
            other_mailboxes: None,
            ..live()
        };
        for (evidence, reason) in [
            (
                Snapshot {
                    state: Some(State::Disabled),
                    ..partial
                },
                Disabled,
            ),
            (
                Snapshot {
                    state: Some(State::Revoked),
                    ..partial
                },
                Revoked,
            ),
            (
                Snapshot {
                    state: Some(State::Compromised),
                    ..partial
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: Some(true),
                    ..partial
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: Some(true),
                    ..partial
                },
                Immutable,
            ),
            (
                Snapshot {
                    hold: Some(Hold::Litigation),
                    state: Some(State::Revoked),
                    ..partial
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check(&evidence, request(1), i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&live()), Err(reason));
        }
        assert_eq!(
            guard().observe(&Snapshot {
                hold: Some(Hold::Discovery),
                state: Some(State::Revoked),
                ..live()
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_clock_policy_and_inventory() {
        let mut g = guard();
        let quarantined = Snapshot {
            state: Some(State::Quarantined),
            ..live()
        };
        for sample in [
            quarantined,
            Snapshot {
                policy: None,
                ..live()
            },
            Snapshot {
                other_mailboxes: None,
                ..live()
            },
            live(),
        ] {
            for now in [-1, 1, i64::MAX] {
                assert_eq!(
                    g.check(&sample, request(1), now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(
            g.check(&quarantined, request(1), 1, allow),
            Err(Quarantined)
        );
        for sample in [
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                state: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
        ] {
            assert_eq!(g.check(&sample, request(1), 1, allow), Err(Unavailable));
        }
        assert!(g.held_floor.is_none());
        assert_eq!(g.check(&live(), request(1), 0, allow), Ok(()));
    }

    #[test]
    fn stale_policy_cannot_undo_any_restriction_even_after_a_refusal() {
        let mut g = guard();
        let pending = Request {
            proxies: &[PRIMARY, "smtp:a@pending.test"],
            ..request(1)
        };
        assert_eq!(g.check(&live(), pending, 0, allow), Ok(()));
        let tight = Policy {
            max_aliases: 1,
            require_verified_domain: true,
            tenant_domains: &[DOMAIN, PENDING],
            ..policy()
        };
        let next = Snapshot {
            policy: Some(tight),
            ..live()
        };
        let two = Request {
            proxies: &[PRIMARY, ALIAS, "smtp:b@example.test"],
            ..request(2)
        };
        assert_eq!(g.check(&next, two, 1, allow), Err(AliasLimit));
        assert_eq!(g.check(&live(), two, 2, allow), Err(AliasLimit));
        for alias in ["smtp:a@pending.test", "smtp:a@second.test"] {
            let proposal = Request {
                proxies: &[PRIMARY, alias],
                ..request(2)
            };
            assert_eq!(g.check(&live(), proposal, 2, allow), Err(UnverifiedDomain));
        }
        assert_eq!(g.check(&live(), request(2), 2, allow), Ok(()));
    }

    #[test]
    fn stale_verification_cannot_restore_a_domain_withdrawn_from_the_verified_set() {
        let mut g = guard();
        let alias = Request {
            proxies: &[PRIMARY, "smtp:alias@SECOND.test"],
            ..request(1)
        };
        assert_eq!(g.check(&live(), alias, 0, allow), Ok(()));
        let withdrawn = Snapshot {
            policy: Some(Policy {
                require_verified_domain: true,
                tenant_domains: &[
                    DOMAIN,
                    Domain {
                        name: "SECOND.test",
                        verified: false,
                        ..SECOND
                    },
                ],
                ..policy()
            }),
            ..live()
        };
        let retry = Request {
            proxies: alias.proxies,
            ..request(2)
        };
        assert_eq!(g.check(&withdrawn, retry, 1, allow), Err(UnverifiedDomain));
        assert_eq!(g.check(&live(), retry, 2, allow), Err(UnverifiedDomain));
        assert_eq!(g.check(&live(), request(3), 2, allow), Ok(()));
    }

    #[test]
    fn invalid_and_disjoint_policies_leave_floor_clock_and_expired_keys_untouched() {
        let mut g = guard();
        let first = Policy {
            tenant_domains: &[DOMAIN, PENDING],
            ..policy()
        };
        let initial = Snapshot {
            policy: Some(first),
            ..live()
        };
        assert_eq!(g.check(&initial, request(1), 1, allow), Ok(()));
        let later = Request {
            expires_at: 100,
            ..request(2)
        };
        let disjoint = Policy {
            max_aliases: 1,
            require_verified_domain: true,
            tenant_domains: &[SECOND, PENDING],
            ..policy()
        };
        assert!(disjoint.intersect(binding(), None).is_ok());
        for policy in [
            None,
            Some(disjoint),
            Some(Policy {
                tenant_domains: &[SECOND],
                ..disjoint
            }),
            Some(Policy {
                tenant_domains: &[PENDING],
                ..first
            }),
            Some(Policy {
                tenant_domains: &[],
                ..first
            }),
            Some(Policy {
                tenant_domains: &[DOMAIN; MAX_DOMAINS + 1],
                ..first
            }),
            Some(Policy {
                tenant_domains: &[
                    DOMAIN,
                    Domain {
                        name: "example.TEST",
                        ..DOMAIN
                    },
                ],
                ..first
            }),
            Some(Policy {
                tenant_domains: &[Domain {
                    tenant_id: 8,
                    ..DOMAIN
                }],
                ..first
            }),
            Some(Policy {
                binding: Binding {
                    generation: Generation(8),
                    ..binding()
                },
                ..first
            }),
            Some(Policy {
                max_aliases: 0,
                ..first
            }),
            Some(Policy {
                max_aliases: usize::MAX,
                ..first
            }),
        ] {
            assert_eq!(
                g.check(&Snapshot { policy, ..live() }, later, 55, allow),
                Err(InvalidPolicy)
            );
            assert_eq!(g.last_now, 1);
            assert_eq!(g.used.len(), 1);
            let floor = g.held_floor.as_ref().unwrap();
            assert!(!floor.require_verified_domain);
            assert_eq!(floor.max_aliases, 2);
            assert_eq!(floor.domains.len(), 2);
            assert!(floor.domains.contains_key("example.test"));
        }
        assert_eq!(g.check(&initial, request(1), 2, allow), Err(Replay));
        assert_eq!(g.check(&initial, request(2), 2, allow), Ok(()));
    }

    #[test]
    fn primary_is_unique_and_pinned_across_case_folding_and_reordering() {
        let mut g = guard();
        assert!(MailboxAliasLimitPinGuard::new(binding(), "smtp:primary@example.test").is_err());
        for proxies in [
            &[][..],
            &[ALIAS],
            &[PRIMARY, "SMTP:second@example.test"],
            &["SMTP:other@example.test", "smtp:primary@example.test"],
            &["SMTP:primary@second.test"],
        ] {
            assert_eq!(
                g.check(
                    &live(),
                    Request {
                        proxies,
                        ..request(1)
                    },
                    0,
                    allow
                ),
                Err(InvalidPrimary)
            );
        }
        let exact = Request {
            proxies: &[
                ALIAS,
                "SMTP:PRIMARY@EXAMPLE.TEST",
                "smtp:first.last@example.test",
            ],
            ..request(1)
        };
        assert_eq!(g.check(&live(), exact, 0, allow), Ok(()));
        assert_eq!(
            g.check(
                &live(),
                Request {
                    proxies: &[PRIMARY],
                    ..request(2)
                },
                0,
                allow
            ),
            Ok(())
        );
    }

    fn other() -> MailboxProxies<'static> {
        MailboxProxies {
            tenant_id: 7,
            mailbox_id: MailboxId::new(43).unwrap(),
            proxies: &["SMTP:Other@example.test", "smtp:taken@second.test"],
        }
    }

    #[test]
    fn collisions_share_one_denial_across_all_primaries_and_aliases() {
        let rows = [other()];
        let directory = Snapshot {
            other_mailboxes: Some(&rows),
            ..live()
        };
        let mut g = guard();
        for alias in [
            "smtp:PRIMARY@example.test",
            "smtp:FIRST.LAST+tag@example.test",
            "smtp:other@EXAMPLE.TEST",
            "smtp:Taken@second.test",
        ] {
            let proposal = Request {
                proxies: &[PRIMARY, ALIAS, alias],
                ..request(1)
            };
            assert_eq!(
                g.check(&directory, proposal, 0, allow),
                Err(DuplicateAddress)
            );
        }
        let distinct = MailboxProxies {
            mailbox_id: MailboxId::new(44).unwrap(),
            ..other()
        };
        let duplicate = Snapshot {
            other_mailboxes: Some(&[other(), distinct]),
            ..live()
        };
        assert_eq!(
            g.check(&duplicate, request(1), 0, allow),
            Err(DuplicateAddress)
        );
        assert_eq!(g.check(&directory, request(1), 0, allow), Ok(()));
    }

    #[test]
    fn fail_closed_on_missing_foreign_repeated_and_oversized_directory_rows() {
        let mut g = guard();
        let huge = vec![other(); MAX_TENANT_ADDRESSES];
        let repeated = [other(), other()];
        let foreign = [MailboxProxies {
            tenant_id: 8,
            ..other()
        }];
        let same = [MailboxProxies {
            mailbox_id: binding().mailbox_id,
            ..other()
        }];
        let missing = [MailboxProxies {
            proxies: &["smtp:orphan@example.test"],
            ..other()
        }];
        let oversized = [MailboxProxies {
            proxies: &[PRIMARY; MAX_ALIASES + 2],
            ..other()
        }];
        for (other_mailboxes, reason) in [
            (None, Unavailable),
            (Some(repeated.as_slice()), Unavailable),
            (Some(&foreign), Forbidden),
            (Some(&same), Forbidden),
            (Some(&missing), InvalidPrimary),
            (Some(&oversized), AliasLimit),
            (Some(huge.as_slice()), TenantLimit),
        ] {
            let sample = Snapshot {
                other_mailboxes,
                ..live()
            };
            assert_eq!(g.check(&sample, request(1), 0, allow), Err(reason));
        }
        assert_eq!(g.check(&live(), request(1), 0, allow), Ok(()));
    }

    #[test]
    fn exact_tenant_domains_and_ascii_proxy_syntax_only() {
        for name in [
            "localhost",
            "bad-.test",
            "example..test",
            "example.test.",
            "example.test:80",
            "example%2etest",
            "xn--a.test",
            "a.XN--bcher-kva.test",
            "8.8.8.8",
            "010.010.010.010",
            "0x8.0X80808",
            "8.0x",
            "[::1]",
            "[::ffff:8.8.8.8]",
        ] {
            assert_eq!(checked_domain(name), Err(InvalidPolicy));
        }
        let mut g = guard();
        for alias in [
            "smtp:a@sub.example.test",
            "smtp:a@example.test.evil",
            "smtp:a@foreign.test",
        ] {
            let proposal = Request {
                proxies: &[PRIMARY, alias],
                ..request(1)
            };
            assert_eq!(g.check(&live(), proposal, 0, allow), Err(UnverifiedDomain));
        }
        let invalid = |alias: &str| {
            let proposal = Request {
                proxies: &[PRIMARY, alias],
                ..request(1)
            };
            assert_eq!(
                guard().check(&live(), proposal, 0, allow),
                Err(InvalidAddress)
            );
        };
        for raw in [
            "a@example.test",
            "Smtp:a@example.test",
            "X500:a@example.test",
            "smtp:.a@example.test",
            "smtp:a..b@example.test",
            "smtp:a@@example.test",
            "smtp:a b@example.test",
            "smtp: a@example.test",
            "smtp:a@example.test ",
        ] {
            invalid(raw);
        }
        for c in [
            '\0',
            '\r',
            '\n',
            '\u{c}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{200b}',
            '\u{202e}',
            '\u{3000}',
        ] {
            invalid(&format!("smtp:a{c}@example.test"));
            invalid(&format!("smtp:a@example{c}.test"));
            assert_eq!(
                checked_domain(&format!("example{c}.test")),
                Err(InvalidPolicy)
            );
        }
        invalid(&format!("smtp:{}@example.test", "x".repeat(65)));
        invalid(&format!("smtp:a@{}", "x".repeat(253)));
        let valid = format!("smtp:{}@example.test", "x".repeat(64));
        let proposal = Request {
            proxies: &[PRIMARY, &valid],
            ..request(1)
        };
        assert_eq!(g.check(&live(), proposal, 0, allow), Ok(()));
    }

    #[test]
    fn invalid_time_cannot_install_policy_or_resurrect_expired_operations() {
        let mut g = guard();
        let tight = Snapshot {
            policy: Some(Policy {
                max_aliases: 1,
                ..policy()
            }),
            ..live()
        };
        for (now, expires_at) in [(-1, 50), (50, 50), (0, i64::MAX), (i64::MAX, i64::MAX)] {
            let proposal = Request {
                expires_at,
                ..request(1)
            };
            assert_eq!(g.check(&tight, proposal, now, allow), Err(InvalidTime));
            assert!(g.held_floor.is_none());
            assert_eq!(g.last_now, 0);
        }
        assert_eq!(g.check(&live(), request(0), 0, allow), Err(InvalidDigest));
        assert_eq!(g.check(&live(), request(1), 0, allow), Ok(()));
        let later = Request {
            expires_at: 100,
            ..request(2)
        };
        assert_eq!(g.check(&live(), later, 1, allow), Ok(()));
        assert_eq!(g.check(&live(), request(1), 2, allow), Err(Replay));
        assert_eq!(g.check(&live(), later, 50, allow), Err(Replay));
        assert_eq!(g.used.len(), 1);
        assert_eq!(g.check(&live(), request(1), 1, allow), Err(InvalidTime));
        assert_eq!(
            g.check(
                &live(),
                Request {
                    expires_at: 100,
                    ..request(3)
                },
                50,
                allow
            ),
            Ok(())
        );
    }

    #[test]
    fn replay_capacity_never_evicts_a_live_key() {
        let mut g = guard();
        for index in 0..MAX_REPLAYS {
            let key = nonzero(Sha256::digest(index.to_be_bytes()).into()).unwrap();
            g.used.push((key, 1));
        }
        assert_eq!(g.check(&live(), request(1), 0, allow), Err(Capacity));
        assert_eq!(g.check(&live(), request(1), 1, allow), Ok(()));
        assert_eq!(g.used.len(), 1);
    }
}
