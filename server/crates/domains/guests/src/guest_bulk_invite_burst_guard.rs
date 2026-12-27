//! Process-local B2B preflight. Serialize all batch generations through one
//! tenant budget. Keep one guard for each committed batch generation. Restore
//! fences, policy, clock and usage before serving after state loss. Admission
//! charges the whole batch even if delivery fails. The writer still owns live
//! authorization, durable quotas, single-use dispatch and audit.
#![forbid(unsafe_code)]

use super::guest_bulk_import_cap_guard::MAX_ROWS;
use super::guest_invite_expiry_guard::{
    MAX_DOMAINS_PER_LIST, MAX_PENDING_PER_TENANT, MAX_TTL_SECS,
};
use super::guest_invite_rate_cap_guard::MAX_WINDOW_SECS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};

const MAX_UTC_SECS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub batch_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Limits {
    pub max_batch: usize,
    pub max_per_window: usize,
    pub max_per_domain: usize,
    pub window_secs: i64,
    /// Minimum spacing between successful submissions across the tenant.
    pub cooldown_secs: i64,
    pub max_key_ttl_secs: i64,
    pub require_approval: bool,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub home_domain: &'a str,
    /// Exact external organization DNS names, without wildcards or aliases.
    pub allowed_domains: &'a [&'a str],
    pub limits: Limits,
}

/// Fresh server evidence for this batch. Supply None for missing or stale policy.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub approved: bool,
    pub policy: Option<Policy<'a>>,
}

/// Bind the exact recipient list, key digest and original validity interval
/// to the authenticated submission on the server. Never accept client digests.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub invitees: &'a [&'a str],
    pub key_sha256: [u8; 32],
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Internal only. Return a uniform refusal outside the service.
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
    InvalidPolicy,
    InvalidTime,
    Replay,
    Cooldown,
    Duplicate,
    RateLimited,
    DomainLimit,
    Capacity,
}

use Denial::{Capacity, Forbidden, InvalidPolicy, InvalidTime};

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

// Exact security column of admin-identity's private PERM_CLASSES, including
// shared reads. The parity test below checks the issuer's catalog.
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

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    delegated: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        // Only the two session generations must agree. A single assignment
        // must supply both the permission and unrestricted object reach.
        if self.user != self.admin
            || !valid_generation(self.user.1)
            || self.domain != Some(tenant)
            || self.guest
            || self.delegated
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || !(self.permissions.contains("sharing.manage")
                || self.permissions.contains("security.write"))
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        guest: user.is_guest(),
        delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: !admin.global_permissions().is_empty(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

type Pin = CtOutput<Sha256>;

fn nonzero(pin: Pin) -> Option<Pin> {
    (pin != Pin::new(Default::default())).then_some(pin)
}

struct Domain<'a>(&'a str);

impl Domain<'_> {
    fn to_canonical(&self) -> Option<String> {
        // Reject escapes, invisible characters and reserved IDNA labels
        // before normalization can turn them into an allowed name.
        let raw = self.0;
        if raw.len() > 253
            || !raw.contains('.')
            || raw.split('.').any(|label| {
                !(1..=63).contains(&label.len())
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || label.get(2..4) == Some("--")
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        Some(raw.to_ascii_lowercase())
    }
}

fn domain_pin(raw: &str) -> Option<Pin> {
    let canonical = Domain(raw).to_canonical()?;
    match url::Host::parse(&canonical).ok()? {
        url::Host::Domain(name) if name == canonical => nonzero(Pin::new(Sha256::digest(name))),
        _ => None,
    }
}

struct Floor {
    home: Pin,
    domains: Vec<Pin>,
    limits: Limits,
}

impl Floor {
    fn compile(policy: Policy<'_>, tenant: i64) -> Result<Self, Denial> {
        let limits = policy.limits;
        if policy.tenant_id != tenant
            || !(1..=MAX_PENDING_PER_TENANT).contains(&limits.max_per_window)
            || !(1..=MAX_ROWS.min(limits.max_per_window)).contains(&limits.max_batch)
            || !(1..=limits.max_per_window).contains(&limits.max_per_domain)
            || !(1..=MAX_WINDOW_SECS).contains(&limits.window_secs)
            || !(1..=MAX_WINDOW_SECS).contains(&limits.cooldown_secs)
            || !(1..=MAX_TTL_SECS).contains(&limits.max_key_ttl_secs)
            || !(1..=MAX_DOMAINS_PER_LIST).contains(&policy.allowed_domains.len())
        {
            return Err(InvalidPolicy);
        }
        let home = domain_pin(policy.home_domain).ok_or(InvalidPolicy)?;
        let mut domains = Vec::new();
        domains
            .try_reserve(policy.allowed_domains.len())
            .map_err(|_| Capacity)?;
        for raw in policy.allowed_domains {
            let pin = domain_pin(raw).ok_or(InvalidPolicy)?;
            if pin == home || domains.contains(&pin) {
                return Err(InvalidPolicy);
            }
            domains.push(pin);
        }
        Ok(Self {
            home,
            domains,
            limits,
        })
    }

    fn tighten(&self, mut live: Self) -> Result<Self, Denial> {
        if self.home != live.home {
            return Err(InvalidPolicy);
        }
        live.domains.retain(|pin| self.domains.contains(pin));
        if live.domains.is_empty() {
            return Err(InvalidPolicy);
        }
        let held = self.limits;
        let limits = &mut live.limits;
        limits.max_batch = limits.max_batch.min(held.max_batch);
        limits.max_per_window = limits.max_per_window.min(held.max_per_window);
        limits.max_per_domain = limits.max_per_domain.min(held.max_per_domain);
        limits.window_secs = limits.window_secs.max(held.window_secs);
        limits.cooldown_secs = limits.cooldown_secs.max(held.cooldown_secs);
        limits.max_key_ttl_secs = limits.max_key_ttl_secs.min(held.max_key_ttl_secs);
        limits.require_approval |= held.require_approval;
        Ok(live)
    }
}

// Only recipient pins enter the temporary counting indexes. Compare bearer
// digests separately across the entire active replay ledger.
#[derive(Eq, PartialEq)]
struct RecipientPin(Pin);

impl Hash for RecipientPin {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.clone().into_bytes().hash(state);
    }
}

struct Charge {
    at: i64,
    domain: RecipientPin,
    mailbox: RecipientPin,
}

impl Charge {
    fn parse(email: &str, at: i64, floor: &Floor) -> Result<Self, Denial> {
        if email.len() > 254 {
            return Err(Forbidden);
        }
        let (local, host) = email.split_once('@').ok_or(Forbidden)?;
        if local.len() > 64
            || local.split('.').any(|part| {
                part.is_empty()
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            })
        {
            return Err(Forbidden);
        }
        let domain = domain_pin(host).ok_or(Forbidden)?;
        if !floor.domains.contains(&domain) {
            return Err(Forbidden);
        }
        let mailbox =
            nonzero(Pin::new(Sha256::digest(email.to_ascii_lowercase()))).ok_or(Forbidden)?;
        Ok(Self {
            at,
            domain: RecipientPin(domain),
            mailbox: RecipientPin(mailbox),
        })
    }
}

struct Burn {
    key: Pin,
    expires_at: i64,
}

pub struct TenantBudget {
    tenant_id: i64,
    held_floor: Floor,
    last_now: i64,
    charges: VecDeque<Charge>,
    burns: Vec<Burn>,
}

impl TenantBudget {
    /// Start once from a verified empty tenant history and approved limits.
    pub fn new(tenant_id: i64, approved: Policy<'_>) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Forbidden);
        }
        Ok(Self {
            tenant_id,
            held_floor: Floor::compile(approved, tenant_id)?,
            last_now: 0,
            charges: VecDeque::new(),
            burns: Vec::new(),
        })
    }

    fn advance(&mut self, policy: Policy<'_>, now: i64) -> Result<(), Denial> {
        let live = Floor::compile(policy, self.tenant_id)?;
        let floor = self.held_floor.tighten(live)?;
        if !(0..=MAX_UTC_SECS).contains(&now) || now < self.last_now {
            return Err(InvalidTime);
        }
        let oldest = now.checked_sub(MAX_WINDOW_SECS).ok_or(InvalidTime)?;

        // A valid tightening survives even a rejected request. No clock or
        // policy failure can evict a key or advance a cooldown.
        self.held_floor = floor;
        self.last_now = now;
        self.burns.retain(|burn| burn.expires_at > now);
        while self
            .charges
            .front()
            .is_some_and(|charge| charge.at <= oldest)
        {
            self.charges.pop_front();
        }
        Ok(())
    }

    fn check_key(&self, request: Request<'_>) -> Result<Burn, Denial> {
        let key = nonzero(Pin::new(request.key_sha256.into())).ok_or(Forbidden)?;
        let now = self.last_now;
        if !(0..=now).contains(&request.issued_at)
            || request.expires_at <= now
            || request.expires_at > MAX_UTC_SECS
            || request
                .expires_at
                .checked_sub(request.issued_at)
                .is_none_or(|ttl| ttl > self.held_floor.limits.max_key_ttl_secs)
        {
            return Err(InvalidTime);
        }
        let mut replay = false;
        for burn in &self.burns {
            replay |= burn.key == key;
        }
        if replay {
            return Err(Denial::Replay);
        }
        Ok(Burn {
            key,
            expires_at: request.expires_at,
        })
    }

    fn stage(&self, invitees: &[&str]) -> Result<Vec<Charge>, Denial> {
        let limits = self.held_floor.limits;
        let now = self.last_now;
        if !(1..=limits.max_batch).contains(&invitees.len()) {
            return Err(Denial::RateLimited);
        }
        if let Some(last) = self.charges.back() {
            if now.checked_sub(last.at).ok_or(InvalidTime)? < limits.cooldown_secs {
                return Err(Denial::Cooldown);
            }
        }
        // Both caps and mailbox uniqueness use (now - window_secs, now].
        let cutoff = now.checked_sub(limits.window_secs).ok_or(InvalidTime)?;
        let active = self.charges.iter().rev().take_while(|c| c.at > cutoff);
        let total = active
            .clone()
            .count()
            .checked_add(invitees.len())
            .ok_or(Capacity)?;
        if total > limits.max_per_window {
            return Err(Denial::RateLimited);
        }

        let mut staged = Vec::new();
        staged.try_reserve(invitees.len()).map_err(|_| Capacity)?;
        for email in invitees {
            staged.push(Charge::parse(email, now, &self.held_floor)?);
        }

        let mut seen = HashSet::new();
        let mut counts = HashMap::new();
        seen.try_reserve(total).map_err(|_| Capacity)?;
        counts
            .try_reserve(total.min(MAX_DOMAINS_PER_LIST))
            .map_err(|_| Capacity)?;
        // A longer window can now include duplicate or over-limit historical
        // recipients. Only deny new submissions affecting those keys.
        for (charge, incoming) in active
            .map(|c| (c, false))
            .chain(staged.iter().map(|c| (c, true)))
        {
            if !seen.insert(&charge.mailbox) && incoming {
                return Err(Denial::Duplicate);
            }
            let count = counts.entry(&charge.domain).or_insert(0usize);
            *count = count.checked_add(1).ok_or(Capacity)?;
            if incoming && *count > limits.max_per_domain {
                return Err(Denial::DomainLimit);
            }
        }
        Ok(staged)
    }

    fn reserve(&mut self, request: Request<'_>) -> Result<(), Denial> {
        let burn = self.check_key(request)?;
        let staged = self.stage(request.invitees)?;
        if self.burns.len() >= MAX_PENDING_PER_TENANT {
            return Err(Capacity);
        }
        self.burns.try_reserve(1).map_err(|_| Capacity)?;
        self.charges
            .try_reserve(staged.len())
            .map_err(|_| Capacity)?;
        self.charges.extend(staged);
        self.burns.push(burn);

        // A later window that includes a discarded charge must also include
        // every newer charge, which alone fills the largest possible budget.
        while self.charges.len() > MAX_PENDING_PER_TENANT {
            self.charges.pop_front();
        }
        Ok(())
    }
}

pub struct GuestBulkInviteBurstGuard {
    binding: Binding,
    terminal: Option<Denial>,
}

impl GuestBulkInviteBurstGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.batch_id <= 0 || !valid_generation(binding.generation)
        {
            return Err(Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
        })
    }

    /// Merge committed terminal events even without a principal, clock or
    /// policy. Quarantine is transient and only checked during admission.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Forbidden);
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

    /// Use fresh sealed principals and trusted UTC Unix seconds. A successful
    /// admission consumes one submission key and charges each invitee once.
    pub fn admit(
        &mut self,
        budget: &mut TenantBudget,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(budget, live, request, now, |tenant| {
            authorize(user, admin, tenant)
        })
    }

    fn evaluate(
        &mut self,
        budget: &mut TenantBudget,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || budget.tenant_id != self.binding.tenant_id {
            return Err(Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        budget.advance(live.policy.ok_or(InvalidPolicy)?, now)?;
        if budget.held_floor.limits.require_approval && !live.approved {
            return Err(Forbidden);
        }
        budget.reserve(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use GuestBulkInviteBurstGuard as Guard;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        batch_id: 51,
        generation: Generation(9),
    };
    const LIMITS: Limits = Limits {
        max_batch: 3,
        max_per_window: 5,
        max_per_domain: 2,
        window_secs: 10,
        cooldown_secs: 2,
        max_key_ttl_secs: 100,
        require_approval: false,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        home_domain: "home.example",
        allowed_domains: &["one.example", "two.example", "three.example"],
        limits: LIMITS,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        revoked: false,
        disabled: false,
        quarantined: false,
        approved: true,
        policy: Some(POLICY),
    };
    const FIRST: &str = "User+One@ONE.example";
    const SECOND: &str = "b@one.example";
    const THIRD: &str = "c@two.example";

    fn request<'a>(key: u8, invitees: &'a [&'a str]) -> Request<'a> {
        Request {
            binding: BINDING,
            invitees,
            key_sha256: [key; 32],
            issued_at: 0,
            expires_at: 100,
        }
    }

    fn setup() -> (Guard, TenantBudget) {
        (
            Guard::new(BINDING).unwrap(),
            TenantBudget::new(7, POLICY).unwrap(),
        )
    }

    fn allowed(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn unreachable_auth(_: i64) -> Result<(), Denial> {
        panic!("binding and terminal checks must run first")
    }

    #[test]
    fn security_permissions_match_the_issuer_including_shared_reads() {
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
    fn direct_session_is_independent_of_batch_and_cannot_splice_roles() {
        let actor = ActorId::new(1).unwrap();
        let session = (actor, Generation(3));
        let security = BTreeSet::from(["security".into()]);
        let all = SECURITY_PERMISSIONS.iter().map(|s| s.to_string()).collect();
        let access = Access {
            user: session,
            admin: session,
            domain: Some(7),
            guest: false,
            delegated: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&security),
            permissions: &all,
        };
        let (mut g, mut b) = setup();
        assert_ne!(session.1, BINDING.generation);
        assert_eq!(
            g.evaluate(&mut b, LIVE, request(1, &[FIRST]), 0, |tenant| access
                .require_direct_user(tenant)),
            Ok(())
        );
        for grant in ["sharing.manage", "security.write"] {
            let permissions = BTreeSet::from([grant.into()]);
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..access
                }
                .require_direct_user(7),
                Ok(())
            );
        }
        let zero = (actor, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (actor, Generation(4)),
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
                guest: true,
                ..access
            },
            Access {
                delegated: true,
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
        ] {
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["Security".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            assert_eq!(
                Access {
                    classes: Some(&classes),
                    ..access
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
        for permissions in [
            BTreeSet::from(["sharing.read".into()]),
            BTreeSet::from(["users.impersonate".into(), "sharing.manage".into()]),
            BTreeSet::from(["guests.manage".into(), "security.write".into()]),
            BTreeSet::from(["security.*".into(), "security.write".into()]),
            BTreeSet::from(["audit.read".into(), "security.write".into()]),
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
    fn bindings_precede_observation_and_never_disclose_existing_fences() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                batch_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(u64::MAX),
                ..BINDING
            },
        ] {
            assert!(Guard::new(binding).is_err());
        }
        let (mut g, mut b) = setup();
        let event = Live {
            revoked: true,
            quarantined: true,
            policy: None,
            ..LIVE
        };
        let r = request(1, &[FIRST]);
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                batch_id: 52,
                ..BINDING
            },
            Binding {
                generation: Generation(10),
                ..BINDING
            },
        ] {
            let foreign = Request { binding, ..r };
            let wrong_live = Live { binding, ..event };
            assert_eq!(
                g.evaluate(&mut b, event, foreign, -1, unreachable_auth),
                Err(Forbidden)
            );
            assert_eq!(
                g.evaluate(&mut b, wrong_live, r, -1, unreachable_auth),
                Err(Forbidden)
            );
            assert_eq!(g.observe(wrong_live), Err(Forbidden));
            assert!(g.terminal.is_none());
        }
        assert_eq!(
            g.evaluate(&mut b, event, r, -1, unreachable_auth),
            Err(Denial::Revoked)
        );
        let other = Binding {
            batch_id: 53,
            ..BINDING
        };
        assert_eq!(
            g.evaluate(
                &mut b,
                LIVE,
                Request {
                    binding: other,
                    ..r
                },
                0,
                unreachable_auth
            ),
            Err(Forbidden)
        );
        assert_eq!(
            g.observe(Live {
                binding: other,
                legal_hold: true,
                ..LIVE
            }),
            Err(Forbidden)
        );
        let mut foreign = TenantBudget::new(
            8,
            Policy {
                tenant_id: 8,
                ..POLICY
            },
        )
        .unwrap();
        assert_eq!(
            g.evaluate(&mut foreign, LIVE, r, 0, unreachable_auth),
            Err(Forbidden)
        );
        assert_eq!(g.observe(LIVE), Err(Denial::Revoked));
    }

    #[test]
    fn clockless_evidence_only_escalates_and_compromise_beats_revocation() {
        let (mut g, _) = setup();
        let base = Live {
            policy: None,
            quarantined: true,
            ..LIVE
        };
        assert_eq!(g.observe(base), Ok(()));
        for (event, reason) in [
            (
                Live {
                    disabled: true,
                    ..base
                },
                Denial::Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..base
                },
                Denial::Revoked,
            ),
            (
                Live {
                    compromised: true,
                    revoked: true,
                    ..base
                },
                Denial::Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..base
                },
                Denial::Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..base
                },
                Denial::Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    ..base
                },
                Denial::LegalHold,
            ),
        ] {
            assert_eq!(g.observe(event), Err(reason));
            assert_eq!(g.observe(LIVE), Err(reason));
            assert_eq!(
                g.observe(Live {
                    disabled: true,
                    ..base
                }),
                Err(reason)
            );
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_inventory_and_replay() {
        let (mut g, mut b) = setup();
        let r = request(1, &[FIRST]);
        assert_eq!(g.evaluate(&mut b, LIVE, r, 1, allowed), Ok(()));
        let quarantine = Live {
            quarantined: true,
            policy: None,
            ..LIVE
        };
        for (live, req, now) in [
            (quarantine, r, -1),
            (
                Live {
                    policy: None,
                    ..LIVE
                },
                r,
                2,
            ),
            (LIVE, r, i64::MAX),
            (LIVE, request(2, &[]), 2),
            (LIVE, r, 2),
        ] {
            assert_eq!(
                g.evaluate(&mut b, live, req, now, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.evaluate(&mut b, quarantine, r, -1, allowed),
            Err(Denial::Quarantined)
        );
        assert_eq!(b.last_now, 1);
        assert_eq!(
            g.evaluate(&mut b, LIVE, request(2, &[SECOND]), 3, allowed),
            Ok(())
        );
    }

    #[test]
    fn rolling_counts_cooldown_and_replays_survive_batch_rotation() {
        let (mut g, mut b) = setup();
        assert_eq!(
            g.evaluate(&mut b, LIVE, request(1, &[FIRST, SECOND]), 0, allowed),
            Ok(())
        );
        let binding = Binding {
            batch_id: 52,
            generation: Generation(10),
            ..BINDING
        };
        let mut next = Guard::new(binding).unwrap();
        let live = Live { binding, ..LIVE };
        let mut submit = |key, emails: &[&str], now| {
            next.evaluate(
                &mut b,
                live,
                Request {
                    binding,
                    ..request(key, emails)
                },
                now,
                allowed,
            )
        };
        assert_eq!(submit(1, &[THIRD], 1), Err(Denial::Replay));
        assert_eq!(submit(2, &[THIRD], 1), Err(Denial::Cooldown));
        assert_eq!(
            submit(2, &["user+one@one.EXAMPLE"], 2),
            Err(Denial::Duplicate)
        );
        assert_eq!(submit(2, &["new@ONE.example"], 2), Err(Denial::DomainLimit));
        assert_eq!(
            submit(2, &[THIRD, "d@two.example", "e@three.example"], 2),
            Ok(())
        );
        assert_eq!(submit(3, &["f@three.example"], 9), Err(Denial::RateLimited));
        assert_eq!(submit(3, &[FIRST, SECOND], 10), Ok(()));
        assert_eq!(submit(4, &[THIRD], 12), Ok(()));
        assert_eq!(b.burns.len(), 4);
    }

    #[test]
    fn invalid_rows_duplicate_and_concentration_fail_atomically() {
        let (mut g, mut b) = setup();
        for (emails, reason) in [
            (&[][..], Denial::RateLimited),
            (
                &[FIRST, SECOND, THIRD, "f@three.example"],
                Denial::RateLimited,
            ),
            (&[FIRST, "USER+ONE@one.example"], Denial::Duplicate),
            (&[FIRST, SECOND, "d@ONE.EXAMPLE"], Denial::DomainLimit),
            (&[FIRST, "b@home.example"], Forbidden),
            (&[FIRST, "a@sub.one.example"], Forbidden),
            (&[FIRST, "b@one.example.evil"], Forbidden),
        ] {
            assert_eq!(
                g.evaluate(&mut b, LIVE, request(1, emails), 0, allowed),
                Err(reason)
            );
        }
        assert!(b.burns.is_empty() && b.charges.is_empty());
        assert_eq!(
            g.evaluate(
                &mut b,
                LIVE,
                request(1, &[FIRST, SECOND, THIRD]),
                0,
                allowed
            ),
            Ok(())
        );
    }

    #[test]
    fn invisible_text_invalid_dns_and_non_dot_atoms_are_never_normalized_away() {
        let (mut g, mut b) = setup();
        for c in [
            '\0',
            '\n',
            '\u{c}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200f}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            for email in [format!("u{c}ser@one.example"), format!("a@on{c}e.example")] {
                assert_eq!(
                    g.evaluate(&mut b, LIVE, request(1, &[&email]), 0, allowed),
                    Err(Forbidden)
                );
            }
            assert!(domain_pin(&format!("on{c}e.example")).is_none());
        }
        for host in [
            "",
            "test",
            ".one.example",
            "one.example.",
            "one..example",
            "a-.example",
            "a_b.example",
            "*.example",
            "%6fne.example",
            "one.example:443",
            "0x7f.1",
            "127.1",
            "[::1]",
            "xn--bcher-kva.example",
            &format!("{}.example", "x".repeat(64)),
        ] {
            assert!(domain_pin(host).is_none());
        }
        for email in [
            "",
            "@one.example",
            "a@@one.example",
            ".a@one.example",
            "a.@one.example",
            "a b@one.example",
            "a..b@one.example",
            "A <a@one.example>",
            &format!("{}@one.example", "x".repeat(65)),
            &"a".repeat(255),
        ] {
            let result = g.evaluate(&mut b, LIVE, request(1, &[email]), 0, allowed);
            assert_eq!(format!("{result:?}"), "Err(Forbidden)");
        }
        assert!(b.burns.is_empty() && b.charges.is_empty());
    }

    const STRICT: Limits = Limits {
        max_batch: 1,
        max_per_window: 2,
        max_per_domain: 1,
        window_secs: 20,
        cooldown_secs: 5,
        max_key_ttl_secs: 50,
        require_approval: true,
    };

    #[test]
    fn stale_looser_policy_cannot_undo_any_tightening_even_after_a_denial() {
        let (mut g, mut b) = setup();
        let strict = Live {
            policy: Some(Policy {
                allowed_domains: &["TWO.example", "one.example", "new.example"],
                limits: STRICT,
                ..POLICY
            }),
            approved: false,
            ..LIVE
        };
        let r = Request {
            expires_at: 50,
            ..request(1, &[FIRST])
        };
        assert_eq!(g.evaluate(&mut b, strict, r, 0, allowed), Err(Forbidden));
        assert_eq!(
            g.evaluate(
                &mut b,
                Live {
                    approved: false,
                    ..LIVE
                },
                r,
                0,
                allowed
            ),
            Err(Forbidden)
        );
        assert_eq!(
            g.evaluate(&mut b, LIVE, request(1, &[FIRST]), 0, allowed),
            Err(InvalidTime)
        );
        let mut submit = |key, emails: &[&str], now| {
            g.evaluate(
                &mut b,
                LIVE,
                Request {
                    expires_at: 50,
                    ..request(key, emails)
                },
                now,
                allowed,
            )
        };
        assert_eq!(submit(1, &["d@three.example"], 0), Err(Forbidden));
        assert_eq!(submit(1, &[FIRST, THIRD], 0), Err(Denial::RateLimited));
        assert_eq!(submit(1, &[FIRST], 0), Ok(()));
        assert_eq!(submit(2, &[THIRD], 4), Err(Denial::Cooldown));
        assert_eq!(submit(2, &[SECOND], 5), Err(Denial::DomainLimit));
        assert_eq!(submit(2, &[THIRD], 5), Ok(()));
        assert_eq!(submit(3, &[SECOND], 19), Err(Denial::RateLimited));
        assert_eq!(submit(3, &[SECOND], 20), Ok(()));
        assert!(b.held_floor.limits == STRICT);
        assert_eq!(b.held_floor.domains.len(), 2);
    }

    #[test]
    fn disjoint_or_invalid_policy_and_invalid_time_preserve_floor_clock_and_keys() {
        let (mut g, mut b) = setup();
        let first = Policy {
            allowed_domains: &["one.example"],
            ..POLICY
        };
        let r = request(1, &[FIRST]);
        assert_eq!(
            g.evaluate(
                &mut b,
                Live {
                    policy: Some(first),
                    ..LIVE
                },
                r,
                1,
                allowed
            ),
            Ok(())
        );
        // The disjoint list overlaps the original approval, but not the held floor.
        for policy in [
            None,
            Some(Policy {
                allowed_domains: &["two.example"],
                limits: STRICT,
                ..POLICY
            }),
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
            Some(Policy {
                home_domain: "other.example",
                ..POLICY
            }),
            Some(Policy {
                allowed_domains: &[],
                ..POLICY
            }),
            Some(Policy {
                allowed_domains: &["ONE.example", "one.example"],
                ..POLICY
            }),
            Some(Policy {
                allowed_domains: &["one.example", "home.example"],
                ..POLICY
            }),
            Some(Policy {
                allowed_domains: &["one.example", "bad!name.example"],
                ..POLICY
            }),
            Some(Policy {
                limits: Limits {
                    max_per_domain: 0,
                    ..STRICT
                },
                ..POLICY
            }),
        ] {
            assert_eq!(
                g.evaluate(
                    &mut b,
                    Live { policy, ..LIVE },
                    r,
                    MAX_WINDOW_SECS + 2,
                    allowed
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX] {
            let live = Live {
                policy: Some(Policy {
                    limits: STRICT,
                    ..first
                }),
                ..LIVE
            };
            assert_eq!(g.evaluate(&mut b, live, r, now, allowed), Err(InvalidTime));
        }
        assert_eq!((b.last_now, b.burns.len(), b.charges.len()), (1, 1, 1));
        assert!(b.held_floor.limits == LIMITS);
        assert!(b.held_floor.domains == vec![domain_pin("one.example").unwrap()]);
        assert_eq!(g.evaluate(&mut b, LIVE, r, 2, allowed), Err(Denial::Replay));
        assert_eq!(
            g.evaluate(&mut b, LIVE, request(2, &[SECOND]), 3, allowed),
            Ok(())
        );
    }

    #[test]
    fn a_new_longer_window_counts_older_charges_even_after_short_window_expiry() {
        let (mut g, mut b) = setup();
        assert_eq!(
            g.evaluate(&mut b, LIVE, request(1, &[FIRST]), 0, allowed),
            Ok(())
        );
        assert_eq!(
            g.evaluate(&mut b, LIVE, request(2, &[FIRST]), 10, allowed),
            Ok(())
        );
        let policy = Policy {
            limits: Limits {
                window_secs: 30,
                ..LIMITS
            },
            ..POLICY
        };
        let live = Live {
            policy: Some(policy),
            ..LIVE
        };
        let r = request(3, &[SECOND]);
        assert_eq!(
            g.evaluate(&mut b, live, r, 12, allowed),
            Err(Denial::DomainLimit)
        );
        assert_eq!(
            g.evaluate(&mut b, LIVE, request(3, &[THIRD]), 12, allowed),
            Ok(())
        );
        assert_eq!(
            g.evaluate(&mut b, LIVE, request(4, &[SECOND]), 30, allowed),
            Ok(())
        );
    }

    #[test]
    fn single_use_keys_have_independent_expiries_and_no_partial_burns() {
        let (mut g, mut b) = setup();
        let r = request(1, &[FIRST]);
        assert_eq!(
            g.evaluate(&mut b, LIVE, request(0, &[FIRST]), 0, allowed),
            Err(Forbidden)
        );
        for (issued_at, expires_at) in [(-1, 5), (1, 5), (0, 0), (0, 101), (0, i64::MAX)] {
            assert_eq!(
                g.evaluate(
                    &mut b,
                    LIVE,
                    Request {
                        issued_at,
                        expires_at,
                        ..r
                    },
                    0,
                    allowed
                ),
                Err(InvalidTime)
            );
        }
        let short = Request { expires_at: 4, ..r };
        assert_eq!(g.evaluate(&mut b, LIVE, short, 0, allowed), Ok(()));
        assert_eq!(g.evaluate(&mut b, LIVE, r, 2, allowed), Err(Denial::Replay));
        let other = request(2, &[SECOND]);
        assert_eq!(g.evaluate(&mut b, LIVE, other, 2, allowed), Ok(()));
        assert_eq!(
            g.evaluate(&mut b, LIVE, short, 4, allowed),
            Err(InvalidTime)
        );
        assert_eq!(b.burns.len(), 1);
        assert_eq!(
            g.evaluate(&mut b, LIVE, other, 4, allowed),
            Err(Denial::Replay)
        );
        assert_eq!(
            g.evaluate(&mut b, LIVE, request(3, &[THIRD]), 4, allowed),
            Ok(())
        );
        let later = Request {
            issued_at: MAX_WINDOW_SECS,
            expires_at: MAX_WINDOW_SECS + 1,
            ..request(4, &[FIRST])
        };
        assert_eq!(
            g.evaluate(&mut b, LIVE, later, MAX_WINDOW_SECS + 4, allowed),
            Err(InvalidTime)
        );
        assert!(b.burns.is_empty() && b.charges.is_empty());
    }

    #[test]
    fn bounded_history_still_enforces_the_largest_window_after_rotation() {
        let limits = Limits {
            max_batch: MAX_ROWS,
            max_per_window: MAX_PENDING_PER_TENANT,
            max_per_domain: MAX_PENDING_PER_TENANT,
            window_secs: 1,
            cooldown_secs: 1,
            ..LIMITS
        };
        let policy = Policy { limits, ..POLICY };
        let mut b = TenantBudget::new(7, policy).unwrap();
        let mut g = Guard::new(BINDING).unwrap();
        let live = Live {
            policy: Some(policy),
            ..LIVE
        };
        for key in 1..=5 {
            let names: Vec<_> = (0..MAX_ROWS)
                .map(|n| format!("u{key}.{n}@one.example"))
                .collect();
            let emails: Vec<_> = names.iter().map(String::as_str).collect();
            assert_eq!(
                g.evaluate(&mut b, live, request(key, &emails), i64::from(key), allowed),
                Ok(())
            );
        }
        assert_eq!(b.charges.len(), MAX_PENDING_PER_TENANT);
        let wider = Live {
            policy: Some(Policy {
                limits: Limits {
                    window_secs: MAX_WINDOW_SECS,
                    ..limits
                },
                ..policy
            }),
            ..LIVE
        };
        assert_eq!(
            g.evaluate(&mut b, wider, request(6, &[FIRST]), 6, allowed),
            Err(Denial::RateLimited)
        );
        let now = MAX_WINDOW_SECS + 1;
        let fresh = Request {
            issued_at: now,
            expires_at: now + 1,
            ..request(6, &[FIRST])
        };
        assert_eq!(g.evaluate(&mut b, live, fresh, now, allowed), Ok(()));
        assert_eq!(b.charges.len(), 4 * MAX_ROWS + 1);
    }

    #[test]
    fn full_replay_ledger_reclaims_expired_keys_before_reserving() {
        let (mut g, mut b) = setup();
        for i in 0..MAX_PENDING_PER_TENANT {
            b.burns.push(Burn {
                key: Pin::new(Sha256::digest(i.to_be_bytes())),
                expires_at: if i == 0 { 1 } else { 3 },
            });
        }
        let r = request(1, &[FIRST]);
        assert_eq!(g.evaluate(&mut b, LIVE, r, 0, allowed), Err(Capacity));
        assert!(b.charges.is_empty());
        assert_eq!(g.evaluate(&mut b, LIVE, r, 1, allowed), Ok(()));
        assert_eq!(b.burns.len(), MAX_PENDING_PER_TENANT);
        assert_eq!(g.evaluate(&mut b, LIVE, r, 3, allowed), Err(Denial::Replay));
        assert_eq!(b.burns.len(), 1);
    }
}
