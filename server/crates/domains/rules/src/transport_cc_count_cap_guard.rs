//! Offline admission for one complete, expanded transport delivery. Serialize
//! observations and retries across actors through one guard per rule generation.
//! Supply resolved primary mailboxes and trusted domain and delivery evidence.
//! The caller owns durable fences, cross-worker replay protection and atomic
//! enqueue of the unchanged batch with its count-only audit.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::rule_action_throttle::{
    MAX_DELIVERIES_PER_HOUR as MAX_REPLAYS, MAX_DELIVERIES_PER_TRIGGER as MAX_TOTAL_RCPTS,
    WINDOW_SECONDS,
};
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::net::IpAddr;

pub const TO: u8 = 1;
pub const CC: u8 = 2;
pub const BCC: u8 = 4;
pub const ALL_TIERS: u8 = TO | CC | BCC;
const BASIS_POINTS: usize = 10_000;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

/// Limits are inclusive. Only exact internal domains qualify, so removing
/// a domain can only increase the external count. A forbidden tier rejects
/// the entire batch, including when the remaining tiers would fit.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub internal_domains: &'a [&'a str],
    pub allowed_tiers: u8,
    pub max_total_rcpts: usize,
    pub max_external_rcpts: usize,
    /// External recipients divided by all recipients, in 0..=10_000.
    pub max_external_ratio_bps: usize,
    pub allow_external: bool,
}

/// Report terminal evidence even when the delivery or policy is unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy<'a>>,
    /// Server-issued identity, stable across actors, retries and tier changes.
    pub delivery_digest: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub to: &'a [&'a str],
    pub cc: &'a [&'a str],
    pub bcc: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    pub total: usize,
    pub external: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Disabled,
    Revoked,
    Forbidden,
    Quarantined,
    InvalidClock,
    InvalidPolicy,
    InvalidDigest,
    Replay,
    TotalLimit,
    TierDenied,
    InvalidAddress,
    Duplicate,
    ExternalLimit,
    ExternalRatio,
    Capacity,
    AuditFailed,
}

// System column of admin-identity's private PERM_CLASSES, pinned by a parity test.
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
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_pipeline: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        let [permission] = PIPELINE;
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.global_pipeline
            // An unrelated role could supply the unconfined grant.
            || self.roles != 1
            || !self.unconfined
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn listed(domain: &str, names: &[&str]) -> bool {
    names.iter().any(|name| domain.eq_ignore_ascii_case(name))
}

fn valid_domain(tenant: i64, name: &str) -> bool {
    // Exclude mapped IPs and IPv4 first. The shared validator rejects IPv6
    // syntax and numeric aliases and applies the URL special-host parser.
    name.len() <= 253
        && !name
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_ipv4())
        && DomainPolicy::new(tenant, &[DomainRule::Exact(name)], &[], &[]).is_ok()
}

struct Floor<'a> {
    internal_domains: Vec<&'a str>,
    allowed_tiers: u8,
    max_total_rcpts: usize,
    max_external_rcpts: usize,
    max_external_ratio_bps: usize,
    allow_external: bool,
}

impl Policy<'_> {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_TOTAL_RCPTS).contains(&self.max_total_rcpts)
            || self.max_external_rcpts > self.max_total_rcpts
            || self.max_external_ratio_bps > BASIS_POINTS
            || self.allowed_tiers == 0
            || self.allowed_tiers & !ALL_TIERS != 0
            || !(1..=MAX_DOMAINS).contains(&self.internal_domains.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (i, &domain) in self.internal_domains.iter().enumerate() {
            if domain.len() > 253
                || self
                    .internal_domains
                    .iter()
                    .take(i)
                    .any(|d| domain.eq_ignore_ascii_case(d))
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

impl Floor<'_> {
    fn tighten(&mut self, live: Policy<'_>, ceiling: Policy<'_>) -> Result<(), Denial> {
        live.validate()?;
        let tiers = self.allowed_tiers & live.allowed_tiers;
        // Every live name must be in the already validated ceiling. Check both
        // intersections before changing any part of the retained policy.
        if live.binding != ceiling.binding
            || live.max_total_rcpts > ceiling.max_total_rcpts
            || live.max_external_rcpts > ceiling.max_external_rcpts
            || live.max_external_ratio_bps > ceiling.max_external_ratio_bps
            || (live.allow_external && !ceiling.allow_external)
            || live.allowed_tiers & !ceiling.allowed_tiers != 0
            || tiers == 0
            || live.internal_domains.len() > ceiling.internal_domains.len()
            || live
                .internal_domains
                .iter()
                .any(|d| !listed(d, ceiling.internal_domains))
            || !self
                .internal_domains
                .iter()
                .any(|d| listed(d, live.internal_domains))
        {
            return Err(Denial::InvalidPolicy);
        }
        self.internal_domains
            .retain(|d| listed(d, live.internal_domains));
        self.allowed_tiers = tiers;
        self.max_total_rcpts = self.max_total_rcpts.min(live.max_total_rcpts);
        self.max_external_rcpts = self.max_external_rcpts.min(live.max_external_rcpts);
        self.max_external_ratio_bps = self.max_external_ratio_bps.min(live.max_external_ratio_bps);
        self.allow_external &= live.allow_external;
        Ok(())
    }
}

pub struct Guard<'a> {
    ceiling: Policy<'a>,
    held_floor: Floor<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    deliveries: VecDeque<(CtOutput<Sha256>, i64)>,
}

impl<'a> Guard<'a> {
    pub fn new(ceiling: Policy<'a>) -> Result<Self, Denial> {
        let binding = ceiling.binding;
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate()?;
        if ceiling
            .internal_domains
            .iter()
            .any(|d| !valid_domain(binding.tenant_id, d))
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut internal_domains = Vec::new();
        internal_domains
            .try_reserve(ceiling.internal_domains.len())
            .map_err(|_| Denial::Capacity)?;
        internal_domains.extend_from_slice(ceiling.internal_domains);
        Ok(Self {
            ceiling,
            held_floor: Floor {
                internal_domains,
                allowed_tiers: ceiling.allowed_tiers,
                max_total_rcpts: ceiling.max_total_rcpts,
                max_external_rcpts: ceiling.max_external_rcpts,
                max_external_ratio_bps: ceiling.max_external_ratio_bps,
                allow_external: ceiling.allow_external,
            },
            terminal: None,
            last_now: 0,
            deliveries: VecDeque::new(),
        })
    }

    /// Clockless, binding-local terminal evidence only. A stronger fence wins
    /// even if the old evidence disappears from subsequent snapshots.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.disabled, Denial::Disabled),
            (live.revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use principals from one live admission and server Unix seconds. Return
    /// true from stage_audit only after staging the counts in the enqueue transaction.
    pub fn reserve(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        stage_audit: impl FnOnce(Audit) -> bool,
    ) -> Result<(), Denial> {
        self.reserve_with(
            live,
            request,
            now,
            |tenant| {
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
                    global_pipeline: admin.global_any(&PIPELINE),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
                .require_direct_user(tenant)
            },
            stage_audit,
        )
    }

    fn reserve_with(
        &mut self,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
        stage_audit: impl FnOnce(Audit) -> bool,
    ) -> Result<(), Denial> {
        if request.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.ceiling.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expiry = now
            .checked_add(WINDOW_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        // Valid tightenings survive a rejected delivery or failed audit.
        self.held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?, self.ceiling)?;
        self.last_now = now;
        // A fixed window and monotone clock keep expiries in insertion order.
        while self.deliveries.front().is_some_and(|(_, end)| *end <= now) {
            self.deliveries.pop_front();
        }
        let key =
            CtOutput::<Sha256>::new(live.delivery_digest.ok_or(Denial::InvalidDigest)?.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        if self.deliveries.iter().any(|(prior, _)| prior == &key) {
            return Err(Denial::Replay);
        }
        let audit = request.validate(&self.held_floor)?;
        if self.deliveries.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.deliveries
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        if !stage_audit(audit) {
            return Err(Denial::AuditFailed);
        }
        self.deliveries.push_back((key, expiry));
        Ok(())
    }
}

// Bare ASCII dot-atoms only. Preserve dots and plus tags on resolved primaries.
fn mailbox_domain(tenant: i64, address: &str) -> Result<&str, Denial> {
    if address.len() > 254 {
        return Err(Denial::InvalidAddress);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
        || !valid_domain(tenant, domain)
    {
        return Err(Denial::InvalidAddress);
    }
    Ok(domain)
}

impl Request<'_> {
    fn validate(self, held: &Floor<'_>) -> Result<Audit, Denial> {
        use Denial::*;
        let total = self
            .to
            .len()
            .checked_add(self.cc.len())
            .and_then(|n| n.checked_add(self.bcc.len()))
            .ok_or(TotalLimit)?;
        if !(1..=held.max_total_rcpts).contains(&total) {
            return Err(TotalLimit);
        }
        let mut seen = HashSet::new();
        seen.try_reserve(total).map_err(|_| Capacity)?;
        let mut external = 0usize;
        for (tier, addresses) in [(TO, self.to), (CC, self.cc), (BCC, self.bcc)] {
            if !addresses.is_empty() && held.allowed_tiers & tier == 0 {
                return Err(TierDenied);
            }
            for &address in addresses {
                let domain = mailbox_domain(self.binding.tenant_id, address)?;
                let mut key = String::new();
                key.try_reserve_exact(address.len()).map_err(|_| Capacity)?;
                key.push_str(address);
                key.make_ascii_lowercase();
                if !seen.insert(key) {
                    return Err(Duplicate);
                }
                if !listed(domain, &held.internal_domains) {
                    external = external.checked_add(1).ok_or(ExternalLimit)?;
                    if !held.allow_external || external > held.max_external_rcpts {
                        return Err(ExternalLimit);
                    }
                }
            }
        }
        // Cross-multiply so even a fractional basis point over the cap fails.
        if external.checked_mul(BASIS_POINTS).ok_or(ExternalRatio)?
            > total
                .checked_mul(held.max_external_ratio_bps)
                .ok_or(ExternalRatio)?
        {
            return Err(ExternalRatio);
        }
        Ok(Audit { total, external })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 31,
        generation: Generation(2),
    };
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        internal_domains: &["Home.test", "branch.test"],
        allowed_tiers: ALL_TIERS,
        max_total_rcpts: 4,
        max_external_rcpts: 3,
        max_external_ratio_bps: 10_000,
        allow_external: true,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: Some(POLICY),
        delivery_digest: Some([1; 32]),
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        to: &["one@home.test"],
        cc: &["two@BRANCH.test"],
        bcc: &["three@other.test"],
    };

    fn reserve(
        g: &mut Guard<'_>,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.reserve_with(
            &live,
            request,
            now,
            |tenant| {
                assert_eq!(tenant, BINDING.tenant_id);
                Ok(())
            },
            |_| true,
        )
    }

    #[test]
    fn foreign_bindings_cannot_set_or_probe_fences() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                rule_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(Policy { binding, ..POLICY }),
                Err(InvalidBinding)
            ));
        }
        let stopped = Snapshot {
            legal_hold: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                rule_id: 32,
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
        ] {
            let mut g = Guard::new(POLICY)?;
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(
                g.observe(&Snapshot { binding, ..stopped }),
                Err(InvalidBinding)
            );
            for live in [
                stopped,
                Snapshot {
                    quarantined: true,
                    ..LIVE
                },
            ] {
                assert_eq!(
                    g.reserve_with(&live, foreign, -1, |_| panic!(), |_| panic!()),
                    Err(InvalidBinding)
                );
            }
            g.observe(&LIVE)?;
            assert_eq!(g.observe(&stopped), Err(LegalHold));
            assert_eq!(reserve(&mut g, LIVE, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                reserve(&mut g, Snapshot { binding, ..LIVE }, REQUEST, 0),
                Err(InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn terminal_priority_is_clockless_and_only_strengthens() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let mut live = Snapshot {
            policy: None,
            delivery_digest: None,
            quarantined: true,
            ..LIVE
        };
        for reason in [Revoked, Disabled, Compromised, Locked, Immutable, LegalHold] {
            match reason {
                Revoked => live.revoked = true,
                Disabled => live.disabled = true,
                Compromised => live.compromised = true,
                Locked => live.locked = true,
                Immutable => live.immutable = true,
                LegalHold => live.legal_hold = true,
                _ => unreachable!(),
            }
            assert_eq!(
                g.reserve_with(&live, REQUEST, i64::MAX, |_| panic!(), |_| panic!()),
                Err(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
            assert_eq!(Guard::new(POLICY)?.observe(&live), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn authorize_before_quarantine_clock_policy_replay_and_inventory() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let quarantine = Snapshot {
            quarantined: true,
            ..LIVE
        };
        let bad = Request {
            to: &["bad"],
            ..REQUEST
        };
        for live in [
            quarantine,
            Snapshot {
                policy: None,
                ..LIVE
            },
            Snapshot {
                delivery_digest: None,
                ..LIVE
            },
            LIVE,
        ] {
            for now in [1, i64::MAX] {
                assert_eq!(
                    g.reserve_with(&live, bad, now, |_| Err(Forbidden), |_| panic!()),
                    Err(Forbidden)
                );
            }
        }
        g.observe(&quarantine)?;
        assert_eq!(reserve(&mut g, quarantine, bad, -1), Err(Quarantined));
        reserve(&mut g, LIVE, REQUEST, 0)?;
        assert_eq!(
            g.reserve_with(&LIVE, REQUEST, 0, |_| Err(Forbidden), |_| panic!()),
            Err(Forbidden)
        );
        Ok(())
    }

    #[test]
    fn direct_single_role_session_and_exact_system_class() -> Result<(), Denial> {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .ok_or(Forbidden)?;
        let (table, _) = source.split_once("];").ok_or(Forbidden)?;
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .filter_map(|(name, _)| name.split('"').nth(1))
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
        let set = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let actor = ActorId::new(1).map_err(|_| Forbidden)?;
        let identity = (actor, Generation(9));
        let access = Access {
            user: identity,
            admin: identity,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global_pipeline: false,
            classes: Some(&set(&["system"])),
            permissions: &set(&PIPELINE),
        };
        Guard::new(POLICY)?.reserve_with(
            &LIVE,
            REQUEST,
            0,
            |tenant| access.require_direct_user(tenant),
            |_| true,
        )?;
        Access {
            permissions: &set(SYSTEM_PERMISSIONS),
            ..access
        }
        .require_direct_user(7)?;
        for invalid in [
            Access {
                direct: false,
                ..access
            },
            Access {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..access
            },
            Access {
                admin: (actor, Generation(3)),
                ..access
            },
            Access {
                admin: (ActorId::new(2).map_err(|_| Forbidden)?, identity.1),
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
                global_pipeline: true,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..access
            },
            Access {
                classes: Some(&set(&["security"])),
                ..access
            },
            Access {
                permissions: &set(&["users.read"]),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline", "users.impersonate"]),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline", "mail.security"]),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline", "unknown"]),
                ..access
            },
        ] {
            assert_eq!(invalid.require_direct_user(7), Err(Forbidden));
        }
        Ok(())
    }

    #[test]
    fn aggregate_counts_and_exact_external_fraction() -> Result<(), Denial> {
        let batch = Request {
            to: &["one@home.test", "new@sub.home.test"],
            ..REQUEST
        };
        let live = Snapshot {
            policy: Some(Policy {
                max_external_rcpts: 2,
                max_external_ratio_bps: 5000,
                ..POLICY
            }),
            ..LIVE
        };
        let mut g = Guard::new(POLICY)?;
        for request in [
            Request {
                to: &[],
                cc: &[],
                bcc: &[],
                ..REQUEST
            },
            Request {
                bcc: &["a@home.test", "b@home.test"],
                ..batch
            },
        ] {
            assert_eq!(reserve(&mut g, live, request, 0), Err(TotalLimit));
        }
        let over = Request {
            cc: &["other@home.test.evil"],
            ..batch
        };
        assert_eq!(reserve(&mut g, live, over, 0), Err(ExternalLimit));
        g.reserve_with(
            &live,
            batch,
            0,
            |_| Ok(()),
            |audit| {
                assert_eq!(
                    audit,
                    Audit {
                        total: 4,
                        external: 2
                    }
                );
                true
            },
        )?;
        for (bps, expected) in [(3333, Err(ExternalRatio)), (3334, Ok(()))] {
            let live = Snapshot {
                policy: Some(Policy {
                    max_external_ratio_bps: bps,
                    ..POLICY
                }),
                ..LIVE
            };
            assert_eq!(
                reserve(&mut Guard::new(POLICY)?, live, REQUEST, 0),
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn rejected_batch_still_tightens_each_limit_against_stale_policy() -> Result<(), Denial> {
        for (strict, expected) in [
            (
                Policy {
                    max_total_rcpts: 2,
                    max_external_rcpts: 2,
                    ..POLICY
                },
                TotalLimit,
            ),
            (
                Policy {
                    max_external_rcpts: 0,
                    ..POLICY
                },
                ExternalLimit,
            ),
            (
                Policy {
                    max_external_ratio_bps: 3333,
                    ..POLICY
                },
                ExternalRatio,
            ),
            (
                Policy {
                    allow_external: false,
                    ..POLICY
                },
                ExternalLimit,
            ),
            (
                Policy {
                    allowed_tiers: TO | CC,
                    ..POLICY
                },
                TierDenied,
            ),
            (
                Policy {
                    allowed_tiers: TO | BCC,
                    ..POLICY
                },
                TierDenied,
            ),
            (
                Policy {
                    allowed_tiers: CC | BCC,
                    ..POLICY
                },
                TierDenied,
            ),
            (
                Policy {
                    internal_domains: &["HOME.test"],
                    max_external_rcpts: 1,
                    ..POLICY
                },
                ExternalLimit,
            ),
        ] {
            let mut g = Guard::new(POLICY)?;
            let live = Snapshot {
                policy: Some(strict),
                ..LIVE
            };
            assert_eq!(reserve(&mut g, live, REQUEST, 0), Err(expected));
            assert_eq!(reserve(&mut g, LIVE, REQUEST, 1), Err(expected));
        }
        Ok(())
    }

    #[test]
    fn disjoint_intersection_is_atomic_even_at_replay_expiry() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let held = Policy {
            allowed_tiers: TO | CC,
            internal_domains: &["home.test"],
            ..POLICY
        };
        let request = Request {
            bcc: &[],
            ..REQUEST
        };
        reserve(
            &mut g,
            Snapshot {
                policy: Some(held),
                ..LIVE
            },
            request,
            0,
        )?;
        let strict = Policy {
            max_total_rcpts: 1,
            max_external_rcpts: 0,
            max_external_ratio_bps: 0,
            allow_external: false,
            ..POLICY
        };
        for policy in [
            Policy {
                allowed_tiers: BCC,
                ..strict
            },
            Policy {
                allowed_tiers: CC,
                internal_domains: &["branch.test"],
                ..strict
            },
        ] {
            Guard::new(policy)?;
            let live = Snapshot {
                policy: Some(policy),
                ..LIVE
            };
            assert_eq!(
                reserve(&mut g, live, request, WINDOW_SECONDS),
                Err(InvalidPolicy)
            );
            assert_eq!(reserve(&mut g, LIVE, request, 0), Err(Replay));
        }
        reserve(
            &mut g,
            Snapshot {
                delivery_digest: Some([2; 32]),
                ..LIVE
            },
            request,
            1,
        )?;
        // Overlapping tier sets narrow to their intersection.
        let live = Snapshot {
            policy: Some(Policy {
                allowed_tiers: CC | BCC,
                ..POLICY
            }),
            delivery_digest: Some([3; 32]),
            ..LIVE
        };
        assert_eq!(reserve(&mut g, live, request, 2), Err(TierDenied));
        reserve(&mut g, live, Request { to: &[], ..request }, 2)?;
        Ok(())
    }

    #[test]
    fn invalid_time_and_policy_cannot_advance_clock_or_poison_limits() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let strict = Policy {
            allow_external: false,
            ..POLICY
        };
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS + 1] {
            assert_eq!(
                reserve(
                    &mut g,
                    Snapshot {
                        policy: Some(strict),
                        ..LIVE
                    },
                    REQUEST,
                    now
                ),
                Err(InvalidClock)
            );
        }
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    rule_id: 32,
                    ..BINDING
                },
                ..strict
            }),
            Some(Policy {
                allowed_tiers: 0,
                ..strict
            }),
            Some(Policy {
                allowed_tiers: 8,
                ..strict
            }),
            Some(Policy {
                max_total_rcpts: 0,
                max_external_rcpts: 0,
                ..strict
            }),
            Some(Policy {
                max_total_rcpts: 5,
                ..strict
            }),
            Some(Policy {
                max_external_rcpts: 4,
                ..strict
            }),
            Some(Policy {
                max_external_ratio_bps: 10_001,
                ..strict
            }),
            Some(Policy {
                internal_domains: &[],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["home.test", "HOME.TEST"],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["home.test", "other.test"],
                ..strict
            }),
        ] {
            assert_eq!(
                reserve(&mut g, Snapshot { policy, ..LIVE }, REQUEST, 50),
                Err(InvalidPolicy)
            );
        }
        reserve(&mut g, LIVE, REQUEST, 1)?;
        assert_eq!(reserve(&mut g, LIVE, REQUEST, 0), Err(InvalidClock));
        for policy in [
            Policy {
                max_total_rcpts: MAX_TOTAL_RCPTS + 1,
                ..POLICY
            },
            Policy {
                max_external_rcpts: 5,
                ..POLICY
            },
            Policy {
                internal_domains: &["bad..test"],
                ..POLICY
            },
            Policy {
                internal_domains: &["home.test"; MAX_DOMAINS + 1],
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(policy), Err(InvalidPolicy)));
        }
        Ok(())
    }

    #[test]
    fn duplicates_and_invisible_or_malformed_addresses_reject_the_batch() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for request in [
            Request {
                cc: &["ONE@HOME.test"],
                ..REQUEST
            },
            Request {
                bcc: &["Two@branch.TEST"],
                ..REQUEST
            },
            Request {
                bcc: &["x@home.test", "X@HOME.TEST"],
                ..REQUEST
            },
        ] {
            assert_eq!(reserve(&mut g, LIVE, request, 0), Err(Duplicate));
        }
        let mut reject = |address: &str| {
            let request = Request {
                bcc: &[address],
                ..REQUEST
            };
            assert_eq!(reserve(&mut g, LIVE, request, 0), Err(InvalidAddress));
        };
        for address in [
            "",
            "@home.test",
            "x@@home.test",
            "a..b@home.test",
            "x@-home.test",
            "x@home.test.",
            "x@home.0xff",
            "x@xn--.test",
            "x@[::1]",
            "x@127.1",
            "x@::ffff:192.0.2.1",
            "x@home.test:80",
            "x@home.test\r\n",
        ] {
            reject(address);
        }
        reject(&format!("{}@home.test", "x".repeat(65)));
        reject(&"a".repeat(255));
        for ch in [
            ' ',
            '\t',
            '\u{000c}',
            '\u{00a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202f}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            reject(&format!("a{ch}b@home.test"));
            reject(&format!("x@ho{ch}me.test"));
        }
        reserve(&mut g, LIVE, REQUEST, 0)
    }

    #[test]
    fn audit_failure_and_bad_keys_do_not_consume_replays() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for delivery_digest in [None, Some([0; 32])] {
            assert_eq!(
                reserve(
                    &mut g,
                    Snapshot {
                        delivery_digest,
                        ..LIVE
                    },
                    REQUEST,
                    0
                ),
                Err(InvalidDigest)
            );
        }
        assert_eq!(
            g.reserve_with(&LIVE, REQUEST, 0, |_| Ok(()), |_| false),
            Err(AuditFailed)
        );
        reserve(&mut g, LIVE, REQUEST, 0)?;
        let other = Snapshot {
            delivery_digest: Some([2; 32]),
            ..LIVE
        };
        reserve(&mut g, other, REQUEST, 1)?;
        let changed = Request {
            bcc: &[],
            ..REQUEST
        };
        assert_eq!(
            reserve(&mut g, LIVE, changed, WINDOW_SECONDS - 1),
            Err(Replay)
        );
        reserve(&mut g, LIVE, changed, WINDOW_SECONDS)?;
        assert_eq!(reserve(&mut g, other, REQUEST, WINDOW_SECONDS), Err(Replay));
        reserve(&mut g, other, REQUEST, WINDOW_SECONDS + 1)?;
        assert_eq!(g.deliveries.len(), 2);
        Ok(())
    }

    #[test]
    fn full_replay_cache_reclaims_only_expired_keys_before_audit() -> Result<(), Denial> {
        use sha2::Digest as _;
        let mut g = Guard::new(POLICY)?;
        // Seed the queue directly to avoid quadratic setup.
        for index in 0..MAX_REPLAYS {
            let key = CtOutput::new(Sha256::digest(index.to_be_bytes()));
            let expiry = if index == 0 {
                WINDOW_SECONDS
            } else {
                WINDOW_SECONDS + 1
            };
            g.deliveries.push_back((key, expiry));
        }
        assert_eq!(
            g.reserve_with(&LIVE, REQUEST, WINDOW_SECONDS - 1, |_| Ok(()), |_| panic!()),
            Err(Capacity)
        );
        reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS)?;
        assert_eq!(g.deliveries.len(), MAX_REPLAYS);
        assert_eq!(
            reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS + 1),
            Err(Replay)
        );
        assert_eq!(g.deliveries.len(), 1);
        Ok(())
    }

    #[test]
    fn blind_only_batch_at_hard_limit_never_truncates() -> Result<(), Denial> {
        let policy = Policy {
            allowed_tiers: BCC,
            max_total_rcpts: MAX_TOTAL_RCPTS,
            max_external_rcpts: 0,
            max_external_ratio_bps: 0,
            ..POLICY
        };
        let mut g = Guard::new(policy)?;
        let live = Snapshot {
            policy: Some(policy),
            ..LIVE
        };
        let addresses: Vec<_> = (0..MAX_TOTAL_RCPTS)
            .map(|i| format!("mail+{i}@home.test"))
            .collect();
        let bcc: Vec<_> = addresses.iter().map(String::as_str).collect();
        let request = Request {
            to: &[],
            cc: &[],
            bcc: &bcc,
            ..REQUEST
        };
        assert_eq!(
            reserve(
                &mut g,
                live,
                Request {
                    cc: &["extra@home.test"],
                    ..request
                },
                0
            ),
            Err(TotalLimit)
        );
        g.reserve_with(
            &live,
            request,
            0,
            |_| Ok(()),
            |audit| {
                assert_eq!(
                    audit,
                    Audit {
                        total: MAX_TOTAL_RCPTS,
                        external: 0
                    }
                );
                true
            },
        )
    }
}
