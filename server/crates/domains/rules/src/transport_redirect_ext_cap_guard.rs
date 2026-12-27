//! Offline admission for one complete, expanded transport redirect batch.
//! Serialize observations and retries per rule generation. Supply authoritative
//! domain inventories and resolved primary addresses, never header values.
//! The caller owns hop checks, durable fences and replay protection across
//! restarts, and atomic enqueue of the unchanged batch with its audit.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::rule_action_throttle::{
    MAX_DELIVERIES_PER_HOUR as MAX_REPLAYS, MAX_DELIVERIES_PER_TRIGGER as MAX_TARGETS,
    WINDOW_SECONDS,
};
pub use crate::sender_domain_guard::MAX_DOMAINS;
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::net::IpAddr;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

/// Exact names only. Keep the approved pins when suspending external
/// redirects. A zero external cap also permits only internal deliveries.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub internal_domains: &'a [&'a str],
    pub approved_domains: &'a [&'a str],
    pub max_targets: usize,
    pub max_external: usize,
    pub allow_external: bool,
}

/// Report matching terminal evidence even if policy or message data is missing.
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
    /// Server-issued digest identifying the delivery, stable across retries,
    /// actors and changes to the proposed targets.
    pub delivery_digest: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub source: &'a str,
    pub targets: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    pub targets: usize,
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
    TargetLimit,
    ExternalLimit,
    InvalidAddress,
    Loop,
    Duplicate,
    DomainDenied,
    Capacity,
    AuditFailed,
}

// The system column of admin-identity's private PERM_CLASSES. The parity
// test checks shared permissions as well as system-only permissions.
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
    domain: Option<i64>,
    direct: bool,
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
            // Multiple grants cannot prove the pipeline grant itself is
            // unrestricted by OU or scope set without a global grant.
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

fn listed(name: &str, pins: &[&str]) -> bool {
    pins.iter().any(|pin| name.eq_ignore_ascii_case(pin))
}

fn valid_domain(tenant: i64, name: &str) -> bool {
    // Reject IPv4 and mapped literals first. The shared DNS validator also
    // excludes IPv6 syntax and numeric aliases before applying the
    // url::Host::parse special-host grammar through authz.
    name.len() <= 253
        && !name
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_ipv4())
        && DomainPolicy::new(tenant, &[DomainRule::Exact(name)], &[], &[]).is_ok()
}

struct Floor<'a> {
    internal: Vec<&'a str>,
    approved: Vec<&'a str>,
    max_targets: usize,
    max_external: usize,
    allow_external: bool,
}

fn pins<'a>(tenant: i64, names: &[&'a str], excluded: &[&str]) -> Result<Vec<&'a str>, Denial> {
    if !(1..=MAX_DOMAINS).contains(&names.len()) {
        return Err(Denial::InvalidPolicy);
    }
    let mut result = Vec::new();
    result
        .try_reserve(names.len())
        .map_err(|_| Denial::Capacity)?;
    for &name in names {
        if !valid_domain(tenant, name) || listed(name, &result) || listed(name, excluded) {
            return Err(Denial::InvalidPolicy);
        }
        result.push(name);
    }
    Ok(result)
}

impl Floor<'_> {
    fn tighten(&mut self, live: Policy<'_>, ceiling: Policy<'_>) -> Result<(), Denial> {
        if live.binding != ceiling.binding
            || !(1..=ceiling.max_targets).contains(&live.max_targets)
            || live.max_external > ceiling.max_external
            || (live.allow_external && !ceiling.allow_external)
        {
            return Err(Denial::InvalidPolicy);
        }
        // The ceiling already contains validated, disjoint DNS names. Require
        // exact subsets within each class and check BOTH intersections before
        // changing either list or any scalar limit.
        for (names, allowed, held) in [
            (
                live.internal_domains,
                ceiling.internal_domains,
                &self.internal,
            ),
            (
                live.approved_domains,
                ceiling.approved_domains,
                &self.approved,
            ),
        ] {
            if names.len() > allowed.len() {
                return Err(Denial::InvalidPolicy);
            }
            for (i, &name) in names.iter().enumerate() {
                if name.len() > 253
                    || !listed(name, allowed)
                    || names
                        .iter()
                        .take(i)
                        .any(|prior| name.eq_ignore_ascii_case(prior))
                {
                    return Err(Denial::InvalidPolicy);
                }
            }
            if !held.iter().any(|name| listed(name, names)) {
                return Err(Denial::InvalidPolicy);
            }
        }
        self.internal
            .retain(|name| listed(name, live.internal_domains));
        self.approved
            .retain(|name| listed(name, live.approved_domains));
        self.max_targets = self.max_targets.min(live.max_targets);
        self.max_external = self.max_external.min(live.max_external);
        self.allow_external &= live.allow_external;
        Ok(())
    }
}

pub struct Guard<'a> {
    ceiling: Policy<'a>,
    held_floor: Floor<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    // Fixed window and monotone clock keep expiries in insertion order.
    deliveries: VecDeque<(CtOutput<Sha256>, i64)>,
}

impl<'a> Guard<'a> {
    pub fn new(ceiling: Policy<'a>) -> Result<Self, Denial> {
        let binding = ceiling.binding;
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_TARGETS).contains(&ceiling.max_targets) || ceiling.max_external > MAX_TARGETS {
            return Err(Denial::InvalidPolicy);
        }
        let internal = pins(binding.tenant_id, ceiling.internal_domains, &[])?;
        let approved = pins(binding.tenant_id, ceiling.approved_domains, &internal)?;
        Ok(Self {
            ceiling,
            held_floor: Floor {
                internal,
                approved,
                max_targets: ceiling.max_targets,
                max_external: ceiling.max_external,
                allow_external: ceiling.allow_external,
            },
            terminal: None,
            last_now: 0,
            deliveries: VecDeque::new(),
        })
    }

    /// Clockless. Only a stronger matching fence can replace a latched denial.
    /// Quarantine is transient and visible only after authorization.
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

    /// Reserve once per delivery in the rolling window. Supply Unix seconds
    /// and principals from one live admission. Return true from stage_audit
    /// only when the counts have been staged in the enqueue transaction.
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
                    domain: user.domain_id(),
                    direct: !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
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
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        // Only validated policy and time can change the floor or expire keys.
        // A tightening survives a denied message or a failed audit.
        self.held_floor.tighten(policy, self.ceiling)?;
        self.last_now = now;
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

impl Request<'_> {
    fn validate(self, held: &Floor<'_>) -> Result<Audit, Denial> {
        use Denial::*;
        if !(1..=held.max_targets).contains(&self.targets.len()) {
            return Err(TargetLimit);
        }
        let tenant = self.binding.tenant_id;
        if !listed(mailbox_domain(tenant, self.source)?, &held.internal) {
            return Err(DomainDenied);
        }
        let mut seen = HashSet::new();
        seen.try_reserve(self.targets.len()).map_err(|_| Capacity)?;
        let mut external = 0usize;
        for &address in self.targets {
            let domain = mailbox_domain(tenant, address)?;
            if address.eq_ignore_ascii_case(self.source) {
                return Err(Loop);
            }
            let mut key = String::new();
            key.try_reserve_exact(address.len()).map_err(|_| Capacity)?;
            key.push_str(address);
            key.make_ascii_lowercase();
            if !seen.insert(key) {
                return Err(Duplicate);
            }
            if !listed(domain, &held.internal) {
                if !held.allow_external || !listed(domain, &held.approved) {
                    return Err(DomainDenied);
                }
                external = external.checked_add(1).ok_or(ExternalLimit)?;
                if external > held.max_external {
                    return Err(ExternalLimit);
                }
            }
        }
        Ok(Audit {
            targets: seen.len(),
            external,
        })
    }
}

// Bare ASCII dot-atoms only. Reject invisible characters before case folding.
// Addresses are resolved primaries, so dots and plus tags remain significant.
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
        approved_domains: &["partner.test", "archive.test"],
        max_targets: 4,
        max_external: 2,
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
        source: "owner@home.test",
        targets: &["ops+case@Home.TEST", "case@PARTNER.test"],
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

    fn targets<'a>(addresses: &'a [&'a str]) -> Request<'a> {
        Request {
            targets: addresses,
            ..REQUEST
        }
    }

    const OTHER: Snapshot<'static> = Snapshot {
        delivery_digest: Some([2; 32]),
        ..LIVE
    };

    #[test]
    fn foreign_bindings_neither_observe_nor_disclose_fences() -> Result<(), Denial> {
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
            policy: None,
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
            assert_eq!(reserve(&mut g, stopped, foreign, -1), Err(InvalidBinding));
            g.observe(&LIVE)?;
            assert_eq!(
                reserve(
                    &mut g,
                    Snapshot {
                        quarantined: true,
                        ..LIVE
                    },
                    foreign,
                    0
                ),
                Err(InvalidBinding)
            );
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
    fn clockless_terminal_evidence_only_strengthens_before_auth() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let mut live = Snapshot {
            policy: None,
            revoked: true,
            ..LIVE
        };
        let mut disabled_first = Guard::new(POLICY)?;
        assert_eq!(
            disabled_first.observe(&Snapshot {
                disabled: true,
                ..LIVE
            }),
            Err(Disabled)
        );
        assert_eq!(disabled_first.observe(&live), Err(Disabled));
        for reason in [Revoked, Disabled, Compromised, Locked, Immutable, LegalHold] {
            match reason {
                Disabled => live.disabled = true,
                Compromised => live.compromised = true,
                Locked => live.locked = true,
                Immutable => live.immutable = true,
                LegalHold => live.legal_hold = true,
                _ => (),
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
    fn authorization_precedes_transient_state_and_untrusted_inputs() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let quarantined = Snapshot {
            quarantined: true,
            ..LIVE
        };
        for live in [
            quarantined,
            Snapshot {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            let request = Request {
                targets: &[],
                ..REQUEST
            };
            for now in [0, i64::MAX] {
                assert_eq!(
                    g.reserve_with(&live, request, now, |_| Err(Forbidden), |_| panic!()),
                    Err(Forbidden)
                );
            }
        }
        g.observe(&quarantined)?;
        assert_eq!(reserve(&mut g, quarantined, REQUEST, 2), Err(Quarantined));
        reserve(&mut g, LIVE, REQUEST, 0)?;
        assert_eq!(
            g.reserve_with(&LIVE, REQUEST, 0, |_| Err(Forbidden), |_| panic!()),
            Err(Forbidden)
        );
        Ok(())
    }

    #[test]
    fn exact_system_permission_set_and_direct_tenant_grant() -> Result<(), Denial> {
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
        access.require_direct_user(7)?;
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
                admin_scope: Some(8),
                ..access
            },
            Access {
                admin_scope: None,
                ..access
            },
            Access {
                global_pipeline: true,
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&set(&["security"])),
                ..access
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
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
        ] {
            assert_eq!(invalid.require_direct_user(7), Err(Forbidden));
        }
        Ok(())
    }

    #[test]
    fn count_each_external_recipient_and_audit_only_complete_batches() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for (addresses, denial) in [
            (&[][..], TargetLimit),
            (&["bad"; 5], TargetLimit),
            (
                &["a@partner.test", "b@partner.test", "c@archive.test"],
                ExternalLimit,
            ),
            (&["a@home.test", "A@HOME.TEST"], Duplicate),
            (&["b@partner.test", "B@PARTNER.test"], Duplicate),
            (&["OWNER@Home.test"], Loop),
            (&["a@home.test", "b@sub.partner.test"], DomainDenied),
            (&["a@notpartner.test"], DomainDenied),
            (&["a@partner.test.other.test"], DomainDenied),
        ] {
            assert_eq!(
                g.reserve_with(&LIVE, targets(addresses), 0, |_| Ok(()), |_| panic!()),
                Err(denial)
            );
        }
        let request = targets(&[
            "a@home.test",
            "b@branch.test",
            "a@partner.test",
            "a+tag@PARTNER.TEST",
        ]);
        let mut staged = None;
        g.reserve_with(
            &LIVE,
            request,
            0,
            |_| Ok(()),
            |audit| {
                staged = Some(audit);
                true
            },
        )?;
        assert_eq!(
            staged,
            Some(Audit {
                targets: 4,
                external: 2
            })
        );
        Ok(())
    }

    #[test]
    fn stale_policy_cannot_relax_any_floor_even_after_denial() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let tight = Policy {
            internal_domains: &["home.test"],
            approved_domains: &["PARTNER.test"],
            max_targets: 2,
            max_external: 1,
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(tight),
            ..LIVE
        };
        let two = targets(&["a@partner.test", "b@partner.test"]);
        assert_eq!(reserve(&mut g, live, two, 1), Err(ExternalLimit));
        assert_eq!(reserve(&mut g, LIVE, two, 2), Err(ExternalLimit));
        let three = targets(&["a@home.test", "b@home.test", "c@home.test"]);
        assert_eq!(reserve(&mut g, LIVE, three, 2), Err(TargetLimit));
        for removed in ["a@branch.test", "a@archive.test"] {
            assert_eq!(
                reserve(&mut g, LIVE, targets(&[removed]), 2),
                Err(DomainDenied)
            );
        }
        reserve(&mut g, LIVE, REQUEST, 2)?;
        let suspended = Snapshot {
            policy: Some(Policy {
                allow_external: false,
                ..POLICY
            }),
            ..OTHER
        };
        assert_eq!(reserve(&mut g, suspended, REQUEST, 3), Err(DomainDenied));
        assert_eq!(reserve(&mut g, OTHER, REQUEST, 3), Err(DomainDenied));
        reserve(&mut g, OTHER, targets(&["a@home.test"]), 3)
    }

    #[test]
    fn disjoint_intersections_preserve_pins_scalars_clock_and_replay() -> Result<(), Denial> {
        for external in [true, false] {
            let mut g = Guard::new(POLICY)?;
            let mut first = POLICY;
            let disjoint = Policy {
                internal_domains: &["branch.test"],
                approved_domains: &["archive.test"],
                max_targets: 1,
                max_external: 0,
                allow_external: false,
                ..POLICY
            };
            // Each policy separately fits the ceiling. Only one intersection
            // is empty. The other set must not lose its first pin either.
            if external {
                first.approved_domains = &["partner.test"];
            } else {
                first.internal_domains = &["home.test"];
            }
            reserve(
                &mut g,
                Snapshot {
                    policy: Some(first),
                    ..LIVE
                },
                REQUEST,
                0,
            )?;
            let live = Snapshot {
                policy: Some(disjoint),
                ..OTHER
            };
            assert_eq!(
                reserve(&mut g, live, REQUEST, WINDOW_SECONDS),
                Err(InvalidPolicy)
            );
            assert_eq!(g.last_now, 0);
            assert_eq!(g.deliveries.len(), 1);
            assert_eq!(reserve(&mut g, LIVE, REQUEST, 0), Err(Replay));
            reserve(&mut g, OTHER, REQUEST, 1)?;
        }
        Ok(())
    }

    #[test]
    fn invalid_clock_or_policy_cannot_poison_later_reservations() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        reserve(&mut g, LIVE, REQUEST, 1)?;
        let strict = Policy {
            max_external: 0,
            ..POLICY
        };
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let live = Snapshot {
                policy: Some(strict),
                ..OTHER
            };
            assert_eq!(reserve(&mut g, live, REQUEST, now), Err(InvalidClock));
        }
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    rule_id: 1,
                    ..BINDING
                },
                ..strict
            }),
            Some(Policy {
                max_targets: 0,
                ..strict
            }),
            Some(Policy {
                max_targets: 5,
                ..strict
            }),
            Some(Policy {
                max_external: 3,
                ..POLICY
            }),
            Some(Policy {
                approved_domains: &[],
                ..strict
            }),
            Some(Policy {
                approved_domains: &["partner.test", "PARTNER.TEST"],
                ..strict
            }),
            Some(Policy {
                approved_domains: &["partner.test", "unknown.test"],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["home.test", "partner.test"],
                ..strict
            }),
        ] {
            let live = Snapshot { policy, ..OTHER };
            assert_eq!(
                reserve(&mut g, live, REQUEST, MAX_UNIX_SECONDS),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(reserve(&mut g, LIVE, REQUEST, 1), Err(Replay));
        reserve(&mut g, OTHER, REQUEST, 1)
    }

    #[test]
    fn zero_cap_latches_and_only_blocks_external_redirects() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let live = Snapshot {
            policy: Some(Policy {
                max_external: 0,
                ..POLICY
            }),
            ..LIVE
        };
        reserve(&mut g, live, targets(&["ops@home.test"]), 0)?;
        assert_eq!(reserve(&mut g, OTHER, REQUEST, 0), Err(ExternalLimit));
        reserve(&mut g, OTHER, targets(&["ops@branch.test"]), 0)
    }

    #[test]
    fn replay_is_per_delivery_and_only_after_successful_audit() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for delivery_digest in [None, Some([0; 32])] {
            let live = Snapshot {
                delivery_digest,
                ..LIVE
            };
            assert_eq!(reserve(&mut g, live, REQUEST, 0), Err(InvalidDigest));
        }
        assert_eq!(
            g.reserve_with(&LIVE, REQUEST, 0, |_| Ok(()), |_| false),
            Err(AuditFailed)
        );
        reserve(&mut g, LIVE, REQUEST, 0)?;
        let changed = targets(&["other@partner.test"]);
        assert_eq!(reserve(&mut g, LIVE, changed, 1), Err(Replay));
        reserve(&mut g, OTHER, changed, 1)?;
        assert_eq!(
            reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS - 1),
            Err(Replay)
        );
        reserve(&mut g, LIVE, changed, WINDOW_SECONDS)?;
        assert_eq!(reserve(&mut g, OTHER, REQUEST, WINDOW_SECONDS), Err(Replay));
        reserve(&mut g, OTHER, REQUEST, WINDOW_SECONDS + 1)?;
        assert_eq!(g.deliveries.len(), 2);
        Ok(())
    }

    #[test]
    fn full_replay_cache_never_evicts_live_entries() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for id in 0..MAX_REPLAYS {
            let mut key = [3; 32];
            key[..size_of::<usize>()].copy_from_slice(&id.to_be_bytes());
            g.deliveries
                .push_back((CtOutput::new(key.into()), WINDOW_SECONDS));
        }
        assert_eq!(
            g.reserve_with(&LIVE, REQUEST, 1, |_| Ok(()), |_| panic!()),
            Err(Capacity)
        );
        reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS)?;
        assert_eq!(g.deliveries.len(), 1);
        Ok(())
    }

    #[test]
    fn invalid_ceilings_and_ambiguous_hosts_are_refused() {
        for policy in [
            Policy {
                max_targets: 0,
                ..POLICY
            },
            Policy {
                max_targets: usize::MAX,
                ..POLICY
            },
            Policy {
                max_external: usize::MAX,
                ..POLICY
            },
            Policy {
                internal_domains: &[],
                ..POLICY
            },
            Policy {
                approved_domains: &[],
                ..POLICY
            },
            Policy {
                approved_domains: &["a.test"; MAX_DOMAINS + 1],
                ..POLICY
            },
            Policy {
                approved_domains: &["Home.TEST"],
                ..POLICY
            },
            Policy {
                approved_domains: &["a.test", "A.test"],
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(policy), Err(InvalidPolicy)));
        }
        for host in [
            "127.1",
            "0x7f.0x1",
            "0177.0.0.1",
            "::ffff:127.0.0.1",
            "[::1]",
            "x.0x",
            "*.test",
            "a.test.",
            "a..test",
            "a%2etest",
            "xn--.test",
            "a.test:25",
            "-0.0",
        ] {
            assert!(matches!(
                Guard::new(Policy {
                    approved_domains: &[host],
                    ..POLICY
                }),
                Err(InvalidPolicy)
            ));
            assert!(matches!(
                mailbox_domain(7, &format!("a@{host}")),
                Err(InvalidAddress)
            ));
        }
    }

    #[test]
    fn reject_non_mailboxes_and_invisibles_before_normalization() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for address in [
            "",
            "a@@partner.test",
            ".a@partner.test",
            "a..b@partner.test",
            "a.@partner.test",
            "a@partner.test ",
            "Name <a@partner.test>",
            &format!("{}@partner.test", "a".repeat(65)),
            &"x".repeat(255),
        ] {
            assert_eq!(
                reserve(&mut g, LIVE, targets(&[address]), 0),
                Err(InvalidAddress)
            );
        }
        for c in [
            '\0',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let host = format!("part{c}ner.test");
            assert!(matches!(
                Guard::new(Policy {
                    approved_domains: &[&host],
                    ..POLICY
                }),
                Err(InvalidPolicy)
            ));
            for address in [format!("a{c}@partner.test"), format!("a@{host}")] {
                assert_eq!(
                    reserve(&mut g, LIVE, targets(&[&address]), 0),
                    Err(InvalidAddress)
                );
            }
        }
        Ok(())
    }
}
