//! Offline admission for all hidden copies of one transport rule invocation.
//! Serialize all actors and retries through one guard per rule generation.
//! Supply trusted envelope history and resolved primary mailboxes after alias
//! and group expansion. Never take pins, replay keys or history from headers.
//! The caller owns durable fences, replay protection across restarts and the
//! transaction that commits the audit and the complete batch together.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::rule_action_throttle::{
    MAX_DELIVERIES_PER_HOUR as MAX_REPLAYS, MAX_DELIVERIES_PER_TRIGGER as MAX_BCC, MAX_HOPS,
    WINDOW_SECONDS,
};
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
pub use crate::transport_redirect_hop_cap_guard::Hop;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet, VecDeque};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

/// Exact DNS names only. The live policy can remove pins, lower the combined
/// cap or ban external copies. A new generation is required to undo a restriction.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub internal_domains: &'a [&'a str],
    pub pinned_external_domains: &'a [&'a str],
    pub max_bcc: usize,
    pub ban_external_bcc: bool,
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
pub enum Target<'a> {
    Bcc(&'a str),
    Copy(&'a str),
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub source: &'a str,
    /// Complete branch history. Only an original delivery has Some(&[]).
    pub previous: Option<&'a [Hop<'a>]>,
    pub targets: &'a [Target<'a>],
}

/// The only success metadata passed to the audit writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    pub bcc: usize,
    pub copies: usize,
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
    InvalidAddress,
    InvalidTrace,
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
    // DNS only. The shared validator excludes literals and every numeric
    // ending before applying the url::Host::parse grammar through authz.
    DomainPolicy::new(tenant, &[DomainRule::Exact(name)], &[], &[]).is_ok()
}

impl Policy<'_> {
    // Live names must match the already validated ceiling in the same
    // category. A subset cannot reclassify an external pin as internal.
    fn validate_against(self, ceiling: Self) -> Result<(), Denial> {
        if self.binding != ceiling.binding
            || !(1..=ceiling.max_bcc).contains(&self.max_bcc)
            || (ceiling.ban_external_bcc && !self.ban_external_bcc)
            || self.internal_domains.is_empty()
        {
            return Err(Denial::InvalidPolicy);
        }
        for (pins, allowed) in [
            (self.internal_domains, ceiling.internal_domains),
            (
                self.pinned_external_domains,
                ceiling.pinned_external_domains,
            ),
        ] {
            if pins.len() > allowed.len() {
                return Err(Denial::InvalidPolicy);
            }
            for (index, &name) in pins.iter().enumerate() {
                if name.len() > 253
                    || !listed(name, allowed)
                    || pins
                        .iter()
                        .take(index)
                        .any(|prior| name.eq_ignore_ascii_case(prior))
                {
                    return Err(Denial::InvalidPolicy);
                }
            }
        }
        Ok(())
    }
}

struct Restrictions<'a> {
    internal: Vec<&'a str>,
    external: Vec<&'a str>,
    max_bcc: usize,
    ban_external_bcc: bool,
}

pub struct Guard<'a> {
    ceiling: Policy<'a>,
    held_floor: Restrictions<'a>,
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
        if !(1..=MAX_BCC).contains(&ceiling.max_bcc) || ceiling.internal_domains.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        let pins = |names: &[&'a str], excluded: &[&str]| -> Result<Vec<&'a str>, Denial> {
            if names.len() > MAX_DOMAINS {
                return Err(Denial::InvalidPolicy);
            }
            let mut result = Vec::new();
            result
                .try_reserve(names.len())
                .map_err(|_| Denial::Capacity)?;
            for &name in names {
                if !valid_domain(binding.tenant_id, name)
                    || listed(name, &result)
                    || listed(name, excluded)
                {
                    return Err(Denial::InvalidPolicy);
                }
                result.push(name);
            }
            Ok(result)
        };
        let internal = pins(ceiling.internal_domains, &[])?;
        let external = pins(ceiling.pinned_external_domains, &internal)?;
        Ok(Self {
            ceiling,
            held_floor: Restrictions {
                internal,
                external,
                max_bcc: ceiling.max_bcc,
                ban_external_bcc: ceiling.ban_external_bcc,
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
        policy.validate_against(self.ceiling)?;
        if !self
            .held_floor
            .internal
            .iter()
            .any(|name| listed(name, policy.internal_domains))
        {
            return Err(Denial::InvalidPolicy);
        }

        // A valid tightening survives a denied batch. Invalid policy or time
        // cannot change the floor, advance the clock or evict replay keys.
        let held = &mut self.held_floor;
        held.max_bcc = held.max_bcc.min(policy.max_bcc);
        held.ban_external_bcc |= policy.ban_external_bcc;
        held.internal
            .retain(|name| listed(name, policy.internal_domains));
        held.external
            .retain(|name| listed(name, policy.pinned_external_domains));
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
        let audit = request.validate(held)?;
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

// Bare ASCII dot-atoms only. Reject invisible characters before case folding.
// Addresses are resolved primaries, so dots and plus tags remain significant.
fn mailbox(tenant: i64, address: &str) -> Result<(&str, String), Denial> {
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
    let mut key = String::new();
    key.try_reserve_exact(address.len())
        .map_err(|_| Denial::Capacity)?;
    key.push_str(address);
    key.make_ascii_lowercase();
    Ok((domain, key))
}

impl Request<'_> {
    fn validate(self, held: &Restrictions<'_>) -> Result<Audit, Denial> {
        use Denial::*;
        if !(1..=held.max_bcc).contains(&self.targets.len()) {
            return Err(TargetLimit);
        }
        let previous = self
            .previous
            .filter(|hops| hops.len() < MAX_HOPS)
            .ok_or(InvalidTrace)?;
        let tenant = self.binding.tenant_id;
        let (domain, source) = mailbox(tenant, self.source)?;
        if !listed(domain, &held.internal) {
            return Err(DomainDenied);
        }
        let mut history = HashSet::new();
        history
            .try_reserve(previous.len().checked_add(1).ok_or(Capacity)?)
            .map_err(|_| Capacity)?;
        history.insert(source);
        for (index, hop) in previous.iter().enumerate() {
            if hop.rule_id <= 0 {
                return Err(InvalidTrace);
            }
            if hop.rule_id == self.binding.rule_id
                || previous
                    .iter()
                    .take(index)
                    .any(|prior| prior.rule_id == hop.rule_id)
                || !history.insert(mailbox(tenant, hop.source)?.1)
            {
                return Err(Loop);
            }
        }
        let mut seen = HashSet::new();
        seen.try_reserve(self.targets.len()).map_err(|_| Capacity)?;
        let mut audit = Audit {
            bcc: 0,
            copies: 0,
            external: 0,
        };
        for &target in self.targets {
            let (address, count) = match target {
                Target::Bcc(address) => (address, &mut audit.bcc),
                Target::Copy(address) => (address, &mut audit.copies),
            };
            let (domain, key) = mailbox(tenant, address)?;
            if history.contains(&key) {
                return Err(Loop);
            }
            if !seen.insert(key) {
                return Err(Duplicate);
            }
            *count = count.checked_add(1).ok_or(TargetLimit)?;
            if !listed(domain, &held.internal) {
                if held.ban_external_bcc || !listed(domain, &held.external) {
                    return Err(DomainDenied);
                }
                audit.external = audit.external.checked_add(1).ok_or(TargetLimit)?;
            }
        }
        Ok(audit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Target::{Bcc, Copy};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 31,
        generation: Generation(2),
    };
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        internal_domains: &["Home.test", "branch.test"],
        pinned_external_domains: &["partner.test"],
        max_bcc: 2,
        ban_external_bcc: false,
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
        previous: Some(&[]),
        targets: &[Bcc("ops+case@Home.TEST"), Copy("case@PARTNER.test")],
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
                previous: None,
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
    fn invalid_policies_and_clocks_cannot_poison_guard() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let strict = Policy {
            max_bcc: 1,
            ban_external_bcc: true,
            ..POLICY
        };
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    generation: Generation(0),
                    ..BINDING
                },
                ..strict
            }),
            Some(Policy {
                max_bcc: 0,
                ..strict
            }),
            Some(Policy {
                max_bcc: 3,
                ..strict
            }),
            Some(Policy {
                max_bcc: usize::MAX,
                ..strict
            }),
            Some(Policy {
                internal_domains: &[],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["home.test", "HOME.test"],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["partner.test"],
                ..strict
            }),
            Some(Policy {
                pinned_external_domains: &["new.test"],
                ..strict
            }),
        ] {
            assert_eq!(
                reserve(
                    &mut g,
                    Snapshot { policy, ..LIVE },
                    REQUEST,
                    MAX_UNIX_SECONDS
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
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
        reserve(&mut g, LIVE, REQUEST, 1)?;
        assert_eq!(reserve(&mut g, LIVE, REQUEST, 0), Err(InvalidClock));
        assert_eq!(reserve(&mut g, LIVE, REQUEST, i64::MAX), Err(InvalidClock));
        assert_eq!(reserve(&mut g, LIVE, REQUEST, 1), Err(Replay));
        Ok(())
    }

    #[test]
    fn caps_are_inclusive_and_never_clamped_or_split() -> Result<(), Denial> {
        for max_bcc in [0, MAX_BCC + 1, usize::MAX] {
            assert!(matches!(
                Guard::new(Policy { max_bcc, ..POLICY }),
                Err(InvalidPolicy)
            ));
        }
        let policy = Policy {
            max_bcc: MAX_BCC,
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(policy),
            ..LIVE
        };
        let mut g = Guard::new(policy)?;
        for targets in [&[][..], &[Copy("a@home.test"); MAX_BCC + 1]] {
            assert_eq!(
                reserve(&mut g, live, Request { targets, ..REQUEST }, 0),
                Err(TargetLimit)
            );
        }
        let addresses: Vec<_> = (0..MAX_BCC).map(|i| format!("case{i}@home.test")).collect();
        let targets: Vec<_> = addresses.iter().map(|name| Bcc(name)).collect();
        reserve(
            &mut g,
            live,
            Request {
                targets: &targets,
                ..REQUEST
            },
            0,
        )?;
        Ok(())
    }

    #[test]
    fn validated_floor_survives_failed_batch_and_rejects_copy_bypass() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let policy = Policy {
            max_bcc: 1,
            ban_external_bcc: true,
            ..POLICY
        };
        assert_eq!(
            reserve(
                &mut g,
                Snapshot {
                    policy: Some(policy),
                    ..LIVE
                },
                REQUEST,
                0
            ),
            Err(TargetLimit)
        );
        assert_eq!(reserve(&mut g, LIVE, REQUEST, 0), Err(TargetLimit));
        for target in [Bcc("case@partner.test"), Copy("case@partner.test")] {
            assert_eq!(
                reserve(
                    &mut g,
                    LIVE,
                    Request {
                        targets: &[target],
                        ..REQUEST
                    },
                    0
                ),
                Err(DomainDenied)
            );
        }
        reserve(
            &mut g,
            LIVE,
            Request {
                targets: &[Copy("case@branch.test")],
                ..REQUEST
            },
            0,
        )?;
        Ok(())
    }

    #[test]
    fn pins_are_exact_disjoint_and_cannot_be_restored() -> Result<(), Denial> {
        for internal_domains in [
            &["home.test", "HOME.test"][..],
            &["partner.test"],
            &["*.home.test"],
            &["home.test."],
            &["192.0.2.1"],
            &["0x7f.1"],
            &["host.0x12"],
            &["[::ffff:192.0.2.1]"],
            &["xn--.test"],
            &["home.test"; MAX_DOMAINS + 1],
        ] {
            assert!(matches!(
                Guard::new(Policy {
                    internal_domains,
                    ..POLICY
                }),
                Err(InvalidPolicy)
            ));
        }
        let mut g = Guard::new(POLICY)?;
        for name in [
            "x@sub.home.test",
            "x@home.test.evil",
            "x@sub.partner.test",
            "x@evilpartner.test",
        ] {
            assert_eq!(
                reserve(
                    &mut g,
                    LIVE,
                    Request {
                        targets: &[Bcc(name)],
                        ..REQUEST
                    },
                    0
                ),
                Err(DomainDenied)
            );
        }
        let policy = Policy {
            internal_domains: &["HOME.test"],
            pinned_external_domains: &[],
            ..POLICY
        };
        assert_eq!(
            reserve(
                &mut g,
                Snapshot {
                    policy: Some(policy),
                    ..LIVE
                },
                REQUEST,
                0
            ),
            Err(DomainDenied)
        );
        for name in ["x@branch.test", "x@partner.test"] {
            assert_eq!(
                reserve(
                    &mut g,
                    LIVE,
                    Request {
                        targets: &[Copy(name)],
                        ..REQUEST
                    },
                    0
                ),
                Err(DomainDenied)
            );
        }
        Ok(())
    }

    #[test]
    fn duplicate_and_loop_detection_covers_the_entire_branch() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        const HOP: Hop<'static> = Hop {
            rule_id: 3,
            source: "prior@home.test",
        };
        for (request, denial) in [
            (
                Request {
                    targets: &[Bcc("one@home.test"), Copy("ONE@HOME.TEST")],
                    ..REQUEST
                },
                Duplicate,
            ),
            (
                Request {
                    targets: &[Copy("Owner@HOME.test")],
                    ..REQUEST
                },
                Loop,
            ),
            (
                Request {
                    previous: Some(&[HOP]),
                    targets: &[Bcc("PRIOR@home.test")],
                    ..REQUEST
                },
                Loop,
            ),
            (
                Request {
                    previous: Some(&[Hop {
                        rule_id: BINDING.rule_id,
                        ..HOP
                    }]),
                    ..REQUEST
                },
                Loop,
            ),
            (
                Request {
                    previous: Some(&[HOP, HOP]),
                    ..REQUEST
                },
                Loop,
            ),
            (
                Request {
                    previous: None,
                    ..REQUEST
                },
                InvalidTrace,
            ),
            (
                Request {
                    previous: Some(&[HOP; MAX_HOPS]),
                    ..REQUEST
                },
                InvalidTrace,
            ),
            (
                Request {
                    source: "owner@partner.test",
                    ..REQUEST
                },
                DomainDenied,
            ),
        ] {
            assert_eq!(
                g.reserve_with(&LIVE, request, 0, |_| Ok(()), |_| panic!()),
                Err(denial)
            );
        }
        reserve(&mut g, LIVE, REQUEST, 0)?;
        Ok(())
    }

    #[test]
    fn rejects_controls_invisibles_and_non_mailboxes() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            ' ',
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
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            for address in [format!("a{c}b@home.test"), format!("ab@home{c}.test")] {
                let request = Request {
                    targets: &[Bcc(&address)],
                    ..REQUEST
                };
                assert_eq!(reserve(&mut g, LIVE, request, 0), Err(InvalidAddress));
            }
        }
        for address in [
            "",
            "@home.test",
            "a@b@home.test",
            "a..b@home.test",
            "a@home.test.",
            "a@127.1",
            "a@home.test:25",
            &format!("{}@home.test", "x".repeat(65)),
            &"x".repeat(255),
        ] {
            let request = Request {
                targets: &[Copy(address)],
                ..REQUEST
            };
            assert_eq!(reserve(&mut g, LIVE, request, 0), Err(InvalidAddress));
        }
        Ok(())
    }

    #[test]
    fn audit_is_counts_only_and_failure_does_not_consume_key() -> Result<(), Denial> {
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
            g.reserve_with(
                &LIVE,
                REQUEST,
                0,
                |_| Ok(()),
                |audit| {
                    assert_eq!(
                        format!("{audit:?}"),
                        "Audit { bcc: 1, copies: 1, external: 1 }"
                    );
                    false
                }
            ),
            Err(AuditFailed)
        );
        reserve(&mut g, LIVE, REQUEST, 0)?;
        let changed = Request {
            targets: &[Bcc("other@home.test")],
            ..REQUEST
        };
        assert_eq!(
            g.reserve_with(&LIVE, changed, 0, |_| Ok(()), |_| panic!()),
            Err(Replay)
        );
        Ok(())
    }

    #[test]
    fn replay_is_per_delivery_and_expires_at_the_boundary() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let other = Snapshot {
            delivery_digest: Some([2; 32]),
            ..LIVE
        };
        reserve(&mut g, LIVE, REQUEST, 0)?;
        reserve(&mut g, other, REQUEST, 1)?;
        assert_eq!(
            reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS - 1),
            Err(Replay)
        );
        reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS)?;
        assert_eq!(reserve(&mut g, other, REQUEST, WINDOW_SECONDS), Err(Replay));
        reserve(&mut g, other, REQUEST, WINDOW_SECONDS + 1)?;
        assert_eq!(g.deliveries.len(), 2);
        Ok(())
    }

    #[test]
    fn full_cache_reclaims_only_expired_keys_before_admission() -> Result<(), Denial> {
        use sha2::Digest as _;
        let mut g = Guard::new(POLICY)?;
        // Seed distinct entries directly to avoid a quadratic setup.
        for i in 1..=MAX_REPLAYS {
            let key = CtOutput::new(Sha256::digest(i.to_be_bytes()));
            let expiry = if i == 1 {
                WINDOW_SECONDS - 1
            } else {
                WINDOW_SECONDS
            };
            g.deliveries.push_back((key, expiry));
        }
        assert_eq!(
            g.reserve_with(&LIVE, REQUEST, 0, |_| Ok(()), |_| panic!()),
            Err(Capacity)
        );
        reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS - 1)?;
        assert_eq!(g.deliveries.len(), MAX_REPLAYS);
        assert_eq!(reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS), Err(Replay));
        assert_eq!(g.deliveries.len(), 1);
        Ok(())
    }

    #[test]
    fn disjoint_internal_domains_reject_without_wedging_floor_or_clock() -> Result<(), Denial> {
        let ceiling = PolicySpec {
            internal_domains: &["home.test", "branch.test"],
            ..POLICY
        };
        let home_only = PolicySpec {
            internal_domains: &["home.test"],
            ..ceiling
        };
        let branch_only = PolicySpec {
            internal_domains: &["branch.test"],
            ..ceiling
        };
        let mut g = Guard::new(ceiling)?;
        reserve(
            &mut g,
            Snapshot {
                policy: Some(home_only),
                ..LIVE
            },
            REQUEST,
            5,
        )?;
        let before_internal = g.held_floor.internal.clone();
        let before_now = g.last_now;
        assert_eq!(
            reserve(
                &mut g,
                Snapshot {
                    policy: Some(branch_only),
                    delivery_digest: Some([9; 32]),
                    ..LIVE
                },
                REQUEST,
                10,
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(g.held_floor.internal, before_internal);
        assert_eq!(g.last_now, before_now);
        reserve(
            &mut g,
            Snapshot {
                policy: Some(ceiling),
                delivery_digest: Some([10; 32]),
                ..LIVE
            },
            REQUEST,
            6,
        )?;
        Ok(())
    }
}
