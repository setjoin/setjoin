//! Preflight a redirect or auto-forward before enqueue. Keep one guard per
//! trusted rule generation across attempts. Supply current server policy,
//! complete branch history and resolved primary envelope addresses. Headers
//! may veto a delivery but never establish authority or replace history.
//! The caller owns durable fences, rule authorization and atomic delivery.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::header_stamp_guard::{MAX_HEADERS, MAX_HEADER_BYTES, MAX_LINE_BYTES};
pub use crate::rule_action_throttle::{MAX_DELIVERIES_PER_TRIGGER as MAX_TARGETS, MAX_HOPS};
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

/// Match the SMTP loop breaker's default.
pub const MAX_RECEIVED_HOPS: usize = 30;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

/// Both ceilings are inclusive of the proposed hop. Tightenings, including
/// an external block, remain effective for the rest of this generation.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_received_hops: usize,
    pub max_forward_hops: usize,
    pub allow_external: bool,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Verified, exact lowercase DNS names from the current tenant directory.
    pub internal_domains: &'a [&'a str],
    pub limits: Limits,
}

/// Report terminal evidence even when the policy cannot be read.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub disabled: bool,
    pub revoked: bool,
    pub policy: Option<Policy<'a>>,
}

/// One completed hop on the same tenant branch, independent of message headers.
#[derive(Clone, Copy)]
pub struct Hop<'a> {
    pub rule_id: i64,
    pub priority: u8,
    pub forwarder: &'a str,
}

#[derive(Clone, Copy)]
pub struct Forward<'a> {
    pub binding: Binding,
    pub priority: u8,
    pub source: &'a str,
    pub destinations: &'a [&'a str],
    /// Only a verified original has Some(&[]). Use None for incomplete history.
    pub previous: Option<&'a [Hop<'a>]>,
    /// Complete unfolded fields before adding this hop. Preserve duplicates.
    pub headers: &'a [(&'a str, &'a str)],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Disabled,
    Revoked,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    InvalidTrace,
    InvalidHeaders,
    DuplicateHeader,
    LoopMarker,
    ReceivedLimit,
    ForwardLimit,
    InvalidAddress,
    InvalidSource,
    TargetLimit,
    Cycle,
    ExternalBlocked,
    Capacity,
}

// Private projection of the sealed principals from one live admission.
#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        // PERM_CLASSES assigns mail.pipeline exclusively to system.
        let [permission] = PIPELINE;
        let expected = "system";
        if self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.contains("users.impersonate")
            || !self.permissions.contains(permission)
            // An unrelated unrestricted role cannot widen an OU-only grant.
            || ((self.admin_scope.is_none() || self.roles > 1) && !global_any(&PIPELINE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Only counters, flags and the rule binding survive a check.
pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Limits,
    last_now: Option<i64>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Limits {
                max_received_hops: MAX_RECEIVED_HOPS,
                max_forward_hops: MAX_HOPS,
                allow_external: true,
            },
            last_now: None,
        })
    }

    /// Clockless and independent of actor eligibility. Revocation supersedes
    /// disablement. Neither can be cleared within this generation.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if live.revoked {
            self.terminal = Some(Denial::Revoked);
        } else if live.disabled && self.terminal.is_none() {
            self.terminal = Some(Denial::Disabled);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Check the entire expanded batch with fresh principals and Unix seconds.
    /// On success append the current rule, priority and source to every branch.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        forward: Forward<'_>,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.preflight(forward, live, now, |tenant| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn preflight(
        &mut self,
        forward: Forward<'_>,
        live: &Snapshot<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A misrouted request must neither suppress matching live evidence
        // nor learn whether the rule is latched.
        let observation = self.observe(live);
        if forward.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        let tenant = self.binding.tenant_id;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.tenant_id != tenant {
            return Err(Denial::InvalidPolicy);
        }
        authorize(tenant)?;
        // Keep valid restrictions across messages, even if this batch fails.
        self.held_floor = policy.tighten(self.held_floor)?;
        self.last_now = Some(now);
        forward.validate(policy.internal_domains, self.held_floor)
    }
}

impl Policy<'_> {
    fn tighten(self, held: Limits) -> Result<Limits, Denial> {
        let limits = self.limits;
        if !(1..=MAX_RECEIVED_HOPS).contains(&limits.max_received_hops)
            || !(1..=MAX_HOPS).contains(&limits.max_forward_hops)
            || !(1..=MAX_DOMAINS).contains(&self.internal_domains.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (i, &domain) in self.internal_domains.iter().enumerate() {
            if !valid_domain(self.tenant_id, domain)
                || domain.bytes().any(|b| b.is_ascii_uppercase())
                || self.internal_domains.iter().take(i).any(|&d| d == domain)
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(Limits {
            max_received_hops: held.max_received_hops.min(limits.max_received_hops),
            max_forward_hops: held.max_forward_hops.min(limits.max_forward_hops),
            allow_external: held.allow_external && limits.allow_external,
        })
    }
}

// The shared validator excludes numeric hosts (including shortened, octal
// and hexadecimal IPv4) before the authz equivalent of url::Host::parse.
fn valid_domain(tenant: i64, domain: &str) -> bool {
    DomainPolicy::new(tenant, &[DomainRule::Exact(domain)], &[], &[]).is_ok()
}

// The same bare ASCII dot-atom subset as forward_target_guard. Never trim
// envelope addresses, decode display names or split recipient lists.
fn mailbox(tenant: i64, address: &str) -> Result<String, Denial> {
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
    Ok(key)
}

impl Forward<'_> {
    fn validate(self, internal: &[&str], limits: Limits) -> Result<(), Denial> {
        let prior = self.previous.ok_or(Denial::InvalidTrace)?;
        if prior.len() >= limits.max_forward_hops {
            return Err(Denial::ForwardLimit);
        }
        if self.priority > 100 {
            return Err(Denial::InvalidTrace);
        }
        if !(1..=MAX_TARGETS).contains(&self.destinations.len()) {
            return Err(Denial::TargetLimit);
        }
        let tenant = self.binding.tenant_id;
        let mut seen = HashSet::new();
        let capacity = prior
            .len()
            .checked_add(ADDRESS_FIELDS.len())
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_add(self.destinations.len()))
            .ok_or(Denial::Capacity)?;
        seen.try_reserve(capacity).map_err(|_| Denial::Capacity)?;
        check_headers(tenant, self.headers, prior, limits, &mut seen)?;

        // A trace field can corroborate an earlier forwarder. Check for
        // cycles within trusted history independently of that overlap.
        for (i, hop) in prior.iter().enumerate() {
            if hop.rule_id <= 0 || hop.priority > 100 {
                return Err(Denial::InvalidTrace);
            }
            let key = mailbox(tenant, hop.forwarder)?;
            if hop.rule_id == self.binding.rule_id
                || hop.priority == self.priority
                || prior.iter().take(i).any(|p| {
                    p.rule_id == hop.rule_id
                        || p.priority == hop.priority
                        || p.forwarder.eq_ignore_ascii_case(&key)
                })
            {
                return Err(Denial::Cycle);
            }
            seen.insert(key);
        }
        // Header-only forwarders can consume the budget, never enlarge it.
        if seen.len() >= limits.max_forward_hops {
            return Err(Denial::ForwardLimit);
        }
        let is_internal = |key: &str| {
            key.split_once('@')
                .is_some_and(|(_, domain)| internal.contains(&domain))
        };
        let source = mailbox(tenant, self.source)?;
        if !is_internal(&source) {
            return Err(Denial::InvalidSource);
        }
        if !seen.insert(source) {
            return Err(Denial::Cycle);
        }
        for &destination in self.destinations {
            let key = mailbox(tenant, destination)?;
            if !limits.allow_external && !is_internal(&key) {
                return Err(Denial::ExternalBlocked);
            }
            if !seen.insert(key) {
                return Err(Denial::Cycle);
            }
        }
        Ok(())
    }
}

// Opaque loop stamps veto forwarding regardless of their value. A repeated
// Received is normal. Mailbox trace fields are singletons in this profile.
const LOOP_MARKERS: &[&str] = &[
    "X-Loop",
    crate::transport_redirect_loop_hdr_guard::HEADER,
    "X-Setjoin-Loop",
    "X-Setjoin-Forward-Loop",
    "X-Setjoin-Forwarding-Loop",
    "X-Setjoin-Rule-Loop",
    "X-Setjoin-Mailflow-Loop",
    "X-Setjoin-Transport-Loop",
    "X-Setjoin-Transport-Rule-Loop",
    "X-MS-Exchange-Transport-Rules-Loop",
    "X-MS-Exchange-Inbox-Rules-Loop",
    "X-MS-Exchange-ForwardingLoop",
];

const ADDRESS_FIELDS: &[&str] = &[
    "Delivered-To",
    "X-Forwarded-To",
    "X-Forwarded-For",
    "X-Original-To",
];

fn check_headers(
    tenant: i64,
    headers: &[(&str, &str)],
    prior: &[Hop<'_>],
    limits: Limits,
    seen: &mut HashSet<String>,
) -> Result<(), Denial> {
    use Denial::*;
    if headers.len() > MAX_HEADERS {
        return Err(InvalidHeaders);
    }
    let mut remaining = MAX_HEADER_BYTES;
    let mut received = 1usize;
    let mut fields = [false; ADDRESS_FIELDS.len()];
    let mut priorities = [false; 101];
    let mut hops = 1usize;
    for &(name, value) in headers {
        let line = name
            .len()
            .checked_add(2)
            .and_then(|n| n.checked_add(value.len()))
            .filter(|&n| n <= MAX_LINE_BYTES)
            .ok_or(InvalidHeaders)?;
        remaining = remaining
            .checked_sub(line)
            .and_then(|n| n.checked_sub(2))
            .ok_or(InvalidHeaders)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || value.chars().any(forbidden)
        {
            return Err(InvalidHeaders);
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("Received") {
            if value.is_empty() {
                return Err(InvalidHeaders);
            }
            received = received
                .checked_add(1)
                .filter(|&n| n <= limits.max_received_hops)
                .ok_or(ReceivedLimit)?;
        } else if LOOP_MARKERS
            .iter()
            .any(|key| name.eq_ignore_ascii_case(key))
        {
            return Err(LoopMarker);
        } else if name.eq_ignore_ascii_case("X-Setjoin-Transport-Rule-Hop") {
            // Protected stamps carry canonical decimal priorities, not counts.
            // Require independent server evidence for every claimed priority.
            hops = hops
                .checked_add(1)
                .filter(|&n| n <= limits.max_forward_hops)
                .ok_or(ForwardLimit)?;
            if value.len() > 3
                || (value.len() > 1 && value.starts_with('0'))
                || !value.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(InvalidHeaders);
            }
            let priority = value.parse::<u8>().map_err(|_| InvalidHeaders)?;
            let slot = priorities
                .get_mut(usize::from(priority))
                .ok_or(InvalidHeaders)?;
            if *slot {
                return Err(DuplicateHeader);
            }
            *slot = true;
            if !prior.iter().any(|p| p.priority == priority) {
                return Err(InvalidTrace);
            }
        } else if let Some(index) = ADDRESS_FIELDS
            .iter()
            .position(|key| name.eq_ignore_ascii_case(key))
        {
            let field = fields.get_mut(index).ok_or(InvalidHeaders)?;
            if *field {
                return Err(DuplicateHeader);
            }
            *field = true;
            let address = match value.strip_prefix('<') {
                Some(inner) => inner.strip_suffix('>').ok_or(InvalidHeaders)?,
                None => value,
            };
            if !seen.insert(mailbox(tenant, address)?) {
                return Err(Cycle);
            }
        }
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    (c != ' ' && c != '\t' && (c.is_whitespace() || c.is_control()))
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
            | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 11,
        generation: Generation(3),
    };
    const LIMITS: Limits = Limits {
        max_received_hops: 3,
        max_forward_hops: 3,
        allow_external: false,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        internal_domains: &["home.test", "branch.test"],
        limits: LIMITS,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        disabled: false,
        revoked: false,
        policy: Some(POLICY),
    };
    const FIRST: Hop<'static> = Hop {
        rule_id: 1,
        priority: 0,
        forwarder: "a@home.test",
    };
    const SECOND: Hop<'static> = Hop {
        rule_id: 2,
        priority: 100,
        forwarder: "b@home.test",
    };
    const FORWARD: Forward<'static> = Forward {
        binding: BINDING,
        priority: 8,
        source: "Owner@home.test",
        destinations: &["Archive+Tag@BRANCH.test"],
        previous: Some(&[]),
        headers: &[],
    };
    const STAMP: &str = "X-Setjoin-Transport-Rule-Hop";

    fn check(forward: Forward<'_>) -> Result<(), Denial> {
        Guard::new(BINDING)?.preflight(forward, &LIVE, 0, |_| Ok(()))
    }

    fn check_headers_only(headers: &[(&str, &str)]) -> Result<(), Denial> {
        check(Forward { headers, ..FORWARD })
    }

    fn check_targets(destinations: &[&str]) -> Result<(), Denial> {
        check(Forward {
            destinations,
            ..FORWARD
        })
    }

    #[test]
    fn binding_precedes_latches_and_only_matching_evidence_sticks() -> Result<(), Denial> {
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                rule_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(Guard::new(bad).err(), Some(InvalidBinding));
        }
        let mut guard = Guard::new(BINDING)?;
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                rule_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let foreign = Snapshot {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(guard.observe(&foreign), Err(InvalidBinding));
            guard.observe(&LIVE)?;
            let mut stopped = Guard::new(BINDING)?;
            assert_eq!(
                stopped.observe(&Snapshot {
                    disabled: true,
                    ..LIVE
                }),
                Err(Disabled)
            );
            assert_eq!(stopped.observe(&foreign), Err(InvalidBinding));
            assert_eq!(stopped.observe(&LIVE), Err(Disabled));
            let other = Forward { binding, ..FORWARD };
            let revoked = Snapshot {
                revoked: true,
                ..LIVE
            };
            assert_eq!(
                stopped.preflight(other, &revoked, -1, |_| Err(Forbidden)),
                Err(InvalidBinding)
            );
            assert_eq!(stopped.observe(&LIVE), Err(Revoked));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_and_authority() -> Result<(), Denial> {
        for (disabled, revoked, reason) in [
            (true, false, Disabled),
            (false, true, Revoked),
            (true, true, Revoked),
        ] {
            for now in [-1, 0, i64::MAX] {
                let mut guard = Guard::new(BINDING)?;
                let live = Snapshot {
                    disabled,
                    revoked,
                    policy: None,
                    ..LIVE
                };
                let mut called = false;
                assert_eq!(
                    guard.preflight(FORWARD, &live, now, |_| {
                        called = true;
                        Err(Forbidden)
                    }),
                    Err(reason)
                );
                assert!(!called);
                assert_eq!(guard.preflight(FORWARD, &LIVE, -1, |_| Ok(())), Err(reason));
                assert_eq!(guard.preflight(FORWARD, &LIVE, 1, |_| Ok(())), Err(reason));
                assert_eq!(guard.last_now, None);
            }
        }
        Ok(())
    }

    #[test]
    fn exact_direct_pipeline_authority_and_confinement() -> Result<(), Denial> {
        let actor = ActorId::new(1).map_err(|_| Forbidden)?;
        let user = (actor, Generation(2));
        let classes = BTreeSet::from(["system".to_owned()]);
        let permissions = BTreeSet::from(["mail.pipeline".to_owned()]);
        let access = Access {
            user,
            admin: user,
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&classes),
            permissions: &permissions,
        };
        access.require_direct_user(7, |_| false)?;
        for denied in [
            Access {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..access
            },
            Access {
                admin: (ActorId::new(2).map_err(|_| Forbidden)?, user.1),
                ..access
            },
            Access {
                admin: (actor, Generation(3)),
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
                guest: true,
                ..access
            },
            Access {
                impersonated: true,
                ..access
            },
            Access {
                agent: true,
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
        ] {
            let mut called = false;
            assert_eq!(
                denied.require_direct_user(7, |_| {
                    called = true;
                    true
                }),
                Err(Forbidden)
            );
            assert!(!called);
        }
        for classes in [vec![], vec!["security"], vec!["system", "audit"]] {
            let set = classes.into_iter().map(String::from).collect();
            let denied = Access {
                classes: Some(&set),
                ..access
            };
            assert_eq!(denied.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for names in [
            vec!["*"],
            vec!["mail.pipeline.extra"],
            vec!["users.impersonate"],
            vec!["mail.pipeline", "users.impersonate"],
        ] {
            let set = names.into_iter().map(String::from).collect();
            let denied = Access {
                permissions: &set,
                ..access
            };
            assert_eq!(denied.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for multi in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(multi.require_direct_user(7, |_| false), Err(Forbidden));
            multi.require_direct_user(7, |p| p == ["mail.pipeline"])?;
        }
        Ok(())
    }

    #[test]
    fn invalid_policy_and_clock_cannot_poison_time_or_limits() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING)?;
        let limits = Limits {
            allow_external: true,
            ..LIMITS
        };
        let open = Snapshot {
            policy: Some(Policy { limits, ..POLICY }),
            ..LIVE
        };
        guard.preflight(FORWARD, &open, 10, |_| Ok(()))?;
        for now in [-1, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.preflight(FORWARD, &LIVE, now, |_| Err(Forbidden)),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            guard.preflight(FORWARD, &LIVE, 20, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(
                guard.preflight(FORWARD, &live, 20, |_| Err(Forbidden)),
                Err(InvalidPolicy)
            );
        }
        for internal_domains in [
            &[][..],
            &["home.test", "home.test"],
            &["HOME.test"],
            &["home.test", "bad..test"],
            &["a.test"; MAX_DOMAINS + 1],
        ] {
            let live = Snapshot {
                policy: Some(Policy {
                    internal_domains,
                    ..POLICY
                }),
                ..LIVE
            };
            assert_eq!(
                guard.preflight(FORWARD, &live, 20, |_| Ok(())),
                Err(InvalidPolicy)
            );
        }
        for limits in [
            Limits {
                max_received_hops: 0,
                ..LIMITS
            },
            Limits {
                max_received_hops: MAX_RECEIVED_HOPS + 1,
                ..LIMITS
            },
            Limits {
                max_forward_hops: 0,
                ..LIMITS
            },
            Limits {
                max_forward_hops: MAX_HOPS + 1,
                max_received_hops: 1,
                ..LIMITS
            },
            Limits {
                max_forward_hops: usize::MAX,
                ..LIMITS
            },
        ] {
            let live = Snapshot {
                policy: Some(Policy { limits, ..POLICY }),
                ..LIVE
            };
            assert_eq!(
                guard.preflight(FORWARD, &live, 20, |_| Ok(())),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(guard.last_now, Some(10));
        let outside = Forward {
            destinations: &["a@external.test"],
            headers: &[("Received", "by mx")],
            ..FORWARD
        };
        guard.preflight(outside, &open, 10, |_| Ok(()))?;
        assert_eq!(
            guard.preflight(outside, &LIVE, 11, |_| Ok(())),
            Err(ExternalBlocked)
        );
        assert_eq!(
            guard.preflight(outside, &open, 12, |_| Ok(())),
            Err(ExternalBlocked)
        );
        Ok(())
    }

    #[test]
    fn received_and_forward_hops_are_independent_and_include_this_hop() -> Result<(), Denial> {
        let forwarded = Forward {
            previous: Some(&[FIRST, SECOND]),
            headers: &[
                ("received", "from x"),
                ("Received", "by\ty"),
                (STAMP, "0"),
                (STAMP, "\t100 "),
            ],
            ..FORWARD
        };
        check(forwarded)?;
        assert_eq!(
            check_headers_only(&[("RECEIVED", "x"); 3]),
            Err(ReceivedLimit)
        );
        assert_eq!(
            check(Forward {
                previous: Some(&[FIRST; 3]),
                ..FORWARD
            }),
            Err(ForwardLimit)
        );
        assert_eq!(
            check(Forward {
                previous: None,
                ..FORWARD
            }),
            Err(InvalidTrace)
        );
        assert_eq!(check_headers_only(&[(STAMP, "0")]), Err(InvalidTrace));
        assert_eq!(
            check(Forward {
                headers: &[(STAMP, "0"), (STAMP, "100"), (STAMP, "8")],
                ..forwarded
            }),
            Err(ForwardLimit)
        );
        let mut guard = Guard::new(BINDING)?;
        let limits = Limits {
            max_received_hops: 1,
            max_forward_hops: 1,
            ..LIMITS
        };
        let strict = Snapshot {
            policy: Some(Policy { limits, ..POLICY }),
            ..LIVE
        };
        guard.preflight(FORWARD, &strict, 1, |_| Ok(()))?;
        assert_eq!(
            guard.preflight(
                Forward {
                    previous: Some(&[FIRST]),
                    ..FORWARD
                },
                &LIVE,
                2,
                |_| Ok(())
            ),
            Err(ForwardLimit)
        );
        assert_eq!(
            guard.preflight(
                Forward {
                    headers: &[("Received", "by x")],
                    ..FORWARD
                },
                &LIVE,
                2,
                |_| Ok(())
            ),
            Err(ReceivedLimit)
        );
        Ok(())
    }

    #[test]
    fn header_evidence_can_only_add_to_verified_history() -> Result<(), Denial> {
        let forwarded = Forward {
            previous: Some(&[FIRST, SECOND]),
            ..FORWARD
        };
        // Two independent sources corroborate the same completed hop.
        let headers = &[("X-Forwarded-For", "A@HOME.test"), (STAMP, "0")];
        check(Forward {
            headers,
            ..forwarded
        })?;
        let headers = &[("X-Forwarded-For", "c@home.test")];
        assert_eq!(
            check(Forward {
                headers,
                ..forwarded
            }),
            Err(ForwardLimit)
        );
        let headers = &[
            ("Delivered-To", "a@home.test"),
            ("X-Forwarded-To", "A@HOME.test"),
        ];
        assert_eq!(check_headers_only(headers), Err(Cycle));
        // An empty header block cannot remove earlier visits.
        let destinations = &["a@home.test"];
        assert_eq!(
            check(Forward {
                destinations,
                ..forwarded
            }),
            Err(Cycle)
        );
        Ok(())
    }

    #[test]
    fn case_folded_address_and_rule_cycles_abort_the_entire_batch() {
        for hop in [
            Hop {
                rule_id: BINDING.rule_id,
                ..SECOND
            },
            Hop {
                rule_id: FIRST.rule_id,
                ..SECOND
            },
            Hop {
                priority: FIRST.priority,
                ..SECOND
            },
            Hop {
                priority: FORWARD.priority,
                ..SECOND
            },
            Hop {
                forwarder: "A@HOME.TEST",
                ..SECOND
            },
            Hop {
                forwarder: "owner@home.test",
                ..SECOND
            },
            Hop {
                forwarder: "archive+tag@branch.test",
                ..SECOND
            },
        ] {
            assert_eq!(
                check(Forward {
                    previous: Some(&[FIRST, hop]),
                    ..FORWARD
                }),
                Err(Cycle)
            );
        }
        for destinations in [
            &["other@home.test", "OWNER@HOME.TEST"],
            &["other@home.test", "Other@home.test"],
        ] {
            assert_eq!(check_targets(destinations), Err(Cycle));
        }
        assert_eq!(check_targets(&[]), Err(TargetLimit));
        assert_eq!(
            check_targets(&["a@home.test"; MAX_TARGETS + 1]),
            Err(TargetLimit)
        );
    }

    #[test]
    fn loop_markers_and_duplicate_or_ambiguous_fields_are_denied() {
        assert_eq!(
            check_headers_only(&[("x-Setjoin-Loop-Hop", "opaque")]),
            Err(LoopMarker)
        );
        for field in LOOP_MARKERS {
            assert_eq!(
                check_headers_only(&[(&field.to_ascii_lowercase(), "opaque")]),
                Err(LoopMarker)
            );
        }
        for field in ADDRESS_FIELDS {
            let lower = field.to_ascii_lowercase();
            let headers = &[(*field, "a@home.test"), (lower.as_str(), "b@home.test")];
            assert_eq!(check_headers_only(headers), Err(DuplicateHeader));
            let headers = &[(*field, "\t<ARCHIVE+TAG@branch.test> ")];
            assert_eq!(check_headers_only(headers), Err(Cycle));
        }
        let headers = &[(STAMP, "0"), ("x-setjoin-transport-rule-hop", "\t0")];
        assert_eq!(
            check(Forward {
                previous: Some(&[FIRST]),
                headers,
                ..FORWARD
            }),
            Err(DuplicateHeader)
        );
        for value in ["", "01", "+1", "-1", "101", "9999", "1 2"] {
            assert_eq!(check_headers_only(&[(STAMP, value)]), Err(InvalidHeaders));
        }
    }

    #[test]
    fn external_block_uses_exact_domains_after_resolution() {
        for target in [
            "a@sub.home.test",
            "a@evilhome.test",
            "a@home.test.other",
            "a@outside.test",
        ] {
            let destinations = &["b@home.test", target];
            assert_eq!(check_targets(destinations), Err(ExternalBlocked));
        }
        assert_eq!(
            check(Forward {
                source: "a@elsewhere.test",
                ..FORWARD
            }),
            Err(InvalidSource)
        );
        for address in [
            "a..b@home.test",
            "x@a..test",
            "a@-a.test",
            "a@a-.test",
            "a@home.test.",
            "a@localhost",
            "a@0x7f.1",
            "a@0177.0.0.1",
            "a@127.1",
            "a@192.0.2.1",
            "a@xn--.test",
            "a@home.test:25",
            "a@home.test@outside.test",
            "a\t@home.test",
        ] {
            assert_eq!(check_targets(&[address]), Err(InvalidAddress));
        }
    }

    #[test]
    fn reject_controls_and_invisibles_but_allow_horizontal_header_tabs() {
        for c in [
            '\0',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let value = format!("x{c}y");
            assert_eq!(
                check_headers_only(&[("Subject", &value)]),
                Err(InvalidHeaders)
            );
            let domain = format!("ho{c}me.test");
            assert!(!valid_domain(7, &domain));
        }
        assert_eq!(check_headers_only(&[("Subject", "a\tb")]), Ok(()));
    }

    #[test]
    fn unfolded_header_limits_charge_separators_and_crlf() {
        let exact = "x".repeat(MAX_LINE_BYTES - 3);
        let over = "x".repeat(MAX_LINE_BYTES - 2);
        assert_eq!(check_headers_only(&[("X", &exact)]), Ok(()));
        for headers in [
            &[("X", ""); MAX_HEADERS + 1][..],
            &[("X", exact.as_str()); MAX_HEADERS],
            &[("X", over.as_str())],
            &[("Received ", "x")],
            &[("Received", "\t ")],
            &[("X:", "x")],
        ] {
            assert_eq!(check_headers_only(headers), Err(InvalidHeaders));
        }
    }
}
