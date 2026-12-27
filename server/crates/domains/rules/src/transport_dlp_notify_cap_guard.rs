//! Offline preflight for DLP incident reports. Serialize observations and
//! reservations through one guard per tenant ruleset generation, across all
//! actors and retries. The caller owns trusted match evidence, expansion of
//! every envelope destination, durable fences and atomic quota/enqueue.
//! In-memory reservations alone cannot protect across workers or restarts.
#![forbid(unsafe_code)]

pub use crate::rule_action_throttle::{
    MAX_DELIVERIES_PER_HOUR as MAX_PER_RULE, MAX_DELIVERIES_PER_TRIGGER as MAX_RECIPIENTS,
    WINDOW_SECONDS as MAX_WINDOW_SECONDS,
};
pub use crate::rule_eval_budget::MAX_RULES as MAX_BUCKETS;
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap, VecDeque};

pub const MAX_SNIPPET_BYTES: usize = 512;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "security.write";

// Security column of admin-identity's private roles::PERM_CLASSES. The parity
// test includes shared reads and checks the full set of active permissions.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    WRITE,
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub ruleset_id: i64,
    /// Ruleset revision, independent of the actor's session generation.
    pub generation: Generation,
}

/// Exact verified DNS names only. A generation fixes the rolling window.
/// A live policy can remove domains, lower the cap or require redaction.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub internal_domains: &'a [&'a str],
    pub approved_external_domains: &'a [&'a str],
    pub max_per_rule: usize,
    pub window_seconds: i64,
    pub require_redaction: bool,
}

/// Independent server evidence. Report terminal facts even when the policy
/// or the match is unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy<'a>>,
    pub matched_rule_id: Option<i64>,
}

/// The redacted representation is a fixed marker. There is no caller-supplied
/// text that can be labelled as already redacted.
#[derive(Clone, Copy)]
pub enum Snippet<'a> {
    Omitted,
    Redacted,
    Unredacted(&'a str),
}

#[derive(Clone, Copy)]
pub struct Report<'a> {
    pub binding: Binding,
    pub rule_id: i64,
    /// Complete expanded primary mailboxes, including blind recipients.
    pub recipients: &'a [&'a str],
    pub snippet: Snippet<'a>,
}

/// The only diagnostic surface. Do not log inputs or bucket keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Disabled,
    InvalidClock,
    Quarantined,
    Forbidden,
    InvalidPolicy,
    InvalidRecipient,
    DomainDenied,
    RedactionRequired,
    InvalidSnippet,
    RuleLimit,
    Capacity,
}

// Private projection from sealed principals belonging to one live admission.
#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    sod: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        if self.domain != Some(tenant)
            || !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.sod.is_none()
            || self.sod.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unrestricted role cannot widen an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[WRITE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Restrictions<'a> {
    domains: Vec<&'a str>,
    max_per_rule: usize,
    require_redaction: bool,
}

pub struct Guard<'a> {
    ceiling: Policy<'a>,
    held_floor: Restrictions<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    // One expiry per reserved delivery, ordered by the monotonic clock.
    buckets: HashMap<i64, VecDeque<i64>>,
}

impl<'a> Guard<'a> {
    pub fn new(ceiling: Policy<'a>) -> Result<Self, Denial> {
        let binding = ceiling.binding;
        if binding.tenant_id <= 0 || binding.ruleset_id <= 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_PER_RULE).contains(&ceiling.max_per_rule)
            || !(1..=MAX_WINDOW_SECONDS).contains(&ceiling.window_seconds)
            || !(1..=MAX_DOMAINS).contains(&ceiling.internal_domains.len())
            || ceiling.approved_external_domains.len() > MAX_DOMAINS
        {
            return Err(Denial::InvalidPolicy);
        }
        let count = ceiling
            .internal_domains
            .len()
            .checked_add(ceiling.approved_external_domains.len())
            .ok_or(Denial::InvalidPolicy)?;
        let mut domains = Vec::new();
        domains.try_reserve(count).map_err(|_| Denial::Capacity)?;
        for &name in ceiling
            .internal_domains
            .iter()
            .chain(ceiling.approved_external_domains)
        {
            // Shared ASCII DNS validation excludes numeric hosts before
            // authz applies the special-host parser used by url::Host::parse.
            if DomainPolicy::new(binding.tenant_id, &[DomainRule::Exact(name)], &[], &[]).is_err()
                || listed(name, &domains)
            {
                return Err(Denial::InvalidPolicy);
            }
            domains.push(name);
        }
        Ok(Self {
            ceiling,
            held_floor: Restrictions {
                domains,
                max_per_rule: ceiling.max_per_rule,
                require_redaction: ceiling.require_redaction,
            },
            terminal: None,
            last_now: 0,
            buckets: HashMap::new(),
        })
    }

    /// Clockless. A matching terminal fence survives missing evidence and can
    /// only be superseded by a stronger fence. Quarantine is transient.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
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

    /// Reserve one notification per destination in (now - window, now].
    /// Supply trusted UTC Unix seconds. Any denial stops the entire report.
    pub fn reserve(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        report: Report<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.reserve_with(live, report, now, |tenant| {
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
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn reserve_with(
        &mut self,
        live: &Snapshot<'_>,
        report: Report<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A misrouted report cannot suppress matching evidence or learn a latch.
        let observation = self.observe(live);
        if report.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        if report.rule_id <= 0 || live.matched_rule_id != Some(report.rule_id) {
            return Err(Denial::InvalidBinding);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expiry = now
            .checked_add(self.ceiling.window_seconds)
            .ok_or(Denial::InvalidClock)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        authorize(self.ceiling.binding.tenant_id)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate_against(self.ceiling)?;

        // Retain fully validated restrictions even if the report is refused.
        let held = &mut self.held_floor;
        held.max_per_rule = held.max_per_rule.min(policy.max_per_rule);
        held.require_redaction |= policy.require_redaction;
        held.domains.retain(|name| {
            listed(name, policy.internal_domains) || listed(name, policy.approved_external_domains)
        });
        self.last_now = now;
        report.validate(held)?;
        self.charge(report.rule_id, report.recipients.len(), now, expiry)
    }

    fn charge(&mut self, rule: i64, count: usize, now: i64, expiry: i64) -> Result<(), Denial> {
        self.buckets.retain(|_, times| {
            while times.front().is_some_and(|&end| end <= now) {
                times.pop_front();
            }
            !times.is_empty()
        });
        let append = |times: &mut VecDeque<i64>| {
            if times
                .len()
                .checked_add(count)
                .is_none_or(|n| n > self.held_floor.max_per_rule)
            {
                return Err(Denial::RuleLimit);
            }
            times.try_reserve(count).map_err(|_| Denial::Capacity)?;
            times.extend(std::iter::repeat_n(expiry, count));
            Ok(())
        };
        if let Some(times) = self.buckets.get_mut(&rule) {
            return append(times);
        }
        if self.buckets.len() >= MAX_BUCKETS {
            return Err(Denial::Capacity);
        }
        // Publish a new bucket only after both reservations succeed.
        let mut fresh = VecDeque::new();
        append(&mut fresh)?;
        self.buckets.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.buckets.insert(rule, fresh);
        Ok(())
    }
}

fn listed(name: &str, domains: &[&str]) -> bool {
    domains.iter().any(|other| name.eq_ignore_ascii_case(other))
}

impl Policy<'_> {
    fn validate_against(self, ceiling: Policy<'_>) -> Result<(), Denial> {
        if self.binding != ceiling.binding
            || self.window_seconds != ceiling.window_seconds
            || !(1..=ceiling.max_per_rule).contains(&self.max_per_rule)
            || (ceiling.require_redaction && !self.require_redaction)
            || self.internal_domains.is_empty()
        {
            return Err(Denial::InvalidPolicy);
        }
        // Compare each category separately against the validated inventory.
        for (live, allowed) in [
            (self.internal_domains, ceiling.internal_domains),
            (
                self.approved_external_domains,
                ceiling.approved_external_domains,
            ),
        ] {
            if live.len() > allowed.len() {
                return Err(Denial::InvalidPolicy);
            }
            for (i, name) in live.iter().enumerate() {
                if name.len() > 253
                    || !listed(name, allowed)
                    || live
                        .iter()
                        .take(i)
                        .any(|prior| name.eq_ignore_ascii_case(prior))
                {
                    return Err(Denial::InvalidPolicy);
                }
            }
        }
        Ok(())
    }
}

impl Report<'_> {
    fn validate(self, held: &Restrictions<'_>) -> Result<(), Denial> {
        if let Snippet::Unredacted(text) = self.snippet {
            if held.require_redaction {
                return Err(Denial::RedactionRequired);
            }
            if text.len() > MAX_SNIPPET_BYTES
                || text.trim().is_empty()
                || text.chars().any(forbidden)
            {
                return Err(Denial::InvalidSnippet);
            }
        }
        if !(1..=MAX_RECIPIENTS).contains(&self.recipients.len()) {
            return Err(Denial::InvalidRecipient);
        }
        for (i, &address) in self.recipients.iter().enumerate() {
            if address.len() > 254 {
                return Err(Denial::InvalidRecipient);
            }
            let (local, domain) = address.rsplit_once('@').ok_or(Denial::InvalidRecipient)?;
            if local.len() > 64
                || !local.split('.').all(|atom| {
                    !atom.is_empty() && atom.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b)
                    })
                })
                // Compare as ASCII lowercase, including the local part.
                || self.recipients.iter().take(i).any(|prior| address.eq_ignore_ascii_case(prior))
            {
                return Err(Denial::InvalidRecipient);
            }
            // Equality to an already validated DNS name also rejects literals,
            // hidden characters, suffixes and subdomains.
            if !listed(domain, &held.domains) {
                return Err(Denial::DomainDenied);
            }
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        ruleset_id: 42,
        generation: Generation(3),
    };
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        internal_domains: &["home.test", "regional.test"],
        approved_external_domains: &["partner.test"],
        max_per_rule: 2,
        window_seconds: 60,
        require_redaction: false,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: Some(POLICY),
        matched_rule_id: Some(11),
    };
    const REPORT: Report<'static> = Report {
        binding: BINDING,
        rule_id: 11,
        recipients: &["SEC+alert@Home.TEST"],
        snippet: Snippet::Redacted,
    };
    const PAIR: Report<'static> = Report {
        recipients: &["review@REGIONAL.test", "case@PARTNER.test"],
        snippet: Snippet::Omitted,
        ..REPORT
    };
    const RAW: Report<'static> = Report {
        snippet: Snippet::Unredacted("private match"),
        ..REPORT
    };

    fn reserve(
        g: &mut Guard<'_>,
        live: Snapshot<'_>,
        report: Report<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.reserve_with(&live, report, now, |tenant| {
            assert_eq!(tenant, live.binding.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn binding_before_latches_and_evidence_before_any_other_checks() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let stopped = Snapshot {
            disabled: true,
            policy: None,
            matched_rule_id: None,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                ruleset_id: 43,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                g.observe(&Snapshot { binding, ..stopped }),
                Err(InvalidBinding)
            );
            assert_eq!(
                reserve(&mut g, LIVE, Report { binding, ..REPORT }, 0),
                Err(InvalidBinding)
            );
        }
        g.observe(&LIVE)?;
        let foreign = Binding {
            tenant_id: 8,
            ..BINDING
        };
        assert_eq!(
            g.reserve_with(
                &stopped,
                Report {
                    binding: foreign,
                    ..REPORT
                },
                -1,
                |_| unreachable!()
            ),
            Err(InvalidBinding)
        );
        assert_eq!(reserve(&mut g, LIVE, REPORT, -1), Err(Disabled));
        assert_eq!(
            g.observe(&Snapshot {
                binding: foreign,
                ..LIVE
            }),
            Err(InvalidBinding)
        );
        let revoked = Snapshot {
            revoked: true,
            ..stopped
        };
        assert_eq!(
            g.reserve_with(&revoked, REPORT, i64::MAX, |_| unreachable!()),
            Err(Revoked)
        );
        assert_eq!(g.observe(&LIVE), Err(Revoked));
        for (snapshot, denial) in [
            (
                Snapshot {
                    locked: true,
                    ..revoked
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..revoked
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    ..revoked
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(&snapshot), Err(denial));
            assert_eq!(reserve(&mut g, LIVE, REPORT, -1), Err(denial));
        }
        Ok(())
    }

    #[test]
    fn reject_invalid_bindings_limits_and_ambiguous_inventories() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                ruleset_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::new(Policy { binding, ..POLICY }).err(),
                Some(InvalidBinding)
            );
        }
        for policy in [
            Policy {
                max_per_rule: 0,
                ..POLICY
            },
            Policy {
                max_per_rule: MAX_PER_RULE + 1,
                ..POLICY
            },
            Policy {
                window_seconds: 0,
                ..POLICY
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..POLICY
            },
            Policy {
                internal_domains: &[],
                ..POLICY
            },
            Policy {
                internal_domains: &["a.test", "A.TEST"],
                ..POLICY
            },
            Policy {
                approved_external_domains: &["HOME.test"],
                ..POLICY
            },
            Policy {
                approved_external_domains: &["a.test"; MAX_DOMAINS + 1],
                ..POLICY
            },
        ] {
            assert_eq!(Guard::new(policy).err(), Some(InvalidPolicy));
        }
        for host in [
            "",
            "*.test",
            "a..test",
            "a.test.",
            "a.test:25",
            "a@b.test",
            "8.8.8.8",
            "010.010.010.010",
            "0x8.8",
            "a.123",
            "[::1]",
        ] {
            assert_eq!(
                Guard::new(Policy {
                    approved_external_domains: &[host],
                    ..POLICY
                })
                .err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn invalid_evidence_never_advances_the_clock_or_tightens_policy() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        reserve(&mut g, LIVE, REPORT, 1)?;
        let tight = Policy {
            max_per_rule: 1,
            require_redaction: true,
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(tight),
            ..LIVE
        };
        for now in [-1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.reserve_with(&live, REPORT, now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            reserve(
                &mut g,
                Snapshot {
                    quarantined: true,
                    ..live
                },
                REPORT,
                100
            ),
            Err(Quarantined)
        );
        assert_eq!(
            g.reserve_with(&live, REPORT, 100, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        for matched_rule_id in [None, Some(0), Some(22)] {
            assert_eq!(
                reserve(
                    &mut g,
                    Snapshot {
                        matched_rule_id,
                        ..live
                    },
                    REPORT,
                    100
                ),
                Err(InvalidBinding)
            );
        }
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    ruleset_id: 43,
                    ..BINDING
                },
                ..tight
            }),
            Some(Policy {
                max_per_rule: 0,
                ..tight
            }),
            Some(Policy {
                max_per_rule: 3,
                ..tight
            }),
            Some(Policy {
                window_seconds: 59,
                ..tight
            }),
            Some(Policy {
                internal_domains: &["home.test", "HOME.test"],
                ..tight
            }),
            Some(Policy {
                internal_domains: &["partner.test"],
                ..tight
            }),
            Some(Policy {
                approved_external_domains: &["unknown.test"],
                ..tight
            }),
        ] {
            assert_eq!(
                reserve(&mut g, Snapshot { policy, ..LIVE }, REPORT, 100),
                Err(InvalidPolicy)
            );
        }
        reserve(&mut g, LIVE, RAW, 1)?;
        assert_eq!(reserve(&mut g, LIVE, REPORT, 1), Err(RuleLimit));
        Ok(())
    }

    #[test]
    fn stale_policy_cannot_restore_domains_snippets_or_budget() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let tight = Policy {
            internal_domains: &["HOME.TEST"],
            approved_external_domains: &[],
            max_per_rule: 1,
            require_redaction: true,
            ..POLICY
        };
        assert_eq!(
            reserve(
                &mut g,
                Snapshot {
                    policy: Some(tight),
                    ..LIVE
                },
                RAW,
                0
            ),
            Err(RedactionRequired)
        );
        assert_eq!(reserve(&mut g, LIVE, RAW, 0), Err(RedactionRequired));
        for address in ["case@partner.test", "case@regional.test"] {
            assert_eq!(
                reserve(
                    &mut g,
                    LIVE,
                    Report {
                        recipients: &[address],
                        ..REPORT
                    },
                    0
                ),
                Err(DomainDenied)
            );
        }
        reserve(&mut g, LIVE, REPORT, 0)?;
        assert_eq!(reserve(&mut g, LIVE, REPORT, 0), Err(RuleLimit));
        let mut strict = Guard::new(Policy {
            require_redaction: true,
            ..POLICY
        })?;
        assert_eq!(reserve(&mut strict, LIVE, RAW, 1), Err(InvalidPolicy));
        Ok(())
    }

    #[test]
    fn exact_domains_and_complete_envelope_or_no_reservation() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for address in [
            "case@sub.partner.test",
            "case@partner.test.other",
            "case@notpartner.test",
            "case@other.test",
            "a@home.test.",
            "a@010.010.010.010",
        ] {
            let report = Report {
                recipients: &["a@home.test", address],
                ..REPORT
            };
            assert_eq!(reserve(&mut g, LIVE, report, 0), Err(DomainDenied));
        }
        for recipients in [
            &[][..],
            &["a@home.test", "A@HOME.TEST"],
            &[".bad@home.test"],
            &["a..b@home.test"],
            &["a@b@home.test"],
            &["<a@home.test>"],
            &["a@other.test, b@home.test"],
            &["a@home.test"; MAX_RECIPIENTS + 1],
        ] {
            assert_eq!(
                reserve(
                    &mut g,
                    LIVE,
                    Report {
                        recipients,
                        ..REPORT
                    },
                    0
                ),
                Err(InvalidRecipient)
            );
        }
        assert!(g.buckets.is_empty());
        reserve(&mut g, LIVE, PAIR, 0)?;
        assert_eq!(reserve(&mut g, LIVE, REPORT, 0), Err(RuleLimit));
        Ok(())
    }

    #[test]
    fn rolling_quota_charges_deliveries_without_partial_or_boundary_resets() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        reserve(&mut g, LIVE, REPORT, 59)?;
        assert_eq!(reserve(&mut g, LIVE, PAIR, 60), Err(RuleLimit));
        reserve(&mut g, LIVE, RAW, 60)?;
        assert_eq!(reserve(&mut g, LIVE, REPORT, 118), Err(RuleLimit));
        reserve(&mut g, LIVE, REPORT, 119)?;
        assert_eq!(reserve(&mut g, LIVE, REPORT, 119), Err(RuleLimit));
        reserve(&mut g, LIVE, REPORT, 120)?;
        reserve(&mut g, LIVE, PAIR, 180)?;
        Ok(())
    }

    #[test]
    fn ceiling_is_inclusive_and_diagnostics_are_content_free() -> Result<(), Denial> {
        let policy = Policy {
            max_per_rule: MAX_PER_RULE,
            window_seconds: MAX_WINDOW_SECONDS,
            ..POLICY
        };
        let mut g = Guard::new(policy)?;
        let live = Snapshot {
            policy: Some(policy),
            ..LIVE
        };
        let addresses: Vec<_> = (0..MAX_RECIPIENTS)
            .map(|i| format!("alias{i}@home.test"))
            .collect();
        let batch: Vec<_> = addresses.iter().map(String::as_str).collect();
        let mut remaining = MAX_PER_RULE;
        while remaining > 0 {
            let n = remaining.min(batch.len());
            reserve(
                &mut g,
                live,
                Report {
                    recipients: &batch[..n],
                    ..RAW
                },
                0,
            )?;
            remaining -= n;
        }
        let result = reserve(&mut g, live, RAW, 0);
        assert_eq!(format!("{result:?}"), "Err(RuleLimit)");
        let result = reserve(
            &mut g,
            live,
            Report {
                recipients: &["case@unknown.test"],
                ..RAW
            },
            0,
        );
        assert_eq!(format!("{result:?}"), "Err(DomainDenied)");
        reserve(&mut g, live, REPORT, MAX_WINDOW_SECONDS)?;
        Ok(())
    }

    #[test]
    fn full_table_preserves_active_rules_and_reclaims_only_expired_buckets() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let send = |guard: &mut Guard<'_>, rule_id, now| {
            reserve(
                guard,
                Snapshot {
                    matched_rule_id: Some(rule_id),
                    ..LIVE
                },
                Report { rule_id, ..REPORT },
                now,
            )
        };
        let limit = i64::try_from(MAX_BUCKETS).unwrap();
        for id in 1..=limit {
            send(&mut g, id, 0)?;
        }
        send(&mut g, 1, 1)?;
        assert_eq!(send(&mut g, limit + 1, 59), Err(Capacity));
        assert_eq!(send(&mut g, 1, 59), Err(RuleLimit));
        send(&mut g, limit + 1, 60)?;
        assert_eq!(g.buckets.len(), 2);
        send(&mut g, 1, 60)?;
        assert_eq!(send(&mut g, 1, 60), Err(RuleLimit));
        Ok(())
    }

    #[test]
    fn single_line_fields_reject_controls_fillers_and_invisible_modifiers() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{202e}', '\u{2066}', '\u{3000}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            let value = format!("a{c}b");
            assert_eq!(
                reserve(
                    &mut g,
                    LIVE,
                    Report {
                        snippet: Snippet::Unredacted(&value),
                        ..REPORT
                    },
                    0
                ),
                Err(InvalidSnippet)
            );
            let address = format!("{value}@home.test");
            assert_eq!(
                reserve(
                    &mut g,
                    LIVE,
                    Report {
                        recipients: &[&address],
                        ..REPORT
                    },
                    0
                ),
                Err(InvalidRecipient)
            );
            let domain = format!("{value}.test");
            assert_eq!(
                Guard::new(Policy {
                    internal_domains: &[&domain],
                    ..POLICY
                })
                .err(),
                Some(InvalidPolicy)
            );
        }
        let text = "x".repeat(MAX_SNIPPET_BYTES);
        for value in ["", "   ", &format!("{text}x")] {
            assert_eq!(
                reserve(
                    &mut g,
                    LIVE,
                    Report {
                        snippet: Snippet::Unredacted(value),
                        ..REPORT
                    },
                    0
                ),
                Err(InvalidSnippet)
            );
        }
        reserve(
            &mut g,
            LIVE,
            Report {
                snippet: Snippet::Unredacted(&text),
                ..REPORT
            },
            0,
        )?;
        Ok(())
    }

    #[test]
    fn require_direct_tenant_actor_exact_security_class_and_write_reach() {
        let actor = (ActorId::new(9).unwrap(), Generation(5));
        let security = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([WRITE.to_owned()]);
        let a = Access {
            user: actor,
            admin: actor,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            sod: Some(&security),
            permissions: &permissions,
        };
        assert_eq!(a.require_direct_user(7, |_| unreachable!()), Ok(()));
        let zero = (actor.0, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..a
            },
            Access {
                admin: (actor.0, Generation(6)),
                ..a
            },
            Access {
                admin: (ActorId::new(10).unwrap(), actor.1),
                ..a
            },
            Access { domain: None, ..a },
            Access {
                domain: Some(8),
                ..a
            },
            Access { direct: false, ..a },
            Access {
                admin_scope: Some(8),
                ..a
            },
            Access { roles: 0, ..a },
            Access {
                unconfined: false,
                ..a
            },
            Access { sod: None, ..a },
            Access {
                sod: Some(&BTreeSet::new()),
                ..a
            },
            Access {
                sod: Some(&BTreeSet::from(["system".into()])),
                ..a
            },
            Access {
                sod: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..a
            },
            Access {
                permissions: &BTreeSet::from(["mail.security".into()]),
                ..a
            },
        ] {
            assert_eq!(
                bad.require_direct_user(7, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "security.write.more",
            "mail.pipeline",
            "*",
        ] {
            let grants = BTreeSet::from([WRITE.to_owned(), extra.to_owned()]);
            let bad = Access {
                permissions: &grants,
                ..a
            };
            assert_eq!(
                bad.require_direct_user(7, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for scoped in [
            Access { roles: 2, ..a },
            Access {
                admin_scope: None,
                ..a
            },
        ] {
            assert_eq!(scoped.require_direct_user(7, |_| false), Err(Forbidden));
            assert_eq!(
                scoped.require_direct_user(7, |wanted| wanted == [WRITE]),
                Ok(())
            );
        }
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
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
}
