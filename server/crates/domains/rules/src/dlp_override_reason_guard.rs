//! Offline false-positive review for transport DLP. Share one guard per tenant
//! across rules, reviewers and sessions. Only the justification is user input.
//! A success charges the in-memory budget once and grants no delivery rights.
//! The writer must recheck the exact message, policy, grants and durable quotas
//! and commit a content-free audit atomically. Restarts lose these counters.
#![forbid(unsafe_code)]

use crate::dlp_pattern_gate::{Action, Receipt, MAX_PATTERNS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap};

const WRITE: [&str; 2] = ["security.write", "compliance.write"];
const DAY_SECONDS: i64 = 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_PER_SENDER: usize = 100;
pub const MAX_PER_TENANT: usize = 10_000;
pub const MIN_JUSTIFICATION_CHARS: usize = 10;
pub const MAX_JUSTIFICATION_CHARS: usize = 500;

/// Inclusive limits for one UTC calendar day. Each active sender bucket
/// consumes at least one unit of the tenant budget.
#[derive(Clone, Copy)]
pub struct Limits {
    pub per_sender: usize,
    pub per_tenant: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Protection {
    Unknown,
    Standard,
    HardBlock,
    Malware,
    Regulated,
}

/// Live server evidence for the same message. Resolve the original sender
/// independently of headers. Include protections from every matching policy.
#[derive(Clone, Copy)]
pub struct Incident<'a> {
    pub tenant_id: i64,
    pub sender: ActorId,
    pub protection: Protection,
    pub scan: &'a Receipt,
}

/// Closed audit codes. Neither inputs nor counters are diagnostic fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidLimits,
    InvalidTime,
    Protected,
    InvalidScan,
    InvalidJustification,
    SenderLimit,
    TenantLimit,
    Capacity,
}

pub struct Guard {
    tenant_id: i64,
    limits: Limits,
    last: i64,
    total: usize,
    counts: HashMap<ActorId, usize>,
}

impl Guard {
    pub fn new(tenant_id: i64, limits: Limits) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_PER_SENDER).contains(&limits.per_sender)
            || !(1..=MAX_PER_TENANT).contains(&limits.per_tenant)
            || limits.per_sender > limits.per_tenant
        {
            return Err(Denial::InvalidLimits);
        }
        Ok(Self {
            tenant_id,
            limits,
            last: 0,
            total: 0,
            counts: HashMap::new(),
        })
    }

    /// Use both principals from the reviewer's live admission and a trusted
    /// Unix second. Even an authorized reviewer cannot approve their own mail.
    pub fn approve_false_positive(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        incident: Incident<'_>,
        justification: &str,
        now: i64,
    ) -> Result<(), Denial> {
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        self.review(
            user.domain_id(),
            user.user(),
            incident,
            justification,
            now,
            |required| {
                let proof = admin
                    .require_any_permission(required)
                    .map_err(|_| Denial::Forbidden)?;
                require_scope(
                    incident.tenant_id,
                    proof.enforced_domain_scope(),
                    admin.role_group_ids().len(),
                    admin.is_unconfined(),
                    admin.global_any(required),
                    proof.sod_enforced(),
                    admin.active_sod_classes(),
                )
            },
        )
    }

    fn review(
        &mut self,
        domain: Option<i64>,
        actor: ActorId,
        incident: Incident<'_>,
        justification: &str,
        now: i64,
        authorize: impl FnOnce(&[&str]) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if domain != Some(self.tenant_id)
            || incident.tenant_id != self.tenant_id
            || actor == incident.sender
        {
            return Err(Denial::Forbidden);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last {
            return Err(Denial::InvalidTime);
        }
        authorize(&WRITE)?;
        incident.check_scan()?;
        check_justification(justification)?;
        self.charge(incident.sender, now)
    }

    // Stage the first bucket of a new day before discarding the old day.
    // No denial can advance the clock, reset usage or evict another sender.
    fn charge(&mut self, sender: ActorId, now: i64) -> Result<(), Denial> {
        if now / DAY_SECONDS != self.last / DAY_SECONDS {
            let mut counts = HashMap::new();
            counts.try_reserve(1).map_err(|_| Denial::Capacity)?;
            counts.insert(sender, 1);
            self.counts = counts;
            self.total = 1;
        } else {
            let total = self
                .total
                .checked_add(1)
                .filter(|&n| n <= self.limits.per_tenant)
                .ok_or(Denial::TenantLimit)?;
            if let Some(count) = self.counts.get_mut(&sender) {
                *count = count
                    .checked_add(1)
                    .filter(|&n| n <= self.limits.per_sender)
                    .ok_or(Denial::SenderLimit)?;
            } else {
                self.counts.try_reserve(1).map_err(|_| Denial::Capacity)?;
                self.counts.insert(sender, 1);
            }
            self.total = total;
        }
        self.last = now;
        Ok(())
    }
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    grant: Option<&str>,
) -> Result<(), Denial> {
    if user.1 == Generation(0)
        || user != admin
        || guest
        || impersonator.is_some()
        || grant.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_scope(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_write: bool,
    sod_enforced: bool,
    classes: &BTreeSet<String>,
) -> Result<(), Denial> {
    // With multiple roles an unrelated grant can supply is_unconfined.
    // Require an unrestricted assignment carrying the actual write permission.
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || ((roles > 1 || admin_scope.is_none()) && !global_write)
        || (sod_enforced && (classes.len() != 1 || !classes.contains("security")))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl Incident<'_> {
    fn check_scan(self) -> Result<(), Denial> {
        if self.protection != Protection::Standard {
            return Err(Denial::Protected);
        }
        let Receipt::Complete(hits) = self.scan else {
            return Err(Denial::InvalidScan);
        };
        if hits.is_empty() || hits.len() > MAX_PATTERNS {
            return Err(Denial::InvalidScan);
        }
        let mut previous = None;
        for hit in hits {
            if hit.rule_index >= MAX_PATTERNS
                || previous.is_some_and(|index| index >= hit.rule_index)
                || hit.count == 0
                || !(1..=100).contains(&hit.confidence)
            {
                return Err(Denial::InvalidScan);
            }
            previous = Some(hit.rule_index);
        }
        if self.scan.action() != Some(Action::Override) {
            return Err(Denial::Protected);
        }
        Ok(())
    }
}

// Match the DLP policy tip's non-space minimum and total scalar maximum.
// Inspect the original text, including both ends, without copying or trimming.
fn check_justification(text: &str) -> Result<(), Denial> {
    if text.len() > 4 * MAX_JUSTIFICATION_CHARS {
        return Err(Denial::InvalidJustification);
    }
    let mut visible = 0usize;
    for (index, ch) in text.chars().enumerate() {
        if index >= MAX_JUSTIFICATION_CHARS || forbidden(ch) {
            return Err(Denial::InvalidJustification);
        }
        if !ch.is_whitespace() {
            visible = visible.checked_add(1).ok_or(Denial::InvalidJustification)?;
        }
    }
    if visible < MIN_JUSTIFICATION_CHARS {
        return Err(Denial::InvalidJustification);
    }
    Ok(())
}

fn forbidden(ch: char) -> bool {
    ch.is_control()
        || matches!(ch,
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
    use crate::dlp_pattern_gate::{self as dlp, RuleMatch};

    const LIMITS: Limits = Limits {
        per_sender: 2,
        per_tenant: 3,
    };
    const HIT: RuleMatch = RuleMatch {
        rule_index: 0,
        count: 1,
        confidence: 75,
        action: Action::Override,
    };
    const REASON: &str = "Synthetic sample from training";

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn incident(scan: &Receipt) -> Incident<'_> {
        Incident {
            tenant_id: 7,
            sender: actor(21),
            protection: Protection::Standard,
            scan,
        }
    }

    fn review(guard: &mut Guard, live: Incident<'_>, now: i64) -> Result<(), Denial> {
        guard.review(Some(7), actor(10), live, REASON, now, |_| Ok(()))
    }

    #[test]
    fn only_matching_direct_sessions_with_nonzero_generation() {
        let user = (actor(10), Generation(3));
        let zero = (actor(10), Generation(0));
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
        for (principal, admin) in [
            (user, (actor(11), Generation(3))),
            (user, (actor(10), Generation(4))),
            (user, zero),
            (zero, zero),
        ] {
            assert_eq!(
                require_direct_user(principal, admin, false, None, None),
                Err(Forbidden)
            );
        }
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(actor(11)), None),
            (false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(user, user, guest, impersonator, grant),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn binding_and_clock_fail_before_permission_lookup() -> Result<(), Denial> {
        let mut guard = Guard::new(7, LIMITS)?;
        let scan = Receipt::Complete(vec![HIT]);
        let live = incident(&scan);
        for (domain, reviewer, tenant) in [
            (None, actor(10), 7),
            (Some(0), actor(10), 7),
            (Some(8), actor(10), 7),
            (Some(7), actor(10), 8),
            (Some(7), live.sender, 7),
        ] {
            let target = Incident {
                tenant_id: tenant,
                ..live
            };
            assert_eq!(
                guard.review(domain, reviewer, target, REASON, 0, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for now in [-1, i64::MIN, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.review(Some(7), actor(10), live, REASON, now, |_| unreachable!()),
                Err(InvalidTime)
            );
        }
        assert!(guard.counts.is_empty());
        review(&mut guard, live, 0)
    }

    #[test]
    fn only_exact_security_or_compliance_writes() -> Result<(), Denial> {
        let mut guard = Guard::new(7, LIMITS)?;
        let scan = Receipt::Complete(vec![HIT]);
        let mut attempt = |permission: &str| {
            guard.review(Some(7), actor(10), incident(&scan), REASON, 1, |required| {
                required
                    .contains(&permission)
                    .then_some(())
                    .ok_or(Forbidden)
            })
        };
        for permission in [
            "*",
            "security.*",
            "mail.security",
            "compliance.read",
            "security.write.extra",
            "Security.write",
            "audit.export",
        ] {
            assert_eq!(attempt(permission), Err(Forbidden));
        }
        attempt("security.write")?;
        attempt("compliance.write")?;
        assert_eq!(guard.total, 2);
        Ok(())
    }

    #[test]
    fn narrowest_domain_and_permission_specific_ou_reach_survive_role_union() {
        let security = BTreeSet::from(["security".to_owned()]);
        let check = |scope, roles, free, global| {
            require_scope(7, scope, roles, free, global, true, &security)
        };
        assert_eq!(check(Some(7), 1, true, false), Ok(()));
        assert_eq!(check(Some(7), 2, true, true), Ok(()));
        assert_eq!(check(None, 1, true, true), Ok(()));
        assert_eq!(check(Some(8), 2, true, true), Err(Forbidden));
        assert_eq!(check(Some(7), 0, true, true), Err(Forbidden));
        assert_eq!(check(Some(7), 1, false, false), Err(Forbidden));
        assert_eq!(check(Some(7), 2, true, false), Err(Forbidden));
        assert_eq!(check(None, 1, true, false), Err(Forbidden));
        assert_eq!(check(None, 2, true, false), Err(Forbidden));
    }

    #[test]
    fn enforced_dengbao_class_is_exact_and_exclusive() {
        for names in [
            vec![],
            vec!["audit"],
            vec!["system"],
            vec!["compliance"],
            vec!["Security"],
            vec!["security", "system"],
        ] {
            let classes = names.into_iter().map(str::to_owned).collect();
            assert_eq!(
                require_scope(7, Some(7), 1, true, false, true, &classes),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn stronger_policies_and_incomplete_scans_never_spend_quota() -> Result<(), Denial> {
        let mut guard = Guard::new(7, LIMITS)?;
        let scan = Receipt::Complete(vec![HIT]);
        for protection in [
            Protection::HardBlock,
            Protection::Malware,
            Protection::Regulated,
            Protection::Unknown,
        ] {
            let live = Incident {
                protection,
                ..incident(&scan)
            };
            assert_eq!(review(&mut guard, live, DAY_SECONDS), Err(Protected));
            assert_eq!(
                guard.review(Some(7), live.sender, live, REASON, DAY_SECONDS, |_| Ok(())),
                Err(Forbidden)
            );
        }
        for action in [Action::Quarantine, Action::Block] {
            let other = RuleMatch {
                action,
                rule_index: 1,
                ..HIT
            };
            let mixed = Receipt::Complete(vec![HIT, other]);
            assert_eq!(
                review(&mut guard, incident(&mixed), DAY_SECONDS),
                Err(Protected)
            );
        }
        let audit = Receipt::Complete(vec![RuleMatch {
            action: Action::Audit,
            ..HIT
        }]);
        assert_eq!(review(&mut guard, incident(&audit), 1), Err(Protected));
        for bad in [
            Receipt::Refused(dlp::Error::Timeout),
            Receipt::Complete(vec![]),
            Receipt::Complete(vec![HIT; MAX_PATTERNS + 1]),
            Receipt::Complete(vec![HIT, HIT]),
            Receipt::Complete(vec![RuleMatch {
                rule_index: MAX_PATTERNS,
                ..HIT
            }]),
            Receipt::Complete(vec![RuleMatch { count: 0, ..HIT }]),
            Receipt::Complete(vec![RuleMatch {
                confidence: 0,
                ..HIT
            }]),
            Receipt::Complete(vec![RuleMatch {
                confidence: 101,
                ..HIT
            }]),
        ] {
            assert_eq!(review(&mut guard, incident(&bad), 1), Err(InvalidScan));
        }
        assert!(guard.counts.is_empty());
        assert_eq!((guard.last, guard.total), (0, 0));
        Ok(())
    }

    #[test]
    fn justification_bounds_count_scalars_and_exclude_whitespace_from_minimum() {
        for reason in ["", "        ", "1234 56789   ", "123456789\u{3000}"] {
            assert_eq!(check_justification(reason), Err(InvalidJustification));
        }
        assert_eq!(check_justification("1234 56789雪"), Ok(()));
        let max = "🦀".repeat(MAX_JUSTIFICATION_CHARS);
        assert_eq!(check_justification(&max), Ok(()));
        for reason in [max + "x", "a".repeat(MAX_JUSTIFICATION_CHARS + 1)] {
            assert_eq!(check_justification(&reason), Err(InvalidJustification));
        }
    }

    #[test]
    fn no_controls_fillers_bidi_or_selectors_anywhere() {
        for ch in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200d}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            for reason in [
                format!("{ch}{REASON}"),
                format!("a{ch}{REASON}"),
                format!("{REASON}{ch}"),
            ] {
                assert_eq!(check_justification(&reason), Err(InvalidJustification));
            }
        }
    }

    #[test]
    fn invalid_caps_never_clamp_or_disable_counting() {
        assert_eq!(Guard::new(0, LIMITS).err(), Some(Forbidden));
        for (per_sender, per_tenant) in [
            (0, 2),
            (1, 0),
            (3, 2),
            (MAX_PER_SENDER + 1, MAX_PER_TENANT),
            (1, MAX_PER_TENANT + 1),
            (usize::MAX, usize::MAX),
        ] {
            assert_eq!(
                Guard::new(
                    7,
                    Limits {
                        per_sender,
                        per_tenant
                    }
                )
                .err(),
                Some(InvalidLimits)
            );
        }
    }

    #[test]
    fn full_tenant_cannot_evict_a_sender_or_consume_another_tenants_budget() -> Result<(), Denial> {
        let limits = Limits {
            per_sender: 1,
            per_tenant: 1,
        };
        let mut first = Guard::new(7, limits)?;
        let mut second = Guard::new(8, limits)?;
        let scan = Receipt::Complete(vec![HIT]);
        let live = incident(&scan);
        review(&mut first, live, 1)?;
        let next = Incident {
            sender: actor(22),
            ..live
        };
        assert_eq!(review(&mut first, next, 2), Err(TenantLimit));
        assert_eq!(first.counts.len(), 1);
        assert_eq!(first.counts.get(&live.sender), Some(&1));
        let other = Incident {
            tenant_id: 8,
            ..next
        };
        second.review(Some(8), actor(11), other, REASON, 2, |_| Ok(()))
    }

    #[test]
    fn quotas_span_reviewers_and_roll_only_on_successful_utc_day_change() -> Result<(), Denial> {
        let mut guard = Guard::new(7, LIMITS)?;
        let scan = dlp::scan(
            &[dlp::Rule {
                pattern: dlp::Pattern::Literal("sample"),
                min_count: 1,
                min_confidence: 75,
                action: Action::Override,
            }],
            "sample",
            dlp::ScanBudget::default(),
        );
        let live = incident(&scan);
        let other = Incident {
            sender: actor(22),
            ..live
        };
        review(&mut guard, live, 0)?;
        guard.review(Some(7), actor(11), live, REASON, 1, |_| Ok(()))?;
        assert_eq!(review(&mut guard, live, DAY_SECONDS - 1), Err(SenderLimit));
        review(&mut guard, other, 2)?;
        assert_eq!(review(&mut guard, other, DAY_SECONDS - 1), Err(TenantLimit));
        assert_eq!(
            guard.review(Some(7), actor(10), live, "", DAY_SECONDS, |_| Ok(())),
            Err(InvalidJustification)
        );
        assert_eq!((guard.last, guard.total, guard.counts.len()), (2, 3, 2));
        review(&mut guard, live, DAY_SECONDS)?;
        assert_eq!((guard.total, guard.counts.len()), (1, 1));
        assert_eq!(review(&mut guard, other, DAY_SECONDS - 1), Err(InvalidTime));
        review(&mut guard, live, DAY_SECONDS)?;
        assert_eq!(review(&mut guard, live, DAY_SECONDS), Err(SenderLimit));
        Ok(())
    }

    #[test]
    fn fixed_results_never_echo_justification_or_mail_data() -> Result<(), Denial> {
        let mut guard = Guard::new(7, LIMITS)?;
        let scan = Receipt::Complete(vec![HIT]);
        let reason = "private-subject user@example.invalid";
        let mut attempt =
            |text: &str| guard.review(Some(7), actor(10), incident(&scan), text, 0, |_| Ok(()));
        let refused = attempt(&format!("{reason}\r"));
        let accepted = attempt(reason);
        assert_eq!(
            format!("{refused:?} {accepted:?}"),
            "Err(InvalidJustification) Ok(())"
        );
        assert_eq!(guard.total, 1);
        Ok(())
    }
}
