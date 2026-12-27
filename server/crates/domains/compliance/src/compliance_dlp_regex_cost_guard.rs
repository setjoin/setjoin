//! Preflight one complete DLP scan, with one custom pattern per rule. Keep a
//! guard per binding, restore durable fences before use and supply fresh server
//! evidence. A denial must stop the scan, never count as a clean result.
//!
//! Admission covers only the supplied patterns and decoded length. Use literal
//! matching for keywords and a bounded, flag-free matcher for regexes. Enforce
//! runtime limits separately. No matching, persistence or delivery here.
#![forbid(unsafe_code)]

pub use crate::dlp_sensitive_type_cap_guard::Binding;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;
use std::iter::Peekable;
use std::str::Chars;

const WRITE: &str = "compliance.write";
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_NAME_BYTES: usize = 200;

// The security column of admin-identity's private roles::PERM_CLASSES.
// The parity test includes shared reads and excludes unclassified grants.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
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

/// Positive, inclusive limits. The count and step budget cover all rules,
/// including duplicate patterns and misses. Byte limits are per pattern.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_patterns: usize,
    pub max_pattern_bytes: usize,
    pub max_scan_steps: usize,
}

impl Policy {
    // Align with the active DLP rule cap and transport rule_eval_budget.
    pub const MAX: Self = Self {
        max_patterns: crate::dlp_rule_priority_guard::MAX_ACTIVE_RULES,
        max_pattern_bytes: 256,
        max_scan_steps: 12 << 20,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_patterns).contains(&self.max_patterns)
            || !(1..=ceiling.max_pattern_bytes).contains(&self.max_pattern_bytes)
            || !(1..=ceiling.max_scan_steps).contains(&self.max_scan_steps)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted server evidence. Report terminal flags even if policy resolution
/// failed. The count is the independently resolved complete rule inventory.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub legal_hold: bool,
    pub revoked: bool,
    pub policy: Option<Policy>,
    pub pattern_count: usize,
}

#[derive(Clone, Copy)]
pub enum Pattern<'a> {
    /// Literal UTF-8, including any regex metacharacters.
    Keyword(&'a str),
    /// Finite expressions only. Every branch must consume input. Groups
    /// containing alternatives or quantifiers cannot themselves repeat.
    Regex(&'a str),
}

#[derive(Clone, Copy)]
pub struct Scan<'a> {
    pub binding: Binding,
    pub policy_name: &'a str,
    pub patterns: &'a [Pattern<'a>],
    /// Server-measured UTF-8 length of the entire decoded input.
    pub message_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Revoked,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    PatternCount,
    PatternSize,
    InvalidPattern,
    UnsafeRegex,
    StepLimit,
    Capacity,
}

#[derive(Clone, Copy)]
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "security";
        if !self.direct
            || self.domain != Some(tenant)
            || self.user != (binding.actor_id, binding.generation)
            || self.user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unrestricted role cannot widen an OU-only write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[WRITE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct ComplianceDlpRegexCostGuard {
    binding: Binding,
    ceiling: Policy,
    legal_hold: bool,
    revoked: bool,
    last_now: i64,
}

impl ComplianceDlpRegexCostGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            legal_hold: false,
            revoked: false,
            last_now: 0,
        })
    }

    /// Latch all matching evidence without a clock or authorization lookup.
    pub fn observe(&mut self, live: Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.legal_hold |= live.legal_hold;
        self.revoked |= live.revoked;
        if self.legal_hold {
            Err(Denial::LegalHold)
        } else if self.revoked {
            Err(Denial::Revoked)
        } else {
            Ok(())
        }
    }

    /// Use sealed principals from one request and UTC Unix seconds. A successful
    /// admission pins the new limits for the rest of this generation.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Snapshot,
        scan: Scan<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, scan, now, |binding| {
            Writer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, |wanted| admin.global_any(wanted))
        })
    }

    fn check_with(
        &mut self,
        live: Snapshot,
        scan: Scan<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A misbound request must neither suppress nor learn matching evidence.
        let observed = self.observe(live);
        if scan.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        authorize(self.binding)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        scan.validate(live.pattern_count, policy)?;
        self.ceiling = policy;
        self.last_now = now;
        Ok(())
    }
}

fn valid_line(text: &str) -> bool {
    !text.trim().is_empty()
        && !text.chars().any(|c| {
            c.is_control()
                || (c != ' ' && c.is_whitespace())
                || matches!(c,
                    '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
                    | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
                    | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                    | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                    | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                    | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
                    | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                    | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
        })
}

impl Scan<'_> {
    fn validate(self, count: usize, policy: Policy) -> Result<(), Denial> {
        if !(1..=policy.max_patterns).contains(&count) || self.patterns.len() != count {
            return Err(Denial::PatternCount);
        }
        if self.policy_name.len() > MAX_NAME_BYTES || !valid_line(self.policy_name) {
            return Err(Denial::InvalidPolicy);
        }
        // Include the end position even for empty messages.
        let positions = self.message_bytes.checked_add(1).ok_or(Denial::StepLimit)?;
        let mut remaining = policy.max_scan_steps;
        for pattern in self.patterns {
            let (Pattern::Keyword(text) | Pattern::Regex(text)) = *pattern;
            if text.len() > policy.max_pattern_bytes {
                return Err(Denial::PatternSize);
            }
            if !valid_line(text) {
                return Err(Denial::InvalidPattern);
            }
            let width = match pattern {
                Pattern::Keyword(_) => text.len(),
                Pattern::Regex(_) => regex_cost(text)?,
            };
            remaining = positions
                .checked_mul(width)
                .and_then(|cost| remaining.checked_sub(cost))
                .ok_or(Denial::StepLimit)?;
        }
        Ok(())
    }
}

const MAX_DEPTH: usize = 8;
const MAX_PATHS: usize = 256;
const MAX_REPEAT: usize = 255;
type Input<'a> = Peekable<Chars<'a>>;

// Only simple classes and ordered ASCII ranges. No nested classes, set
// operators, POSIX collating elements or additional escape grammar.
fn character_class(input: &mut Input<'_>) -> Result<(), Denial> {
    input.next_if_eq(&'^');
    let mut nonempty = false;
    while let Some(c) = input.next() {
        match c {
            ']' if nonempty => return Ok(()),
            ']' | '[' | '\\' | '&' | '~' | '|' => return Err(Denial::UnsafeRegex),
            '-' if nonempty && input.peek() != Some(&']') => return Err(Denial::UnsafeRegex),
            _ => {}
        }
        nonempty = true;
        if input.next_if_eq(&'-').is_some() {
            let end = input.next().ok_or(Denial::UnsafeRegex)?;
            if end == ']' && c != '-' {
                return Ok(());
            }
            if c > end
                || !(c.is_ascii_digit() && end.is_ascii_digit()
                    || c.is_ascii_lowercase() && end.is_ascii_lowercase()
                    || c.is_ascii_uppercase() && end.is_ascii_uppercase())
            {
                return Err(Denial::UnsafeRegex);
            }
        }
    }
    Err(Denial::UnsafeRegex)
}

fn count(input: &mut Input<'_>) -> Result<usize, Denial> {
    let mut value = 0usize;
    let mut seen = false;
    while let Some(c) = input.next_if(char::is_ascii_digit) {
        if seen && value == 0 {
            return Err(Denial::UnsafeRegex);
        }
        seen = true;
        let digit = c
            .to_digit(10)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Denial::UnsafeRegex)?;
        value = value
            .checked_mul(10)
            .and_then(|n| n.checked_add(digit))
            .filter(|&n| n <= MAX_REPEAT)
            .ok_or(Denial::UnsafeRegex)?;
    }
    seen.then_some(value).ok_or(Denial::UnsafeRegex)
}

fn repetition(input: &mut Input<'_>) -> Result<Option<(usize, usize)>, Denial> {
    if input.next_if_eq(&'?').is_some() {
        return Ok(Some((0, 1)));
    }
    if input.next_if_eq(&'{').is_none() {
        return Ok(None);
    }
    let low = count(input)?;
    let high = if input.next_if_eq(&',').is_some() {
        count(input)?
    } else {
        low
    };
    if input.next() != Some('}') || high == 0 || high < low {
        return Err(Denial::UnsafeRegex);
    }
    Ok(Some((low, high)))
}

#[derive(Default)]
struct Group {
    // Every branch must consume input, even with all optional atoms absent.
    required: bool,
    // An enclosing repeat must not hide a choice or a nested quantifier.
    complex: bool,
}

fn multiply_paths(paths: usize, choices: usize) -> Result<usize, Denial> {
    paths
        .checked_mul(choices)
        .filter(|&n| n <= MAX_PATHS)
        .ok_or(Denial::UnsafeRegex)
}

// Consume exactly one suffix per atom. A second suffix, bare quantifier,
// unbounded repeat or group extension cannot start an atom. Only outer
// anchors, literal escapes and common single-character shorthands are safe.
fn regex_cost(pattern: &str) -> Result<usize, Denial> {
    let mut stack = Vec::new();
    stack.try_reserve(MAX_DEPTH).map_err(|_| Denial::Capacity)?;
    let mut group = Group::default();
    let mut input = pattern.chars().peekable();
    input.next_if_eq(&'^');
    let mut paths = 1usize;
    let mut largest_repeat = 1usize;
    while let Some(c) = input.next() {
        let complex = match c {
            '(' => {
                if stack.len() >= MAX_DEPTH {
                    return Err(Denial::UnsafeRegex);
                }
                stack.push(std::mem::take(&mut group));
                continue;
            }
            ')' if group.required => {
                let child = group;
                group = stack.pop().ok_or(Denial::UnsafeRegex)?;
                child.complex
            }
            '|' if group.required => {
                paths = multiply_paths(paths, 2)?;
                group.required = false;
                group.complex = true;
                continue;
            }
            '$' if stack.is_empty() && input.peek().is_none() => break,
            '^' | '$' | ')' | '|' | '*' | '+' | '?' | '{' | '}' | ']' => {
                return Err(Denial::UnsafeRegex);
            }
            '[' => {
                character_class(&mut input)?;
                false
            }
            '\\' => {
                let escaped = input.next().ok_or(Denial::UnsafeRegex)?;
                if !r"\.^$|?*+()[]{}dDsSwW".contains(escaped) {
                    return Err(Denial::UnsafeRegex);
                }
                false
            }
            _ => false,
        };
        if let Some((low, high)) = repetition(&mut input)? {
            if complex {
                return Err(Denial::UnsafeRegex);
            }
            let choices = high
                .checked_sub(low)
                .and_then(|n| n.checked_add(1))
                .ok_or(Denial::UnsafeRegex)?;
            paths = multiply_paths(paths, choices)?;
            largest_repeat = largest_repeat.max(high);
            group.complex = true;
            group.required |= low > 0;
        } else {
            group.complex |= complex;
            group.required = true;
        }
    }
    if !stack.is_empty() || !group.required {
        return Err(Denial::UnsafeRegex);
    }
    // Since repetitions never nest, the largest bound covers every source
    // byte on any one path. Charge all possible paths at every start position.
    pattern
        .len()
        .checked_mul(largest_repeat)
        .and_then(|n| n.checked_mul(paths))
        .ok_or(Denial::StepLimit)
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::Pattern::*;
    use super::*;

    const POLICY: Policy = Policy {
        max_patterns: 2,
        max_pattern_bytes: 16,
        max_scan_steps: 1_000,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            policy_id: 11,
            actor_id: ActorId::new(1234567).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> ComplianceDlpRegexCostGuard {
        ComplianceDlpRegexCostGuard::new(binding(), POLICY).unwrap()
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: binding(),
            legal_hold: false,
            revoked: false,
            policy: Some(POLICY),
            pattern_count: 2,
        }
    }

    fn scan() -> Scan<'static> {
        Scan {
            binding: binding(),
            policy_name: "Private policy",
            patterns: &[Keyword("secret"), Regex(r"\d{2}")],
            message_bytes: 9,
        }
    }

    fn allow(b: Binding) -> Result<(), Denial> {
        assert!(b == binding());
        Ok(())
    }

    #[test]
    fn invalid_or_foreign_bindings_never_read_or_set_fences() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { policy_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                ComplianceDlpRegexCostGuard::new(bad, POLICY).err(),
                Some(BindingMismatch)
            );
        }
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding { policy_id: 12, ..b },
            Binding {
                actor_id: ActorId::new(99).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut g = guard();
            let other = Snapshot {
                binding: foreign,
                legal_hold: true,
                ..live()
            };
            assert_eq!(g.observe(other), Err(BindingMismatch));
            assert_eq!(g.observe(live()), Ok(()));
            let wrong = Scan {
                binding: foreign,
                ..scan()
            };
            let stop = Snapshot {
                revoked: true,
                ..live()
            };
            assert_eq!(g.check_with(stop, wrong, -1, allow), Err(BindingMismatch));
            assert_eq!(g.observe(other), Err(BindingMismatch));
            assert_eq!(g.check_with(live(), wrong, 0, allow), Err(BindingMismatch));
            assert_eq!(g.observe(live()), Err(Revoked));
        }
    }

    #[test]
    fn terminal_evidence_precedes_clock_authorization_and_policy() {
        for (legal_hold, reason) in [(true, LegalHold), (false, Revoked)] {
            let mut g = guard();
            let stop = Snapshot {
                legal_hold,
                revoked: true,
                policy: None,
                pattern_count: 0,
                ..live()
            };
            let mut called = false;
            assert_eq!(
                g.check_with(stop, scan(), -1, |_| {
                    called = true;
                    Err(Forbidden)
                }),
                Err(reason)
            );
            assert!(!called);
            assert!(g.revoked);
            assert_eq!(g.check_with(live(), scan(), i64::MAX, allow), Err(reason));
            assert_eq!(
                g.observe(Snapshot {
                    legal_hold: true,
                    ..live()
                }),
                Err(LegalHold)
            );
            assert_eq!(g.check_with(live(), scan(), 0, allow), Err(LegalHold));
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn security_grants_match_the_canonical_catalog() {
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
    fn direct_tenant_writer_requires_enforced_exact_class_and_unconfined_grant() {
        let b = binding();
        let pair = (b.actor_id, b.generation);
        let writer = Writer {
            user: pair,
            admin: pair,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&BTreeSet::from(["security".to_owned()])),
            permissions: &BTreeSet::from([WRITE.to_owned(), "users.read".to_owned()]),
        };
        assert_eq!(writer.require_direct_user(b, |_| false), Ok(()));
        let changed = (ActorId::new(88).unwrap(), b.generation);
        for bad in [
            Writer {
                user: changed,
                admin: changed,
                ..writer
            },
            Writer {
                admin: changed,
                ..writer
            },
            Writer {
                user: (b.actor_id, Generation(0)),
                ..writer
            },
            Writer {
                admin: (b.actor_id, Generation(4)),
                ..writer
            },
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(8),
                ..writer
            },
            Writer {
                direct: false,
                ..writer
            },
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::new()),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["audit".to_owned()])),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["security".to_owned(), "audit".to_owned()])),
                ..writer
            },
            Writer {
                permissions: &BTreeSet::from(["compliance.read".to_owned()]),
                ..writer
            },
        ] {
            assert_eq!(bad.require_direct_user(b, |_| true), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "compliance.write.more",
            "COMPLIANCE.WRITE",
            "users.create",
        ] {
            let permissions = BTreeSet::from([WRITE.to_owned(), extra.to_owned()]);
            let bad = Writer {
                permissions: &permissions,
                ..writer
            };
            assert_eq!(bad.require_direct_user(b, |_| true), Err(Forbidden));
        }
        for scoped in [
            Writer { roles: 2, ..writer },
            Writer {
                admin_scope: None,
                ..writer
            },
        ] {
            assert_eq!(scoped.require_direct_user(b, |_| false), Err(Forbidden));
            assert_eq!(
                scoped.require_direct_user(b, |wanted| wanted == [WRITE]),
                Ok(())
            );
        }
    }

    #[test]
    fn policy_and_clock_changes_are_atomic_and_never_clamped() {
        let mut g = guard();
        assert_eq!(g.check_with(live(), scan(), 0, allow), Ok(()));
        assert_eq!(g.check_with(live(), scan(), 4, allow), Ok(()));
        let max = Policy::MAX;
        assert!(ComplianceDlpRegexCostGuard::new(binding(), max).is_ok());
        for bad in [
            Policy {
                max_patterns: 0,
                ..max
            },
            Policy {
                max_pattern_bytes: 0,
                ..max
            },
            Policy {
                max_scan_steps: 0,
                ..max
            },
            Policy {
                max_patterns: max.max_patterns + 1,
                ..max
            },
            Policy {
                max_pattern_bytes: max.max_pattern_bytes + 1,
                ..max
            },
            Policy {
                max_scan_steps: max.max_scan_steps + 1,
                ..max
            },
        ] {
            assert_eq!(
                ComplianceDlpRegexCostGuard::new(binding(), bad).err(),
                Some(InvalidPolicy)
            );
        }
        for policy in [
            None,
            Some(Policy {
                max_patterns: 0,
                ..POLICY
            }),
            Some(Policy {
                max_pattern_bytes: 0,
                ..POLICY
            }),
            Some(Policy {
                max_scan_steps: 0,
                ..POLICY
            }),
            Some(Policy {
                max_patterns: 3,
                ..POLICY
            }),
            Some(Policy {
                max_pattern_bytes: 17,
                ..POLICY
            }),
            Some(Policy {
                max_patterns: 1,
                max_scan_steps: 1_001,
                ..POLICY
            }),
        ] {
            assert_eq!(
                g.check_with(Snapshot { policy, ..live() }, scan(), 100, allow),
                Err(InvalidPolicy)
            );
        }
        let tighter = Snapshot {
            policy: Some(Policy {
                max_scan_steps: 200,
                ..POLICY
            }),
            ..live()
        };
        for now in [-1, 3, i64::MAX] {
            assert_eq!(g.check_with(tighter, scan(), now, allow), Err(InvalidClock));
        }
        assert_eq!(
            g.check_with(tighter, scan(), 100, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(g.last_now, 4);
        assert_eq!(g.check_with(live(), scan(), 4, allow), Ok(()));
        assert_eq!(g.check_with(tighter, scan(), 5, allow), Ok(()));
        assert_eq!(g.check_with(live(), scan(), 6, allow), Err(InvalidPolicy));
        assert_eq!(g.last_now, 5);
    }

    fn validate(patterns: &[Pattern<'_>], bytes: usize, policy: Policy) -> Result<(), Denial> {
        Scan {
            patterns,
            message_bytes: bytes,
            ..scan()
        }
        .validate(patterns.len(), policy)
    }

    #[test]
    fn complete_inventory_and_utf8_byte_limits_apply_before_parsing() {
        for count in [0, 1, 3, usize::MAX] {
            assert_eq!(scan().validate(count, POLICY), Err(PatternCount));
        }
        assert_eq!(validate(&[], 0, POLICY), Err(PatternCount));
        assert_eq!(
            validate(&[Keyword("a"), Regex("b"), Keyword("a")], 0, POLICY),
            Err(PatternCount)
        );
        let max = Policy::MAX;
        assert_eq!(
            validate(&[Keyword("a"); Policy::MAX.max_patterns], 1, max),
            Ok(())
        );
        assert_eq!(
            validate(&[Regex("a"); Policy::MAX.max_patterns + 1], 1, max),
            Err(PatternCount)
        );
        let full = "é".repeat(max.max_pattern_bytes / 2);
        assert_eq!(validate(&[Keyword(&full), Regex(&full)], 0, max), Ok(()));
        let over = format!("{full}(");
        for pattern in [Keyword(&over), Regex(&over)] {
            assert_eq!(validate(&[pattern], 0, max), Err(PatternSize));
        }
        assert_eq!(
            validate(&[Keyword(" "), Keyword("")], 0, POLICY),
            Err(InvalidPattern)
        );
    }

    #[test]
    fn budget_charges_each_position_pattern_expansion_and_path() {
        // "secret" costs six and \d{2} costs ten per position.
        let exact = Policy {
            max_scan_steps: 160,
            ..POLICY
        };
        assert_eq!(scan().validate(2, exact), Ok(()));
        let one_less = Policy {
            max_scan_steps: 159,
            ..POLICY
        };
        assert_eq!(scan().validate(2, one_less), Err(StepLimit));
        for bytes in [10, usize::MAX / 2, usize::MAX] {
            assert_eq!(validate(scan().patterns, bytes, exact), Err(StepLimit));
        }
        let one = Policy {
            max_scan_steps: 1,
            ..POLICY
        };
        assert_eq!(validate(&[Keyword("a")], 0, one), Ok(()));
        assert_eq!(
            validate(&[Keyword("a"), Keyword("a")], 0, one),
            Err(StepLimit)
        );
        let ranged = "a{2,4}";
        assert_eq!(regex_cost(ranged), Ok(ranged.len() * 4 * 3));
        assert_eq!(regex_cost("a|b"), Ok(6));
        assert_eq!(validate(&[Regex("a{255}")], 0, POLICY), Err(StepLimit));
        assert_eq!(validate(&[Keyword("a{255}")], 0, POLICY), Ok(()));
    }

    #[test]
    fn only_bounded_unambiguous_repetition_and_known_escapes_are_admitted() {
        for pattern in [
            r"^[A-Z]{2}-\d{4,6}$",
            r"(ab){3}",
            r"(a|bc)d",
            r"colou?r",
            r"\(a\+\)\+",
            r"\\1",
            r"[+*?]{1,3}",
            r"[^a-z0-9_-]",
            "机密",
            "a?a?a?a?a?a?a?a?b",
            "((((((((x))))))))",
        ] {
            assert_eq!(validate(&[Regex(pattern)], 0, Policy::MAX), Ok(()));
        }
        for pattern in [
            r"(a)\1",
            r"\0",
            r"\12",
            r"\k<name>",
            r"\g{1}",
            r"(?P=name)",
            "(?=a)",
            "(?!a)",
            "(?<=a)",
            "(?<!a)",
            "(?i)a",
            "(?R)",
            "(?>ab)",
            "(a+)+",
            "(a{2}){2}",
            "((ab?c)d)?x",
            "(a|aa){2}",
            "a{2}?",
            "ab??",
            "a*",
            "^a+$",
            "a{1,}",
            "a{,2}",
            "a{0}",
            "a{2,1}",
            "a{01}",
            "a{256}",
            "a{99999999999999999999999999999}",
            "a{1",
            "a{1, 2}",
            "a?",
            "^$",
            "|x",
            "x|",
            "x||y",
            "(a|)",
            "(",
            ")",
            "()",
            "a$b",
            "a^b",
            "[",
            "[]",
            "[z-a]",
            "[a&&b]",
            "[[:digit:]]",
            r"[\1]",
            r"\x31",
            "\\",
            "a?a?a?a?a?a?a?a?a?b",
            "(((((((((x)))))))))",
        ] {
            assert_eq!(
                validate(&[Regex(pattern)], 0, Policy::MAX),
                Err(UnsafeRegex)
            );
            assert_eq!(validate(&[Keyword(pattern)], 0, Policy::MAX), Ok(()));
        }
    }

    #[test]
    fn single_line_fields_refuse_controls_whitespace_and_invisibles() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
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
            let input = format!("a{c}b");
            for pattern in [Keyword(&input), Regex(&input)] {
                assert_eq!(validate(&[pattern], 1, POLICY), Err(InvalidPattern));
            }
            let bad = Scan {
                policy_name: &input,
                ..scan()
            };
            assert_eq!(bad.validate(2, POLICY), Err(InvalidPolicy));
        }
        let long = "x".repeat(MAX_NAME_BYTES + 1);
        for policy_name in ["", " ", &long] {
            assert_eq!(
                Scan {
                    policy_name,
                    ..scan()
                }
                .validate(2, POLICY),
                Err(InvalidPolicy)
            );
        }
    }

    #[test]
    fn no_partial_success_or_sensitive_diagnostics() {
        let mut g = guard();
        let bad = Scan {
            patterns: &[Keyword("secret"), Regex("private+")],
            ..scan()
        };
        let result = g.check_with(live(), bad, 100, allow);
        assert_eq!(format!("{result:?}"), "Err(UnsafeRegex)");
        assert_eq!(g.last_now, 0);
        assert_eq!(
            format!("{:?}", g.check_with(live(), scan(), 0, allow)),
            "Ok(())"
        );
    }
}
