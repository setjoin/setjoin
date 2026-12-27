//! Security preflight for one transport rule and one decoded, unfolded header
//! (including Subject). Reuse one guard per trusted tenant/rule across attempts.
//! The caller owns durable fences, transport write authorization, aggregate
//! execution budgets and the matcher deadline. No matching or persistence here.
#![forbid(unsafe_code)]

use crate::header_mod_allowlist::{MAX_LINE_BYTES, MAX_NAME_BYTES};
pub use crate::rule_eval_budget::MAX_PATTERN_BYTES;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;
use std::iter::Peekable;
use std::str::Chars;

const WRITE: &str = "security.write";
const MAX_RULE_NAME_BYTES: usize = 200;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_FINITE_PATHS: usize = 256;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub rule_id: i64,
}

/// Inclusive, positive limits. Count every unescaped alternation and
/// quantifier across the entire expression, including nested branches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_pattern_bytes: usize,
    pub max_depth: usize,
    pub max_alternations: usize,
    pub max_quantifiers: usize,
    /// Upper bound in a counted repetition. Star and plus have a separate
    /// one-run limit and require start anchoring.
    pub max_repeat: usize,
}

pub const MAX_POLICY: Policy = Policy {
    max_pattern_bytes: MAX_PATTERN_BYTES,
    max_depth: 8,
    max_alternations: 8,
    max_quantifiers: 8,
    max_repeat: 32,
};

impl Policy {
    fn tighten(self, live: Self) -> Result<Self, Denial> {
        fn limit(held: usize, next: usize, ceiling: usize) -> Result<usize, Denial> {
            if !(1..=ceiling).contains(&next) {
                return Err(Denial::InvalidPolicy);
            }
            Ok(held.min(next))
        }
        Ok(Self {
            max_pattern_bytes: limit(
                self.max_pattern_bytes,
                live.max_pattern_bytes,
                MAX_PATTERN_BYTES,
            )?,
            max_depth: limit(self.max_depth, live.max_depth, MAX_POLICY.max_depth)?,
            max_alternations: limit(
                self.max_alternations,
                live.max_alternations,
                MAX_POLICY.max_alternations,
            )?,
            max_quantifiers: limit(
                self.max_quantifiers,
                live.max_quantifiers,
                MAX_POLICY.max_quantifiers,
            )?,
            max_repeat: limit(self.max_repeat, live.max_repeat, MAX_POLICY.max_repeat)?,
        })
    }
}

/// Trusted evidence. Report terminal flags even when policy is unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub scope: Scope,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub revoked: bool,
    pub policy: Option<Policy>,
}

/// Complete inputs to one search. Never truncate or normalize after admission.
#[derive(Clone, Copy)]
pub struct Candidate<'a> {
    pub scope: Scope,
    pub rule_name: &'a str,
    pub header_name: &'a str,
    pub unfolded_value: &'a str,
    pub pattern: &'a str,
}

/// Closed diagnostic codes only. No rule names, patterns or message data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidField,
    InvalidPattern,
    PatternLimit,
    DepthLimit,
    AlternationLimit,
    QuantifierLimit,
    UnsafeRepetition,
    Capacity,
}

// Private projection of sealed, live principals. No request-supplied claims.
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
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        granted: impl FnOnce(&str, bool) -> bool,
    ) -> Result<(), Denial> {
        if self.user.1 == Generation(0)
            || self.user != self.admin
            || self.guest
            || self.impersonated
            || self.agent
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || !self
                .enforced_classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
        {
            return Err(Denial::Forbidden);
        }
        // An unrelated unrestricted role cannot widen an OU-only permission.
        if !granted(WRITE, self.admin_scope.is_none() || self.roles > 1) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    scope: Scope,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: Option<i64>,
}

impl Guard {
    pub fn new(scope: Scope) -> Result<Self, Denial> {
        if scope.tenant_id <= 0 || scope.rule_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            scope,
            terminal: None,
            held_floor: MAX_POLICY,
            last_now: None,
        })
    }

    /// Latch matching evidence independently of authorization or policy health.
    /// A stronger protection can supersede a prior revocation, never the reverse.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use both principals from the same live request and trusted Unix seconds.
    /// Success admits only this exact input to a bounded matcher without flags.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        candidate: Candidate<'_>,
        live: &Snapshot,
        now: i64,
    ) -> Result<(), Denial> {
        self.preflight(candidate, live, now, |tenant| {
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
                enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .require_direct_user(tenant, |permission, global| {
                admin.has_permission(permission) && (!global || admin.global_any(&[permission]))
            })
        })
    }

    fn preflight(
        &mut self,
        candidate: Candidate<'_>,
        live: &Snapshot,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let observation = self.observe(live);
        if candidate.scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        observation?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        authorize(self.scope.tenant_id)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        // A valid tightening applies even if this particular pattern fails.
        self.held_floor = self.held_floor.tighten(policy)?;
        self.last_now = Some(now);
        candidate.validate_fields()?;
        check_pattern(candidate.pattern, self.held_floor)
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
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

impl Candidate<'_> {
    fn validate_fields(self) -> Result<(), Denial> {
        if self.rule_name.len() > MAX_RULE_NAME_BYTES
            || self.rule_name.trim().is_empty()
            || self.rule_name.chars().any(forbidden)
            || self.header_name.is_empty()
            || self.header_name.len() > MAX_NAME_BYTES
            || !self
                .header_name
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b':')
            || self
                .header_name
                .len()
                .checked_add(2)
                .and_then(|n| n.checked_add(self.unfolded_value.len()))
                .is_none_or(|n| n > MAX_LINE_BYTES)
            || self
                .unfolded_value
                .chars()
                .any(|c| c != '\t' && forbidden(c))
        {
            return Err(Denial::InvalidField);
        }
        Ok(())
    }
}

// One frame per open group. Propagate complexity through all descendants,
// including earlier alternatives, so wrapping a repeat cannot hide it.
#[derive(Default)]
struct Group {
    has_atom: bool,
    repeatable: bool,
    complex: bool,
}

impl Group {
    fn atom(&mut self, simple: bool) {
        self.has_atom = true;
        self.repeatable = simple;
        self.complex |= !simple;
    }
}

type Input<'a> = Peekable<Chars<'a>>;

// A deliberately small class grammar. Avoid nested classes, intersections,
// locale-dependent range endpoints and ambiguous escapes inside brackets.
fn character_class(input: &mut Input<'_>) -> Result<(), Denial> {
    input.next_if_eq(&'^');
    let mut nonempty = false;
    while let Some(c) = input.next() {
        match c {
            ']' if nonempty => return Ok(()),
            ']' | '[' | '\\' | '&' | '~' => return Err(Denial::InvalidPattern),
            '-' if nonempty && input.peek() != Some(&']') => return Err(Denial::InvalidPattern),
            _ => {}
        }
        nonempty = true;
        if input.next_if_eq(&'-').is_some() {
            let end = input.next().ok_or(Denial::InvalidPattern)?;
            if end == ']' {
                return Ok(());
            }
            if c > end
                || !(c.is_ascii_digit() && end.is_ascii_digit()
                    || c.is_ascii_lowercase() && end.is_ascii_lowercase()
                    || c.is_ascii_uppercase() && end.is_ascii_uppercase())
            {
                return Err(Denial::InvalidPattern);
            }
        }
    }
    Err(Denial::InvalidPattern)
}

fn count(input: &mut Input<'_>, limit: usize) -> Result<usize, Denial> {
    let mut value = None;
    while let Some(c) = input.next_if(char::is_ascii_digit) {
        let digit = (c as usize)
            .checked_sub('0' as usize)
            .ok_or(Denial::InvalidPattern)?;
        value = Some(
            value
                .unwrap_or(0usize)
                .checked_mul(10)
                .and_then(|n| n.checked_add(digit))
                .filter(|&n| n <= limit)
                .ok_or(Denial::QuantifierLimit)?,
        );
    }
    value.ok_or(Denial::InvalidPattern)
}

// Only finite {n} and {m,n} ranges. Bound the product of finite choices,
// since even independent optional atoms can create many alternative splits.
fn choices(input: &mut Input<'_>, limit: usize) -> Result<usize, Denial> {
    let low = count(input, limit)?;
    let high = if input.next_if_eq(&',').is_some() {
        count(input, limit)?
    } else {
        low
    };
    if high == 0 || input.next() != Some('}') {
        return Err(Denial::InvalidPattern);
    }
    high.checked_sub(low)
        .and_then(|n| n.checked_add(1))
        .ok_or(Denial::InvalidPattern)
}

fn check_pattern(pattern: &str, policy: Policy) -> Result<(), Denial> {
    if pattern.len() > policy.max_pattern_bytes {
        return Err(Denial::PatternLimit);
    }
    if pattern.trim().is_empty() || pattern.chars().any(forbidden) {
        return Err(Denial::InvalidPattern);
    }
    let mut stack = Vec::new();
    stack
        .try_reserve(policy.max_depth)
        .map_err(|_| Denial::Capacity)?;
    let mut group = Group::default();
    let mut input = pattern.chars().peekable();
    let anchored = input.next_if_eq(&'^').is_some();
    let mut unbounded = false;
    let mut alternatives = policy.max_alternations;
    let mut quantifiers = policy.max_quantifiers;
    let mut paths = 1usize;
    while let Some(c) = input.next() {
        let factor = match c {
            '(' => {
                if stack.len() >= policy.max_depth {
                    return Err(Denial::DepthLimit);
                }
                // No flags, lookarounds, named groups or other extensions.
                if input.next_if_eq(&'?').is_some() && input.next() != Some(':') {
                    return Err(Denial::InvalidPattern);
                }
                stack.push(std::mem::take(&mut group));
                continue;
            }
            ')' if group.has_atom => {
                let simple = !group.complex;
                group = stack.pop().ok_or(Denial::InvalidPattern)?;
                group.atom(simple);
                continue;
            }
            '|' if group.has_atom => {
                // A leading ^ only anchors the first top-level branch.
                if anchored && stack.is_empty() {
                    return Err(Denial::InvalidPattern);
                }
                alternatives = alternatives
                    .checked_sub(1)
                    .ok_or(Denial::AlternationLimit)?;
                group = Group {
                    complex: true,
                    ..Group::default()
                };
                2
            }
            '*' | '+' | '?' | '{' => {
                if !group.repeatable {
                    return Err(Denial::UnsafeRepetition);
                }
                quantifiers = quantifiers.checked_sub(1).ok_or(Denial::QuantifierLimit)?;
                group.atom(false);
                match c {
                    '?' => 2,
                    '{' => choices(&mut input, policy.max_repeat)?,
                    // Like rule_eval_budget, permit one variable-length run
                    // only when search cannot restart at every input position.
                    _ if anchored && !unbounded => {
                        unbounded = true;
                        1
                    }
                    _ => return Err(Denial::UnsafeRepetition),
                }
            }
            '$' if stack.is_empty() && input.peek().is_none() => break,
            '^' | '$' | ']' | '}' | ')' | '|' => return Err(Denial::InvalidPattern),
            _ => {
                match c {
                    '[' => character_class(&mut input)?,
                    '\\' => {
                        let escaped = input.next().ok_or(Denial::InvalidPattern)?;
                        if !r"\.^$|?*+()[]{}dDsSwW".contains(escaped) {
                            return Err(Denial::InvalidPattern);
                        }
                    }
                    _ => {}
                }
                group.atom(true);
                continue;
            }
        };
        paths = paths
            .checked_mul(factor)
            .filter(|&n| n <= MAX_FINITE_PATHS)
            .ok_or(Denial::UnsafeRepetition)?;
    }
    if !stack.is_empty() || !group.has_atom {
        return Err(Denial::InvalidPattern);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        rule_id: 5,
    };
    const LIVE: Snapshot = Snapshot {
        scope: SCOPE,
        legal_hold: false,
        immutable: false,
        locked: false,
        revoked: false,
        policy: Some(MAX_POLICY),
    };
    const INPUT: Candidate<'static> = Candidate {
        scope: SCOPE,
        rule_name: "private-rule",
        header_name: "Subject",
        unfolded_value: "private\tsubject",
        pattern: "private-pattern",
    };

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, SCOPE.tenant_id);
        Ok(())
    }

    fn no_lookup(_: i64) -> Result<(), Denial> {
        panic!("unexpected grant lookup")
    }

    #[test]
    fn direct_same_tenant_and_generation_before_permission_lookup() {
        let user = (ActorId::new(3).unwrap(), Generation(1));
        let classes = BTreeSet::from(["security".to_owned()]);
        let direct = Access {
            user,
            admin: user,
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            enforced_classes: Some(&classes),
        };
        let zero = (user.0, Generation(0));
        for access in [
            Access {
                guest: true,
                ..direct
            },
            Access {
                impersonated: true,
                ..direct
            },
            Access {
                agent: true,
                ..direct
            },
            Access {
                user: zero,
                admin: zero,
                ..direct
            },
            Access {
                admin: (user.0, Generation(2)),
                ..direct
            },
            Access {
                admin: (ActorId::new(4).unwrap(), user.1),
                ..direct
            },
            Access {
                domain: None,
                ..direct
            },
            Access {
                domain: Some(8),
                ..direct
            },
            Access {
                admin_scope: Some(8),
                ..direct
            },
            Access {
                unconfined: false,
                ..direct
            },
            Access { roles: 0, ..direct },
            Access {
                enforced_classes: None,
                ..direct
            },
        ] {
            assert_eq!(
                access.require_direct_user(7, |_, _| panic!("unexpected lookup")),
                Err(Forbidden)
            );
        }
        for names in [
            vec![],
            vec!["audit"],
            vec!["system"],
            vec!["Security"],
            vec!["security.write"],
            vec!["security", "audit"],
        ] {
            let bad = names.into_iter().map(str::to_owned).collect();
            let access = Access {
                enforced_classes: Some(&bad),
                ..direct
            };
            assert_eq!(access.require_direct_user(7, |_, _| true), Err(Forbidden));
        }
        assert_eq!(
            direct.require_direct_user(7, |p, global| p == "security.write" && !global),
            Ok(())
        );
        assert_eq!(direct.require_direct_user(7, |_, _| false), Err(Forbidden));
        for access in [
            Access { roles: 2, ..direct },
            Access {
                admin_scope: None,
                ..direct
            },
        ] {
            assert_eq!(
                access.require_direct_user(7, |_, global| !global),
                Err(Forbidden)
            );
            assert_eq!(
                access.require_direct_user(7, |p, global| global && p == "security.write"),
                Ok(())
            );
        }
    }

    #[test]
    fn terminal_evidence_precedes_auth_clock_and_policy_and_stays_local() -> Result<(), Denial> {
        let foreign = Scope {
            tenant_id: 8,
            ..SCOPE
        };
        let other = Scope {
            rule_id: 6,
            ..SCOPE
        };
        for bad in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                rule_id: -1,
                ..SCOPE
            },
        ] {
            assert!(matches!(Guard::new(bad), Err(InvalidScope)));
        }
        let revoked = Snapshot {
            revoked: true,
            policy: None,
            ..LIVE
        };
        for (live, reason) in [
            (revoked, Revoked),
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
            let mut guard = Guard::new(SCOPE)?;
            for scope in [foreign, other] {
                assert_eq!(
                    guard.observe(&Snapshot { scope, ..live }),
                    Err(InvalidScope)
                );
            }
            guard.preflight(INPUT, &LIVE, 1, allow)?;
            assert_eq!(guard.preflight(INPUT, &live, -1, no_lookup), Err(reason));
            assert_eq!(guard.preflight(INPUT, &LIVE, 0, no_lookup), Err(reason));
            assert_eq!(
                guard.observe(&Snapshot {
                    scope: foreign,
                    ..LIVE
                }),
                Err(InvalidScope)
            );
            assert_eq!(guard.observe(&LIVE), Err(reason));
            assert_eq!(
                guard.observe(&Snapshot {
                    legal_hold: true,
                    ..LIVE
                }),
                Err(LegalHold)
            );
            assert_eq!(guard.observe(&revoked), Err(LegalHold));
        }
        let mut guard = Guard::new(SCOPE)?;
        assert_eq!(
            guard.preflight(
                Candidate {
                    scope: other,
                    ..INPUT
                },
                &revoked,
                1,
                no_lookup
            ),
            Err(InvalidScope)
        );
        assert_eq!(guard.observe(&LIVE), Err(Revoked));
        Guard::new(other)?.observe(&Snapshot {
            scope: other,
            ..LIVE
        })?;
        Ok(())
    }

    #[test]
    fn invalid_policy_cannot_poison_clock_or_any_held_limit() -> Result<(), Denial> {
        let mut guard = Guard::new(SCOPE)?;
        let held = Policy {
            max_pattern_bytes: INPUT.pattern.len(),
            ..MAX_POLICY
        };
        let live = Snapshot {
            policy: Some(held),
            ..LIVE
        };
        guard.preflight(INPUT, &live, 10, allow)?;
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.preflight(INPUT, &LIVE, now, no_lookup),
                Err(InvalidClock)
            );
        }
        let tight = Policy {
            max_pattern_bytes: 1,
            ..MAX_POLICY
        };
        let denied = Snapshot {
            policy: Some(tight),
            ..LIVE
        };
        assert_eq!(
            guard.preflight(INPUT, &denied, 100, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        for invalid in [0, usize::MAX] {
            for policy in [
                None,
                Some(Policy {
                    max_pattern_bytes: invalid,
                    ..tight
                }),
                Some(Policy {
                    max_depth: invalid,
                    ..tight
                }),
                Some(Policy {
                    max_alternations: invalid,
                    ..tight
                }),
                Some(Policy {
                    max_quantifiers: invalid,
                    ..tight
                }),
                Some(Policy {
                    max_repeat: invalid,
                    ..tight
                }),
            ] {
                let bad = Snapshot { policy, ..LIVE };
                assert_eq!(guard.preflight(INPUT, &bad, 100, allow), Err(InvalidPolicy));
                assert_eq!(guard.last_now, Some(10));
                assert_eq!(guard.held_floor, held);
            }
        }
        guard.preflight(INPUT, &LIVE, 11, allow)?;
        let over = Candidate {
            pattern: "private-pattern!",
            ..INPUT
        };
        assert_eq!(guard.preflight(over, &LIVE, 11, allow), Err(PatternLimit));
        assert_eq!(
            guard.preflight(INPUT, &denied, 12, allow),
            Err(PatternLimit)
        );
        assert_eq!(guard.preflight(INPUT, &LIVE, 13, allow), Err(PatternLimit));
        Ok(())
    }

    #[test]
    fn accepts_safe_patterns_and_literal_metacharacters() -> Result<(), Denial> {
        let mut guard = Guard::new(SCOPE)?;
        for pattern in [
            "合同",
            r"^invoice-.*\.pdf$",
            r"^(?:RE|FW): [A-Z0-9-]{1,8}$",
            r"^\[tag\]\s+(ab){2}$",
            r"^(ab)+$",
            r"^[^:]+: [|*+?()]$",
            r"\\1\(\?=\)\{\}\|\+\*",
            r"^\d{2,4}-\w?$",
            "red|green|blue",
        ] {
            let header = Candidate {
                pattern,
                header_name: "X-Transport",
                ..INPUT
            };
            guard.preflight(header, &LIVE, 0, allow)?;
        }
        let full = "x".repeat(crate::subject_prefix_guard::MAX_SUBJECT_BYTES);
        guard.preflight(
            Candidate {
                unfolded_value: &full,
                ..INPUT
            },
            &LIVE,
            0,
            allow,
        )?;
        let over = format!("{full}x");
        assert_eq!(
            Candidate {
                unfolded_value: &over,
                ..INPUT
            }
            .validate_fields(),
            Err(InvalidField)
        );
        Ok(())
    }

    #[test]
    fn rejects_nested_ambiguous_and_stacked_quantifiers() {
        for pattern in [
            "(a+)+",
            "^(a+)+$",
            "^((a+)b)+$",
            "^(?:a(b?))+",
            "^(ab{2}c){2}",
            "^(a|aa)*$",
            "^((a|b)c)+",
            "^(a+|b)+",
            "^(a|b+)+",
            "^a++",
            "^a*?",
            "^a?*",
            "^a{2}+",
            "^a+{2}",
            "^a{2}{2}",
            "^a+b*",
            "a.*",
            "^a|b+",
            "a{0,32}b{0,32}",
            "a{999999999999999999999999999999999999}",
        ] {
            assert!(check_pattern(pattern, MAX_POLICY).is_err());
        }
    }

    #[test]
    fn rejects_backreferences_lookarounds_unknown_syntax_and_partial_patterns() {
        for pattern in [
            "",
            " ",
            "^$",
            "()",
            "(x",
            "x)",
            "x|",
            "|a",
            "x||y",
            "(|x)",
            "(x|)",
            "x^y",
            "x$y",
            "x\\",
            "[",
            "[]",
            "[^]",
            "[a",
            "[z-a]",
            "[a-Z]",
            "[[:word:]]",
            r"[\1]",
            "a{0}",
            "a{4,3}",
            "a{,2}",
            "a{1,}",
            "a{1",
            "x}",
            r"(a)\1",
            r"\0",
            r"\99",
            r"\k<name>",
            r"\g{1}",
            r"\u200b",
            r"\x0c",
            "(?P=name)",
            "(?=x)",
            "(?!x)",
            "(?<=x)",
            "(?<!x)",
            "(?i:x)",
            "(?>x)",
            "(?R)",
            "***:x",
        ] {
            assert!(check_pattern(pattern, MAX_POLICY).is_err());
        }
    }

    #[test]
    fn inclusive_caps_apply_across_branches_and_count_utf8_bytes() {
        let full = "é".repeat(MAX_PATTERN_BYTES / 2);
        assert_eq!(check_pattern(&full, MAX_POLICY), Ok(()));
        assert_eq!(
            check_pattern(&format!("{full}a"), MAX_POLICY),
            Err(PatternLimit)
        );
        let policy = Policy {
            max_depth: 2,
            max_alternations: 2,
            max_quantifiers: 2,
            max_repeat: 3,
            ..MAX_POLICY
        };
        assert_eq!(check_pattern("((a{3}|b)|c?)", policy), Ok(()));
        assert_eq!(check_pattern("(((a)))", policy), Err(DepthLimit));
        assert_eq!(check_pattern("(a|b)(c|d)|e", policy), Err(AlternationLimit));
        assert_eq!(check_pattern("a?(b{2}|c?)", policy), Err(QuantifierLimit));
        assert_eq!(check_pattern("a{2,4}", policy), Err(QuantifierLimit));
        assert_eq!(check_pattern("a{4}", policy), Err(QuantifierLimit));
        assert_eq!(check_pattern("a{32}", MAX_POLICY), Ok(()));
        assert_eq!(check_pattern("a{33}", MAX_POLICY), Err(QuantifierLimit));
    }

    #[test]
    fn no_controls_or_hidden_text_and_only_unfolded_values_allow_tab() {
        for c in [
            '\0',
            '\r',
            '\n',
            '\u{c}',
            '\u{1f}',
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
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e0fff}',
            '\t',
        ] {
            let hidden = format!("a{c}b");
            assert_eq!(check_pattern(&hidden, MAX_POLICY), Err(InvalidPattern));
            assert_eq!(
                Candidate {
                    rule_name: &hidden,
                    ..INPUT
                }
                .validate_fields(),
                Err(InvalidField)
            );
            assert_eq!(
                Candidate {
                    header_name: &hidden,
                    ..INPUT
                }
                .validate_fields(),
                Err(InvalidField)
            );
            assert_eq!(
                Candidate {
                    unfolded_value: &hidden,
                    ..INPUT
                }
                .validate_fields()
                .is_ok(),
                c == '\t'
            );
        }
    }

    #[test]
    fn diagnostics_do_not_echo_inputs() -> Result<(), Denial> {
        let mut guard = Guard::new(SCOPE)?;
        let bad = Candidate {
            pattern: "private-pattern(?=x)",
            ..INPUT
        };
        let result = guard.preflight(bad, &LIVE, 1, allow);
        assert_eq!(format!("{result:?}"), "Err(InvalidPattern)");
        let bad = Candidate {
            header_name: "private:field",
            ..INPUT
        };
        let result = guard.preflight(bad, &LIVE, 1, allow);
        assert_eq!(format!("{result:?}"), "Err(InvalidField)");
        Ok(())
    }
}
