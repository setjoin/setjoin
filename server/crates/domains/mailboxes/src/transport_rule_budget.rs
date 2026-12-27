//! Offline budget for one authorized message and a fixed Exchange rule snapshot.
//! Share one MessageBudget across all its delivery branches. Supply normalized
//! enforcing rules and an independent predicate evaluator. This module neither
//! compiles patterns nor performs delivery.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::iter::Peekable;
use std::str::Bytes;

pub const MAX_RULES: usize = 100;
pub const MAX_HEADER_HOPS: usize = 10;
pub const MAX_REDIRECTS: usize = 10;
pub const MAX_COPIES: usize = 16;
pub const MAX_DELIVERIES: usize = 20;
pub const MAX_PATTERNS_PER_RULE: usize = 20;
pub const MAX_PATTERN_BYTES: usize = 256;
pub const MAX_PATTERN_COST: usize = 512;
pub const MAX_TOTAL_PATTERN_COST: usize = 4096;
const MAX_REPEAT: usize = 64;
const PRIORITIES: std::ops::RangeInclusive<i32> = 0..=100;

/// Append one protected field with the emitting priority in canonical decimal
/// to each new redirect or copy. Preserve earlier fields on that branch.
/// A branch arriving with MAX_HEADER_HOPS fields cannot enter evaluation.
pub const HOP_HEADER: &str = "X-Setjoin-Transport-Rule-Hop";

#[derive(Clone, Copy)]
pub struct TransportRule<'a> {
    pub priority: i32,
    pub enabled: bool,
    pub stop_processing: bool,
    /// Include patterns from conditions and exceptions, with duplicates.
    pub patterns: &'a [&'a str],
    /// Count expanded destinations, including duplicates, before deduplication.
    pub redirects: usize,
    /// Includes visible and blind copies.
    pub copies: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetError {
    RuleLimit,
    InvalidPriority,
    DuplicatePriority,
    InvalidHop,
    HopLimit,
    PriorityCycle,
    UnsafePattern,
    PatternLimit,
    DeliveryLimit,
    IndeterminateMatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Unmatched,
    Applied,
    Stopped,
    Redirected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub rule_index: usize,
    pub priority: i32,
    pub outcome: Outcome,
}

/// Counts are cumulative for the message, even when sibling branches have
/// different hop histories. Start with Default only at original ingress.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct MessageBudget {
    redirects: usize,
    copies: usize,
}

impl MessageBudget {
    fn charge(&self, rule: &TransportRule<'_>) -> Result<Self, BudgetError> {
        let redirects = self
            .redirects
            .checked_add(rule.redirects)
            .ok_or(BudgetError::DeliveryLimit)?;
        let copies = self
            .copies
            .checked_add(rule.copies)
            .ok_or(BudgetError::DeliveryLimit)?;
        if redirects > MAX_REDIRECTS
            || copies > MAX_COPIES
            || redirects
                .checked_add(copies)
                .ok_or(BudgetError::DeliveryLimit)?
                > MAX_DELIVERIES
        {
            return Err(BudgetError::DeliveryLimit);
        }
        Ok(Self { redirects, copies })
    }

    /// Pass all trusted HOP_HEADER values on this branch, never sender text.
    /// The trace visits enabled rules in ascending priority, ending at the
    /// first matched stop or redirect. Disabled rules still count for preflight.
    /// The callback receives the original rule index after inventory validation.
    /// It must be side-effect free, use bounded subjects and return None on any
    /// evaluation failure. Only act on a complete successful plan. Stopped and
    /// Redirected include the terminating rule's own actions.
    pub fn plan(
        &mut self,
        rules: &[TransportRule<'_>],
        hop_headers: &[&str],
        mut matches: impl FnMut(usize) -> Option<bool>,
    ) -> Result<Vec<Step>, BudgetError> {
        let history = hop_history(hop_headers)?;
        let ordered = validate_rules(rules)?;
        let mut steps = Vec::with_capacity(ordered.len());
        let mut pending = Self { ..*self };
        for (priority, index) in ordered {
            let rule = rules.get(index).ok_or(BudgetError::RuleLimit)?;
            if !rule.enabled {
                continue;
            }
            let outcome = if !matches(index).ok_or(BudgetError::IndeterminateMatch)? {
                Outcome::Unmatched
            } else {
                if (rule.redirects != 0 || rule.copies != 0) && history.contains(&priority) {
                    return Err(BudgetError::PriorityCycle);
                }
                pending = pending.charge(rule)?;
                if rule.redirects != 0 {
                    Outcome::Redirected
                } else if rule.stop_processing {
                    Outcome::Stopped
                } else {
                    Outcome::Applied
                }
            };
            steps.push(Step {
                rule_index: index,
                priority,
                outcome,
            });
            if matches!(outcome, Outcome::Stopped | Outcome::Redirected) {
                break;
            }
        }
        *self = pending;
        Ok(steps)
    }
}

fn hop_history(headers: &[&str]) -> Result<BTreeSet<i32>, BudgetError> {
    if headers.len() >= MAX_HEADER_HOPS {
        return Err(BudgetError::HopLimit);
    }
    let mut history = BTreeSet::new();
    for value in headers {
        if value.len() > 3
            || (value.len() > 1 && value.starts_with('0'))
            || !value.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(BudgetError::InvalidHop);
        }
        let priority = value.parse::<i32>().map_err(|_| BudgetError::InvalidHop)?;
        if !PRIORITIES.contains(&priority) {
            return Err(BudgetError::InvalidHop);
        }
        if !history.insert(priority) {
            return Err(BudgetError::PriorityCycle);
        }
    }
    Ok(history)
}

// Validate disabled and shadowed entries too. Each distinct priority is
// visited at most once and there are no backward jumps within an evaluation.
fn validate_rules(rules: &[TransportRule<'_>]) -> Result<BTreeMap<i32, usize>, BudgetError> {
    if rules.len() > MAX_RULES {
        return Err(BudgetError::RuleLimit);
    }
    let mut ordered = BTreeMap::new();
    let mut remaining = MAX_TOTAL_PATTERN_COST;
    for (index, rule) in rules.iter().enumerate() {
        if !PRIORITIES.contains(&rule.priority) {
            return Err(BudgetError::InvalidPriority);
        }
        if ordered.insert(rule.priority, index).is_some() {
            return Err(BudgetError::DuplicatePriority);
        }
        MessageBudget::default().charge(rule)?;
        if rule.patterns.len() > MAX_PATTERNS_PER_RULE {
            return Err(BudgetError::PatternLimit);
        }
        for pattern in rule.patterns {
            remaining = remaining
                .checked_sub(pattern_cost(pattern)?)
                .ok_or(BudgetError::PatternLimit)?;
        }
    }
    Ok(ordered)
}

/// Admit printable ASCII literals, dot, simple classes, escaped punctuation,
/// shorthand character classes and outer anchors. No groups, alternation,
/// backreferences or stacked quantifiers. Allow just one variable repetition
/// and require a start anchor for it, so a failed suffix cannot cause a search
/// over combinations of splits or a retry at every starting position.
///
/// Charge source bytes plus each counted repeat's upper bound, one for
/// question mark and a fixed 64 units for unbounded star/plus.
/// This is a syntax budget. Bound input separately and use standard syntax
/// without multiline, free-spacing or other flags that reinterpret the text.
pub fn pattern_cost(pattern: &str) -> Result<usize, BudgetError> {
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(BudgetError::PatternLimit);
    }
    if !pattern.bytes().all(|b| matches!(b, b' '..=b'~')) {
        return Err(BudgetError::UnsafePattern);
    }
    let mut input = pattern.bytes().peekable();
    let anchored = input.next_if_eq(&b'^').is_some();
    let mut variable = false;
    let mut has_atom = false;
    let mut cost = pattern.len();
    while let Some(atom) = input.next() {
        match atom {
            b'$' if input.peek().is_none() => break,
            b'[' => character_class(&mut input)?,
            b'\\' => match input.next() {
                Some(b'd' | b'D' | b'w' | b'W' | b's' | b'S') => {}
                Some(b) if b.is_ascii_punctuation() => {}
                _ => return Err(BudgetError::UnsafePattern),
            },
            b'(' | b')' | b'|' | b']' | b'^' | b'$' | b'*' | b'+' | b'?' | b'{' | b'}' => {
                return Err(BudgetError::UnsafePattern);
            }
            _ => {}
        }
        has_atom = true;
        let (width, varies) = match input.next_if(|b| matches!(b, b'*' | b'+' | b'?' | b'{')) {
            Some(b'{') => counted_repeat(&mut input)?,
            Some(b'?') => (1, true),
            Some(_) => (MAX_REPEAT, true),
            None => continue,
        };
        if varies && (!anchored || variable) {
            return Err(BudgetError::UnsafePattern);
        }
        variable |= varies;
        cost = cost.checked_add(width).ok_or(BudgetError::PatternLimit)?;
        if cost > MAX_PATTERN_COST {
            return Err(BudgetError::PatternLimit);
        }
    }
    has_atom.then_some(cost).ok_or(BudgetError::UnsafePattern)
}

fn character_class(input: &mut Peekable<Bytes<'_>>) -> Result<(), BudgetError> {
    input.next_if_eq(&b'^');
    let mut nonempty = false;
    while let Some(start) = input.next() {
        match start {
            b']' if nonempty => return Ok(()),
            b'[' | b']' | b'\\' | b'-' | b'&' | b'~' => return Err(BudgetError::UnsafePattern),
            _ => {}
        }
        if input.next_if_eq(&b'-').is_some() {
            let end = input.next().ok_or(BudgetError::UnsafePattern)?;
            if end == b']' {
                return Ok(()); // literal trailing hyphen
            }
            if !start.is_ascii_alphanumeric() || !end.is_ascii_alphanumeric() || start > end {
                return Err(BudgetError::UnsafePattern);
            }
        }
        nonempty = true;
    }
    Err(BudgetError::UnsafePattern)
}

fn counted_repeat(input: &mut Peekable<Bytes<'_>>) -> Result<(usize, bool), BudgetError> {
    let min = repeat_bound(input)?;
    let max = if input.next_if_eq(&b',').is_some() {
        repeat_bound(input)?
    } else {
        min
    };
    if input.next() != Some(b'}') || max == 0 || min > max {
        return Err(BudgetError::UnsafePattern);
    }
    Ok((max, min != max))
}

fn repeat_bound(input: &mut Peekable<Bytes<'_>>) -> Result<usize, BudgetError> {
    let mut bound = None;
    while let Some(digit) = input.next_if(u8::is_ascii_digit) {
        let value = bound
            .unwrap_or(0usize)
            .checked_mul(10)
            .and_then(|n| n.checked_add(usize::from(digit.checked_sub(b'0')?)))
            .ok_or(BudgetError::PatternLimit)?;
        if value > MAX_REPEAT {
            return Err(BudgetError::PatternLimit);
        }
        bound = Some(value);
    }
    bound.ok_or(BudgetError::UnsafePattern)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(priority: i32) -> TransportRule<'static> {
        TransportRule {
            priority,
            enabled: true,
            stop_processing: false,
            patterns: &[],
            redirects: 0,
            copies: 0,
        }
    }

    #[test]
    fn only_a_matched_enabled_stop_fences_later_callbacks() -> Result<(), BudgetError> {
        let stop = TransportRule {
            stop_processing: true,
            copies: 1,
            ..rule(5)
        };
        let rules = [
            rule(100),
            stop,
            TransportRule {
                enabled: false,
                ..rule(0)
            },
            TransportRule {
                priority: 1,
                ..stop
            },
            rule(3),
        ];
        let mut budget = MessageBudget::default();
        let mut visited = Vec::new();
        let steps = budget.plan(&rules, &[], |i| {
            visited.push(i);
            Some(i != 3)
        })?;
        assert_eq!(visited, [3, 4, 1]);
        assert_eq!(
            steps,
            [
                Step {
                    rule_index: 3,
                    priority: 1,
                    outcome: Outcome::Unmatched
                },
                Step {
                    rule_index: 4,
                    priority: 3,
                    outcome: Outcome::Applied
                },
                Step {
                    rule_index: 1,
                    priority: 5,
                    outcome: Outcome::Stopped
                },
            ]
        );
        assert_eq!(budget.copies, 1);
        Ok(())
    }

    #[test]
    fn inventory_caps_and_unique_priorities_include_disabled_rules() -> Result<(), BudgetError> {
        let mut budget = MessageBudget::default();
        let mut rules: Vec<_> = (0..100).rev().map(rule).collect();
        assert_eq!(budget.plan(&rules, &[], |_| Some(true))?.len(), MAX_RULES);
        let disabled = TransportRule {
            enabled: false,
            ..rule(100)
        };
        rules.push(disabled);
        assert_eq!(
            budget.plan(&rules, &[], |_| None),
            Err(BudgetError::RuleLimit)
        );
        assert_eq!(
            budget.plan(&[disabled, rule(100)], &[], |_| None),
            Err(BudgetError::DuplicatePriority)
        );
        for priority in [-1, 101, i32::MAX] {
            assert_eq!(
                budget.plan(&[rule(priority)], &[], |_| None),
                Err(BudgetError::InvalidPriority)
            );
        }
        Ok(())
    }

    #[test]
    fn shadowed_patterns_fail_before_any_matching() {
        let rules = [
            TransportRule {
                stop_processing: true,
                ..rule(0)
            },
            TransportRule {
                patterns: &["^(a+)+$"],
                ..rule(1)
            },
        ];
        assert_eq!(
            MessageBudget::default().plan(&rules, &[], |_| None),
            Err(BudgetError::UnsafePattern)
        );
    }

    #[test]
    fn hop_fields_are_strict_and_counted_before_evaluation() {
        let mut budget = MessageBudget::default();
        for bad in ["", "-1", " 0", "+1", "01", "1,2", "101", "1\n", "1000"] {
            assert_eq!(
                budget.plan(&[], &[bad], |_| None),
                Err(BudgetError::InvalidHop)
            );
        }
        let below = ["0", "1", "2", "3", "4", "5", "6", "7", "100"];
        assert_eq!(budget.plan(&[], &below, |_| None), Ok(vec![]));
        assert_eq!(
            budget.plan(&[rule(0)], &["1"; MAX_HEADER_HOPS], |_| None),
            Err(BudgetError::HopLimit)
        );
        assert_eq!(
            budget.plan(&[], &["1", "2", "1"], |_| None),
            Err(BudgetError::PriorityCycle)
        );
    }

    #[test]
    fn a_prior_emitter_cannot_route_back_into_the_same_branch() {
        let mut budget = MessageBudget::default();
        for (redirects, copies) in [(1, 0), (0, 1)] {
            let rules = [TransportRule {
                redirects,
                copies,
                ..rule(7)
            }];
            assert!(budget.plan(&rules, &["7", "3"], |_| Some(false)).is_ok());
            assert_eq!(
                budget.plan(&rules, &["7", "3"], |_| Some(true)),
                Err(BudgetError::PriorityCycle)
            );
        }
        assert_eq!(budget, MessageBudget::default());
    }

    #[test]
    fn redirect_fences_and_sibling_branches_share_delivery_capacity() -> Result<(), BudgetError> {
        let mut budget = MessageBudget::default();
        let rules = [
            TransportRule {
                redirects: MAX_REDIRECTS,
                ..rule(0)
            },
            TransportRule {
                copies: MAX_DELIVERIES - MAX_REDIRECTS,
                ..rule(1)
            },
            TransportRule {
                copies: 1,
                ..rule(2)
            },
        ];
        let first = budget.plan(&rules, &[], |_| Some(true))?;
        assert_eq!(
            first,
            [Step {
                rule_index: 0,
                priority: 0,
                outcome: Outcome::Redirected
            }]
        );
        budget.plan(&rules, &["0"], |i| Some(i == 1))?;
        assert_eq!(
            budget.plan(&rules, &["0"], |i| Some(i == 2)),
            Err(BudgetError::DeliveryLimit)
        );
        assert_eq!(budget.copies + budget.redirects, MAX_DELIVERIES);
        Ok(())
    }

    #[test]
    fn later_redirect_cannot_reset_the_message_limit() -> Result<(), BudgetError> {
        let mut budget = MessageBudget::default();
        let rules = [
            TransportRule {
                redirects: MAX_REDIRECTS,
                ..rule(0)
            },
            TransportRule {
                redirects: 1,
                ..rule(1)
            },
        ];
        budget.plan(&rules, &[], |_| Some(true))?;
        assert_eq!(
            budget.plan(&rules, &["0"], |i| Some(i == 1)),
            Err(BudgetError::DeliveryLimit)
        );
        assert_eq!(budget.redirects, MAX_REDIRECTS);
        Ok(())
    }

    #[test]
    fn errors_discard_all_tentative_charges() {
        let mut budget = MessageBudget::default();
        let rules = [
            TransportRule {
                copies: MAX_COPIES,
                ..rule(0)
            },
            TransportRule {
                copies: 1,
                ..rule(1)
            },
        ];
        assert_eq!(
            budget.plan(&rules, &[], |_| Some(true)),
            Err(BudgetError::DeliveryLimit)
        );
        assert_eq!(
            budget.plan(&rules, &[], |i| (i == 0).then_some(true)),
            Err(BudgetError::IndeterminateMatch)
        );
        assert_eq!(budget, MessageBudget::default());
        assert!(budget.plan(&rules, &[], |i| Some(i == 0)).is_ok());
        assert_eq!(budget.copies, MAX_COPIES);
    }

    #[test]
    fn oversized_or_overflowing_fanout_fails_preflight() {
        for (redirects, copies) in [
            (MAX_REDIRECTS + 1, 0),
            (0, MAX_COPIES + 1),
            (usize::MAX, 1),
            (1, usize::MAX),
        ] {
            let rules = [TransportRule {
                redirects,
                copies,
                ..rule(0)
            }];
            assert_eq!(
                MessageBudget::default().plan(&rules, &[], |_| None),
                Err(BudgetError::DeliveryLimit)
            );
        }
    }

    #[test]
    fn admits_bounded_patterns_and_counts_repetitions() {
        for pattern in [
            r"^invoice-[0-9]{1,6}\.pdf$",
            r"^\w+@example\.test$",
            r"^.*done$",
            r"^[^@]?$",
            r"\(a\+\)\+",
            r"\\1",
            r"[+*?]",
        ] {
            assert!(pattern_cost(pattern).is_ok(), "{pattern}");
        }
        assert_eq!(pattern_cost(r"\d{4}"), Ok(9));
        assert_eq!(pattern_cost("^b+"), Ok(3 + MAX_REPEAT));
    }

    #[test]
    fn rejects_ambiguous_unsupported_and_malformed_patterns() {
        for pattern in [
            r"^(a+)+$",
            r"^(?:a{2})*$",
            r"^(a|aa)+$",
            r"^a**",
            r"^a+?",
            r"^a{2}+",
            r"^a+a*$",
            r"^a{1,2}b?",
            r".*x",
            r"\1",
            r"\99",
            r"\k<id>",
            r"\g{1}",
            r"(?P=id)",
            r"(?=a)",
            r"(?i)a",
            r"a|b",
            "",
            "^$",
            "x\n",
            r"[]",
            r"[",
            r"[^]",
            r"[z-a]",
            r"[a[b]]",
            r"\",
            r"^*a",
            r"a{0}",
            r"a{,2}",
            r"^a{1,}",
            r"^a{2,1}",
            r"^a{2",
            r"a$b",
        ] {
            assert_eq!(
                pattern_cost(pattern),
                Err(BudgetError::UnsafePattern),
                "{pattern}"
            );
        }
    }

    #[test]
    fn byte_repeat_and_combined_cost_limits_are_independent() {
        let full = "a".repeat(MAX_PATTERN_BYTES);
        assert_eq!(pattern_cost(&full), Ok(MAX_PATTERN_BYTES));
        let at_limit = format!("{}{}", "a{64}".repeat(7), "x".repeat(29));
        assert_eq!(pattern_cost(&at_limit), Ok(MAX_PATTERN_COST));
        for pattern in [
            format!("{full}a"),
            format!("{at_limit}x"),
            "a{65}".into(),
            "a{99999999999999}".into(),
            "a{64}".repeat(8),
        ] {
            assert_eq!(pattern_cost(&pattern), Err(BudgetError::PatternLimit));
        }
        let patterns = [full.as_str(); 8];
        let mut rules = [
            TransportRule {
                patterns: &patterns,
                ..rule(0)
            },
            TransportRule {
                patterns: &patterns,
                ..rule(1)
            },
            rule(2),
        ];
        let mut budget = MessageBudget::default();
        assert!(budget.plan(&rules, &[], |_| Some(false)).is_ok());
        rules[2].patterns = &["x"];
        assert_eq!(
            budget.plan(&rules, &[], |_| None),
            Err(BudgetError::PatternLimit)
        );
        let many = TransportRule {
            patterns: &["x"; MAX_PATTERNS_PER_RULE + 1],
            ..rule(0)
        };
        assert_eq!(
            budget.plan(&[many], &[], |_| None),
            Err(BudgetError::PatternLimit)
        );
    }
}
