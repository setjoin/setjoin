//! Offline admission for one authorized transport pipeline. Supply the complete
//! inventory and conservative work bounds derived from decoded data, including
//! earlier edits, repeated searches and exceptions. Never trust client counters.
//! Only a successful plan may be applied. No regex execution or delivery here.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub const MAX_RULES: usize = 100;
pub const MAX_PREDICATES_PER_RULE: usize = 20;
pub const MAX_PATTERN_BYTES: usize = 256;

/// Inclusive message limits. Callers may tighten any dimension, including to
/// zero to prohibit that work. The inventory cap also covers disabled rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    pub rules: usize,
    pub predicates: usize,
    pub header_bytes: usize,
    pub body_bytes: usize,
    pub mutations: usize,
    /// One per evaluated rule, predicate and mutation, plus one per plain
    /// scan byte. A regex scan adds (input bytes + 1) × pattern bytes.
    pub steps: usize,
}

pub const MAX_BUDGET: Budget = Budget {
    rules: MAX_RULES,
    predicates: 1_024,
    header_bytes: 1 << 20,
    body_bytes: 8 << 20,
    mutations: 20,
    steps: 12 << 20,
};

impl Default for Budget {
    fn default() -> Self {
        MAX_BUDGET
    }
}

/// One entry per attempted test. Byte counts cover every input byte examined
/// in this pass. Charge each header occurrence and each pattern separately.
#[derive(Clone, Copy)]
pub enum Predicate<'a> {
    Metadata,
    Header {
        bytes: usize,
    },
    Body {
        bytes: usize,
    },
    /// Printable ASCII literals, dot, escaped metacharacters and optional
    /// outer anchors. Only a start-anchored pattern may use a single star
    /// or plus. No flags, groups, classes, alternation or backreferences.
    HeaderRegex {
        bytes: usize,
        pattern: &'a str,
    },
}

#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub priority: i32,
    pub enabled: bool,
    pub predicates: &'a [Predicate<'a>],
    /// Expanded edits to reserve on a match, including repeated edits.
    pub mutations: usize,
    pub stop_processing: bool,
}

/// No message data, pattern text or rule names in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBudget,
    RuleLimit,
    InvalidPriority,
    DuplicatePriority,
    PredicateLimit,
    HeaderLimit,
    BodyLimit,
    UnsafeRegex,
    StepLimit,
    MutationLimit,
    IndeterminateMatch,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    /// Original indices in execution order, including a matched stop.
    pub matched: Vec<usize>,
    pub stopped_by: Option<usize>,
    pub remaining: Budget,
}

// Restrict variable repetition so a failed suffix cannot retry a
// variable-width search at every input position or explore multiple splits.
fn regex_steps(pattern: &str, bytes: usize) -> Result<usize, Error> {
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(Error::UnsafeRegex);
    }
    let mut input = pattern.bytes().peekable();
    let anchored = input.next_if_eq(&b'^').is_some();
    let mut repeated = false;
    let mut has_atom = false;
    while let Some(atom) = input.next() {
        match atom {
            b'$' if input.peek().is_none() => break,
            b'\\' => match input.next() {
                Some(b) if br"\.^$|?*+()[]{}".contains(&b) => {}
                _ => return Err(Error::UnsafeRegex),
            },
            b' '..=b'~' if !b"^$|?*+()[]{}".contains(&atom) => {}
            _ => return Err(Error::UnsafeRegex),
        }
        has_atom = true;
        if input.next_if(|b| matches!(b, b'*' | b'+')).is_some() {
            if !anchored || repeated {
                return Err(Error::UnsafeRegex);
            }
            repeated = true;
        }
    }
    if !has_atom {
        return Err(Error::UnsafeRegex);
    }
    // Include the empty input position and the cost of reading the pattern.
    bytes
        .checked_add(1)
        .and_then(|positions| positions.checked_mul(pattern.len()))
        .ok_or(Error::StepLimit)
}

fn charge(remaining: &mut usize, cost: usize, error: Error) -> Result<(), Error> {
    *remaining = remaining.checked_sub(cost).ok_or(error)?;
    Ok(())
}

impl Budget {
    fn validate(&self) -> Result<(), Error> {
        if self.rules > MAX_BUDGET.rules
            || self.predicates > MAX_BUDGET.predicates
            || self.header_bytes > MAX_BUDGET.header_bytes
            || self.body_bytes > MAX_BUDGET.body_bytes
            || self.mutations > MAX_BUDGET.mutations
            || self.steps > MAX_BUDGET.steps
        {
            return Err(Error::InvalidBudget);
        }
        Ok(())
    }

    fn reserve_rule(&mut self, predicates: &[Predicate<'_>]) -> Result<(), Error> {
        charge(&mut self.rules, 1, Error::RuleLimit)?;
        charge(&mut self.steps, 1, Error::StepLimit)?;
        if predicates.len() > MAX_PREDICATES_PER_RULE {
            return Err(Error::PredicateLimit);
        }
        charge(
            &mut self.predicates,
            predicates.len(),
            Error::PredicateLimit,
        )?;
        charge(&mut self.steps, predicates.len(), Error::StepLimit)?;
        for &predicate in predicates {
            let steps = match predicate {
                Predicate::Metadata => 0,
                Predicate::Body { bytes } => {
                    charge(&mut self.body_bytes, bytes, Error::BodyLimit)?;
                    bytes
                }
                Predicate::Header { bytes } => {
                    charge(&mut self.header_bytes, bytes, Error::HeaderLimit)?;
                    bytes
                }
                Predicate::HeaderRegex { bytes, pattern } => {
                    charge(&mut self.header_bytes, bytes, Error::HeaderLimit)?;
                    regex_steps(pattern, bytes)?
                }
            };
            charge(&mut self.steps, steps, Error::StepLimit)?;
        }
        Ok(())
    }
}

/// Evaluate enabled rules in ascending priority. The side-effect-free matcher
/// receives the original index only after all predicate work is reserved. Use
/// the declared regex subset without flags and return None on any uncertainty.
/// A miss consumes work but cannot mutate or stop. A matched stop must fit its
/// own actions before it can fence later work. Errors discard the entire plan.
pub fn evaluate(
    rules: &[Rule<'_>],
    mut budget: Budget,
    mut matches: impl FnMut(usize) -> Option<bool>,
) -> Result<Plan, Error> {
    budget.validate()?;
    if rules.len() > MAX_RULES {
        return Err(Error::RuleLimit);
    }
    let mut ordered = BTreeMap::new();
    for (index, rule) in rules.iter().enumerate() {
        if !(0..=100).contains(&rule.priority) {
            return Err(Error::InvalidPriority);
        }
        if ordered.insert(rule.priority, (index, rule)).is_some() {
            return Err(Error::DuplicatePriority);
        }
    }
    let mut matched = Vec::with_capacity(rules.len());
    let mut stopped_by = None;
    for (index, rule) in ordered.into_values() {
        if !rule.enabled {
            continue;
        }
        budget.reserve_rule(rule.predicates)?;
        if !matches(index).ok_or(Error::IndeterminateMatch)? {
            continue;
        }
        charge(&mut budget.mutations, rule.mutations, Error::MutationLimit)?;
        charge(&mut budget.steps, rule.mutations, Error::StepLimit)?;
        matched.push(index);
        if rule.stop_processing {
            stopped_by = Some(index);
            break;
        }
    }
    Ok(Plan {
        matched,
        stopped_by,
        remaining: budget,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Predicate::{Body, Header, HeaderRegex, Metadata};

    fn rule<'a>(priority: i32, predicates: &'a [Predicate<'a>]) -> Rule<'a> {
        Rule {
            priority,
            enabled: true,
            predicates,
            mutations: 0,
            stop_processing: false,
        }
    }

    #[test]
    fn only_matched_enabled_stop_fences_lower_priorities() -> Result<(), Error> {
        let stop = Rule {
            stop_processing: true,
            mutations: 2,
            ..rule(5, &[Metadata])
        };
        let rules = [
            rule(6, &[Body { bytes: usize::MAX }]),
            stop,
            Rule {
                priority: 0,
                enabled: false,
                ..stop
            },
            Rule {
                priority: 1,
                ..stop
            },
            Rule {
                mutations: 1,
                ..rule(2, &[])
            },
        ];
        let budget = Budget {
            rules: 3,
            predicates: 2,
            header_bytes: 0,
            body_bytes: 0,
            mutations: 3,
            steps: 8,
        };
        let mut visited = Vec::new();
        let plan = evaluate(&rules, budget, |index| {
            visited.push(index);
            Some(index != 3)
        })?;
        assert_eq!(visited, [3, 4, 1]);
        assert_eq!(plan.matched, [4, 1]);
        assert_eq!(plan.stopped_by, Some(1));
        assert_eq!(plan.remaining.rules, 0);
        assert_eq!(plan.remaining.predicates, 0);
        assert_eq!(plan.remaining.mutations, 0);
        assert_eq!(plan.remaining.steps, 0);
        Ok(())
    }

    #[test]
    fn a_stop_cannot_hide_mutation_or_step_exhaustion() {
        let first = Rule {
            mutations: 1,
            ..rule(0, &[])
        };
        let stop = Rule {
            mutations: 2,
            stop_processing: true,
            ..rule(1, &[])
        };
        let rules = [first, stop];
        for (mutations, steps, error) in [(2, 5, Error::MutationLimit), (3, 4, Error::StepLimit)] {
            let budget = Budget {
                mutations,
                steps,
                ..MAX_BUDGET
            };
            assert_eq!(evaluate(&rules, budget, |_| Some(true)), Err(error));
        }
        let huge = Rule {
            mutations: usize::MAX,
            ..stop
        };
        assert_eq!(
            evaluate(&[first, huge], MAX_BUDGET, |_| Some(true)),
            Err(Error::MutationLimit)
        );
        assert_eq!(
            evaluate(&rules, MAX_BUDGET, |i| (i == 0).then_some(true)),
            Err(Error::IndeterminateMatch)
        );
    }

    #[test]
    fn misses_still_exhaust_rules_and_predicates_before_matching() {
        let rules = [rule(0, &[Metadata]), rule(1, &[Metadata, Metadata])];
        for (rules_left, predicates, error) in
            [(1, 3, Error::RuleLimit), (2, 2, Error::PredicateLimit)]
        {
            let budget = Budget {
                rules: rules_left,
                predicates,
                ..MAX_BUDGET
            };
            let mut visited = Vec::new();
            let result = evaluate(&rules, budget, |i| {
                visited.push(i);
                Some(false)
            });
            assert_eq!(result, Err(error));
            assert_eq!(visited, [0]);
        }
        let full = [Metadata; MAX_PREDICATES_PER_RULE];
        assert!(evaluate(&[rule(0, &full)], MAX_BUDGET, |_| Some(true)).is_ok());
        let excessive = [Metadata; MAX_PREDICATES_PER_RULE + 1];
        assert_eq!(
            evaluate(&[rule(0, &excessive)], MAX_BUDGET, |_| None),
            Err(Error::PredicateLimit)
        );
    }

    #[test]
    fn plain_and_regex_rescans_share_header_capacity_and_steps() -> Result<(), Error> {
        let rules = [
            rule(0, &[Header { bytes: 4 }, Body { bytes: 5 }]),
            rule(
                1,
                &[
                    HeaderRegex {
                        bytes: 4,
                        pattern: "^x+$",
                    },
                    Body { bytes: 5 },
                ],
            ),
        ];
        // Two rules, four predicates, fourteen plain bytes, five positions
        // at four pattern bytes each.
        let budget = Budget {
            header_bytes: 8,
            body_bytes: 10,
            steps: 40,
            ..MAX_BUDGET
        };
        let plan = evaluate(&rules, budget, |_| Some(false))?;
        assert!(plan.matched.is_empty());
        assert_eq!(plan.stopped_by, None);
        assert_eq!(plan.remaining.header_bytes, 0);
        assert_eq!(plan.remaining.body_bytes, 0);
        assert_eq!(plan.remaining.steps, 0);
        for (header_bytes, body_bytes, steps, error) in [
            (7, 10, 40, Error::HeaderLimit),
            (8, 9, 40, Error::BodyLimit),
            (8, 10, 39, Error::StepLimit),
        ] {
            let short = Budget {
                header_bytes,
                body_bytes,
                steps,
                ..budget
            };
            assert_eq!(
                evaluate(&rules, short, |i| (i == 0).then_some(false)),
                Err(error)
            );
        }
        Ok(())
    }

    #[test]
    fn unsafe_or_expensive_header_regex_never_reaches_matcher() {
        for pattern in [
            "", "^$", "^(a+)+$", "(a|aa)+", "a.*", "^a+b*", "^a++", "a{99999}", r"\1", r"(?=a)",
            "a\nb", "x$y",
        ] {
            let predicates = [HeaderRegex { bytes: 32, pattern }];
            assert_eq!(
                evaluate(&[rule(0, &predicates)], MAX_BUDGET, |_| None),
                Err(Error::UnsafeRegex),
                "{pattern:?}"
            );
        }
        let full = "x".repeat(MAX_PATTERN_BYTES);
        assert_eq!(regex_steps(&full, 0), Ok(MAX_PATTERN_BYTES));
        assert_eq!(regex_steps(&format!("{full}x"), 0), Err(Error::UnsafeRegex));
        assert!(regex_steps(r"^invoice-.*\.pdf$", 80).is_ok());
        let predicates = [HeaderRegex {
            bytes: 64 << 10,
            pattern: &full,
        }];
        assert_eq!(
            evaluate(&[rule(0, &predicates)], MAX_BUDGET, |_| None),
            Err(Error::StepLimit)
        );
    }

    #[test]
    fn overflow_and_widened_limits_are_refused() {
        assert_eq!(regex_steps("x", usize::MAX), Err(Error::StepLimit));
        assert_eq!(regex_steps("xxx", usize::MAX / 2), Err(Error::StepLimit));
        for (predicate, error) in [
            (Header { bytes: usize::MAX }, Error::HeaderLimit),
            (Body { bytes: usize::MAX }, Error::BodyLimit),
        ] {
            assert_eq!(
                evaluate(&[rule(0, &[predicate])], MAX_BUDGET, |_| None),
                Err(error)
            );
        }
        for budget in [
            Budget {
                rules: usize::MAX,
                ..MAX_BUDGET
            },
            Budget {
                predicates: usize::MAX,
                ..MAX_BUDGET
            },
            Budget {
                header_bytes: usize::MAX,
                ..MAX_BUDGET
            },
            Budget {
                body_bytes: usize::MAX,
                ..MAX_BUDGET
            },
            Budget {
                mutations: usize::MAX,
                ..MAX_BUDGET
            },
            Budget {
                steps: usize::MAX,
                ..MAX_BUDGET
            },
        ] {
            assert_eq!(evaluate(&[], budget, |_| None), Err(Error::InvalidBudget));
        }
    }

    #[test]
    fn inventory_is_bounded_and_stop_order_must_be_unambiguous() {
        let rules: Vec<_> = (0..100).map(|i| rule(i, &[])).collect();
        assert_eq!(
            evaluate(&rules, MAX_BUDGET, |_| Some(false)).map(|p| p.remaining.rules),
            Ok(0)
        );
        let first = rule(0, &[]);
        assert_eq!(
            evaluate(&[first; MAX_RULES + 1], MAX_BUDGET, |_| None),
            Err(Error::RuleLimit)
        );
        assert_eq!(
            evaluate(&[first, first], MAX_BUDGET, |_| None),
            Err(Error::DuplicatePriority)
        );
        for priority in [-1, 101] {
            assert_eq!(
                evaluate(&[rule(priority, &[])], MAX_BUDGET, |_| None),
                Err(Error::InvalidPriority)
            );
        }
    }
}
