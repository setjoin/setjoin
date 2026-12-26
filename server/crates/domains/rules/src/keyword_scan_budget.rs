//! Admission for one complete, authorized transport or DLP keyword scan.
//! Supply all literal terms and the full decoded body together. Never split
//! the policy or truncate the body to fit. Admission permits a scan only.
//! It says nothing about matches or delivery and does not cover regex work.
#![forbid(unsafe_code)]

use super::{dlp_pattern_gate, rule_eval_budget};

/// Inclusive UTF-8 byte and work limits. Callers may only tighten them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    pub max_patterns: usize,
    pub max_pattern_bytes: usize,
    /// Cumulative bytes across all passes, including duplicate terms.
    pub max_scan_bytes: usize,
    pub max_steps: usize,
}

pub const MAX_BUDGET: Budget = Budget {
    max_patterns: dlp_pattern_gate::MAX_PATTERNS,
    max_pattern_bytes: dlp_pattern_gate::MAX_LITERAL_BYTES,
    max_scan_bytes: dlp_pattern_gate::MAX_SCAN_BYTES,
    max_steps: rule_eval_budget::MAX_BUDGET.steps,
};

impl Default for Budget {
    fn default() -> Self {
        MAX_BUDGET
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    InvalidBudget,
    EmptyPolicy,
    InvalidPattern,
    InvalidBody,
    PatternCountLimit,
    PatternByteLimit,
    ScanByteLimit,
    StepLimit,
}

/// No body, pattern text or partial admission in diagnostics.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Admit { scan_bytes: usize, steps: usize },
    HoldForReview(Reason),
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

fn validate_pattern(pattern: &str, limit: usize) -> Result<(), Reason> {
    if pattern.len() > limit {
        return Err(Reason::PatternByteLimit);
    }
    // Reject terms made entirely of whitespace and common glob, LIKE or
    // regex wildcards. In mixed terms these characters remain literal.
    let mut has_literal = false;
    for c in pattern.chars() {
        if forbidden(c) {
            return Err(Reason::InvalidPattern);
        }
        if !c.is_whitespace() && !matches!(c, '*' | '?' | '%' | '_' | '.' | '+') {
            has_literal = true;
        }
    }
    if !has_literal {
        return Err(Reason::InvalidPattern);
    }
    Ok(())
}

/// Reserve one full pass per pattern, regardless of hits. Each pattern
/// costs its byte length once to read and again at every possible body
/// byte offset for a worst-case literal comparison, even on a near miss.
pub fn admit(patterns: &[&str], body: &str, budget: Budget) -> Decision {
    match reserve(patterns, body, budget) {
        Ok((scan_bytes, steps)) => Decision::Admit { scan_bytes, steps },
        Err(reason) => Decision::HoldForReview(reason),
    }
}

fn reserve(patterns: &[&str], body: &str, budget: Budget) -> Result<(usize, usize), Reason> {
    if !(1..=MAX_BUDGET.max_patterns).contains(&budget.max_patterns)
        || !(1..=MAX_BUDGET.max_pattern_bytes).contains(&budget.max_pattern_bytes)
        || !(1..=MAX_BUDGET.max_scan_bytes).contains(&budget.max_scan_bytes)
        || !(1..=MAX_BUDGET.max_steps).contains(&budget.max_steps)
    {
        return Err(Reason::InvalidBudget);
    }
    if patterns.is_empty() {
        return Err(Reason::EmptyPolicy);
    }
    if patterns.len() > budget.max_patterns {
        return Err(Reason::PatternCountLimit);
    }
    let mut pattern_bytes = 0usize;
    for pattern in patterns {
        validate_pattern(pattern, budget.max_pattern_bytes)?;
        pattern_bytes = pattern_bytes
            .checked_add(pattern.len())
            .ok_or(Reason::StepLimit)?;
    }

    let scan_bytes = body
        .len()
        .checked_mul(patterns.len())
        .filter(|&bytes| bytes <= budget.max_scan_bytes)
        .ok_or(Reason::ScanByteLimit)?;
    let steps = body
        .len()
        .checked_add(1)
        .and_then(|positions| positions.checked_mul(pattern_bytes))
        .filter(|&cost| cost <= budget.max_steps)
        .ok_or(Reason::StepLimit)?;
    // Only walk the body once the full scan fits both budgets.
    if body
        .chars()
        .any(|c| !matches!(c, '\t' | '\r' | '\n') && forbidden(c))
    {
        return Err(Reason::InvalidBody);
    }
    Ok((scan_bytes, steps))
}

#[cfg(test)]
mod tests {
    use super::Decision::{Admit, HoldForReview};
    use super::*;

    #[test]
    fn every_pass_and_pattern_byte_counts_at_inclusive_limits() {
        let patterns = ["雪", "ab", "ab"];
        let body = "雪a";
        // Three passes over four bytes, seven pattern bytes at five positions.
        let exact = Budget {
            max_patterns: 3,
            max_pattern_bytes: 3,
            max_scan_bytes: 12,
            max_steps: 35,
        };
        assert_eq!(
            admit(&patterns, body, exact),
            Admit {
                scan_bytes: 12,
                steps: 35,
            }
        );
        for (budget, reason) in [
            (
                Budget {
                    max_patterns: 2,
                    ..exact
                },
                Reason::PatternCountLimit,
            ),
            (
                Budget {
                    max_pattern_bytes: 2,
                    ..exact
                },
                Reason::PatternByteLimit,
            ),
            (
                Budget {
                    max_scan_bytes: 11,
                    ..exact
                },
                Reason::ScanByteLimit,
            ),
            (
                Budget {
                    max_steps: 34,
                    ..exact
                },
                Reason::StepLimit,
            ),
        ] {
            assert_eq!(admit(&patterns, body, budget), HoldForReview(reason));
        }
    }

    #[test]
    fn zero_or_widened_limits_fail_before_empty_inputs() {
        for value in [0, usize::MAX] {
            for budget in [
                Budget {
                    max_patterns: value,
                    ..MAX_BUDGET
                },
                Budget {
                    max_pattern_bytes: value,
                    ..MAX_BUDGET
                },
                Budget {
                    max_scan_bytes: value,
                    ..MAX_BUDGET
                },
                Budget {
                    max_steps: value,
                    ..MAX_BUDGET
                },
            ] {
                assert_eq!(admit(&[], "", budget), HoldForReview(Reason::InvalidBudget));
            }
        }
    }

    #[test]
    fn empty_body_still_requires_a_complete_bounded_policy() {
        assert_eq!(
            admit(&[], "", MAX_BUDGET),
            HoldForReview(Reason::EmptyPolicy)
        );
        let term = "x".repeat(MAX_BUDGET.max_pattern_bytes);
        let full = [term.as_str(); MAX_BUDGET.max_patterns];
        let steps = MAX_BUDGET.max_patterns * MAX_BUDGET.max_pattern_bytes;
        assert_eq!(
            admit(&full, "", Budget::default()),
            Admit {
                scan_bytes: 0,
                steps
            }
        );
        assert_eq!(
            admit(
                &full,
                "",
                Budget {
                    max_steps: steps - 1,
                    ..MAX_BUDGET
                }
            ),
            HoldForReview(Reason::StepLimit)
        );
        assert_eq!(
            admit(&["x"; MAX_BUDGET.max_patterns + 1], "", MAX_BUDGET),
            HoldForReview(Reason::PatternCountLimit)
        );
        assert_eq!(
            admit(&["x", &format!("{term} ")], "", MAX_BUDGET),
            HoldForReview(Reason::PatternByteLimit)
        );
    }

    #[test]
    fn broad_or_empty_terms_invalidate_the_whole_policy() {
        for bad in ["", " \u{3000}", "*", "??", "%_", ".*", " * ? %\u{a0}_ "] {
            for body in ["", "first"] {
                assert_eq!(
                    admit(&["first", bad], body, MAX_BUDGET),
                    HoldForReview(Reason::InvalidPattern)
                );
            }
        }
        assert_eq!(
            admit(&["a*b"], "axb", MAX_BUDGET),
            Admit {
                scan_bytes: 3,
                steps: 12
            }
        );
    }

    #[test]
    fn line_breaks_and_tabs_are_charged_in_bodies_but_rejected_in_patterns() {
        for (body, scan_bytes, steps) in [
            ("a\nb", 3, 4),
            ("a\r\nb", 4, 5),
            ("a\rb", 3, 4),
            ("a\tb", 3, 4),
        ] {
            assert_eq!(admit(&["a"], body, MAX_BUDGET), Admit { scan_bytes, steps });
            assert_eq!(
                admit(&[body], "text", MAX_BUDGET),
                HoldForReview(Reason::InvalidPattern)
            );
        }
    }

    #[test]
    fn controls_and_direction_changes_are_rejected_even_after_a_literal() {
        for c in [
            '\0', '\u{7f}', '\u{85}', '\u{061c}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}',
            '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            let bad = format!("text{c}");
            assert_eq!(
                admit(&["text", &bad], "text", MAX_BUDGET),
                HoldForReview(Reason::InvalidPattern)
            );
            assert_eq!(
                admit(&["text"], &bad, MAX_BUDGET),
                HoldForReview(Reason::InvalidBody)
            );
        }
    }

    #[test]
    fn long_near_misses_run_out_of_steps_before_scan_bytes() {
        let body = "a".repeat(1 << 11);
        let term = format!("{}b", "a".repeat(MAX_BUDGET.max_pattern_bytes - 1));
        let patterns = [term.as_str(); MAX_BUDGET.max_patterns];
        assert!(patterns.len() * body.len() < MAX_BUDGET.max_scan_bytes);
        assert_eq!(
            admit(&patterns, &body, MAX_BUDGET),
            HoldForReview(Reason::StepLimit)
        );
    }
}
