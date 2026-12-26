//! Offline DLP scan of one complete, decoded message and an authorized policy.
//! Supply one pattern per rule. Do not truncate the message or omit unsupported
//! rules. No MIME decoding, delivery, override authorization or persistence here.
#![forbid(unsafe_code)]

use std::fmt;
use std::time::{Duration, Instant};

pub const MAX_SCAN_BYTES: usize = 8 << 20;
pub const MAX_PATTERNS: usize = 64;
pub const MAX_LITERAL_BYTES: usize = 128;
pub const MAX_SCAN_TIME: Duration = Duration::from_secs(2);
const MAX_CARD_DIGITS: usize = 19;

/// Limits apply to the whole request, including rules that do not match.
/// Each pattern costs one full pass over the UTF-8 bytes of the message.
#[derive(Clone, Copy, Debug)]
pub struct ScanBudget {
    pub max_bytes: usize,
    pub max_patterns: usize,
    pub timeout: Duration,
}

impl Default for ScanBudget {
    fn default() -> Self {
        Self {
            max_bytes: MAX_SCAN_BYTES,
            max_patterns: MAX_PATTERNS,
            timeout: MAX_SCAN_TIME,
        }
    }
}

/// Ordered by increasing enforcement strength. Override still requires approval.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Action {
    Audit,
    Override,
    Quarantine,
    Block,
}

#[derive(Clone, Copy)]
pub enum Pattern<'a> {
    /// Literal substring with ASCII case folding. No regex syntax.
    Literal(&'a str),
    /// 13 through 19 ASCII digits, optionally grouped with spaces or hyphens.
    PaymentCard,
}

impl fmt::Debug for Pattern<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Literal(_) => "Literal([redacted])",
            Self::PaymentCard => "PaymentCard",
        })
    }
}

impl Pattern<'_> {
    /// Fixed evidence scores on a 0..=100 scale, independent of occurrence count.
    pub fn confidence(self) -> u8 {
        match self {
            Self::Literal(_) => 75,
            Self::PaymentCard => 95,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Rule<'a> {
    pub pattern: Pattern<'a>,
    pub min_count: u32,
    pub min_confidence: u8,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBudget,
    InvalidRule,
    PatternLimit,
    ByteLimit,
    Timeout,
}

/// Zero-based index in the supplied policy. No pattern, offset or message data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuleMatch {
    pub rule_index: usize,
    pub count: u32,
    pub confidence: u8,
    pub action: Action,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Receipt {
    Complete(Vec<RuleMatch>),
    Refused(Error),
}

impl Receipt {
    /// Only a complete scan with no qualifying rules returns None.
    pub fn action(&self) -> Option<Action> {
        match self {
            Self::Complete(hits) => hits.iter().map(|hit| hit.action).max(),
            Self::Refused(_) => Some(Action::Block),
        }
    }
}

/// Verify an ASCII digit string including the final check digit. Reject empty,
/// single-digit, all-zero, non-digit and overlong inputs before accepting a sum.
pub fn luhn_valid(digits: &[u8]) -> bool {
    if !(2..=MAX_CARD_DIGITS).contains(&digits.len()) {
        return false;
    }
    let sum = digits
        .iter()
        .rev()
        .enumerate()
        .try_fold(0_u8, |sum, (i, byte)| {
            let mut digit = byte.checked_sub(b'0').filter(|d| *d <= 9)?;
            if i % 2 == 1 {
                digit = digit.checked_mul(2)?;
                if digit > 9 {
                    digit = digit.checked_sub(9)?;
                }
            }
            sum.checked_add(digit)
        });
    sum.is_some_and(|value| value != 0 && value % 10 == 0)
}

// Stop at the first valid digit-run boundary. Extending a valid number with
// the first group of the next one can also pass Luhn and hide a second hit.
fn card_len(input: &[u8]) -> Option<usize> {
    let mut digits = [0_u8; MAX_CARD_DIGITS];
    let mut count = 0_usize;
    let mut after_digit = false;
    for (index, &byte) in input.iter().enumerate() {
        if after_digit && matches!(byte, b' ' | b'-') {
            after_digit = false;
            continue;
        }
        if !byte.is_ascii_digit() {
            break;
        }
        *digits.get_mut(count)? = byte;
        count = count.checked_add(1)?;
        after_digit = true;
        let len = index.checked_add(1)?;
        if count >= 13
            && !input.get(len).is_some_and(u8::is_ascii_digit)
            && luhn_valid(digits.get(..count)?)
        {
            return Some(len);
        }
    }
    None
}

impl Rule<'_> {
    fn validate(&self) -> Result<(), Error> {
        if self.min_count == 0 || self.min_confidence > 100 {
            return Err(Error::InvalidRule);
        }
        if let Pattern::Literal(value) = self.pattern {
            if value.len() > MAX_LITERAL_BYTES {
                return Err(Error::PatternLimit);
            }
            if value.trim().is_empty() || value.chars().any(char::is_control) {
                return Err(Error::InvalidRule);
            }
        }
        Ok(())
    }
}

/// Apply both thresholds inclusively per rule. Occurrences are disjoint within
/// a rule. An invalid policy or exhausted budget discards every partial result.
pub fn scan(rules: &[Rule<'_>], message: &str, budget: ScanBudget) -> Receipt {
    let start = Instant::now();
    scan_with_clock(rules, message, budget, || {
        Instant::now().checked_duration_since(start)
    })
}

fn scan_with_clock(
    rules: &[Rule<'_>],
    message: &str,
    budget: ScanBudget,
    mut elapsed: impl FnMut() -> Option<Duration>,
) -> Receipt {
    let mut check_time = || {
        if elapsed().is_some_and(|time| time < budget.timeout) {
            Ok(())
        } else {
            Err(Error::Timeout)
        }
    };
    match evaluate(rules, message.as_bytes(), budget, &mut check_time) {
        Ok(hits) => Receipt::Complete(hits),
        Err(error) => Receipt::Refused(error),
    }
}

fn evaluate(
    rules: &[Rule<'_>],
    message: &[u8],
    budget: ScanBudget,
    check_time: &mut impl FnMut() -> Result<(), Error>,
) -> Result<Vec<RuleMatch>, Error> {
    if !(1..=MAX_SCAN_BYTES).contains(&budget.max_bytes)
        || !(1..=MAX_PATTERNS).contains(&budget.max_patterns)
        || budget.timeout.is_zero()
        || budget.timeout > MAX_SCAN_TIME
    {
        return Err(Error::InvalidBudget);
    }
    if rules.is_empty() {
        return Err(Error::InvalidRule);
    }
    if rules.len() > budget.max_patterns {
        return Err(Error::PatternLimit);
    }
    let cost = message
        .len()
        .checked_mul(rules.len())
        .ok_or(Error::ByteLimit)?;
    if cost > budget.max_bytes {
        return Err(Error::ByteLimit);
    }
    for rule in rules {
        check_time()?;
        rule.validate()?;
    }

    let mut hits = Vec::with_capacity(rules.len());
    for (rule_index, rule) in rules.iter().enumerate() {
        let confidence = rule.pattern.confidence();
        if confidence < rule.min_confidence {
            continue;
        }
        let count = count_matches(rule.pattern, message, check_time)?;
        if count >= rule.min_count {
            hits.push(RuleMatch {
                rule_index,
                count,
                confidence,
                action: rule.action,
            });
        }
    }
    check_time()?;
    Ok(hits)
}

fn count_matches(
    pattern: Pattern<'_>,
    message: &[u8],
    check_time: &mut impl FnMut() -> Result<(), Error>,
) -> Result<u32, Error> {
    let mut count = 0_u32;
    let mut next_start = 0;
    let mut after_digit = false;
    for (index, &byte) in message.iter().enumerate() {
        // Bound the time between polls even for a single long run or no hits.
        if index % 256 == 0 {
            check_time()?;
        }
        let starts_number = byte.is_ascii_digit() && !after_digit;
        after_digit = byte.is_ascii_digit();
        if index < next_start {
            continue;
        }
        let tail = message.get(index..).ok_or(Error::ByteLimit)?;
        let length = match pattern {
            Pattern::Literal(value) => tail
                .get(..value.len())
                .filter(|prefix| prefix.eq_ignore_ascii_case(value.as_bytes()))
                .map(<[u8]>::len),
            Pattern::PaymentCard if starts_number => card_len(tail),
            Pattern::PaymentCard => None,
        };
        if let Some(len) = length {
            next_start = index.checked_add(len).ok_or(Error::ByteLimit)?;
            count = count.checked_add(1).ok_or(Error::ByteLimit)?;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::Action::*;
    use super::*;

    const WORD: Rule<'static> = Rule {
        pattern: Pattern::Literal("private"),
        min_count: 1,
        min_confidence: 75,
        action: Audit,
    };
    const CARD: Rule<'static> = Rule {
        pattern: Pattern::PaymentCard,
        min_count: 1,
        min_confidence: 95,
        action: Quarantine,
    };

    #[test]
    fn check_digit_is_required_and_the_helper_is_bounded() {
        for digits in [
            "18",
            "79927398713",
            "1234567890123452",
            "1234567890123456785",
        ] {
            assert!(luhn_valid(digits.as_bytes()));
        }
        for digits in [
            "",
            "0",
            "00",
            "79927398714",
            "1/8",
            "1:8",
            "１２",
            "01234567890123456785",
        ] {
            assert!(!luhn_valid(digits.as_bytes()));
        }
    }

    #[test]
    fn cards_use_complete_digit_runs_and_count_grouped_numbers_once() {
        let text = "1234567890128 1234-5678-9012-3452, 1234 5678 9012 3452; 1234567890123456785";
        assert_eq!(
            scan(&[CARD], text, ScanBudget::default()),
            Receipt::Complete(vec![RuleMatch {
                rule_index: 0,
                count: 4,
                confidence: 95,
                action: Quarantine,
            }])
        );
        for text in [
            "79927398713",
            "0000000000000000",
            "1234-5678-9012-3453",
            "12345678901234567850",
            "01234567890123456785",
            "1234  5678 9012 3452",
        ] {
            assert_eq!(scan(&[CARD], text, ScanBudget::default()).action(), None);
        }
    }

    #[test]
    fn valid_prefix_cannot_consume_the_next_cards_first_group() {
        assert!(luhn_valid(b"12345678901281008"));
        let two = Rule {
            min_count: 2,
            ..CARD
        };
        let text = "1234567890128 1008 5678 9012 3456";
        assert_eq!(
            scan(&[two], text, ScanBudget::default()).action(),
            Some(Quarantine)
        );
    }

    #[test]
    fn both_floors_are_inclusive_and_rule_local() {
        let two = Rule {
            min_count: 2,
            ..WORD
        };
        let strict = Rule {
            min_confidence: 76,
            action: Block,
            ..WORD
        };
        let rules = [strict, two, CARD];
        for text in ["", "private", "1234567890123453"] {
            assert_eq!(
                scan(&rules, text, ScanBudget::default()),
                Receipt::Complete(vec![])
            );
        }
        assert_eq!(
            scan(&rules, "private PRIVATE", ScanBudget::default()),
            Receipt::Complete(vec![RuleMatch {
                rule_index: 1,
                count: 2,
                confidence: 75,
                action: Audit,
            }])
        );
    }

    #[test]
    fn literals_are_disjoint_and_metacharacters_are_ordinary_text() {
        let rule = Rule {
            pattern: Pattern::Literal("a.a"),
            min_count: 2,
            ..WORD
        };
        assert_eq!(
            scan(&[rule], "a.a.a aba", ScanBudget::default()).action(),
            None
        );
        assert_eq!(
            scan(&[rule], "雪a.aa.A", ScanBudget::default()).action(),
            Some(Audit)
        );
    }

    #[test]
    fn strongest_action_wins_in_either_order() {
        let mut rules = Vec::new();
        for action in [Audit, Override, Quarantine, Block] {
            rules.push(Rule { action, ..WORD });
            let mut reversed = rules.clone();
            reversed.reverse();
            for policy in [&rules, &reversed] {
                let receipt = scan(policy, "private", ScanBudget::default());
                assert_eq!(receipt.action(), Some(action));
                assert!(matches!(receipt, Receipt::Complete(hits) if hits.len() == policy.len()));
            }
        }
    }

    #[test]
    fn bytes_are_charged_across_all_patterns_before_any_results() {
        let text = "私private";
        let rules = [WORD, CARD];
        let budget = ScanBudget {
            max_bytes: 20,
            max_patterns: 2,
            ..ScanBudget::default()
        };
        assert_eq!(scan(&rules, text, budget).action(), Some(Audit));
        let short = ScanBudget {
            max_bytes: 19,
            ..budget
        };
        let refused = scan(&rules, text, short);
        assert_eq!(refused, Receipt::Refused(Error::ByteLimit));
        assert_eq!(refused.action(), Some(Block));
        let few = ScanBudget {
            max_patterns: 1,
            ..budget
        };
        assert_eq!(
            scan(&rules, text, few),
            Receipt::Refused(Error::PatternLimit)
        );
    }

    #[test]
    fn hard_limits_cannot_be_relaxed_or_disabled() {
        let default = ScanBudget::default();
        for budget in [
            ScanBudget {
                max_bytes: 0,
                ..default
            },
            ScanBudget {
                max_patterns: 0,
                ..default
            },
            ScanBudget {
                timeout: Duration::ZERO,
                ..default
            },
            ScanBudget {
                max_bytes: usize::MAX,
                ..default
            },
            ScanBudget {
                max_patterns: usize::MAX,
                ..default
            },
            ScanBudget {
                timeout: Duration::MAX,
                ..default
            },
        ] {
            assert_eq!(
                scan(&[WORD], "", budget),
                Receipt::Refused(Error::InvalidBudget)
            );
        }
        assert_eq!(
            scan(&[WORD; MAX_PATTERNS + 1], "", default),
            Receipt::Refused(Error::PatternLimit)
        );
        let literal = "a".repeat(MAX_LITERAL_BYTES + 1);
        let long = Rule {
            pattern: Pattern::Literal(&literal),
            ..WORD
        };
        assert_eq!(
            scan(&[long], "", default),
            Receipt::Refused(Error::PatternLimit)
        );
    }

    #[test]
    fn invalid_policies_cannot_yield_a_clean_or_partial_receipt() {
        let budget = ScanBudget::default();
        assert_eq!(scan(&[], "", budget), Receipt::Refused(Error::InvalidRule));
        for invalid in [
            Rule {
                min_count: 0,
                ..WORD
            },
            Rule {
                min_confidence: 101,
                ..WORD
            },
            Rule {
                pattern: Pattern::Literal(""),
                ..WORD
            },
            Rule {
                pattern: Pattern::Literal("  "),
                ..WORD
            },
            Rule {
                pattern: Pattern::Literal("hidden\0"),
                min_confidence: 100,
                ..WORD
            },
        ] {
            let receipt = scan(&[WORD, invalid], "private", budget);
            assert_eq!(receipt, Receipt::Refused(Error::InvalidRule));
            assert_eq!(receipt.action(), Some(Block));
        }
    }

    #[test]
    fn timeout_during_scan_or_at_completion_discards_all_hits() {
        let budget = ScanBudget::default();
        let text = "private".repeat(100);
        // Two validations, one pass with three polls, then the second pass.
        for allowed_polls in [6, 8] {
            let mut ticks = std::iter::repeat_n(Duration::ZERO, allowed_polls);
            let receipt = scan_with_clock(&[WORD, CARD], &text, budget, || {
                Some(ticks.next().unwrap_or(budget.timeout))
            });
            assert_eq!(receipt, Receipt::Refused(Error::Timeout));
            assert_eq!(receipt.action(), Some(Block));
        }
        assert_eq!(
            scan_with_clock(&[WORD], "", budget, || None),
            Receipt::Refused(Error::Timeout)
        );
    }

    #[test]
    fn debug_and_receipts_never_retain_literals_or_matches() {
        let secret = "Synthetic-Needle";
        let literal = Rule {
            pattern: Pattern::Literal(secret),
            ..WORD
        };
        let message = "context-marker SYNTHETIC-NEEDLE 1234-5678-9012-3452";
        let rules = [literal, CARD];
        let receipt = scan(&rules, message, ScanBudget::default());
        assert!(matches!(&receipt, Receipt::Complete(hits) if hits.len() == 2));
        let invalid = Rule {
            min_count: 0,
            ..literal
        };
        let failure = scan(&[invalid], message, ScanBudget::default());
        for output in [
            format!("{rules:?} {receipt:?} {failure:?}"),
            format!("{rules:#?} {receipt:#?} {failure:#?}"),
        ] {
            for fragment in [
                "context",
                "needle",
                "synthetic",
                "1234",
                "5678",
                "9012",
                "3452",
            ] {
                assert!(!output.to_ascii_lowercase().contains(fragment));
            }
        }
    }
}
