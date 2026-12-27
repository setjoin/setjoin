//! Active Directory range retrieval for one authorized entry and attribute.
//! Keep the entry and bind fixed across reads. Discard partial results on error
//! or if the stream ends before `RangeProgress::Complete`.
#![forbid(unsafe_code)]

use crate::control_allowlist::MAX_OID_BYTES;
use crate::schema_attr_validator::validate_oid;

pub const MAX_VALUES_PER_STEP: usize = 1_500;
pub const MAX_TOTAL_VALUES: usize = 100_000;
pub const MAX_STEPS: usize = 1_024;
const MAX_INDEX_DIGITS: usize = (MAX_TOTAL_VALUES - 1).ilog10() as usize + 1;
const MAX_DESCRIPTION_BYTES: usize = MAX_OID_BYTES + ";range=-".len() + 2 * MAX_INDEX_DIGITS;

/// Inclusive local ceilings. Count every response, including the final one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RangeLimits {
    pub max_values_per_step: usize,
    pub max_total_values: usize,
    pub max_steps: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeError {
    InvalidLimits,
    InvalidAttribute,
    InvalidRange,
    AttributeMismatch,
    UnexpectedStart,
    CountMismatch,
    StepTooLarge,
    TooManyValues,
    TooManySteps,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RangeWindow<'a> {
    pub attribute: &'a str,
    pub start: usize,
    /// Inclusive upper index. Only a literal asterisk maps to None.
    pub end: Option<usize>,
}

fn index(text: &str) -> Result<usize, RangeError> {
    if (text.len() > 1 && text.starts_with('0')) || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RangeError::InvalidRange);
    }
    let value = text
        .parse::<usize>()
        .map_err(|_| RangeError::InvalidRange)?;
    if value >= MAX_TOTAL_VALUES {
        return Err(RangeError::TooManyValues);
    }
    Ok(value)
}

/// Parse a single ranged attribute description. The LDAP type and option
/// are ASCII case-insensitive. Extra options and noncanonical indices fail.
pub fn parse_range(description: &str) -> Result<RangeWindow<'_>, RangeError> {
    use RangeError::InvalidRange;

    if description.len() > MAX_DESCRIPTION_BYTES {
        return Err(InvalidRange);
    }
    let (attribute, option) = description.split_once(';').ok_or(InvalidRange)?;
    validate_oid(attribute).map_err(|_| RangeError::InvalidAttribute)?;
    let (key, bounds) = option.split_once('=').ok_or(InvalidRange)?;
    if !key.eq_ignore_ascii_case("range") {
        return Err(InvalidRange);
    }
    let (low, high) = bounds.split_once('-').ok_or(InvalidRange)?;
    let start = index(low)?;
    let end = match high {
        "*" => None,
        _ => {
            let end = index(high)?;
            if end < start {
                return Err(InvalidRange);
            }
            Some(end)
        }
    };
    Ok(RangeWindow {
        attribute,
        start,
        end,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum RangeProgress {
    Continue { next_start: usize },
    Complete { total: usize },
}

/// A cursor starts at zero. Completion and rejection both close it permanently.
pub struct RangeRetrievalGuard<'a> {
    attribute: &'a str,
    limits: RangeLimits,
    total: usize,
    steps: usize,
    closed: bool,
}

impl<'a> RangeRetrievalGuard<'a> {
    /// Bind the expected bare attribute from the original request.
    pub fn new(attribute: &'a str, limits: RangeLimits) -> Result<Self, RangeError> {
        if !(1..=MAX_VALUES_PER_STEP).contains(&limits.max_values_per_step)
            || !(limits.max_values_per_step..=MAX_TOTAL_VALUES).contains(&limits.max_total_values)
            || !(1..=MAX_STEPS).contains(&limits.max_steps)
        {
            return Err(RangeError::InvalidLimits);
        }
        validate_oid(attribute).map_err(|_| RangeError::InvalidAttribute)?;
        Ok(Self {
            attribute,
            limits,
            total: 0,
            steps: 0,
            closed: false,
        })
    }

    /// Pass the decoded value count before filtering or deduplication. A
    /// numeric range must match it exactly, even when AD returns a short page.
    pub fn accept(
        &mut self,
        description: &str,
        value_count: usize,
    ) -> Result<RangeProgress, RangeError> {
        use RangeError::*;

        if self.closed {
            return Err(Closed);
        }
        // Only a valid continuation may reopen the cursor.
        self.closed = true;
        let window = parse_range(description)?;
        if !window.attribute.eq_ignore_ascii_case(self.attribute) {
            return Err(AttributeMismatch);
        }
        if window.start != self.total {
            return Err(UnexpectedStart);
        }
        if value_count == 0 {
            return Err(CountMismatch);
        }
        if value_count > self.limits.max_values_per_step {
            return Err(StepTooLarge);
        }
        let total = self.total.checked_add(value_count).ok_or(TooManyValues)?;
        if total > self.limits.max_total_values {
            return Err(TooManyValues);
        }
        let steps = self.steps.checked_add(1).ok_or(TooManySteps)?;
        let Some(end) = window.end else {
            return Ok(RangeProgress::Complete { total });
        };
        if end.checked_add(1) != Some(total) {
            return Err(CountMismatch);
        }
        // A numeric end requires room for another nonempty response.
        if total == self.limits.max_total_values {
            return Err(TooManyValues);
        }
        if steps >= self.limits.max_steps {
            return Err(TooManySteps);
        }
        self.total = total;
        self.steps = steps;
        self.closed = false;
        Ok(RangeProgress::Continue { next_start: total })
    }
}

#[cfg(test)]
mod tests {
    use super::{RangeError::*, RangeProgress::*, *};

    const LIMITS: RangeLimits = RangeLimits {
        max_values_per_step: 1_500,
        max_total_values: 3_000,
        max_steps: 3,
    };

    #[test]
    fn follows_inclusive_ends_even_for_short_pages() -> Result<(), RangeError> {
        let mut guard = RangeRetrievalGuard::new("member", LIMITS)?;
        assert_eq!(
            guard.accept("MEMBER;Range=0-1499", 1_500),
            Ok(Continue { next_start: 1_500 })
        );
        assert_eq!(
            guard.accept("member;range=1500-1500", 1),
            Ok(Continue { next_start: 1_501 })
        );
        assert_eq!(
            guard.accept("Member;RANGE=1501-*", 1_499),
            Ok(Complete { total: 3_000 })
        );
        assert_eq!(guard.accept("member;range=3000-*", 1), Err(Closed));
        Ok(())
    }

    #[test]
    fn accepts_a_single_final_window_and_preserves_the_type() -> Result<(), RangeError> {
        for name in ["memberOf", "custom-2", "2.5.4.31"] {
            let description = format!("{name};range=0-*");
            assert_eq!(
                parse_range(&description)?,
                RangeWindow {
                    attribute: name,
                    start: 0,
                    end: None,
                }
            );
            let mut guard = RangeRetrievalGuard::new(name, LIMITS)?;
            assert_eq!(guard.accept(&description, 1), Ok(Complete { total: 1 }));
            assert_eq!(guard.accept(&description, 1), Err(Closed));
        }
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_options_and_noncanonical_bounds() {
        for description in [
            "",
            "member",
            "member;binary;range=0-*",
            "member;range=0-*;range=1-*",
            "member;range=0-1;binary",
            "member;ranges=0-1",
            "member;range",
            "member;range=",
            "member;range=0",
            "member;range=-1",
            "member;range=0-",
            "member;range=*-*",
            "member;range=1-0",
            "member;range=0--1",
            "member;range=+0-1",
            "member;range=0-+1",
            "member;range=00-1",
            "member;range=0-01",
            "member;range=0-1-2",
            "member;range=0-**",
            "member;range=0-* ",
            "member;range= 0-1",
            "member;range=0-\u{ff11}",
            "member;range=0-18446744073709551616",
        ] {
            assert!(parse_range(description).is_err(), "{description:?}");
        }
        assert_eq!(
            parse_range(&format!("member;range={MAX_TOTAL_VALUES}-*")),
            Err(TooManyValues)
        );
        assert!(parse_range(&"a".repeat(MAX_DESCRIPTION_BYTES + 1)).is_err());
    }

    #[test]
    fn rejects_invalid_types_in_both_request_and_response() {
        for name in ["", "*", "1member", "1.02", " member", "a_b", "a;binary"] {
            assert!(matches!(
                RangeRetrievalGuard::new(name, LIMITS),
                Err(InvalidAttribute)
            ));
            assert!(parse_range(&format!("{name};range=0-*")).is_err());
        }
        let name = "a".repeat(MAX_OID_BYTES);
        let last = MAX_TOTAL_VALUES - 1;
        assert!(parse_range(&format!("{name};range={last}-{last}")).is_ok());
        let long = format!("{name}a");
        assert!(RangeRetrievalGuard::new(&long, LIMITS).is_err());
        assert!(parse_range(&format!("{long};range=0-*")).is_err());
    }

    #[test]
    fn rejects_controls_and_directional_marks_anywhere() {
        for ch in [
            '\0', '\r', '\n', '\u{7f}', '\u{85}', '\u{061c}', '\u{200f}', '\u{2028}', '\u{2029}',
            '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            assert!(RangeRetrievalGuard::new(&format!("mem{ch}ber"), LIMITS).is_err());
            for position in 0..="member;range=0-*".len() {
                let mut description = String::from("member;range=0-*");
                description.insert(position, ch);
                assert!(parse_range(&description).is_err(), "{description:?}");
            }
        }
    }

    #[test]
    fn rejects_invalid_limits_before_admission() {
        for (max_values_per_step, max_total_values, max_steps) in [
            (0, 1, 1),
            (1, 0, 1),
            (2, 1, 1),
            (MAX_VALUES_PER_STEP + 1, MAX_TOTAL_VALUES, 1),
            (1, MAX_TOTAL_VALUES + 1, 1),
            (1, 1, 0),
            (1, 1, MAX_STEPS + 1),
        ] {
            let limits = RangeLimits {
                max_values_per_step,
                max_total_values,
                max_steps,
            };
            assert!(matches!(
                RangeRetrievalGuard::new("member", limits),
                Err(InvalidLimits)
            ));
        }
    }

    #[test]
    fn rejects_skips_replays_overlaps_and_attribute_changes() -> Result<(), RangeError> {
        let mut guard = RangeRetrievalGuard::new("member", LIMITS)?;
        assert_eq!(guard.accept("member;range=1-*", 1), Err(UnexpectedStart));
        for (description, error) in [
            ("member;range=0-1", UnexpectedStart),
            ("member;range=1-2", UnexpectedStart),
            ("member;range=1-*", UnexpectedStart),
            ("member;range=3-*", UnexpectedStart),
            ("memberOf;range=2-*", AttributeMismatch),
            ("2.5.4.31;range=2-*", AttributeMismatch),
            ("member", InvalidRange),
        ] {
            let mut guard = RangeRetrievalGuard::new("member", LIMITS)?;
            assert_eq!(
                guard.accept("member;range=0-1", 2),
                Ok(Continue { next_start: 2 })
            );
            assert_eq!(guard.accept(description, 2), Err(error));
            assert_eq!(guard.accept("member;range=2-*", 2), Err(Closed));
        }
        Ok(())
    }

    #[test]
    fn checks_actual_counts_on_numeric_and_terminal_pages() -> Result<(), RangeError> {
        for (description, count, error) in [
            ("member;range=0-1", 1, CountMismatch),
            ("member;range=0-0", 2, CountMismatch),
            ("member;range=0-0", 0, CountMismatch),
            ("member;range=0-*", 0, CountMismatch),
            ("member;range=0-1500", 1_501, StepTooLarge),
            ("member;range=0-*", 1_501, StepTooLarge),
            ("member;range=0-*", usize::MAX, StepTooLarge),
        ] {
            let mut guard = RangeRetrievalGuard::new("member", LIMITS)?;
            assert_eq!(guard.accept(description, count), Err(error));
        }
        Ok(())
    }

    #[test]
    fn enforces_a_lower_local_step_limit_on_every_page() -> Result<(), RangeError> {
        let limits = RangeLimits {
            max_values_per_step: 2,
            ..LIMITS
        };
        for description in ["member;range=1-3", "member;range=1-*"] {
            let mut guard = RangeRetrievalGuard::new("member", limits)?;
            assert_eq!(
                guard.accept("member;range=0-0", 1),
                Ok(Continue { next_start: 1 })
            );
            assert_eq!(guard.accept(description, 3), Err(StepTooLarge));
        }
        Ok(())
    }

    #[test]
    fn only_a_star_can_spend_the_last_step_or_value() -> Result<(), RangeError> {
        for (max_steps, max_total_values, description, count, expected) in [
            (2, 4, "member;range=2-2", 1, Err(TooManySteps)),
            (3, 4, "member;range=2-3", 2, Err(TooManyValues)),
            (3, 3, "member;range=2-*", 2, Err(TooManyValues)),
            (2, 4, "member;range=2-*", 2, Ok(Complete { total: 4 })),
        ] {
            let limits = RangeLimits {
                max_values_per_step: 2,
                max_total_values,
                max_steps,
            };
            let mut guard = RangeRetrievalGuard::new("member", limits)?;
            assert_eq!(
                guard.accept("member;range=0-1", 2),
                Ok(Continue { next_start: 2 })
            );
            assert_eq!(guard.accept(description, count), expected);
            assert_eq!(guard.accept("member;range=2-*", 1), Err(Closed));
        }
        Ok(())
    }
}
