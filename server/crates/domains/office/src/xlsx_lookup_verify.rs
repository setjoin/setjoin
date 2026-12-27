//! X06 Stage A. Independent, in-memory lookup results for decoded worksheet cells.
//! Positions are one-based. Errors use Excel literals, distinct from text cells.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::CellValue;
use std::cmp::Ordering::{self, Equal, Greater, Less};

const NA: &str = "#N/A";
const VALUE: &str = "#VALUE!";
const REF: &str = "#REF!";
const NUM: &str = "#NUM!";

/// Limit the source pattern before processing escapes or collapsing stars.
pub const MAX_PATTERN_UNITS: usize = 255;
const MAX_WILDCARD_STEPS: usize = 16 * 1024 * 1024;

fn validate(value: &CellValue) -> Result<(), String> {
    match value {
        CellValue::Number(n) if !n.is_finite() => Err(NUM.into()),
        CellValue::Error(error) => Err(error.clone()),
        _ => Ok(()),
    }
}

// Reject malformed numbers even after an early hit. Ordinary worksheet
// errors can be carried in ranges and are skipped when searching keys.
fn validate_range(values: &[CellValue]) -> Result<(), String> {
    if values
        .iter()
        .any(|v| matches!(v, CellValue::Number(n) if !n.is_finite()))
    {
        return Err(NUM.into());
    }
    Ok(())
}

// Only compare like types. Dates in the same workbook are numeric serials.
fn compare(a: &CellValue, b: &CellValue) -> Option<Ordering> {
    use CellValue::*;
    match (a, b) {
        (Number(x), Number(y)) => x.partial_cmp(y),
        (Date(x), Date(y)) => x.serial().partial_cmp(&y.serial()),
        (Number(x), Date(y)) => x.partial_cmp(&y.serial()),
        (Date(x), Number(y)) => x.serial().partial_cmp(y),
        (Boolean(x), Boolean(y)) => Some(x.cmp(y)),
        (Empty, Empty) => Some(Equal),
        (Text(x), Text(y)) => Some(
            x.chars()
                .flat_map(char::to_lowercase)
                .cmp(y.chars().flat_map(char::to_lowercase)),
        ),
        _ => None,
    }
}

/// Scalar INDEX on a row or column, including a position returned by MATCH.
pub fn index(values: &[CellValue], position: usize) -> Result<CellValue, String> {
    let value = values.get(position.checked_sub(1).ok_or(REF)?).ok_or(REF)?;
    validate(value)?;
    Ok(match value {
        CellValue::Empty => CellValue::Number(0.0),
        _ => value.clone(),
    })
}

/// Reference form of INDEX on a rectangular area. A zero coordinate keeps
/// that entire axis. Keep the original blank and error cells in the reference.
pub fn index_area<'a>(
    rows: &[&'a [CellValue]],
    row: usize,
    column: usize,
) -> Result<Vec<&'a [CellValue]>, String> {
    fn axis<T>(values: &[T], position: usize) -> Result<&[T], String> {
        if position == 0 {
            Ok(values)
        } else {
            values.get(position - 1..position).ok_or_else(|| REF.into())
        }
    }

    let width = rows.first().ok_or(REF)?.len();
    if width == 0 || rows.iter().any(|r| r.len() != width) {
        return Err(VALUE.into());
    }
    axis(rows, row)?
        .iter()
        .map(|&r| {
            let cells = axis(r, column)?;
            validate_range(cells)?;
            Ok(cells)
        })
        .collect()
}

/// MATCH type 0 finds the first exact match (wildcards enabled for text).
/// Type 1 takes the last `key <= lookup` in ascending order, -1 the last
/// `key >= lookup` in descending order. Unsorted comparable keys give #N/A.
pub fn match_position(
    lookup: &CellValue,
    keys: &[CellValue],
    match_type: i32,
) -> Result<usize, String> {
    validate(lookup)?;
    validate_range(keys)?;
    let direction = match match_type {
        0 => {
            return scan(lookup, keys.iter().enumerate(), MatchMode::Wildcard)?
                .ok_or_else(|| NA.into())
        }
        1 => Less,
        -1 => Greater,
        _ => return Err(NA.into()),
    };
    let mut previous = None;
    let mut position = None;
    for (i, key) in keys.iter().enumerate() {
        let Some(order) = compare(key, lookup) else {
            continue;
        };
        if previous.is_some_and(|prev| compare(key, prev) == Some(direction)) {
            return Err(NA.into());
        }
        previous = Some(key);
        if order == Equal || order == direction {
            position = Some(i + 1);
        }
    }
    position.ok_or_else(|| NA.into())
}

/// XLOOKUP match_mode codes. Exact treats wildcard characters literally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i8)]
pub enum MatchMode {
    Exact = 0,
    NextSmaller = -1,
    NextLarger = 1,
    Wildcard = 2,
}

/// Linear XLOOKUP search_mode codes. Both accept unsorted keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i8)]
pub enum SearchMode {
    Forward = 1,
    Reverse = -1,
}

/// XLOOKUP on parallel vectors. Only a genuine miss selects if_not_found.
pub fn xlookup(
    lookup: &CellValue,
    keys: &[CellValue],
    returns: &[CellValue],
    if_not_found: Option<&CellValue>,
    match_mode: MatchMode,
    search_mode: SearchMode,
) -> Result<CellValue, String> {
    if keys.len() != returns.len() {
        return Err(VALUE.into());
    }
    validate(lookup)?;
    validate_range(keys)?;
    let candidates = keys.iter().enumerate();
    let position = match search_mode {
        SearchMode::Forward => scan(lookup, candidates, match_mode),
        SearchMode::Reverse => scan(lookup, candidates.rev(), match_mode),
    }?;
    if let Some(position) = position {
        return index(returns, position);
    }
    let fallback = if_not_found.ok_or(NA)?;
    validate(fallback)?;
    Ok(fallback.clone())
}

fn scan<'a>(
    lookup: &CellValue,
    candidates: impl Iterator<Item = (usize, &'a CellValue)>,
    mode: MatchMode,
) -> Result<Option<usize>, String> {
    let pattern = match (mode, lookup) {
        (MatchMode::Wildcard, CellValue::Text(text)) => Pattern::compile(text)?,
        _ => None,
    };
    let mut steps = MAX_WILDCARD_STEPS;
    let mut best: Option<(usize, &CellValue)> = None;
    for (i, key) in candidates {
        if let Some(pattern) = &pattern {
            if let CellValue::Text(text) = key {
                if pattern.matches(text, &mut steps)? {
                    return Ok(Some(i + 1));
                }
            }
            continue;
        }
        let Some(order) = compare(key, lookup) else {
            continue;
        };
        if order == Equal {
            return Ok(Some(i + 1));
        }
        // Replace only on a strict improvement so ties keep scan order.
        if matches!(
            (mode, order),
            (MatchMode::NextSmaller, Less) | (MatchMode::NextLarger, Greater)
        ) && best.is_none_or(|(_, prev)| compare(key, prev) == Some(order.reverse()))
        {
            best = Some((i + 1, key));
        }
    }
    Ok(best.map(|(position, _)| position))
}

enum Token {
    Literal(char),
    One,
    Star,
}

struct Pattern(Vec<Token>);

impl Pattern {
    fn compile(source: &str) -> Result<Option<Self>, String> {
        if source.encode_utf16().nth(MAX_PATTERN_UNITS).is_some() {
            return Err(VALUE.into());
        }
        if !source.contains(['*', '?', '~']) {
            return Ok(None);
        }
        let mut tokens = Vec::new();
        let mut chars = source.chars().peekable();
        while let Some(ch) = chars.next() {
            let token = match ch {
                '*' if matches!(tokens.last(), Some(Token::Star)) => continue,
                '*' => Token::Star,
                '?' => Token::One,
                '~' => Token::Literal(
                    chars
                        .next_if(|&c| matches!(c, '*' | '?' | '~'))
                        .unwrap_or('~'),
                ),
                _ => Token::Literal(ch),
            };
            tokens.push(token);
        }
        Ok(Some(Self(tokens)))
    }

    // One DP row. Each state says whether the corresponding pattern prefix
    // matches the text consumed so far. A star can consume nothing (left)
    // or one more character (above). No recursion or backtracking.
    fn matches(&self, text: &str, steps: &mut usize) -> Result<bool, String> {
        let width = self.0.len() + 1;
        *steps = steps.checked_sub(width).ok_or(VALUE)?;
        let mut row = [false; MAX_PATTERN_UNITS + 1];
        row[0] = true;
        row[1] = matches!(self.0.first(), Some(Token::Star));
        for ch in text.chars() {
            *steps = steps.checked_sub(width).ok_or(VALUE)?;
            let mut diagonal = row[0];
            row[0] = false;
            for (i, token) in self.0.iter().enumerate() {
                let above = row[i + 1];
                row[i + 1] = match token {
                    Token::Star => above || row[i],
                    Token::One => diagonal,
                    Token::Literal(c) => diagonal && c.to_lowercase().eq(ch.to_lowercase()),
                };
                diagonal = above;
            }
        }
        Ok(row[self.0.len()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CellValue::{Boolean, Empty, Error, Number as N, Text};
    use MatchMode::*;
    use SearchMode::*;

    fn text(s: &str) -> CellValue {
        Text(s.into())
    }

    #[test]
    fn index_uses_match_positions_and_checks_bounds() {
        let keys = [N(8.), N(4.), N(4.)];
        let values = [text("a"), text("b"), text("c")];
        let position = match_position(&N(4.), &keys, 0);
        assert_eq!(position, Ok(2));
        assert_eq!(position.and_then(|p| index(&values, p)), Ok(text("b")));
        assert_eq!(index(&values, 1), Ok(text("a")));
        assert_eq!(index(&values, 3), Ok(text("c")));
        for p in [0, 4, usize::MAX] {
            assert_eq!(index(&values, p), Err("#REF!".into()));
        }
        assert_eq!(index(&[], 1), Err("#REF!".into()));
        assert_eq!(index(&[Empty], 1), Ok(N(0.)));
    }

    #[test]
    fn index_area_preserves_zero_axes_and_rejects_ragged_input() {
        let a = [N(1.), Empty];
        let b = [N(3.), N(4.)];
        let rows = [a.as_slice(), b.as_slice()];
        assert_eq!(index_area(&rows, 2, 2), Ok(vec![&b[1..]]));
        assert_eq!(index_area(&rows, 2, 0), Ok(vec![&b[..]]));
        assert_eq!(index_area(&rows, 0, 2), Ok(vec![&a[1..], &b[1..]]));
        assert_eq!(index_area(&rows, 0, 0), Ok(rows.to_vec()));
        assert_eq!(index_area(&rows, 3, 0), Err("#REF!".into()));
        assert_eq!(index_area(&rows, 0, usize::MAX), Err("#REF!".into()));
        assert_eq!(index_area(&[&a, &b[..1]], 1, 1), Err("#VALUE!".into()));
    }

    #[test]
    fn classic_approximation_takes_last_duplicate_and_checks_the_entire_order() {
        let asc = [N(1.), N(3.), N(3.), N(7.)];
        let desc = [N(7.), N(3.), N(3.), N(1.)];
        for (keys, mode, between, outside, beyond) in
            [(&asc, 1, 4., 0., 9.), (&desc, -1, 2., 9., 0.)]
        {
            assert_eq!(match_position(&N(3.), keys, 0), Ok(2));
            assert_eq!(match_position(&N(3.), keys, mode), Ok(3));
            assert_eq!(match_position(&N(between), keys, mode), Ok(3));
            assert_eq!(match_position(&N(beyond), keys, mode), Ok(4));
            assert_eq!(match_position(&N(outside), keys, mode), Err("#N/A".into()));
            assert_eq!(match_position(&N(3.), keys, -mode), Err("#N/A".into()));
        }
        let unsorted = [N(1.), N(5.), N(4.)];
        assert_eq!(match_position(&N(1.), &unsorted, 1), Err("#N/A".into()));
        assert_eq!(match_position(&N(4.), &unsorted, 0), Ok(3));
        assert_eq!(match_position(&N(4.), &unsorted, 2), Err("#N/A".into()));
        assert_eq!(match_position(&N(1.), &[], 0), Err("#N/A".into()));
        assert_eq!(
            match_position(&text("B"), &[text("a"), text("C")], 1),
            Ok(1)
        );
    }

    #[test]
    fn unsorted_xlookup_prefers_exact_then_closest_in_scan_order() {
        let keys = [N(9.), N(3.), N(7.), N(1.), N(3.), N(7.), N(10.)];
        let values = [N(1.), N(2.), N(3.), N(4.), N(5.), N(6.), N(7.)];
        for (search, three, seven) in [(Forward, 2., 3.), (Reverse, 5., 6.)] {
            for mode in [Exact, NextSmaller, NextLarger, Wildcard] {
                assert_eq!(
                    xlookup(&N(3.), &keys, &values, None, mode, search),
                    Ok(N(three))
                );
            }
            for (mode, expected) in [(NextSmaller, three), (NextLarger, seven)] {
                assert_eq!(
                    xlookup(&N(5.), &keys, &values, None, mode, search),
                    Ok(N(expected))
                );
            }
            for (mode, key) in [(Exact, 5.), (NextSmaller, 0.), (NextLarger, 11.)] {
                assert_eq!(
                    xlookup(&N(key), &keys, &values, None, mode, search),
                    Err("#N/A".into())
                );
                assert_eq!(
                    xlookup(&N(key), &keys, &values, Some(&Boolean(false)), mode, search),
                    Ok(Boolean(false))
                );
            }
        }
    }

    #[test]
    fn fallback_is_only_for_a_miss() {
        let keys = [Error("#DIV/0!".into()), N(2.), N(3.)];
        let values = [N(1.), Error("#N/A".into()), text("#N/A")];
        let missing = text("missing");
        let fallback = Some(&missing);
        assert_eq!(match_position(&N(2.), &keys, 0), Ok(2));
        assert_eq!(
            xlookup(&N(1.), &keys, &values, fallback, Exact, Forward),
            Ok(text("missing"))
        );
        assert_eq!(
            xlookup(&N(2.), &keys, &values, fallback, Exact, Forward),
            Err("#N/A".into())
        );
        assert_eq!(
            xlookup(&N(3.), &keys, &values, Some(&keys[0]), Exact, Forward),
            Ok(text("#N/A"))
        );
        assert_eq!(
            xlookup(&keys[0], &keys, &values, fallback, Exact, Reverse),
            Err("#DIV/0!".into())
        );
        assert_eq!(
            xlookup(&N(2.), &keys, &[], fallback, Exact, Forward),
            Err("#VALUE!".into())
        );
        assert_eq!(
            xlookup(&N(2.), &[], &[], None, Exact, Reverse),
            Err("#N/A".into())
        );
    }

    #[test]
    fn strings_numbers_booleans_and_blanks_are_distinct() {
        let keys = [text("0"), Empty, Boolean(false), text(""), N(-0.)];
        for (i, key) in keys.iter().enumerate() {
            assert_eq!(match_position(key, &keys, 0), Ok(i + 1));
        }
        assert_eq!(match_position(&N(0.), &keys, 0), Ok(5));
        assert_eq!(match_position(&N(0.), &keys[..4], 1), Err("#N/A".into()));
        assert_eq!(match_position(&text("*"), &[N(42.)], 0), Err("#N/A".into()));
        for mode in [Exact, NextSmaller, NextLarger, Wildcard] {
            assert_eq!(
                xlookup(&text("42"), &[N(42.)], &[N(1.)], None, mode, Forward),
                Err("#N/A".into())
            );
        }
        assert_eq!(
            match_position(&N(1. + f64::EPSILON), &[N(1.)], 0),
            Err("#N/A".into())
        );
    }

    #[test]
    fn dates_compare_by_serial_and_keep_their_return_type() -> setjoin_spreadsheet::Result<()> {
        let date = CellValue::Date(setjoin_spreadsheet::ExcelDate::from_serial(42.)?);
        let keys = [text("42"), date.clone(), N(43.)];
        assert_eq!(match_position(&N(42.), &keys, 0), Ok(2));
        assert_eq!(match_position(&date, &keys, 1), Ok(2));
        assert_eq!(match_position(&date, &[N(42.)], 0), Ok(1));
        assert_eq!(
            xlookup(&N(42.5), &keys, &keys, None, NextSmaller, Reverse),
            Ok(date)
        );
        Ok(())
    }

    #[test]
    fn non_finite_numbers_are_errors_even_with_a_fallback() {
        for bad in [N(f64::NAN), N(f64::INFINITY), N(f64::NEG_INFINITY)] {
            let keys = [N(1.), bad.clone()];
            for mode in [-1, 0, 1] {
                assert_eq!(match_position(&bad, &[], mode), Err("#NUM!".into()));
                assert_eq!(match_position(&N(1.), &keys, mode), Err("#NUM!".into()));
            }
            assert_eq!(index(&keys, 2), Err("#NUM!".into()));
            let zero = N(0.);
            let fallback = Some(&zero);
            assert_eq!(
                xlookup(&bad, &[], &[], fallback, Exact, Reverse),
                Err("#NUM!".into())
            );
            assert_eq!(
                xlookup(&N(1.), &keys, &keys, fallback, Exact, Forward),
                Err("#NUM!".into())
            );
            assert_eq!(
                xlookup(&N(1.), &[N(1.)], &keys[1..], fallback, NextLarger, Forward),
                Err("#NUM!".into())
            );
            assert_eq!(
                xlookup(&N(1.), &[], &[], Some(&bad), Exact, Forward),
                Err("#NUM!".into())
            );
        }
    }

    #[test]
    fn wildcard_is_anchored_case_insensitive_and_escape_aware() {
        for (pattern, value) in [
            ("*", ""),
            ("**?", "猫"),
            ("a?c", "A🐈C"),
            ("*a*b", "aaab"),
            ("É*Z", "éz"),
            ("~*", "*"),
            ("~?", "?"),
            ("~~", "~"),
            ("x~", "X~"),
            ("~a", "~A"),
            ("a~~*~?", "A~b?"),
        ] {
            assert_eq!(
                match_position(&text(pattern), &[text(value)], 0),
                Ok(1),
                "{pattern}"
            );
            assert_eq!(
                xlookup(
                    &text(pattern),
                    &[text(value)],
                    &[N(7.)],
                    None,
                    Wildcard,
                    Reverse
                ),
                Ok(N(7.)),
                "{pattern}"
            );
        }
        for (pattern, value) in [
            ("?", ""),
            ("?", "aa"),
            ("~*", "ab"),
            ("a*", "ba"),
            ("*a", "ab"),
            ("", "a"),
        ] {
            assert_eq!(
                match_position(&text(pattern), &[text(value)], 0),
                Err("#N/A".into()),
                "{pattern}"
            );
        }
    }

    #[test]
    fn xlookup_requires_explicit_wildcard_mode() {
        let keys = [text("alpha"), text("A*"), text("ape")];
        let lookup = text("a*");
        assert_eq!(
            xlookup(&lookup, &keys, &keys, None, Exact, Forward),
            Ok(text("A*"))
        );
        assert_eq!(
            xlookup(&lookup, &keys, &keys, None, Wildcard, Forward),
            Ok(text("alpha"))
        );
        assert_eq!(
            xlookup(&lookup, &keys, &keys, None, Wildcard, Reverse),
            Ok(text("ape"))
        );
        for search in [Forward, Reverse] {
            let miss = text("z*");
            assert_eq!(
                xlookup(&miss, &keys, &keys, None, Wildcard, search),
                Err("#N/A".into())
            );
            assert_eq!(
                xlookup(&miss, &keys, &keys, Some(&Empty), Wildcard, search),
                Ok(Empty)
            );
        }
    }

    #[test]
    fn wildcard_limits_apply_before_normalization_and_across_candidates() {
        let limit = "*".repeat(MAX_PATTERN_UNITS);
        assert_eq!(match_position(&text(&limit), &[text("")], 0), Ok(1));
        for raw in [format!("{limit}*"), "🐈".repeat(128), "~*".repeat(128)] {
            let pattern = text(&raw);
            assert_eq!(match_position(&pattern, &[], 0), Err("#VALUE!".into()));
            assert_eq!(
                xlookup(&pattern, &[], &[], Some(&N(1.)), Wildcard, Forward),
                Err("#VALUE!".into())
            );
            assert_eq!(
                xlookup(
                    &pattern,
                    std::slice::from_ref(&pattern),
                    &[N(1.)],
                    None,
                    Exact,
                    Forward
                ),
                Ok(N(1.))
            );
        }
        let adversarial = text(&format!("{}b", "*a".repeat(127)));
        let keys = vec![text(&"a".repeat(32_767)); 3];
        assert_eq!(
            match_position(&adversarial, &keys[..1], 0),
            Err("#N/A".into())
        );
        assert_eq!(
            match_position(&adversarial, &keys, 0),
            Err("#VALUE!".into())
        );
    }
}
