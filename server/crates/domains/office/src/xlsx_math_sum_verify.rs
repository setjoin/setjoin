//! X01 Stage A (#1080). Recompute scalar results from decoded, row-major
//! references without reading formula caches or invoking the workbook evaluator.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::{is_supported_error, CellValue};
use std::cmp::Ordering;

pub const MAX_RANGE_CELLS: usize = 8192;
pub const MAX_RANGES: usize = 255;
pub const MAX_CRITERIA: usize = 127;
pub const MAX_CRITERION_UNITS: usize = 255;
const MATCH_BUDGET: usize = 4 * 1024 * 1024;
const VALUE: &str = "#VALUE!";
const NUM: &str = "#NUM!";

/// A finite number or an Excel error literal, including errors from input cells.
pub type Outcome<'a> = Result<f64, &'a str>;

/// Compare a recomputed result to a captured cell without a tolerance that
/// could hide a cent difference on a large ledger.
pub fn verify(result: Outcome<'_>, observed: &CellValue) -> bool {
    match (result, observed) {
        (Ok(n), CellValue::Number(x)) => n.is_finite() && n == *x,
        (Err(e), CellValue::Error(x)) => is_supported_error(e) && e == x,
        _ => false,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Range<'a> {
    shape: (usize, usize),
    cells: &'a [CellValue],
}

impl<'a> Range<'a> {
    /// Explicit empty cells retain their positions. Reject malformed rectangles
    /// before any criteria can short-circuit or any ranges can be zipped.
    pub fn new(rows: usize, columns: usize, cells: &'a [CellValue]) -> Result<Self, &'static str> {
        if cells.is_empty()
            || cells.len() > MAX_RANGE_CELLS
            || rows.checked_mul(columns) != Some(cells.len())
        {
            return Err(VALUE);
        }
        for cell in cells {
            match cell {
                CellValue::Number(n) if !n.is_finite() => return Err(NUM),
                CellValue::Error(e) if !is_supported_error(e) => return Err(VALUE),
                _ => {}
            }
        }
        Ok(Self {
            shape: (rows, columns),
            cells,
        })
    }

    fn at(self, index: usize) -> Result<&'a CellValue, &'static str> {
        self.cells.get(index).ok_or(VALUE)
    }
}

fn amount(cell: &CellValue) -> Outcome<'_> {
    match cell {
        CellValue::Number(n) => Ok(*n),
        CellValue::Date(date) => Ok(date.serial()),
        CellValue::Error(e) => Err(e),
        CellValue::Text(_) | CellValue::Boolean(_) | CellValue::Empty => Ok(0.0),
    }
}

fn finite(n: f64) -> Outcome<'static> {
    if !n.is_finite() {
        Err(NUM)
    } else if n == 0.0 {
        Ok(0.0)
    } else {
        Ok(n)
    }
}

/// Neumaier compensation retains the smaller addend even when a subsequent
/// term is larger in magnitude than the running total.
fn total<'a>(terms: impl Iterator<Item = Outcome<'a>>) -> Outcome<'a> {
    let mut sum = 0.0;
    let mut correction = 0.0;
    for term in terms {
        let x = term?;
        let next = finite(sum + x)?;
        correction += if sum.abs() >= x.abs() {
            (sum - next) + x
        } else {
            (x - next) + sum
        };
        sum = next;
    }
    finite(sum + correction)
}

/// SUM accepts independent references, which need not have the same shape.
pub fn sum<'a>(ranges: &[Range<'a>]) -> Outcome<'a> {
    if !(1..=MAX_RANGES).contains(&ranges.len()) {
        return Err(VALUE);
    }
    total(ranges.iter().flat_map(|range| range.cells).map(amount))
}

/// SUMPRODUCT multiplies corresponding cells before adding each product.
pub fn sumproduct<'a>(ranges: &[Range<'a>]) -> Outcome<'a> {
    let first = ranges.first().ok_or(VALUE)?;
    if ranges.len() > MAX_RANGES || ranges.iter().any(|r| r.shape != first.shape) {
        return Err(VALUE);
    }
    total((0..first.cells.len()).map(|i| {
        ranges
            .iter()
            .try_fold(1.0, |product, range| -> Outcome<'a> {
                finite(product * amount(range.at(i)?)?)
            })
    }))
}

/// SUMIF uses the criteria range itself when the sum range is omitted.
pub fn sumif<'a>(range: Range<'a>, criterion: &str, sum_range: Option<Range<'a>>) -> Outcome<'a> {
    sumifs(sum_range.unwrap_or(range), &[(range, criterion)])
}

/// SUMIFS applies all criteria at the same position. Only selected amounts
/// contribute errors. Criteria are decoded strings such as ">=10" or "paid*".
pub fn sumifs<'a>(sum_range: Range<'a>, criteria: &[(Range<'a>, &str)]) -> Outcome<'a> {
    if !(1..=MAX_CRITERIA).contains(&criteria.len())
        || criteria.iter().any(|(r, _)| r.shape != sum_range.shape)
    {
        return Err(VALUE);
    }
    let filters = criteria
        .iter()
        .map(|&(range, text)| Ok((range, Criterion::parse(text)?)))
        .collect::<Result<Vec<_>, &'static str>>()?;
    let mut budget = MATCH_BUDGET;
    total(sum_range.cells.iter().enumerate().map(|(i, cell)| {
        for (range, criterion) in &filters {
            if !criterion.matches(range.at(i)?, &mut budget)? {
                return Ok(0.0);
            }
        }
        amount(cell)
    }))
}

#[derive(Clone, Copy, PartialEq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

struct Criterion {
    op: Op,
    target: CellValue,
}

fn numeric_text(text: &str) -> Option<f64> {
    let text = text.trim();
    let (digits, divisor) = text
        .strip_suffix('%')
        .map_or((text, 1.0), |s| (s.trim(), 100.0));
    let number = digits.parse::<f64>().ok()?;
    number.is_finite().then_some(number / divisor)
}

impl Criterion {
    fn parse(text: &str) -> Result<Self, &'static str> {
        if text.encode_utf16().nth(MAX_CRITERION_UNITS).is_some() {
            return Err(VALUE);
        }
        let (op, rest) = [
            ("<>", Op::Ne),
            ("<=", Op::Le),
            (">=", Op::Ge),
            ("<", Op::Lt),
            (">", Op::Gt),
            ("=", Op::Eq),
        ]
        .into_iter()
        .find_map(|(prefix, op)| text.strip_prefix(prefix).map(|s| (op, s)))
        .unwrap_or((Op::Eq, text));
        let target = if let Some(n) = numeric_text(rest) {
            CellValue::Number(n)
        } else if rest.eq_ignore_ascii_case("true") || rest.eq_ignore_ascii_case("false") {
            CellValue::Boolean(rest.eq_ignore_ascii_case("true"))
        } else if is_supported_error(&rest.to_ascii_uppercase()) {
            CellValue::Error(rest.to_ascii_uppercase())
        } else {
            CellValue::Text(rest.to_lowercase())
        };
        Ok(Self { op, target })
    }

    fn matches(&self, cell: &CellValue, budget: &mut usize) -> Result<bool, &'static str> {
        use CellValue::*;
        let equality = matches!(self.op, Op::Eq | Op::Ne);
        if let Text(s) = cell {
            *budget = budget.checked_sub(s.len()).ok_or(VALUE)?;
        }
        let order = match (cell, &self.target) {
            (Number(x), Number(n)) => x.partial_cmp(n),
            (Date(d), Number(n)) => d.serial().partial_cmp(n),
            (Text(s), Number(n)) if equality => numeric_text(s).and_then(|x| x.partial_cmp(n)),
            (Boolean(b), Boolean(target)) => Some(b.cmp(target)),
            (Error(e), Error(target)) => Some(e.cmp(target)),
            (Empty, Text(t)) if equality && t.is_empty() => Some(Ordering::Equal),
            (Text(s), Text(t)) => {
                let lower = s.to_lowercase();
                if equality && t.contains(['*', '?', '~']) {
                    return Ok(wildcard(t, &lower, budget)? == (self.op == Op::Eq));
                }
                Some(lower.cmp(t))
            }
            _ => None,
        };
        Ok(match self.op {
            Op::Eq => order == Some(Ordering::Equal),
            Op::Ne => order != Some(Ordering::Equal),
            Op::Lt => order == Some(Ordering::Less),
            Op::Le => order.is_some_and(Ordering::is_le),
            Op::Gt => order == Some(Ordering::Greater),
            Op::Ge => order.is_some_and(Ordering::is_ge),
        })
    }
}

// Keep only the most recent star. Each retry consumes a Unicode scalar from
// its saved input and counts against the same budget as ordinary matches.
fn wildcard(pattern: &str, text: &str, budget: &mut usize) -> Result<bool, &'static str> {
    let mut pattern = pattern.chars().peekable();
    let mut text = text.chars();
    let mut star = None;
    loop {
        *budget = budget.checked_sub(1).ok_or(VALUE)?;
        let token = match pattern.next() {
            Some('*') => {
                star = Some((pattern.clone(), text.clone()));
                continue;
            }
            Some('?') => {
                if text.next().is_some() {
                    continue;
                }
                return Ok(false);
            }
            Some('~') if matches!(pattern.peek(), Some('*' | '?' | '~')) => pattern.next(),
            other => other,
        };
        if token == text.next() {
            if token.is_none() {
                return Ok(true);
            }
            continue;
        }
        let Some((suffix, remaining)) = &mut star else {
            return Ok(false);
        };
        if remaining.next().is_none() {
            return Ok(false);
        }
        pattern = suffix.clone();
        text = remaining.clone();
    }
}

/// CEILING.MATH defaults to significance 1 and mode 0 (toward positive infinity).
pub fn ceiling_math(number: f64, significance: Option<f64>, mode: Option<f64>) -> Outcome<'static> {
    math(number, significance, mode, true)
}

/// FLOOR.MATH defaults to significance 1 and mode 0 (toward negative infinity).
pub fn floor_math(number: f64, significance: Option<f64>, mode: Option<f64>) -> Outcome<'static> {
    math(number, significance, mode, false)
}

fn math(
    number: f64,
    significance: Option<f64>,
    mode: Option<f64>,
    ceiling: bool,
) -> Outcome<'static> {
    let mode = finite(mode.unwrap_or(0.0))?;
    // Work on magnitudes. Nonzero mode reverses direction only for negatives.
    let away = if number < 0.0 && mode == 0.0 {
        !ceiling
    } else {
        ceiling
    };
    let direction = if away {
        Direction::Away
    } else {
        Direction::Toward
    };
    round_multiple(number, significance.unwrap_or(1.0).abs(), direction)
}

/// MROUND takes ties away from zero. A zero argument overrides the sign rule.
pub fn mround(number: f64, multiple: f64) -> Outcome<'static> {
    if number != 0.0 && multiple != 0.0 && number.is_sign_negative() != multiple.is_sign_negative()
    {
        return Err(NUM);
    }
    round_multiple(number, multiple.abs(), Direction::Nearest)
}

enum Direction {
    Away,
    Toward,
    Nearest,
}

// Interpret each input as its shortest round-tripping decimal. Scaling the
// binary float directly would put 1.005 * 100 just below the half-cent.
fn decimal(value: f64) -> Result<(u128, i32), &'static str> {
    let repr = format!("{value:e}");
    let (mantissa, exponent) = repr.split_once('e').ok_or(NUM)?;
    let digits = mantissa.replace('.', "");
    let coefficient = digits.parse().map_err(|_| NUM)?;
    let power = exponent.parse::<i32>().map_err(|_| NUM)?;
    // A finite positive f64 has at most 17 significant decimal digits.
    Ok((coefficient, power + 1 - digits.len() as i32))
}

fn round_multiple(number: f64, step: f64, direction: Direction) -> Outcome<'static> {
    finite(number)?;
    finite(step)?;
    if number == 0.0 || step == 0.0 {
        return Ok(0.0);
    }
    let (amount, power) = decimal(number.abs())?;
    let (multiple, step_power) = decimal(step)?;
    let common = power.min(step_power);
    let scale = |n: u128, p: i32| n.checked_mul(10u128.checked_pow(p.abs_diff(common))?);
    let Some(units) = scale(amount, power) else {
        // At this exponent gap even a full step cannot move the represented number.
        return Ok(number);
    };
    let Some(divisor) = scale(multiple, step_power) else {
        // Conversely the magnitude is below half a step.
        return match direction {
            Direction::Away => Ok(step.copysign(number)),
            _ => Ok(0.0),
        };
    };
    let remainder = units.checked_rem(divisor).ok_or(NUM)?;
    if remainder == 0 {
        return Ok(number);
    }
    let gap = divisor - remainder;
    let up = match direction {
        Direction::Away => true,
        Direction::Toward => false,
        Direction::Nearest => remainder >= gap,
    };
    let rounded = if up {
        units.checked_add(gap).ok_or(NUM)?
    } else {
        units - remainder
    };
    let result = format!("{rounded}e{common}")
        .parse::<f64>()
        .map_err(|_| NUM)?;
    finite(result.copysign(number))
}

#[cfg(test)]
mod tests {
    use super::*;
    use CellValue::{Boolean, Empty, Error, Number, Text};

    fn column(cells: &[CellValue]) -> Range<'_> {
        Range::new(cells.len(), 1, cells).unwrap()
    }

    #[test]
    fn every_aggregate_retains_a_cent_through_cancellation() {
        let entries = [Number(1e16), Number(0.01), Number(-1e16)];
        let flags = [Number(1.0), Number(1.0), Number(1.0)];
        let amounts = column(&entries);
        let ones = column(&flags);
        assert_eq!(sum(&[amounts]), Ok(0.01));
        assert_eq!(sumif(ones, "1", Some(amounts)), Ok(0.01));
        assert_eq!(sumifs(amounts, &[(ones, ">0"), (ones, "<2")]), Ok(0.01));
        assert_eq!(sumproduct(&[amounts, ones]), Ok(0.01));
        let cents = vec![Number(0.01); 8000];
        assert_eq!(sum(&[column(&cents)]), Ok(80.0));
    }

    #[test]
    fn reference_values_keep_their_positions() {
        let a = [
            Number(3.0),
            Text("10".into()),
            Boolean(true),
            Empty,
            Number(-2.0),
        ];
        let b = [
            Number(2.0),
            Number(7.0),
            Number(9.0),
            Number(1.0),
            Number(5.0),
        ];
        let c = [Number(3.0), Number(2.0), Empty, Empty, Number(1.0)];
        assert_eq!(sum(&[column(&a), column(&b)]), Ok(25.0));
        assert_eq!(sumif(column(&a), "<0", None), Ok(-2.0));
        assert_eq!(sumproduct(&[column(&a), column(&b), column(&c)]), Ok(8.0));
        assert_eq!(sumproduct(&[column(&a)]), Ok(1.0));
    }

    #[test]
    fn shape_checks_precede_matching_and_arithmetic() {
        let cells = [Number(1.0), Error("#REF!".into()), Empty, Number(2.0)];
        let square = Range::new(2, 2, &cells).unwrap();
        let line = column(&cells);
        assert_eq!(sumif(line, ">99", Some(square)), Err("#VALUE!"));
        assert_eq!(
            sumifs(square, &[(square, ">99"), (line, "1")]),
            Err("#VALUE!")
        );
        assert_eq!(sumproduct(&[line, square]), Err("#VALUE!"));
        assert_eq!(Range::new(2, 3, &cells).unwrap_err(), "#VALUE!");
        assert_eq!(Range::new(usize::MAX, 2, &cells).unwrap_err(), "#VALUE!");
        assert_eq!(Range::new(0, 1, &[]).unwrap_err(), "#VALUE!");
    }

    #[test]
    fn criteria_are_conjunctive_and_only_selected_amounts_raise_errors() {
        let labels = [Text("Paid".into()), Text("PAID".into()), Text("due".into())];
        let amounts = [Number(5.0), Error("#REF!".into()), Number(30.0)];
        let counts = [Number(3.0), Number(2.0), Number(4.0)];
        let (a, b, c) = (column(&amounts), column(&labels), column(&counts));
        assert_eq!(sumifs(a, &[(b, "p*"), (c, ">=3")]), Ok(5.0));
        assert_eq!(sumifs(a, &[(b, "?aid"), (c, ">3")]), Ok(0.0));
        assert_eq!(sumifs(a, &[(b, "=paid"), (c, "<=2")]), Err("#REF!"));
        assert_eq!(sumif(b, "<>paid", Some(a)), Ok(30.0));
        assert_eq!(sum(&[a]), Err("#REF!"));
        assert_eq!(sumproduct(&[b, a]), Err("#REF!"));
    }

    #[test]
    fn blanks_zero_booleans_and_numeric_text_are_distinct() {
        let keys = [
            Empty,
            Number(0.0),
            Text("".into()),
            Boolean(true),
            Text("0".into()),
        ];
        let values = [
            Number(1.0),
            Number(2.0),
            Number(4.0),
            Number(8.0),
            Number(16.0),
        ];
        for (criterion, expected) in [
            ("", 5.0),
            ("<>", 26.0),
            ("=0", 18.0),
            ("<>0", 13.0),
            ("TRUE", 8.0),
            ("<1", 2.0),
        ] {
            assert_eq!(
                sumif(column(&keys), criterion, Some(column(&values))),
                Ok(expected)
            );
        }
    }

    #[test]
    fn wildcards_match_whole_unicode_strings_with_escapes_and_bounded_retries() {
        let keys = ["Red*", "red?", "red~", "REDdish", "紅色"].map(|s| Text(s.into()));
        let values = [
            Number(1.0),
            Number(2.0),
            Number(4.0),
            Number(8.0),
            Number(16.0),
        ];
        for (criterion, expected) in [
            ("red~*", 1.0),
            ("RED~?", 2.0),
            ("red~~", 4.0),
            ("r*d*sh", 8.0),
            ("紅?", 16.0),
        ] {
            assert_eq!(
                sumif(column(&keys), criterion, Some(column(&values))),
                Ok(expected)
            );
        }
        let mut budget = 5;
        assert_eq!(wildcard("*aaab", "aaaaaaaa", &mut budget), Err("#VALUE!"));
    }

    #[test]
    fn input_limits_are_inclusive() {
        let cells = vec![Number(1.0); MAX_RANGE_CELLS + 1];
        assert_eq!(Range::new(cells.len(), 1, &cells).unwrap_err(), "#VALUE!");
        let full = column(&cells[..MAX_RANGE_CELLS]);
        let one = column(&cells[..1]);
        assert_eq!(sum(&[full]), Ok(MAX_RANGE_CELLS as f64));
        assert_eq!(sum(&[one; MAX_RANGES]), Ok(MAX_RANGES as f64));
        assert_eq!(sum(&[one; MAX_RANGES + 1]), Err("#VALUE!"));
        assert_eq!(sumproduct(&[one; MAX_RANGES + 1]), Err("#VALUE!"));
        assert_eq!(sumifs(one, &[(one, "1"); MAX_CRITERIA]), Ok(1.0));
        assert_eq!(sumifs(one, &[(one, "1"); MAX_CRITERIA + 1]), Err("#VALUE!"));
        assert_eq!(sumif(one, &"a".repeat(MAX_CRITERION_UNITS), None), Ok(0.0));
        assert_eq!(
            sumif(one, &"a".repeat(MAX_CRITERION_UNITS + 1), None),
            Err("#VALUE!")
        );
        assert_eq!(sum(&[]), Err("#VALUE!"));
        assert_eq!(sumproduct(&[]), Err("#VALUE!"));
        assert_eq!(sumifs(one, &[]), Err("#VALUE!"));
    }

    #[test]
    fn math_rounding_respects_sign_mode_and_exact_multiples() {
        for (n, step, mode, ceil, floor) in [
            (4.1, None, None, 5.0, 4.0),
            (-4.1, None, None, -4.0, -5.0),
            (-4.1, Some(-2.0), Some(0.0), -4.0, -6.0),
            (-4.1, Some(2.0), Some(-1.0), -6.0, -4.0),
            (4.1, Some(-2.0), Some(1.0), 6.0, 4.0),
            (-4.1, Some(0.0), None, 0.0, 0.0),
            (0.29, Some(0.01), None, 0.29, 0.29),
            (0.07, Some(0.01), None, 0.07, 0.07),
            (1.005, Some(0.01), None, 1.01, 1.0),
            (-1.005, Some(0.01), None, -1.0, -1.01),
        ] {
            assert_eq!(ceiling_math(n, step, mode), Ok(ceil));
            assert_eq!(floor_math(n, step, mode), Ok(floor));
        }
    }

    #[test]
    fn mround_separates_decimal_ties_from_adjacent_values() {
        for (n, step, expected) in [
            (1.005_f64.next_down(), 0.01, 1.0),
            (1.005, 0.01, 1.01),
            (1.005_f64.next_up(), 0.01, 1.01),
            (2.675, 0.01, 2.68),
            (1.025, 0.05, 1.05),
            (0.3, 0.2, 0.4),
            (0.29999999999999993, 0.2, 0.2),
            (5.0, 2.0, 6.0),
        ] {
            assert_eq!(mround(n, step), Ok(expected));
            assert_eq!(mround(-n, -step), Ok(-expected));
        }
        assert_eq!(mround(-1.0, 0.01), Err("#NUM!"));
        assert_eq!(mround(1.0, -0.01), Err("#NUM!"));
        assert_eq!(mround(-1.0, 0.0), Ok(0.0));
        assert_eq!(mround(0.0, -1.0), Ok(0.0));
    }

    #[test]
    fn nonfinite_inputs_overflow_and_extreme_exponents() {
        let huge = [Number(f64::MAX)];
        let a = column(&huge);
        assert_eq!(Range::new(1, 1, &[Number(f64::NAN)]).unwrap_err(), "#NUM!");
        assert_eq!(sum(&[a, a]), Err("#NUM!"));
        assert_eq!(sumproduct(&[a, a]), Err("#NUM!"));
        assert_eq!(ceiling_math(1e308, Some(9e307), None), Err("#NUM!"));
        assert_eq!(floor_math(1.0, None, Some(f64::NAN)), Err("#NUM!"));
        assert_eq!(mround(f64::INFINITY, 0.0), Err("#NUM!"));
        assert_eq!(mround(1e308, 1e-300), Ok(1e308));
        assert_eq!(ceiling_math(1e-300, Some(1e308), None), Ok(1e308));
        assert_eq!(floor_math(1e-300, Some(1e308), None), Ok(0.0));
    }

    #[test]
    fn verification_requires_exact_amounts_and_native_error_types() {
        let rounded = mround(1.005, 0.01);
        assert!(verify(rounded, &Number(1.01)));
        assert!(!verify(rounded, &Number(1.01_f64.next_up())));
        assert!(!verify(Ok(1e12), &Number(1e12 + 0.01)));
        assert!(verify(mround(-1.0, 2.0), &Error("#NUM!".into())));
        assert!(!verify(mround(-1.0, 2.0), &Text("#NUM!".into())));
    }
}
