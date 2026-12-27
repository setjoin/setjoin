//! X14 Stage A (#1088). Recompute a decoded call independently of workbook
//! calculation, then compare its numeric result or Excel error with a capture.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::{is_supported_error, CellValue, MAX_TEXT_UNITS};
use std::cmp::Ordering;

pub const MAX_RANGE_CELLS: usize = 8192;
pub const MAX_ARGUMENTS: usize = 255;
pub const MAX_CRITERIA: usize = 127;
pub const MAX_CRITERION_UNITS: usize = 255;
const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;
const MAX_WILDCARD_STEPS: usize = 4_000_000;

/// Supply references (including one cell) in row-major order with explicit
/// Empty placeholders. Direct formula literals have different coercion rules.
#[derive(Debug, Clone)]
pub enum Argument<'a> {
    Scalar(CellValue),
    Range {
        rows: usize,
        columns: usize,
        cells: &'a [CellValue],
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Excel(String),
    LimitExceeded,
    InvalidInput,
    UnsupportedFunction,
}

fn value_error() -> Error {
    Error::Excel("#VALUE!".into())
}

impl Argument<'_> {
    fn cells(&self) -> &[CellValue] {
        match self {
            Self::Scalar(cell) => std::slice::from_ref(cell),
            Self::Range { cells, .. } => cells,
        }
    }

    fn shape(&self) -> Result<(usize, usize), Error> {
        match self {
            Self::Range { rows, columns, .. } => Ok((*rows, *columns)),
            Self::Scalar(CellValue::Error(e)) => Err(Error::Excel(e.clone())),
            _ => Err(value_error()),
        }
    }
}

fn validate(args: &[Argument<'_>]) -> Result<(), Error> {
    if !(1..=MAX_ARGUMENTS).contains(&args.len()) {
        return Err(value_error());
    }
    let mut remaining = MAX_TEXT_BYTES;
    for arg in args {
        let cells = arg.cells();
        if let Argument::Range { rows, columns, .. } = arg {
            if cells.is_empty() || rows.checked_mul(*columns) != Some(cells.len()) {
                return Err(value_error());
            }
            if cells.len() > MAX_RANGE_CELLS {
                return Err(Error::LimitExceeded);
            }
        }
        for cell in cells {
            match cell {
                CellValue::Text(s) => {
                    remaining = remaining.checked_sub(s.len()).ok_or(Error::LimitExceeded)?;
                    if s.encode_utf16().take(MAX_TEXT_UNITS + 1).count() > MAX_TEXT_UNITS {
                        return Err(Error::LimitExceeded);
                    }
                }
                CellValue::Number(n) if !n.is_finite() => return Err(Error::InvalidInput),
                CellValue::Error(e) if !is_supported_error(e) => return Err(Error::InvalidInput),
                _ => {}
            }
        }
    }
    Ok(())
}

/// Exact comparison. Refused inputs cannot verify even a captured error.
pub fn verify(name: &str, args: &[Argument<'_>], captured: &CellValue) -> Result<bool, Error> {
    match evaluate(name, args) {
        Ok(n) => Ok(captured == &CellValue::Number(n)),
        Err(Error::Excel(e)) => Ok(captured == &CellValue::Error(e)),
        Err(e) => Err(e),
    }
}

/// Arguments follow Excel formula order. Dates use their workbook serial.
pub fn evaluate(name: &str, args: &[Argument<'_>]) -> Result<f64, Error> {
    if name.len() > "_xlfn.MODE.SNGL".len() {
        return Err(Error::UnsupportedFunction);
    }
    match name.to_ascii_uppercase().as_str() {
        name @ ("COUNT" | "COUNTA" | "AVERAGE" | "MEDIAN" | "MODE.SNGL" | "_XLFN.MODE.SNGL") => {
            validate(args)?;
            descriptive(name, args)
        }
        name @ ("COUNTBLANK" | "COUNTIF" | "COUNTIFS" | "AVERAGEIF" | "AVERAGEIFS") => {
            validate(args)?;
            range_function(name, args)
        }
        _ => Err(Error::UnsupportedFunction),
    }
}

fn range_function(name: &str, args: &[Argument<'_>]) -> Result<f64, Error> {
    match (name, args) {
        ("COUNTBLANK", [Argument::Scalar(CellValue::Error(e))]) => Err(Error::Excel(e.clone())),
        ("COUNTBLANK", [Argument::Range { cells, .. }]) => Ok(cells
            .iter()
            .filter(|c| match c {
                CellValue::Empty => true,
                CellValue::Text(s) => s.is_empty(),
                _ => false,
            })
            .count() as f64),
        ("COUNTIF", [_, _]) | ("COUNTIFS", _) => conditional(None, args),
        ("AVERAGEIF", [range, _]) => conditional(Some(range), args),
        ("AVERAGEIF", [pair @ .., values]) if pair.len() == 2 => conditional(Some(values), pair),
        ("AVERAGEIFS", [values, pairs @ ..]) => conditional(Some(values), pairs),
        _ => Err(value_error()),
    }
}

fn numeric_text(s: &str) -> Option<f64> {
    let s = s.trim();
    let percent = s.strip_suffix('%');
    let n: f64 = percent.unwrap_or(s).trim().parse().ok()?;
    n.is_finite()
        .then_some(if percent.is_some() { n / 100.0 } else { n })
}

fn number(cell: &CellValue) -> Option<f64> {
    match cell {
        CellValue::Number(n) => Some(*n),
        CellValue::Date(d) => Some(d.serial()),
        _ => None,
    }
}

fn descriptive(name: &str, args: &[Argument<'_>]) -> Result<f64, Error> {
    let mut count = 0;
    let mut mean = Mean::default();
    let mut sample = Vec::new();
    for arg in args {
        let direct = matches!(arg, Argument::Scalar(_));
        for cell in arg.cells() {
            if name == "COUNTA" {
                count += usize::from(!matches!(cell, CellValue::Empty));
                continue;
            }
            let value = match cell {
                CellValue::Error(_) if name == "COUNT" && !direct => continue,
                CellValue::Error(e) => return Err(Error::Excel(e.clone())),
                CellValue::Empty if direct && name != "COUNT" => Some(0.0),
                CellValue::Boolean(b) if direct => Some(if *b { 1.0 } else { 0.0 }),
                CellValue::Text(s) if direct => match numeric_text(s) {
                    None if name != "COUNT" => return Err(value_error()),
                    n => n,
                },
                _ => number(cell),
            };
            if let Some(n) = value {
                match name {
                    "COUNT" => count += 1,
                    "AVERAGE" => mean.add(n),
                    _ => sample.push(n),
                }
            }
        }
    }
    match name {
        "COUNT" | "COUNTA" => Ok(count as f64),
        "AVERAGE" => mean.finish(),
        "MEDIAN" => {
            sample.sort_unstable_by(f64::total_cmp);
            let lower = sample.get(sample.len().saturating_sub(1) / 2);
            let upper = sample.get(sample.len() / 2);
            lower
                .zip(upper)
                .map(|(a, b)| a.midpoint(*b))
                .ok_or_else(|| Error::Excel("#NUM!".into()))
        }
        _ => {
            // Sorted runs keep the smallest mode on ties, including signed zero.
            sample.sort_unstable_by(f64::total_cmp);
            let mut best = 1;
            let mut mode = None;
            for run in sample.chunk_by(|a, b| a == b) {
                if run.len() > best {
                    best = run.len();
                    mode = run.first().copied();
                }
            }
            mode.ok_or_else(|| Error::Excel("#N/A".into()))
        }
    }
}

#[derive(Default)]
struct Mean {
    sum: f64,
    correction: f64,
    count: usize,
}

impl Mean {
    // Neumaier compensation retains small terms across cancellation.
    fn add(&mut self, n: f64) {
        let next = self.sum + n;
        self.correction += if self.sum.abs() >= n.abs() {
            (self.sum - next) + n
        } else {
            (n - next) + self.sum
        };
        self.sum = next;
        self.count += 1;
    }

    fn finish(self) -> Result<f64, Error> {
        if self.count == 0 {
            return Err(Error::Excel("#DIV/0!".into()));
        }
        let result = (self.sum + self.correction) / self.count as f64;
        if result.is_finite() {
            Ok(result)
        } else {
            Err(Error::Excel("#NUM!".into()))
        }
    }
}

fn conditional(values: Option<&Argument<'_>>, args: &[Argument<'_>]) -> Result<f64, Error> {
    let (pairs, remainder) = args.as_chunks::<2>();
    if !remainder.is_empty() || !(1..=MAX_CRITERIA).contains(&pairs.len()) {
        return Err(value_error());
    }
    let first = args.first().ok_or_else(value_error)?;
    let shape = values.unwrap_or(first).shape()?;
    for [range, _] in pairs {
        if range.shape()? != shape {
            return Err(value_error());
        }
    }

    // Row-major offsets align only after both dimensions have been checked.
    let mut selected = vec![true; first.cells().len()];
    let mut steps = MAX_WILDCARD_STEPS;
    for [range, test] in pairs {
        let [criterion] = test.cells() else {
            return Err(value_error());
        };
        let criterion = Criterion::parse(criterion)?;
        for (keep, cell) in selected.iter_mut().zip(range.cells()) {
            if *keep {
                *keep = criterion.matches(cell, &mut steps)?;
            }
        }
    }
    let Some(values) = values else {
        return Ok(selected.into_iter().filter(|keep| *keep).count() as f64);
    };
    let mut mean = Mean::default();
    for (keep, cell) in selected.into_iter().zip(values.cells()) {
        if keep {
            if let CellValue::Error(e) = cell {
                return Err(Error::Excel(e.clone()));
            }
            if let Some(n) = number(cell) {
                mean.add(n);
            }
        }
    }
    mean.finish()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

enum Target {
    Number(f64),
    Logical(bool),
    Text(String),
    Error(String),
    Pattern(Vec<Token>),
}

struct Criterion {
    op: Op,
    target: Target,
}

impl Criterion {
    fn parse(cell: &CellValue) -> Result<Self, Error> {
        let mut op = Op::Eq;
        let target = match cell {
            CellValue::Error(e) => return Err(Error::Excel(e.clone())),
            CellValue::Empty => Target::Number(0.0),
            CellValue::Boolean(b) => Target::Logical(*b),
            CellValue::Text(text) => {
                if text.encode_utf16().count() > MAX_CRITERION_UNITS {
                    return Err(Error::LimitExceeded);
                }
                let mut rhs = text.as_str();
                for (prefix, operator) in [
                    ("<>", Op::Ne),
                    ("<=", Op::Le),
                    (">=", Op::Ge),
                    ("<", Op::Lt),
                    (">", Op::Gt),
                    ("=", Op::Eq),
                ] {
                    if let Some(rest) = text.strip_prefix(prefix) {
                        op = operator;
                        rhs = rest;
                        break;
                    }
                }
                if let Some(n) = numeric_text(rhs) {
                    Target::Number(n)
                } else if rhs.eq_ignore_ascii_case("TRUE") || rhs.eq_ignore_ascii_case("FALSE") {
                    Target::Logical(rhs.eq_ignore_ascii_case("TRUE"))
                } else if is_supported_error(&rhs.to_ascii_uppercase()) {
                    Target::Error(rhs.to_ascii_uppercase())
                } else if matches!(op, Op::Eq | Op::Ne) && rhs.contains(['*', '?', '~']) {
                    Target::Pattern(tokenize(&rhs.to_lowercase()))
                } else {
                    Target::Text(rhs.to_lowercase())
                }
            }
            _ => Target::Number(number(cell).ok_or_else(value_error)?),
        };
        Ok(Self { op, target })
    }

    fn matches(&self, cell: &CellValue, steps: &mut usize) -> Result<bool, Error> {
        let equality = matches!(self.op, Op::Eq | Op::Ne);
        let order = match (&self.target, cell) {
            (Target::Number(n), CellValue::Text(s)) if equality => {
                numeric_text(s).and_then(|x| x.partial_cmp(n))
            }
            (Target::Number(n), _) => number(cell).and_then(|x| x.partial_cmp(n)),
            (Target::Logical(b), CellValue::Boolean(x)) => Some(x.cmp(b)),
            (Target::Error(e), CellValue::Error(x)) => Some(x.cmp(e)),
            (Target::Text(s), CellValue::Empty) if equality && s.is_empty() => {
                Some(Ordering::Equal)
            }
            (Target::Text(s), CellValue::Text(x)) => Some(x.to_lowercase().cmp(s)),
            (Target::Pattern(tokens), CellValue::Text(x)) => {
                let found = wildcard(tokens, &x.to_lowercase(), steps)?;
                return Ok(found == (self.op == Op::Eq));
            }
            _ => None,
        };
        Ok(match (self.op, order) {
            (Op::Ne, _) => order != Some(Ordering::Equal),
            (_, None) => false,
            (Op::Eq, Some(o)) => o.is_eq(),
            (Op::Lt, Some(o)) => o.is_lt(),
            (Op::Le, Some(o)) => o.is_le(),
            (Op::Gt, Some(o)) => o.is_gt(),
            (Op::Ge, Some(o)) => o.is_ge(),
        })
    }
}

enum Token {
    Star,
    Any,
    Literal(char),
}

fn tokenize(pattern: &str) -> Vec<Token> {
    let mut chars = pattern.chars().peekable();
    let mut tokens = Vec::new();
    while let Some(c) = chars.next() {
        tokens.push(match c {
            '*' => Token::Star,
            '?' => Token::Any,
            '~' if matches!(chars.peek(), Some('*' | '?' | '~')) => {
                Token::Literal(chars.next().unwrap_or('~'))
            }
            _ => Token::Literal(c),
        });
    }
    tokens
}

// Only the most recent star needs a restart point. Charge every retry to
// the same call-wide budget, including failed matches under "<>".
fn wildcard(tokens: &[Token], text: &str, steps: &mut usize) -> Result<bool, Error> {
    let mut pattern = tokens.iter();
    let mut input = text.chars();
    let mut restart = None;
    loop {
        *steps = steps.checked_sub(1).ok_or(Error::LimitExceeded)?;
        let token = pattern.next();
        if matches!(token, Some(Token::Star)) {
            restart = Some((pattern.clone(), input.clone()));
            continue;
        }
        match (token, input.next()) {
            (None, None) => return Ok(true),
            (Some(Token::Any), Some(_)) => continue,
            (Some(Token::Literal(c)), Some(x)) if *c == x => continue,
            _ => {
                let Some((suffix, rest)) = &mut restart else {
                    return Ok(false);
                };
                if rest.next().is_none() {
                    return Ok(false);
                }
                pattern = suffix.clone();
                input = rest.clone();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_spreadsheet::ExcelDate;
    use Argument::{Range, Scalar};
    use CellValue::{Boolean, Date, Empty, Error as CellError, Number, Text};

    fn column(cells: &[CellValue]) -> Argument<'_> {
        Range {
            rows: cells.len(),
            columns: 1,
            cells,
        }
    }

    fn text(s: &str) -> CellValue {
        Text(s.into())
    }

    fn excel(literal: &str) -> Result<f64, Error> {
        Err(Error::Excel(literal.into()))
    }

    #[test]
    fn counts_distinguish_references_literals_and_empty_strings() {
        let cells = [
            Number(0.0),
            text("12"),
            Boolean(false),
            Empty,
            text(""),
            CellError("#N/A".into()),
            Date(ExcelDate::from_serial(42.0).unwrap()),
        ];
        let range = [column(&cells)];
        assert_eq!(evaluate("COUNT", &range), Ok(2.0));
        assert_eq!(evaluate("COUNTA", &range), Ok(6.0));
        assert_eq!(evaluate("COUNTBLANK", &range), Ok(2.0));
        let args = [
            column(&cells),
            Scalar(Boolean(true)),
            Scalar(text("12")),
            Scalar(text("no")),
        ];
        assert_eq!(evaluate("COUNT", &args), Ok(4.0));
        assert_eq!(
            evaluate("COUNT", &[Scalar(CellError("#REF!".into()))]),
            excel("#REF!")
        );
    }

    #[test]
    fn countblank_propagates_scalar_errors() {
        assert_eq!(
            evaluate("COUNTBLANK", &[Scalar(CellError("#REF!".into()))]),
            excel("#REF!")
        );
    }

    #[test]
    fn statistics_coerce_direct_blanks_to_zero_and_ignore_range_blanks() {
        let direct = [Scalar(Number(10.0)), Scalar(Empty)];
        assert_eq!(evaluate("AVERAGE", &direct), Ok(5.0));
        assert_eq!(evaluate("COUNT", &direct), Ok(1.0));
        let blanks = [Scalar(Empty), Scalar(Empty)];
        assert_eq!(evaluate("MEDIAN", &blanks), Ok(0.0));
        assert_eq!(evaluate("MODE.SNGL", &blanks), Ok(0.0));

        let cells = [Number(10.0), Empty, Empty];
        let range = [column(&cells)];
        assert_eq!(evaluate("AVERAGE", &range), Ok(10.0));
        assert_eq!(evaluate("MEDIAN", &range), Ok(10.0));
        assert_eq!(evaluate("MODE.SNGL", &range), excel("#N/A"));
    }

    #[test]
    fn sample_coercion_depends_on_argument_origin() {
        let cells = [Number(6.0), Boolean(true), text("12"), Empty, text("")];
        let args = [
            column(&cells),
            Scalar(Boolean(true)),
            Scalar(text("4")),
            Scalar(Boolean(false)),
        ];
        assert_eq!(evaluate("AVERAGE", &args), Ok(2.75));
        assert_eq!(evaluate("MEDIAN", &args), Ok(2.5));
        assert_eq!(evaluate("MODE.SNGL", &args), excel("#N/A"));
        assert_eq!(
            evaluate("MODE.SNGL", &[column(&cells), Scalar(text("6"))]),
            Ok(6.0)
        );
        for name in ["AVERAGE", "MEDIAN", "MODE.SNGL"] {
            assert_eq!(evaluate(name, &[Scalar(text("word"))]), excel("#VALUE!"));
            assert_eq!(
                evaluate(name, &[column(&[CellError("#REF!".into())])]),
                excel("#REF!")
            );
        }
    }

    #[test]
    fn stable_statistics_and_mode_ties() {
        let tied = [
            Number(7.0),
            Number(2.0),
            Number(7.0),
            Number(-1.0),
            Number(2.0),
            Number(-1.0),
        ];
        assert_eq!(evaluate("_xlfn.MODE.SNGL", &[column(&tied)]), Ok(-1.0));
        assert_eq!(
            evaluate("MODE.SNGL", &[column(&[Number(-0.0), Number(0.0)])]),
            Ok(0.0)
        );
        assert_eq!(
            evaluate("MEDIAN", &[column(&[Number(1e308), Number(1e308)])]),
            Ok(1e308)
        );
        let cancelling = [Number(1e16), Number(3.0), Number(-1e16)];
        assert_eq!(evaluate("MEDIAN", &[column(&cancelling)]), Ok(3.0));
        assert_eq!(evaluate("AVERAGE", &[column(&cancelling)]), Ok(1.0));
    }

    #[test]
    fn no_numeric_sample_has_function_specific_errors() {
        let cells = [Empty, Boolean(true), text("5")];
        assert_eq!(evaluate("AVERAGE", &[column(&cells)]), excel("#DIV/0!"));
        assert_eq!(evaluate("MEDIAN", &[column(&cells)]), excel("#NUM!"));
        assert_eq!(evaluate("MODE.SNGL", &[column(&cells)]), excel("#N/A"));
        assert_eq!(
            evaluate("AVERAGEIF", &[column(&cells), Scalar(Number(5.0))]),
            excel("#DIV/0!")
        );
        assert_eq!(
            evaluate(
                "AVERAGEIFS",
                &[column(&cells), column(&cells), Scalar(text("missing"))]
            ),
            excel("#DIV/0!")
        );
    }

    #[test]
    fn typed_criteria_compare_numbers_text_logicals_blanks_and_errors() {
        let cells = [
            Empty,
            text(""),
            Number(0.0),
            Number(1.0),
            text("1"),
            Boolean(true),
            text("TRUE"),
            CellError("#N/A".into()),
        ];
        for (criterion, expected) in [
            (Empty, 1.0),
            (text(""), 2.0),
            (text("="), 2.0),
            (text("<>"), 6.0),
            (text("<="), 1.0),
            (text(">=1"), 1.0),
            (text("<1"), 1.0),
            (text(">0"), 1.0),
            (text("<=1"), 2.0),
            (text("=100%"), 2.0),
            (Number(1.0), 2.0),
            (Boolean(true), 1.0),
            (text("true"), 1.0),
            (text("#n/a"), 1.0),
            (text("*"), 3.0),
        ] {
            let args = [column(&cells), Scalar(criterion)];
            assert_eq!(evaluate("COUNTIF", &args), Ok(expected), "{args:?}");
        }
        assert_eq!(
            evaluate(
                "COUNTIF",
                &[column(&cells), Scalar(CellError("#REF!".into()))]
            ),
            excel("#REF!")
        );
    }

    #[test]
    fn wildcards_are_anchored_case_insensitive_and_escapable() {
        let cells = [
            text("RED"),
            text("red*"),
            text("red?"),
            text("red~"),
            text("Red猫"),
            text("tired"),
        ];
        for (pattern, count) in [
            ("red*", 5.0),
            ("=RED?", 4.0),
            ("<>red*", 1.0),
            ("Red~*", 1.0),
            ("RED~?", 1.0),
            ("red~~", 1.0),
            ("*i*D", 1.0),
            ("*ed", 2.0),
        ] {
            assert_eq!(
                evaluate("COUNTIF", &[column(&cells), Scalar(text(pattern))]),
                Ok(count),
                "{pattern}"
            );
        }
    }

    #[test]
    fn aligned_conditions_use_and_and_propagate_only_selected_errors() {
        let labels = [text("A"), text("a"), text("b"), text("A")];
        let scores = [Number(4.0), Number(0.0), Number(6.0), Number(8.0)];
        let amounts = [
            Number(12.0),
            CellError("#N/A".into()),
            Number(50.0),
            Number(0.0),
        ];
        fn grid(cells: &[CellValue]) -> Argument<'_> {
            Range {
                rows: 2,
                columns: 2,
                cells,
            }
        }
        let mut args = vec![
            grid(&labels),
            Scalar(text("a")),
            grid(&scores),
            Scalar(text(">0")),
        ];
        assert_eq!(evaluate("COUNTIFS", &args), Ok(2.0));
        args.insert(0, grid(&amounts));
        assert_eq!(evaluate("AVERAGEIFS", &args), Ok(6.0));
        assert_eq!(
            evaluate("AVERAGEIF", &[grid(&scores), Scalar(text(">=6"))]),
            Ok(7.0)
        );
        assert_eq!(
            evaluate(
                "AVERAGEIF",
                &[grid(&labels), Scalar(text("a")), grid(&amounts)]
            ),
            excel("#N/A")
        );
        assert_eq!(
            evaluate(
                "AVERAGEIF",
                &[grid(&labels), Scalar(text("b")), grid(&amounts)]
            ),
            Ok(50.0)
        );
    }

    #[test]
    fn selected_text_logicals_and_blanks_do_not_change_the_divisor() {
        let flags = [
            Boolean(true),
            Boolean(true),
            Boolean(true),
            Boolean(true),
            Boolean(true),
        ];
        let amounts = [Number(10.0), text("8"), Boolean(true), Empty, Number(0.0)];
        let criterion = [Boolean(true)];
        let args = [column(&amounts), column(&flags), column(&criterion)];
        assert_eq!(evaluate("AVERAGEIFS", &args), Ok(5.0));
        let overflow = [Number(f64::MAX), Number(f64::MAX)];
        assert_eq!(evaluate("AVERAGE", &[column(&overflow)]), excel("#NUM!"));
    }

    #[test]
    fn malformed_transposed_and_incomplete_arguments_are_value_errors() {
        let cells = [Number(1.0), Number(2.0)];
        let row = Range {
            rows: 1,
            columns: 2,
            cells: &cells,
        };
        let test = Scalar(Number(1.0));
        assert_eq!(
            evaluate("AVERAGEIF", &[column(&cells), test.clone(), row.clone()]),
            excel("#VALUE!")
        );
        assert_eq!(
            evaluate("AVERAGEIFS", &[row.clone(), column(&cells), test.clone()]),
            excel("#VALUE!")
        );
        assert_eq!(
            evaluate("COUNTIFS", &[column(&cells), test.clone(), row, test]),
            excel("#VALUE!")
        );
        for (rows, columns) in [(usize::MAX, 2), (1, 1), (0, 2)] {
            assert_eq!(
                evaluate(
                    "COUNT",
                    &[Range {
                        rows,
                        columns,
                        cells: &cells
                    }]
                ),
                excel("#VALUE!")
            );
        }
        for name in ["COUNTIF", "COUNTIFS", "AVERAGEIF", "AVERAGEIFS"] {
            assert_eq!(evaluate(name, &[column(&cells)]), excel("#VALUE!"));
        }
        assert_eq!(evaluate("COUNTBLANK", &[Scalar(Empty)]), excel("#VALUE!"));
    }

    #[test]
    fn range_argument_and_criterion_caps() {
        let cells = vec![Number(1.0); MAX_RANGE_CELLS + 1];
        assert_eq!(
            evaluate("COUNT", &[column(&cells[..MAX_RANGE_CELLS])]),
            Ok(MAX_RANGE_CELLS as f64)
        );
        assert_eq!(
            evaluate("COUNT", &[column(&cells)]),
            Err(Error::LimitExceeded)
        );
        let mut pairs = Vec::new();
        for _ in 0..MAX_CRITERIA {
            pairs.extend([column(&cells[..1]), Scalar(Number(1.0))]);
        }
        assert_eq!(evaluate("COUNTIFS", &pairs), Ok(1.0));
        pairs.extend([column(&cells[..1]), Scalar(Number(1.0))]);
        assert_eq!(evaluate("COUNTIFS", &pairs), excel("#VALUE!"));
        assert_eq!(
            evaluate("COUNT", &vec![Scalar(Number(0.0)); MAX_ARGUMENTS]),
            Ok(MAX_ARGUMENTS as f64)
        );
        assert_eq!(
            evaluate("COUNT", &vec![Scalar(Number(0.0)); MAX_ARGUMENTS + 1]),
            excel("#VALUE!")
        );
        let boundary = [Text("a".repeat(MAX_CRITERION_UNITS))];
        assert_eq!(
            evaluate(
                "COUNTIF",
                &[
                    column(&boundary),
                    Scalar(Text("?".repeat(MAX_CRITERION_UNITS)))
                ]
            ),
            Ok(1.0)
        );
        let long = Scalar(Text("?".repeat(MAX_CRITERION_UNITS + 1)));
        assert_eq!(
            evaluate("COUNTIF", &[column(&cells[..1]), long]),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn text_limits_apply_to_individual_cells_and_the_whole_call() {
        let large = [Text("a".repeat(MAX_TEXT_UNITS + 1))];
        assert_eq!(
            evaluate("COUNTA", &[column(&large)]),
            Err(Error::LimitExceeded)
        );
        let row = [Text("a".repeat(MAX_TEXT_UNITS))];
        let repeated = vec![column(&row); MAX_TEXT_BYTES / MAX_TEXT_UNITS + 1];
        assert_eq!(evaluate("COUNTA", &repeated), Err(Error::LimitExceeded));
    }

    #[test]
    fn budget_exhaustion_cannot_invert_a_wildcard_or_verify_an_error() {
        let cells = [Text("a".repeat(32_000))];
        let pattern = Scalar(Text(format!("<>*{}b", "a".repeat(200))));
        assert_eq!(
            verify(
                "COUNTIF",
                &[column(&cells), pattern],
                &CellError("#VALUE!".into())
            ),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn verification_checks_result_type_and_error_literal() {
        let cells = [Empty];
        let args = [column(&cells)];
        assert_eq!(verify("count", &args, &Number(0.0)), Ok(true));
        assert_eq!(verify("COUNT", &args, &text("0")), Ok(false));
        assert_eq!(
            verify("AVERAGE", &args, &CellError("#DIV/0!".into())),
            Ok(true)
        );
        assert_eq!(
            verify("AVERAGE", &args, &CellError("#N/A".into())),
            Ok(false)
        );
        assert_eq!(
            evaluate("AVERAGE", &[Scalar(Number(f64::NAN))]),
            Err(Error::InvalidInput)
        );
        assert_eq!(evaluate("UNKNOWN", &args), Err(Error::UnsupportedFunction));
        assert_eq!(
            verify("UNKNOWN", &[], &CellError("#VALUE!".into())),
            Err(Error::UnsupportedFunction)
        );
    }
}
