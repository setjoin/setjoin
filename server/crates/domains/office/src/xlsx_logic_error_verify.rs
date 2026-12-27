//! Independent, in-memory X09 checks for one decoded worksheet call (#1084).
//! The caller owns expression evaluation. Pass unevaluated handles so that a
//! skipped argument cannot consume work, raise an error or change caller state.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::{is_supported_error, CellValue, MAX_TEXT_UNITS};
use CellValue::{Boolean, Date, Empty, Error, Number, Text};

pub const MAX_IFS_PAIRS: usize = 127;
pub const MAX_SWITCH_PAIRS: usize = 126;
pub const MAX_LOGICAL_ARGS: usize = 255;
/// Bound aggregate scans independently of the number of range arguments.
pub const MAX_LOGICAL_VALUES: usize = 1_000_000;

const VALUE: &str = "#VALUE!";
const NA: &str = "#N/A";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Function {
    If,
    Ifs,
    Switch,
    IfError,
    IfNa,
    And,
    Or,
    Xor,
    Not,
}

/// Preserve provenance until the consuming function decides how to coerce text.
#[derive(Clone, Debug)]
pub enum Argument<'a> {
    /// Literal or computed scalar. An explicitly empty slot is `CellValue::Empty`.
    Scalar(CellValue),
    /// A single cell can supply a scalar, but aggregates skip its text and blanks.
    Reference(CellValue),
    /// Multi-cell range or array in worksheet order, including one-element arrays.
    Range(&'a [CellValue]),
}

impl Argument<'_> {
    fn scalar(self) -> Result<CellValue, String> {
        let value = match self {
            Self::Scalar(value) | Self::Reference(value) => value,
            Self::Range(_) => return Err(VALUE.into()),
        };
        match value {
            Error(literal) => Err(literal),
            Date(date) => Ok(Number(date.serial())),
            Number(n) if !n.is_finite() => Err("#NUM!".into()),
            Text(ref text) if text.encode_utf16().nth(MAX_TEXT_UNITS).is_some() => {
                Err(VALUE.into())
            }
            other => Ok(other),
        }
    }
}

/// Check an observed cell result. A mismatch returns the independently
/// calculated value, including its exact Excel error literal.
pub fn verify<'a, T>(
    function: Function,
    args: &'a [T],
    observed: &CellValue,
    resolve: impl FnMut(&'a T) -> Argument<'a>,
) -> Result<(), CellValue> {
    let expected = evaluate(function, args, resolve);
    if &expected == observed {
        Ok(())
    } else {
        Err(expected)
    }
}

/// Evaluate a single call. Invalid arity yields #VALUE! before any resolution.
/// A blank becomes zero only at the cell result boundary.
pub fn evaluate<'a, T>(
    function: Function,
    args: &'a [T],
    resolve: impl FnMut(&'a T) -> Argument<'a>,
) -> CellValue {
    match calculate(function, args, resolve) {
        Ok(Empty) => Number(0.0),
        Ok(value) => value,
        Err(literal) => Error(literal),
    }
}

fn calculate<'a, T>(
    function: Function,
    args: &'a [T],
    mut resolve: impl FnMut(&'a T) -> Argument<'a>,
) -> Result<CellValue, String> {
    use Function::*;

    // Only the three selectors reach the pair walk. Check the entire call
    // shape before reading even the selector or first test.
    let (selector, branches) = match (function, args) {
        (If, [_, _] | [_, _, _]) => (None, args),
        (Ifs, _)
            if (2..=2 * MAX_IFS_PAIRS).contains(&args.len()) && args.len().is_multiple_of(2) =>
        {
            (None, args)
        }
        (Switch, [key, rest @ ..]) if (2..=2 * MAX_SWITCH_PAIRS + 1).contains(&rest.len()) => {
            (Some(resolve(key).scalar()?), rest)
        }
        (IfError | IfNa, [primary, fallback]) => {
            let value = resolve(primary);
            // Inspect the argument before scalar conversion. Rejecting an
            // array is a shape failure, not an error cell to replace.
            let caught = match &value {
                Argument::Scalar(Error(code)) | Argument::Reference(Error(code)) => {
                    code == NA || (function == IfError && is_supported_error(code))
                }
                _ => false,
            };
            let selected = if caught { resolve(fallback) } else { value };
            return selected.scalar();
        }
        (Not, [arg]) => {
            let value = resolve(arg).scalar()?;
            return Ok(Boolean(!logical(&value)?));
        }
        (And | Or | Xor, _) if (1..=MAX_LOGICAL_ARGS).contains(&args.len()) => {
            return aggregate(function, args.iter().map(resolve));
        }
        _ => return Err(VALUE.into()),
    };

    let (pairs, default) = branches.as_chunks::<2>();
    for [test, result] in pairs {
        let value = resolve(test).scalar()?;
        let selected = match &selector {
            Some(key) => worksheet_equal(key, &value),
            None => logical(&value)?,
        };
        if selected {
            return resolve(result).scalar();
        }
    }
    match default {
        [result] => resolve(result).scalar(),
        _ if function == If => Ok(Boolean(false)),
        _ => Err(NA.into()),
    }
}

// Scalar conversion has already normalized dates and propagated errors.
fn worksheet_equal(left: &CellValue, right: &CellValue) -> bool {
    match (left, right) {
        (Empty, Number(n)) | (Number(n), Empty) => *n == 0.0,
        (Empty, Boolean(b)) | (Boolean(b), Empty) => !b,
        (Empty, Text(s)) | (Text(s), Empty) => s.is_empty(),
        (Text(a), Text(b)) => a.to_lowercase() == b.to_lowercase(),
        _ => left == right,
    }
}

fn logical(value: &CellValue) -> Result<bool, String> {
    match value {
        Empty => Ok(false),
        Boolean(b) => Ok(*b),
        Number(n) if n.is_finite() => Ok(*n != 0.0),
        Number(_) => Err("#NUM!".into()),
        Date(date) => Ok(date.serial() != 0.0),
        Text(s) if s.eq_ignore_ascii_case("TRUE") => Ok(true),
        Text(s) if s.eq_ignore_ascii_case("FALSE") => Ok(false),
        Text(_) => Err(VALUE.into()),
        Error(literal) => Err(literal.clone()),
    }
}

fn aggregate<'a>(
    function: Function,
    args: impl Iterator<Item = Argument<'a>>,
) -> Result<CellValue, String> {
    let mut remaining = MAX_LOGICAL_VALUES;
    let mut result = None;
    for arg in args {
        let (values, direct) = match &arg {
            Argument::Scalar(value) => (std::slice::from_ref(value), true),
            Argument::Reference(value) => (std::slice::from_ref(value), false),
            Argument::Range(values) => (*values, false),
        };
        remaining = remaining.checked_sub(values.len()).ok_or(VALUE)?;
        for value in values {
            if !direct && matches!(value, Empty | Text(_)) {
                continue;
            }
            // A decisive boolean must never hide a subsequent worksheet error.
            let flag = logical(value)?;
            result = Some(match (result, function) {
                (None, _) => flag,
                (Some(prior), Function::And) => prior && flag,
                (Some(prior), Function::Or) => prior || flag,
                (Some(prior), Function::Xor) => prior ^ flag,
                _ => return Err(VALUE.into()),
            });
        }
    }
    result.map(Boolean).ok_or_else(|| VALUE.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Argument::{Range, Reference, Scalar};
    use Function::*;

    fn error(code: &str) -> CellValue {
        Error(code.into())
    }

    fn run(function: Function, args: &[CellValue]) -> CellValue {
        evaluate(function, args, |value| Scalar(value.clone()))
    }

    // Recording resolution is itself a side effect. Checking the full sequence
    // catches an eager evaluation even if its error was silently discarded.
    fn trace(function: Function, args: &[CellValue], expected: CellValue, visits: &[usize]) {
        let handles: Vec<_> = (0..args.len()).collect();
        let mut seen = Vec::new();
        let result = verify(function, &handles, &expected, |&index| {
            seen.push(index);
            Scalar(args[index].clone())
        });
        assert_eq!(seen, visits, "{function:?} {args:?}");
        assert_eq!(result, Ok(()), "{function:?} {args:?}");
    }

    #[test]
    fn if_distinguishes_omitted_and_explicit_blank_results() {
        trace(
            If,
            &[Boolean(true), Number(7.0), error("#REF!")],
            Number(7.0),
            &[0, 1],
        );
        trace(
            If,
            &[Empty, error(NA), Boolean(true)],
            Boolean(true),
            &[0, 2],
        );
        trace(If, &[Number(0.0), error(NA)], Boolean(false), &[0]);
        trace(
            If,
            &[Boolean(false), error(NA), Empty],
            Number(0.0),
            &[0, 2],
        );
        trace(
            If,
            &[error("#NAME?"), error(NA), Empty],
            error("#NAME?"),
            &[0],
        );
        trace(
            If,
            &[Boolean(true), error("#NUM!"), Empty],
            error("#NUM!"),
            &[0, 1],
        );
    }

    #[test]
    fn ifs_stops_at_first_true_test_or_visited_error() {
        trace(
            Ifs,
            &[
                Number(0.0),
                error(NA),
                Number(-2.0),
                Number(4.0),
                error("#REF!"),
                Empty,
            ],
            Number(4.0),
            &[0, 2, 3],
        );
        trace(
            Ifs,
            &[
                Boolean(false),
                error(NA),
                error("#DIV/0!"),
                Empty,
                Boolean(true),
                Empty,
            ],
            error("#DIV/0!"),
            &[0, 2],
        );
        trace(
            Ifs,
            &[Empty, error("#REF!"), Boolean(false), Empty],
            error(NA),
            &[0, 2],
        );
        trace(Ifs, &[Text("1".into()), Number(1.0)], error(VALUE), &[0]);
    }

    #[test]
    fn switch_resolves_selector_once_and_only_visits_needed_cases() {
        trace(
            Switch,
            &[
                Number(2.0),
                Number(1.0),
                error(NA),
                Number(2.0),
                Number(7.0),
                Number(2.0),
                error("#NUM!"),
                error("#REF!"),
                Empty,
                error("#DIV/0!"),
            ],
            Number(7.0),
            &[0, 1, 3, 4],
        );
        trace(
            Switch,
            &[Number(1.0), Text("1".into()), Empty, Boolean(true), Empty],
            error(NA),
            &[0, 1, 3],
        );
        trace(
            Switch,
            &[Number(1.0), Empty, error(NA), error("#NUM!")],
            error("#NUM!"),
            &[0, 1, 3],
        );
        trace(
            Switch,
            &[error("#REF!"), error(NA), Empty],
            error("#REF!"),
            &[0],
        );
        trace(
            Switch,
            &[Empty, error("#DIV/0!"), Empty, Empty],
            error("#DIV/0!"),
            &[0, 1],
        );
    }

    #[test]
    fn switch_compares_literal_text_and_contextual_blanks() {
        for (key, case, matched) in [
            (Text("RÉD".into()), Text("réd".into()), true),
            (Text("abc".into()), Text("a*".into()), false),
            (Text("TRUE".into()), Boolean(true), false),
            (Number(1.0), Boolean(true), false),
            (Empty, Empty, true),
            (Empty, Text(String::new()), true),
            (Boolean(false), Empty, true),
            (Empty, Number(-0.0), true),
            (Empty, Text("0".into()), false),
        ] {
            assert_eq!(
                run(Switch, &[key, case, Boolean(true), Boolean(false)]),
                Boolean(matched)
            );
        }
    }

    #[test]
    fn only_iferror_replaces_non_na_excel_errors() {
        for code in [
            "#NULL!",
            "#DIV/0!",
            "#VALUE!",
            "#REF!",
            "#NAME?",
            "#NUM!",
            "#N/A",
            "#GETTING_DATA",
            "#SPILL!",
            "#CALC!",
            "#FIELD!",
            "#BLOCKED!",
            "#UNKNOWN!",
            "#CONNECT!",
            "#BUSY!",
        ] {
            let args = [error(code), Number(42.0)];
            trace(IfError, &args, Number(42.0), &[0, 1]);
            if code == "#N/A" {
                trace(IfNa, &args, Number(42.0), &[0, 1]);
            } else {
                trace(IfNa, &args, error(code), &[0]);
            }
        }
        for function in [IfError, IfNa] {
            for value in [
                Text("#N/A".into()),
                Number(0.0),
                Boolean(false),
                error("#CYCLE!"),
            ] {
                trace(function, &[value.clone(), error("#REF!")], value, &[0]);
            }
            trace(
                function,
                &[error(NA), error("#REF!")],
                error("#REF!"),
                &[0, 1],
            );
            trace(function, &[Empty, error(NA)], Number(0.0), &[0]);
        }
    }

    #[test]
    fn handlers_dereference_cells_and_reject_arrays_after_selection() {
        let cells = [error(NA)];
        for function in [IfError, IfNa] {
            let args = [Reference(error(NA)), Reference(Number(9.0))];
            assert_eq!(evaluate(function, &args, Clone::clone), Number(9.0));
            let args = [Range(&cells), Scalar(Number(9.0))];
            let mut calls = 0;
            assert_eq!(
                evaluate(function, &args, |arg| {
                    calls += 1;
                    arg.clone()
                }),
                error(VALUE)
            );
            assert_eq!(calls, 1);
            let args = [Scalar(error(NA)), Range(&cells)];
            assert_eq!(evaluate(function, &args, Clone::clone), error(VALUE));
        }
    }

    #[test]
    fn conditions_negation_and_direct_arguments_share_scalar_coercion() {
        for (value, truth) in [
            (Boolean(true), true),
            (Empty, false),
            (Number(-0.0), false),
            (Number(-0.25), true),
            (Text("TrUE".into()), true),
            (Text("fALsE".into()), false),
        ] {
            let single = std::slice::from_ref(&value);
            assert_eq!(run(Not, single), Boolean(!truth));
            for function in [And, Or, Xor] {
                assert_eq!(run(function, single), Boolean(truth));
            }
            assert_eq!(run(If, &[value, Boolean(true)]), Boolean(truth));
        }
        for text in ["", "0", "1", " true", "FALSE ", "yes", "#N/A"] {
            for function in [Not, And, Or, Xor] {
                assert_eq!(run(function, &[Text(text.into())]), error(VALUE));
            }
        }
        assert_eq!(run(Not, &[error("#REF!")]), error("#REF!"));
        assert_eq!(run(Not, &[Number(f64::NAN)]), error("#NUM!"));
        let args = [Reference(Text("FALSE".into()))];
        assert_eq!(evaluate(Not, &args, Clone::clone), Boolean(true));
    }

    #[test]
    fn scalar_results_use_date_serials_and_the_excel_utf16_limit() {
        let date = Date(setjoin_spreadsheet::ExcelDate::from_serial(42.0).expect("finite serial"));
        assert_eq!(run(If, &[Boolean(true), date.clone()]), Number(42.0));
        assert_eq!(
            run(Switch, &[date, Number(42.0), Boolean(true)]),
            Boolean(true)
        );

        let mut text = "a".repeat(MAX_TEXT_UNITS - 2);
        text.push('😀');
        assert_eq!(
            run(If, &[Boolean(true), Text(text.clone())]),
            Text(text.clone())
        );
        text.push('a');
        assert_eq!(run(If, &[Boolean(true), Text(text)]), error(VALUE));
    }

    #[test]
    fn aggregates_ignore_reference_text_and_blanks_but_require_a_contributor() {
        let ignored = [Empty, Text("TRUE".into()), Text("other".into())];
        let cells = [Number(-1.0), Text("FALSE".into()), Empty, Boolean(true)];
        for function in [And, Or, Xor] {
            let args = [
                Range(&ignored),
                Reference(Text("FALSE".into())),
                Reference(Empty),
            ];
            assert_eq!(evaluate(function, &args, Clone::clone), error(VALUE));
        }
        let args = [Range(&cells), Reference(Text("FALSE".into()))];
        assert_eq!(evaluate(And, &args, Clone::clone), Boolean(true));
        assert_eq!(evaluate(Xor, &args, Clone::clone), Boolean(false));
        let args = [Range(&ignored), Reference(Boolean(false))];
        assert_eq!(evaluate(Or, &args, Clone::clone), Boolean(false));
        assert_eq!(
            run(Xor, &[Boolean(true), Boolean(true), Number(-3.0), Empty]),
            Boolean(true)
        );
    }

    #[test]
    fn decisive_booleans_do_not_hide_later_errors() {
        trace(
            And,
            &[Boolean(false), error("#DIV/0!")],
            error("#DIV/0!"),
            &[0, 1],
        );
        trace(
            Or,
            &[Boolean(true), error("#NAME?")],
            error("#NAME?"),
            &[0, 1],
        );
        let cells = [Boolean(true), Boolean(false), error("#REF!"), error(NA)];
        for function in [And, Or, Xor] {
            assert_eq!(
                evaluate(function, &[Range(&cells)], Clone::clone),
                error("#REF!")
            );
        }
    }

    #[test]
    fn malformed_shapes_are_rejected_without_resolving_any_argument() {
        let cases: &[(Function, &[usize])] = &[
            (If, &[0, 1, 4]),
            (Ifs, &[0, 1, 3, 255, 256]),
            (Switch, &[0, 1, 2, 255, 256]),
            (IfError, &[0, 1, 3]),
            (IfNa, &[0, 1, 3]),
            (Not, &[0, 2]),
            (And, &[0, 256]),
            (Or, &[0, 256]),
            (Xor, &[0, 256]),
        ];
        for &(function, counts) in cases {
            for &count in counts {
                trace(function, &vec![Boolean(true); count], error(VALUE), &[]);
            }
        }
    }

    #[test]
    fn exact_pair_argument_and_scan_limits_are_inclusive() {
        assert_eq!(run(Ifs, &vec![Boolean(false); 254]), error(NA));
        let mut args = vec![Boolean(true)];
        args.resize(253, Boolean(false));
        assert_eq!(run(Switch, &args), error(NA));
        args.push(Number(7.0));
        assert_eq!(run(Switch, &args), Number(7.0));
        for function in [And, Or, Xor] {
            assert_eq!(run(function, &vec![Boolean(true); 255]), Boolean(true));
        }
        let cells = vec![Boolean(true); 5_000];
        let mut ranges = vec![Range(&cells); 200];
        assert_eq!(evaluate(And, &ranges, Clone::clone), Boolean(true));
        ranges.push(Reference(Empty));
        assert_eq!(evaluate(And, &ranges, Clone::clone), error(VALUE));
    }

    #[test]
    fn verification_reports_the_expected_typed_result_on_mismatch() {
        let args = [Scalar(Boolean(false)), Scalar(Number(1.0))];
        assert_eq!(
            verify(If, &args, &Number(0.0), Clone::clone),
            Err(Boolean(false))
        );
        assert_eq!(
            verify(Ifs, &args, &Text("#N/A".into()), Clone::clone),
            Err(error(NA))
        );
    }
}
