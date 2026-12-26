//! Evaluate one data validation rule without changing the workbook.
//!
//! Callers supply resolved numeric bounds and list entries. Custom formulas
//! are written for the target cell and evaluated with its proposed value.
//! This module does not register worksheet rules or parse OOXML.

#![forbid(unsafe_code)]

use std::borrow::Cow;

use crate::formula::normalize_formula;
use crate::model::MAX_FORMULA_CHARS;
pub use crate::ValidationErrorStyle as ErrorStyle;
use crate::{eval, CellAddr, CellValue, Error, ExcelDate, Result, Workbook};

/// Limits apply to the entire source, including entries after a match.
pub const MAX_LIST_ITEMS: usize = 32_767;
/// Maximum UTF-8 bytes in a single entry.
pub const MAX_LIST_ITEM_BYTES: usize = 32_768;
/// Maximum combined UTF-8 bytes in a list.
pub const MAX_LIST_BYTES: usize = 1_048_576;

/// Bounds are part of the operator so a range always has two endpoints.
/// Ranges include both endpoints, in either order.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Operator {
    Between(f64, f64),
    NotBetween(f64, f64),
    Equal(f64),
    NotEqual(f64),
    GreaterThan(f64),
    LessThan(f64),
    GreaterOrEqual(f64),
    LessOrEqual(f64),
}

impl Operator {
    fn finite(self) -> bool {
        match self {
            Self::Between(a, b) | Self::NotBetween(a, b) => a.is_finite() && b.is_finite(),
            Self::Equal(a)
            | Self::NotEqual(a)
            | Self::GreaterThan(a)
            | Self::LessThan(a)
            | Self::GreaterOrEqual(a)
            | Self::LessOrEqual(a) => a.is_finite(),
        }
    }

    fn matches(self, value: f64) -> bool {
        match self {
            Self::Between(a, b) => (a.min(b)..=a.max(b)).contains(&value),
            Self::NotBetween(a, b) => !(a.min(b)..=a.max(b)).contains(&value),
            // Match the worksheet validation engine's absolute tolerance.
            Self::Equal(a) => (value - a).abs() <= 1e-12,
            Self::NotEqual(a) => (value - a).abs() > 1e-12,
            Self::GreaterThan(a) => value > a,
            Self::LessThan(a) => value < a,
            Self::GreaterOrEqual(a) => value >= a,
            Self::LessOrEqual(a) => value <= a,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind<'a> {
    Whole(Operator),
    Decimal(Operator),
    /// Case-insensitive literal entries. Whitespace is significant.
    List(&'a [&'a str]),
    /// Workbook serials (including time fractions) or YYYY-MM-DD text.
    Date(Operator),
    /// Day fractions in [0, 1) or HH:MM and HH:MM:SS text.
    Time(Operator),
    /// Length of the cell's text representation in UTF-16 code units.
    TextLength(Operator),
    /// Excel expression with an optional leading equals sign.
    Custom(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rule<'a> {
    pub kind: Kind<'a>,
    pub allow_blank: bool,
    pub error_style: ErrorStyle,
}

/// A failed rule keeps its severity even when the write is permitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Outcome {
    Valid,
    Violation(ErrorStyle),
}

impl Outcome {
    pub fn is_allowed(self) -> bool {
        !matches!(self, Self::Violation(ErrorStyle::Stop))
    }
}

impl Rule<'_> {
    /// Evaluate a proposed literal at a zero-based sheet index. Invalid cell
    /// values, invalid rule parameters and resource errors fail for every style.
    /// Empty cells and empty strings pass exactly when `allow_blank` is set.
    pub fn evaluate(
        &self,
        workbook: &Workbook,
        sheet_index: usize,
        address: CellAddr,
        value: &CellValue,
    ) -> Result<Outcome> {
        if workbook.sheet(sheet_index).is_none() {
            return Err(Error::Invalid("missing validation worksheet".into()));
        }
        value.validate()?;
        self.validate()?;
        let blank = value.is_empty() || matches!(value, CellValue::Text(s) if s.is_empty());
        let valid = if blank {
            self.allow_blank
        } else {
            let number = match value {
                CellValue::Number(n) => Some(*n),
                CellValue::Date(date) => Some(date.in_system(workbook.date1904()).serial()),
                _ => None,
            };
            match self.kind {
                Kind::Whole(op) => number.is_some_and(|n| n.fract() == 0.0 && op.matches(n)),
                Kind::Decimal(op) => number.is_some_and(|n| op.matches(n)),
                Kind::Date(op) => number
                    .or_else(|| date_serial(value, workbook.date1904()))
                    .is_some_and(|n| workbook.serial_day(n).is_ok() && op.matches(n)),
                Kind::Time(op) => number
                    .or_else(|| time_fraction(value))
                    .is_some_and(|n| (0.0..1.0).contains(&n) && op.matches(n)),
                Kind::TextLength(op) => {
                    let units = cell_text(value, workbook.date1904()).encode_utf16().count();
                    u32::try_from(units).is_ok_and(|n| op.matches(f64::from(n)))
                }
                Kind::List(items) => {
                    let candidate = cell_text(value, workbook.date1904()).to_lowercase();
                    items.iter().any(|item| item.to_lowercase() == candidate)
                }
                Kind::Custom(formula) => {
                    let mut probe = workbook.clone_without_undo();
                    probe.stage_cell_value(sheet_index, address, value.clone())?;
                    match eval::evaluate_formula_text(
                        &probe,
                        sheet_index,
                        Some(address),
                        normalize_formula(formula),
                    )? {
                        CellValue::Boolean(b) => b,
                        CellValue::Number(n) => n.is_finite() && n != 0.0,
                        CellValue::Date(d) => d.serial() != 0.0,
                        _ => false,
                    }
                }
            }
        };
        Ok(if valid {
            Outcome::Valid
        } else {
            Outcome::Violation(self.error_style)
        })
    }

    fn validate(&self) -> Result<()> {
        match self.kind {
            Kind::List(items) => {
                if items.is_empty() {
                    return Err(Error::Invalid("empty validation list".into()));
                }
                if items.len() > MAX_LIST_ITEMS {
                    return Err(Error::LimitExceeded("validation list item count".into()));
                }
                let mut remaining = MAX_LIST_BYTES;
                for item in items {
                    if item.len() > MAX_LIST_ITEM_BYTES {
                        return Err(Error::LimitExceeded("validation list item bytes".into()));
                    }
                    remaining = remaining.checked_sub(item.len()).ok_or_else(|| {
                        Error::LimitExceeded("validation list total bytes".into())
                    })?;
                }
            }
            Kind::Custom(formula) => {
                let body = normalize_formula(formula);
                if body.trim().is_empty() {
                    return Err(Error::Invalid("empty validation formula".into()));
                }
                if body.chars().nth(MAX_FORMULA_CHARS).is_some() {
                    return Err(Error::LimitExceeded("validation formula length".into()));
                }
            }
            Kind::Whole(op)
            | Kind::Decimal(op)
            | Kind::Date(op)
            | Kind::Time(op)
            | Kind::TextLength(op) => {
                if !op.finite() {
                    return Err(Error::Invalid("nonfinite validation bound".into()));
                }
            }
        }
        Ok(())
    }
}

fn cell_text(value: &CellValue, date1904: bool) -> Cow<'_, str> {
    match value {
        CellValue::Empty => Cow::Borrowed(""),
        CellValue::Text(s) | CellValue::Error(s) => Cow::Borrowed(s),
        CellValue::Boolean(b) => Cow::Borrowed(if *b { "TRUE" } else { "FALSE" }),
        CellValue::Number(n) => Cow::Owned(n.to_string()),
        CellValue::Date(d) => {
            let date = d.in_system(date1904);
            Cow::Owned(match date.to_ymd() {
                Some((y, m, day)) => format!("{y:04}-{m:02}-{day:02}"),
                None => date.serial().to_string(),
            })
        }
    }
}

fn digits(text: &str, width: usize) -> Option<u32> {
    if text.len() != width || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn date_serial(value: &CellValue, date1904: bool) -> Option<f64> {
    let CellValue::Text(text) = value else {
        return None;
    };
    let (year, rest) = text.split_once('-')?;
    let (month, day) = rest.split_once('-')?;
    let year = i32::try_from(digits(year, 4)?).ok()?;
    let date = ExcelDate::from_ymd(year, digits(month, 2)?, digits(day, 2)?).ok()?;
    Some(date.in_system(date1904).serial())
}

fn time_fraction(value: &CellValue) -> Option<f64> {
    let CellValue::Text(text) = value else {
        return None;
    };
    let (hour, rest) = text.split_once(':')?;
    let (minute, second) = rest.split_once(':').unwrap_or((rest, "00"));
    let (h, m, s) = (digits(hour, 2)?, digits(minute, 2)?, digits(second, 2)?);
    if h >= 24 || m >= 60 || s >= 60 {
        return None;
    }
    Some((f64::from(h) * 3600.0 + f64::from(m) * 60.0 + f64::from(s)) / 86_400.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DateSystem;
    use Operator::*;

    const STOP: Outcome = Outcome::Violation(ErrorStyle::Stop);

    fn rule(kind: Kind<'_>) -> Rule<'_> {
        Rule {
            kind,
            allow_blank: false,
            error_style: ErrorStyle::Stop,
        }
    }

    fn check(kind: Kind<'_>, value: CellValue) -> Result<Outcome> {
        rule(kind).evaluate(&Workbook::new(), 0, CellAddr::new(1, 1)?, &value)
    }

    fn text(s: &str) -> CellValue {
        CellValue::Text(s.into())
    }

    #[test]
    fn comparisons_cover_endpoints_reversed_bounds_and_outside_values() {
        for (op, expected) in [
            (Between(3.0, 1.0), [false, true, true, true, false]),
            (NotBetween(1.0, 3.0), [true, false, false, false, true]),
            (Equal(2.0), [false, false, true, false, false]),
            (NotEqual(2.0), [true, true, false, true, true]),
            (GreaterThan(2.0), [false, false, false, true, true]),
            (LessThan(2.0), [true, true, false, false, false]),
            (GreaterOrEqual(2.0), [false, false, true, true, true]),
            (LessOrEqual(2.0), [true, true, true, false, false]),
        ] {
            for (n, valid) in (0..=4).zip(expected) {
                assert_eq!(
                    check(Kind::Decimal(op), CellValue::Number(f64::from(n))),
                    Ok(if valid { Outcome::Valid } else { STOP }),
                    "{op:?} at {n}"
                );
            }
        }
    }

    #[test]
    fn whole_requires_an_integer_and_decimal_requires_a_number() {
        let op = LessThan(0.0);
        assert_eq!(
            check(Kind::Whole(op), CellValue::Number(-2.0)),
            Ok(Outcome::Valid)
        );
        assert_eq!(check(Kind::Whole(op), CellValue::Number(-2.5)), Ok(STOP));
        assert_eq!(
            check(Kind::Decimal(op), CellValue::Number(-2.5)),
            Ok(Outcome::Valid)
        );
        assert_eq!(check(Kind::Decimal(op), text("-2.5")), Ok(STOP));
    }

    #[test]
    fn invalid_numbers_are_hard_errors_even_with_advisory_styles() -> Result<()> {
        let book = Workbook::new();
        let addr = CellAddr::new(1, 1)?;
        for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut advisory = rule(Kind::Custom("TRUE"));
            advisory.error_style = ErrorStyle::Warning;
            assert!(matches!(
                advisory.evaluate(&book, 0, addr, &CellValue::Number(n)),
                Err(Error::Invalid(_))
            ));
            for op in [NotEqual(n), Between(n, 1.0), NotBetween(0.0, n)] {
                assert!(matches!(
                    check(Kind::Decimal(op), CellValue::Number(2.0)),
                    Err(Error::Invalid(_))
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn blanks_and_severity_are_independent() -> Result<()> {
        let book = Workbook::new();
        let addr = CellAddr::new(1, 1)?;
        for style in [
            ErrorStyle::Stop,
            ErrorStyle::Warning,
            ErrorStyle::Information,
        ] {
            let mut r = rule(Kind::TextLength(Equal(0.0)));
            r.error_style = style;
            for value in [CellValue::Empty, text("")] {
                let outcome = r.evaluate(&book, 0, addr, &value)?;
                assert_eq!(outcome, Outcome::Violation(style));
                assert_eq!(outcome.is_allowed(), style != ErrorStyle::Stop);
            }
            r.allow_blank = true;
            for value in [CellValue::Empty, text("")] {
                assert_eq!(r.evaluate(&book, 0, addr, &value)?, Outcome::Valid);
            }
            assert_eq!(
                r.evaluate(&book, 0, addr, &text(" "))?,
                Outcome::Violation(style)
            );
        }
        Ok(())
    }

    #[test]
    fn dates_use_the_workbook_epoch_and_check_calendar_validity() -> Result<()> {
        let book = Workbook::with_date_system(DateSystem::Excel1904);
        let addr = CellAddr::new(1, 1)?;
        let epoch = rule(Kind::Date(Equal(0.0)));
        for value in [
            text("1904-01-01"),
            CellValue::Date(ExcelDate::from_ymd(1904, 1, 1)?),
            CellValue::Date(ExcelDate::from_serial(0.0)?),
        ] {
            assert_eq!(epoch.evaluate(&book, 0, addr, &value)?, Outcome::Valid);
            let list = rule(Kind::List(&["1904-01-01"]));
            assert_eq!(list.evaluate(&book, 0, addr, &value)?, Outcome::Valid);
        }
        let date = Kind::Date(GreaterThan(0.0));
        assert_eq!(check(date, text("2024-02-29"))?, Outcome::Valid);
        assert_eq!(check(date, text("2023-02-29"))?, STOP);
        assert_eq!(check(date, CellValue::Number(60.0))?, Outcome::Valid);
        assert_eq!(check(date, CellValue::Number(2_958_466.0))?, STOP);
        Ok(())
    }

    #[test]
    fn time_is_a_fraction_of_one_day() -> Result<()> {
        let time = Kind::Time(Between(0.0, 1.0));
        for value in [text("00:00"), text("23:59:59"), CellValue::Number(0.5)] {
            assert_eq!(check(time, value)?, Outcome::Valid);
        }
        assert_eq!(
            check(Kind::Time(Equal(0.5)), text("12:00"))?,
            Outcome::Valid
        );
        for value in [
            text("24:00"),
            text("12:60"),
            text("00:00:60"),
            text("12:00:00:00"),
            CellValue::Number(-0.1),
            CellValue::Number(1.0),
        ] {
            assert_eq!(check(time, value)?, STOP);
        }
        Ok(())
    }

    #[test]
    fn text_length_counts_utf16_and_lists_compare_literal_values() -> Result<()> {
        assert_eq!(
            check(Kind::TextLength(Equal(3.0)), text("a😀"))?,
            Outcome::Valid
        );
        let list = Kind::List(&["Été", "two,three", "42"]);
        assert_eq!(check(list, text("ÉTÉ"))?, Outcome::Valid);
        assert_eq!(check(list, text("two"))?, STOP);
        assert_eq!(check(list, text("two,three "))?, STOP);
        assert_eq!(check(list, CellValue::Number(42.0))?, Outcome::Valid);
        Ok(())
    }

    #[test]
    fn list_limits_cover_all_entries_even_after_a_match() -> Result<()> {
        let mut many = vec!["x"; MAX_LIST_ITEMS];
        assert_eq!(check(Kind::List(&many), text("x"))?, Outcome::Valid);
        many.push("x");
        assert!(matches!(
            check(Kind::List(&many), text("x")),
            Err(Error::LimitExceeded(_))
        ));

        let item = "é".repeat(MAX_LIST_ITEM_BYTES / 2);
        let mut full = vec![item.as_str(); MAX_LIST_BYTES / MAX_LIST_ITEM_BYTES];
        assert_eq!(check(Kind::List(&full), text(&item))?, Outcome::Valid);
        full.push("x");
        assert!(matches!(
            check(Kind::List(&full), text(&item)),
            Err(Error::LimitExceeded(_))
        ));
        let over = format!("{item}x");
        assert!(matches!(
            check(Kind::List(&["x", &over]), text("x")),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            check(Kind::List(&[]), text("x")),
            Err(Error::Invalid(_))
        ));
        Ok(())
    }

    #[test]
    fn invalid_rules_cannot_be_bypassed_by_an_allowed_blank() -> Result<()> {
        let book = Workbook::new();
        let addr = CellAddr::new(1, 1)?;
        let overlong = "x".repeat(MAX_FORMULA_CHARS + 1);
        for kind in [
            Kind::Custom("= "),
            Kind::Custom(&overlong),
            Kind::List(&[]),
            Kind::Whole(Equal(f64::NAN)),
        ] {
            let mut r = rule(kind);
            r.allow_blank = true;
            assert!(r.evaluate(&book, 0, addr, &CellValue::Empty).is_err());
        }
        Ok(())
    }

    #[test]
    fn custom_formula_sees_proposed_value_and_preserves_the_original() -> Result<()> {
        let mut book = Workbook::new();
        let addr = CellAddr::new(1, 1)?;
        book.set_cell_value(0, addr, CellValue::Number(1.0))?;
        book.set_formula(0, CellAddr::new(1, 2)?, "=A1*2")?;
        let r = rule(Kind::Custom("=B1>5"));
        assert_eq!(
            r.evaluate(&book, 0, addr, &CellValue::Number(3.0))?,
            Outcome::Valid
        );
        assert_eq!(r.evaluate(&book, 0, addr, &CellValue::Number(2.0))?, STOP);
        assert_eq!(
            book.cell(0, addr).map(|cell| &cell.value),
            Some(&CellValue::Number(1.0))
        );
        assert_eq!(check(Kind::Custom("1/0"), text("x"))?, STOP);
        assert_eq!(check(Kind::Custom("1"), text("x"))?, Outcome::Valid);
        assert_eq!(check(Kind::Custom("0"), text("x"))?, STOP);
        Ok(())
    }
}
