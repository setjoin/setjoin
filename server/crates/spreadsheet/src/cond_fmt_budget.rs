//! Admission for one worksheet's conditional formatting pass. Construct the
//! evaluator through [CondFmtLimits::evaluator] before visiting cells. All
//! rectangles count, including overlaps and rules hidden by `stop_if_true`.
//! The budget covers the declared pass. Repeated calls for the same cell
//! and work inside referenced workbook formulas have separate costs.

#![forbid(unsafe_code)]

use crate::conditional_format::{Evaluator, RangeRule, MAX_CF_RULES_PER_SHEET, MAX_RANGE_CELLS};
use crate::formula_security_guard::scan_formula;
use crate::validation::{MAX_SQREF_RANGES_PER_RULE, MAX_SQREF_RANGES_PER_SHEET};
use crate::{CellAddr, CfRuleKind, Error, LimitProfile, Result, Workbook, MAX_TEXT_UNITS};

/// Inclusive limits. Callers may tighten the defaults but cannot raise them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CondFmtLimits {
    /// Stored and additional rules combined.
    pub max_rules: usize,
    /// Sum of inclusive rectangle areas, counting repeated references.
    pub max_expanded_cells: usize,
    /// Unicode characters per operand, excluding one optional leading '='.
    pub max_formula_chars: usize,
    /// Sum of operand lengths times their rule's expanded area. Both
    /// operands of a between comparison count. Text costs at least one unit per cell.
    pub max_predicate_work: usize,
}

impl Default for CondFmtLimits {
    fn default() -> Self {
        let profile = LimitProfile::EXCEL_LTSC_2024;
        Self {
            max_rules: MAX_CF_RULES_PER_SHEET,
            max_expanded_cells: MAX_RANGE_CELLS,
            max_formula_chars: profile.max_formula_chars,
            max_predicate_work: profile.max_work_units,
        }
    }
}

impl CondFmtLimits {
    /// Check the entire sheet before recalculation or range scans. The
    /// engine validates finite, increasing colour-scale bounds and orders
    /// matching rules by (priority, id), including ties with extra rules.
    pub fn evaluator<'a>(
        self,
        workbook: &'a Workbook,
        sheet: usize,
        extra: &'a [RangeRule],
    ) -> Result<Evaluator<'a>> {
        if workbook.sheet(sheet).is_none() {
            return Err(Error::Conflict(format!("unknown sheet index {sheet}")));
        }
        let hard = Self::default();
        let stored = workbook.conditional_formats(sheet);
        let count = stored.len().checked_add(extra.len());
        if count.is_none_or(|n| n > self.max_rules.min(hard.max_rules)) {
            return Err(Error::LimitExceeded(
                "conditional formatting rule count".into(),
            ));
        }

        let mut ranges = MAX_SQREF_RANGES_PER_SHEET;
        let mut cells = self.max_expanded_cells.min(hard.max_expanded_cells);
        let mut work = self.max_predicate_work.min(hard.max_predicate_work);
        let profile = LimitProfile {
            max_formula_chars: self.max_formula_chars.min(hard.max_formula_chars),
            ..LimitProfile::EXCEL_LTSC_2024
        };
        for rule in stored {
            let area = charge_ranges(&rule.sqref, &mut ranges, &mut cells)?;
            match &rule.kind {
                CfRuleKind::Expression { formula } => {
                    check_formula(formula, &profile, area, &mut work)?;
                }
                CfRuleKind::CellIs { formulas, .. } => {
                    if formulas.len() > 2 {
                        return Err(Error::Invalid("too many cellIs operands".into()));
                    }
                    for formula in formulas {
                        check_formula(formula, &profile, area, &mut work)?;
                    }
                }
                CfRuleKind::ContainsText { text }
                | CfRuleKind::NotContainsText { text }
                | CfRuleKind::BeginsWith { text }
                | CfRuleKind::EndsWith { text } => {
                    if text.len() > 3 * MAX_TEXT_UNITS {
                        return Err(Error::LimitExceeded("conditional formatting text".into()));
                    }
                    crate::value::validate_text(text)?;
                    charge_work(text.chars().count().max(1), area, &mut work)?;
                }
            }
            rule.validate()?;
        }
        for rule in extra {
            charge_ranges(std::slice::from_ref(&rule.range), &mut ranges, &mut cells)?;
        }
        Evaluator::new(workbook, sheet, extra)
    }
}

fn span(first: u32, last: u32) -> Result<usize> {
    last.checked_sub(first)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| Error::Invalid("invalid conditional formatting range".into()))
}

fn charge_ranges(
    sqref: &[(CellAddr, CellAddr)],
    ranges: &mut usize,
    cells: &mut usize,
) -> Result<usize> {
    if sqref.is_empty() {
        return Err(Error::Invalid("empty conditional formatting sqref".into()));
    }
    if sqref.len() > MAX_SQREF_RANGES_PER_RULE {
        return Err(Error::LimitExceeded(
            "conditional formatting ranges per rule".into(),
        ));
    }
    *ranges = ranges
        .checked_sub(sqref.len())
        .ok_or_else(|| Error::LimitExceeded("conditional formatting ranges per sheet".into()))?;
    let mut area = 0usize;
    for &(start, end) in sqref {
        let rows = span(start.row(), end.row())?;
        let cols = span(start.column(), end.column())?;
        area = rows
            .checked_mul(cols)
            .and_then(|n| area.checked_add(n))
            .ok_or_else(|| Error::LimitExceeded("conditional formatting cell area".into()))?;
    }
    *cells = cells
        .checked_sub(area)
        .ok_or_else(|| Error::LimitExceeded("conditional formatting cell area".into()))?;
    Ok(area)
}

fn check_formula(
    formula: &str,
    profile: &LimitProfile,
    area: usize,
    work: &mut usize,
) -> Result<()> {
    // Stop at the first excess character before scanning or parsing the input.
    let body = formula.strip_prefix('=').unwrap_or(formula);
    let chars = body
        .chars()
        .take(crate::model::MAX_FORMULA_CHARS + 1)
        .count();
    if chars > profile.max_formula_chars {
        return Err(Error::LimitExceeded(
            "conditional formatting formula length".into(),
        ));
    }
    charge_work(chars, area, work)?;
    // Inspect the authored calls before the evaluator binds them. The Excel
    // profile also enforces argument counts and nested function depth.
    scan_formula(formula)
        .map_err(|risk| Error::Unsupported(format!("conditional formatting formula: {risk:?}")))?;
    profile.check_formula(formula)?;
    Ok(())
}

fn charge_work(chars: usize, area: usize, remaining: &mut usize) -> Result<()> {
    *remaining = chars
        .checked_mul(area)
        .and_then(|cost| remaining.checked_sub(cost))
        .ok_or_else(|| Error::LimitExceeded("conditional formatting predicate work".into()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conditional_format::RangeRuleKind;
    use crate::{CellValue, CfOperator, CfStyle, ConditionalFormatRule, Rgb};

    fn expression(formula: &str, priority: u32) -> Result<ConditionalFormatRule> {
        Ok(ConditionalFormatRule::new(
            vec![(CellAddr::new(1, 1)?, CellAddr::new(2, 2)?)],
            priority,
            false,
            CfRuleKind::Expression {
                formula: formula.into(),
            },
            CfStyle::default(),
        ))
    }

    fn scale(low: f64, high: f64) -> Result<RangeRule> {
        Ok(RangeRule {
            range: (CellAddr::new(2, 2)?, CellAddr::new(3, 2)?),
            priority: 1,
            stop_if_true: false,
            kind: RangeRuleKind::ColorScale {
                low: Rgb::new(0, 0, 0),
                middle: None,
                high: Rgb::new(255, 255, 255),
                bounds: Some((low, high)),
            },
            style: CfStyle::default(),
        })
    }

    #[test]
    fn unknown_sheet_precedes_extra_rule_limits() -> Result<()> {
        let limits = CondFmtLimits {
            max_rules: 0,
            ..Default::default()
        };
        let book = Workbook::new();
        assert!(matches!(
            limits.evaluator(&book, usize::MAX, &[scale(0.0, 1.0)?]),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }

    #[test]
    fn empty_text_predicate_costs_one_unit_per_cell() -> Result<()> {
        let mut book = Workbook::new();
        let mut rule = expression("1", 1)?;
        rule.kind = CfRuleKind::ContainsText {
            text: String::new(),
        };
        book.add_conditional_format(0, rule)?;
        let mut limits = CondFmtLimits {
            max_predicate_work: 4,
            ..Default::default()
        };
        limits.evaluator(&book, 0, &[])?;
        limits.max_predicate_work = 3;
        assert!(matches!(
            limits.evaluator(&book, 0, &[]),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn rule_and_area_caps_include_duplicates_and_overlaps() -> Result<()> {
        let mut book = Workbook::new();
        let mut rule = expression("1", 1)?;
        let corner = CellAddr::new(2, 2)?;
        rule.sqref.push((corner, corner));
        book.add_conditional_format(0, rule)?;
        let extra = [scale(0.0, 1.0)?, scale(0.0, 1.0)?];
        let limits = CondFmtLimits {
            max_rules: 3,
            max_expanded_cells: 9,
            ..Default::default()
        };
        limits.evaluator(&book, 0, &extra)?;
        for tight in [
            CondFmtLimits {
                max_rules: 2,
                ..limits
            },
            CondFmtLimits {
                max_expanded_cells: 8,
                ..limits
            },
        ] {
            assert!(matches!(
                tight.evaluator(&book, 0, &extra),
                Err(Error::LimitExceeded(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn hard_caps_reject_oversized_inputs_without_expansion() -> Result<()> {
        let mut book = Workbook::new();
        let limits = CondFmtLimits {
            max_rules: usize::MAX,
            max_expanded_cells: usize::MAX,
            max_formula_chars: usize::MAX,
            max_predicate_work: usize::MAX,
        };
        let extra = vec![scale(0.0, 1.0)?; MAX_CF_RULES_PER_SHEET + 1];
        assert!(matches!(
            limits.evaluator(&book, 0, &extra),
            Err(Error::LimitExceeded(_))
        ));
        let mut rule = expression("1", 1)?;
        rule.sqref = vec![(CellAddr::new(1, 1)?, CellAddr::from_a1("XFD1048576")?)];
        book.add_conditional_format(0, rule)?;
        assert!(matches!(
            limits.evaluator(&book, 0, &[]),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            charge_work(usize::MAX, 2, &mut 10),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn reversed_ranges_and_too_many_sheet_ranges_fail_closed() -> Result<()> {
        let mut book = Workbook::new();
        let mut extra = scale(0.0, 1.0)?;
        extra.range = (CellAddr::new(1, 2)?, CellAddr::new(1, 1)?);
        let limits = CondFmtLimits::default();
        assert!(matches!(
            limits.evaluator(&book, 0, &[extra]),
            Err(Error::Invalid(_))
        ));

        let cell = CellAddr::new(1, 1)?;
        let mut rule = expression("TRUE", 1)?;
        rule.sqref = vec![(cell, cell); MAX_SQREF_RANGES_PER_RULE];
        for _ in 0..MAX_SQREF_RANGES_PER_SHEET / MAX_SQREF_RANGES_PER_RULE {
            book.add_conditional_format(0, rule.clone())?;
        }
        limits.evaluator(&book, 0, &[])?;
        assert!(matches!(
            limits.evaluator(&book, 0, &[scale(0.0, 1.0)?]),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn unicode_length_and_function_arity_use_the_excel_profile() -> Result<()> {
        let mut book = Workbook::new();
        let limits = CondFmtLimits {
            max_formula_chars: usize::MAX,
            ..Default::default()
        };
        let max = crate::model::MAX_FORMULA_CHARS;
        let literal = format!("=\"{}\"", "é".repeat(max - 2));
        book.add_conditional_format(0, expression(&literal, 1)?)?;
        limits.evaluator(&book, 0, &[])?;
        book.clear_conditional_formats(0)?;
        for formula in [format!("{literal}%"), format!("SUM({}1)", "1,".repeat(255))] {
            book.add_conditional_format(0, expression(&formula, 1)?)?;
            assert!(matches!(
                limits.evaluator(&book, 0, &[]),
                Err(Error::LimitExceeded(_))
            ));
            book.clear_conditional_formats(0)?;
        }
        Ok(())
    }

    #[test]
    fn both_operands_and_every_rule_consume_predicate_work() -> Result<()> {
        let mut book = Workbook::new();
        let mut rule = expression("1", 1)?;
        rule.kind = CfRuleKind::CellIs {
            operator: CfOperator::Between,
            formulas: vec!["0".into(), "10".into()],
        };
        book.add_conditional_format(0, rule)?;
        book.add_conditional_format(0, expression("=A1>0", 2)?)?;
        let limits = CondFmtLimits {
            max_formula_chars: 4,
            max_predicate_work: 28,
            ..Default::default()
        };
        limits.evaluator(&book, 0, &[])?;
        for tight in [
            CondFmtLimits {
                max_formula_chars: 3,
                ..limits
            },
            CondFmtLimits {
                max_predicate_work: 27,
                ..limits
            },
        ] {
            assert!(matches!(
                tight.evaluator(&book, 0, &[]),
                Err(Error::LimitExceeded(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn screen_even_unreachable_rules_and_second_operands() -> Result<()> {
        let limits = CondFmtLimits::default();
        for unsafe_formula in [
            "='[Other.xlsx]Sheet'!A1",
            "[1]Sheet!A1",
            "INDIRECT(A1)",
            "1+",
        ] {
            let mut book = Workbook::new();
            let mut first = expression("TRUE", 1)?;
            first.stop_if_true = true;
            book.add_conditional_format(0, first)?;
            let mut second = expression(unsafe_formula, 2)?;
            book.add_conditional_format(0, second.clone())?;
            assert!(matches!(
                limits.evaluator(&book, 0, &[]),
                Err(Error::Unsupported(_))
            ));
            book.clear_conditional_formats(0)?;
            second.kind = CfRuleKind::CellIs {
                operator: CfOperator::Between,
                formulas: vec!["0".into(), unsafe_formula.into()],
            };
            book.add_conditional_format(0, second)?;
            assert!(matches!(
                limits.evaluator(&book, 0, &[]),
                Err(Error::Unsupported(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn overlapping_rules_use_priority_then_id_and_stop_only_on_match() -> Result<()> {
        let mut book = Workbook::new();
        let cell = CellAddr::new(2, 2)?;
        book.set_cell_value(0, cell, CellValue::Number(1.0))?;
        book.add_conditional_format(0, expression("TRUE", 3)?)?;
        let mut stop = expression("TRUE", 2)?;
        stop.stop_if_true = true;
        book.add_conditional_format(0, stop)?;
        book.add_conditional_format(0, expression("=A1=1", 1)?)?;
        let mut miss = expression("FALSE", 1)?;
        miss.stop_if_true = true;
        book.add_conditional_format(0, miss)?;
        let extra = [scale(0.0, 1.0)?];
        let mut evaluator = CondFmtLimits::default().evaluator(&book, 0, &extra)?;
        let result = evaluator.evaluate(cell)?;
        let ids: Vec<_> = result.matched_rules.iter().map(|r| r.rule_id).collect();
        assert_eq!(ids, [3, 5, 2]);
        assert_eq!(result.stopped_at_rule, Some(2));
        assert_eq!(
            result.resolved_style.fill_color,
            Some(Rgb::new(255, 255, 255))
        );
        Ok(())
    }

    #[test]
    fn color_scale_requires_finite_increasing_bounds() -> Result<()> {
        let book = Workbook::new();
        let limits = CondFmtLimits::default();
        for (low, high) in [
            (f64::NAN, 1.0),
            (0.0, f64::NAN),
            (f64::NEG_INFINITY, 1.0),
            (0.0, f64::INFINITY),
            (1.0, 1.0),
            (2.0, 1.0),
        ] {
            assert!(matches!(
                limits.evaluator(&book, 0, &[scale(low, high)?]),
                Err(Error::Invalid(_))
            ));
        }
        Ok(())
    }
}
