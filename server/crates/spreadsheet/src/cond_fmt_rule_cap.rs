//! Static admission for one worksheet's stored and proposed XLSX rules.
//! Check the complete batch before insertion. Every declared rectangle counts,
//! even within one rule or after a stop-if-true rule. This pass never evaluates
//! cells or follows their dependencies. Use [crate::cond_fmt_budget] separately
//! to bound evaluation work.
//!
//! Predicates must have statically identifiable inputs. Unresolved names,
//! structured references and spill extents are refused. Operand, text and
//! number format strings share a 16 MiB worksheet budget.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use crate::conditional_format::{MAX_CF_RULES_PER_SHEET, MAX_RANGE_CELLS};
use crate::formula_audit::classify_formula;
use crate::formula_security_guard::scan_formula;
use crate::model::MAX_FORMULA_CHARS;
use crate::styles::MAX_FORMAT_CODE_BYTES;
use crate::validation::{MAX_SQREF_RANGES_PER_RULE, MAX_SQREF_RANGES_PER_SHEET};
use crate::{
    scan_sheet_references, CellAddr, CfRuleKind, ConditionalFormatRule, Error, LimitProfile,
    Limits, Result, Workbook, MAX_TEXT_UNITS,
};

const MAX_RULE_BYTES: usize = 16 * 1024 * 1024;

/// Inclusive, nonzero limits. The defaults are the hard ceilings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CondFmtRuleCap {
    pub max_rules: usize,
    pub max_sqref_cells: usize,
    pub max_overlap_depth: usize,
}

impl Default for CondFmtRuleCap {
    fn default() -> Self {
        Self {
            max_rules: MAX_CF_RULES_PER_SHEET,
            max_sqref_cells: MAX_RANGE_CELLS,
            max_overlap_depth: 64,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CondFmtUsage {
    pub rules: usize,
    pub ranges: usize,
    /// Sum of inclusive areas, including duplicates.
    pub sqref_cells: usize,
    /// Most rectangles covering any single cell.
    pub peak_overlap: usize,
}

impl CondFmtRuleCap {
    /// Pass an empty slice to audit the current zero-based worksheet alone.
    /// Priority gaps are legal. Priorities must fit a positive OOXML signed int.
    pub fn check_sheet(
        self,
        book: &Workbook,
        sheet: usize,
        pending: &[ConditionalFormatRule],
    ) -> Result<CondFmtUsage> {
        let hard = Self::default();
        if !(1..=hard.max_rules).contains(&self.max_rules)
            || !(1..=hard.max_sqref_cells).contains(&self.max_sqref_cells)
            || !(1..=hard.max_overlap_depth).contains(&self.max_overlap_depth)
        {
            return Err(Error::Invalid("conditional formatting limits".into()));
        }
        if book.sheet(sheet).is_none() {
            return Err(Error::Conflict(
                "unknown conditional formatting worksheet".into(),
            ));
        }
        if book.sheet_count() > Limits::default().max_sheets {
            return Err(limit("worksheet count"));
        }
        let stored = book.conditional_formats(sheet);
        let rules = stored
            .len()
            .checked_add(pending.len())
            .filter(|&n| n <= self.max_rules)
            .ok_or_else(|| limit("rule count"))?;
        let mut priorities = HashSet::new();
        priorities
            .try_reserve(rules)
            .map_err(|_| limit("priorities"))?;
        let mut ranges = 0usize;
        let batch = stored.iter().chain(pending);
        for rule in batch.clone() {
            if rule.priority == 0 || i32::try_from(rule.priority).is_err() {
                return Err(Error::Invalid(
                    "invalid conditional formatting priority".into(),
                ));
            }
            if !priorities.insert(rule.priority) {
                return Err(Error::Conflict(
                    "duplicate conditional formatting priority".into(),
                ));
            }
            if rule.sqref.is_empty() {
                return Err(invalid_range());
            }
            if rule.sqref.len() > MAX_SQREF_RANGES_PER_RULE {
                return Err(limit("ranges per rule"));
            }
            ranges = ranges
                .checked_add(rule.sqref.len())
                .filter(|&n| n <= MAX_SQREF_RANGES_PER_SHEET)
                .ok_or_else(|| limit("ranges per sheet"))?;
        }

        let (sqref_cells, peak_overlap) =
            self.measure_ranges(batch.clone().flat_map(|rule| &rule.sqref), ranges)?;
        let mut sheets = HashSet::new();
        sheets
            .try_reserve(book.sheet_count())
            .map_err(|_| limit("worksheet names"))?;
        for data in book.sheets() {
            check_text(data.name(), 4 * 31)?;
            sheets.insert(data.name().to_lowercase());
        }
        let mut bytes_left = MAX_RULE_BYTES;
        for rule in batch {
            check_predicate(rule, &sheets, &mut bytes_left)?;
        }
        Ok(CondFmtUsage {
            rules,
            ranges,
            sqref_cells,
            peak_overlap,
        })
    }

    fn measure_ranges<'a>(
        self,
        rectangles: impl Iterator<Item = &'a (CellAddr, CellAddr)>,
        ranges: usize,
    ) -> Result<(usize, usize)> {
        let mut events = Vec::new();
        events
            .try_reserve_exact(ranges.checked_mul(2).ok_or_else(|| limit("range events"))?)
            .map_err(|_| limit("range events"))?;
        let mut sqref_cells = 0usize;
        for &(first, last) in rectangles {
            let rows = span(first.row(), last.row())?;
            let columns = span(first.column(), last.column())?;
            sqref_cells = rows
                .checked_mul(columns)
                .and_then(|area| sqref_cells.checked_add(area))
                .filter(|&n| n <= self.max_sqref_cells)
                .ok_or_else(|| limit("sqref cells"))?;
            let start = usize::try_from(first.column()).map_err(|_| invalid_range())?;
            let end = usize::try_from(last.column()).map_err(|_| invalid_range())?;
            events.push(RowEvent {
                row: first.row(),
                entering: true,
                columns: start..=end,
            });
            events.push(RowEvent {
                row: last.row().checked_add(1).ok_or_else(invalid_range)?,
                entering: false,
                columns: start..=end,
            });
        }
        let peak_overlap = check_overlap(&mut events, self.max_overlap_depth)?;
        Ok((sqref_cells, peak_overlap))
    }
}

fn limit(what: &'static str) -> Error {
    Error::LimitExceeded(format!("conditional formatting {what}"))
}

fn invalid_range() -> Error {
    Error::Invalid("invalid conditional formatting sqref".into())
}

fn span(first: u32, last: u32) -> Result<usize> {
    last.checked_sub(first)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(invalid_range)
}

struct RowEvent {
    row: u32,
    entering: bool,
    columns: std::ops::RangeInclusive<usize>,
}

// Sweep row boundaries. At a shared row remove expired rectangles before
// adding new ones (false sorts first). Each width is visited twice, so the
// total number of counter updates is bounded by twice the charged area.
fn check_overlap(events: &mut [RowEvent], cap: usize) -> Result<usize> {
    events.sort_unstable_by_key(|event| (event.row, event.entering));
    let Some(last_column) = events.iter().map(|event| *event.columns.end()).max() else {
        return Ok(0);
    };
    let len = last_column.checked_add(1).ok_or_else(invalid_range)?;
    let mut depths = Vec::new();
    depths
        .try_reserve_exact(len)
        .map_err(|_| limit("overlap counters"))?;
    depths.resize(len, 0usize);
    let mut peak = 0;
    for event in events {
        let columns = depths
            .get_mut(event.columns.clone())
            .ok_or_else(invalid_range)?;
        for depth in columns {
            if event.entering {
                *depth = depth
                    .checked_add(1)
                    .filter(|&n| n <= cap)
                    .ok_or_else(|| limit("overlap depth"))?;
                peak = peak.max(*depth);
            } else {
                *depth = depth.checked_sub(1).ok_or_else(invalid_range)?;
            }
        }
    }
    Ok(peak)
}

fn check_text(text: &str, max_bytes: usize) -> Result<()> {
    if text.len() > max_bytes {
        return Err(limit("text length"));
    }
    if text.chars().any(|c| c.is_control() || matches!(c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )) {
        return Err(Error::Invalid("unsafe conditional formatting text".into()));
    }
    Ok(())
}

fn check_predicate(
    rule: &ConditionalFormatRule,
    sheets: &HashSet<String>,
    bytes_left: &mut usize,
) -> Result<()> {
    let mut charge = |text: &str, max_bytes| {
        *bytes_left = bytes_left
            .checked_sub(text.len())
            .ok_or_else(|| limit("rule bytes"))?;
        check_text(text, max_bytes)
    };
    if let Some(code) = &rule.style.number_format {
        charge(code, MAX_FORMAT_CODE_BYTES)?;
    }
    let operands = match &rule.kind {
        CfRuleKind::Expression { formula } => std::slice::from_ref(formula),
        CfRuleKind::CellIs { formulas, .. } => {
            if formulas.len() > 2 {
                return Err(Error::Invalid(
                    "too many conditional formatting operands".into(),
                ));
            }
            formulas.as_slice()
        }
        CfRuleKind::ContainsText { text }
        | CfRuleKind::NotContainsText { text }
        | CfRuleKind::BeginsWith { text }
        | CfRuleKind::EndsWith { text } => {
            charge(text, 3 * MAX_TEXT_UNITS)?;
            if text.encode_utf16().count() > MAX_TEXT_UNITS {
                return Err(limit("text length"));
            }
            &[]
        }
    };
    for formula in operands {
        charge(formula, 4 * MAX_FORMULA_CHARS + 1)?;
        if formula.strip_prefix('=').unwrap_or(formula).chars().count() > MAX_FORMULA_CHARS {
            return Err(limit("formula length"));
        }
    }
    // Bound every string before the model walks it. Never propagate parser
    // diagnostics, which can include authored text or a worksheet name.
    rule.validate()
        .map_err(|_| Error::Invalid("invalid conditional formatting rule".into()))?;
    for formula in operands {
        check_formula(formula, sheets)?;
    }
    Ok(())
}

fn check_formula(formula: &str, sheets: &HashSet<String>) -> Result<()> {
    let blocked =
        || Error::Unsupported("unsafe or unresolved conditional formatting formula".into());
    scan_formula(formula).map_err(|_| blocked())?;
    // Inspect authored calls before binding can fold a dynamic reference.
    // A name, spill or structured reference can hide additional dependencies.
    let info = classify_formula(formula).map_err(|_| blocked())?;
    if info.unresolved || !info.volatile_functions.is_empty() {
        return Err(blocked());
    }
    if formula.contains('!') {
        for reference in scan_sheet_references(formula).map_err(|_| blocked())? {
            if !sheets.contains(&reference.sheet.to_lowercase()) {
                return Err(blocked());
            }
        }
    }
    LimitProfile::EXCEL_LTSC_2024
        .check_formula(formula)
        .map_err(|error| match Error::from(error) {
            limit @ Error::LimitExceeded(_) => limit,
            _ => blocked(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CfOperator, CfStyle};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn rect(start: &str, end: &str) -> Result<(CellAddr, CellAddr)> {
        Ok((CellAddr::from_a1(start)?, CellAddr::from_a1(end)?))
    }

    fn expression(priority: u32, formula: &str) -> Result<ConditionalFormatRule> {
        Ok(ConditionalFormatRule::new(
            vec![rect("A1", "B2")?],
            priority,
            false,
            CfRuleKind::Expression {
                formula: formula.into(),
            },
            CfStyle::default(),
        ))
    }

    #[test]
    fn limits_and_scope_apply_even_to_an_empty_sheet() -> Result<()> {
        let book = Workbook::new();
        let cap = CondFmtRuleCap::default();
        assert_eq!(cap.check_sheet(&book, 0, &[])?, CondFmtUsage::default());
        assert!(matches!(
            cap.check_sheet(&book, usize::MAX, &[]),
            Err(Error::Conflict(_))
        ));
        for bad in [0, usize::MAX] {
            for invalid in [
                CondFmtRuleCap {
                    max_rules: bad,
                    ..cap
                },
                CondFmtRuleCap {
                    max_sqref_cells: bad,
                    ..cap
                },
                CondFmtRuleCap {
                    max_overlap_depth: bad,
                    ..cap
                },
            ] {
                assert!(matches!(
                    invalid.check_sheet(&book, 0, &[]),
                    Err(Error::Invalid(_))
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn priorities_are_sheet_wide_positive_and_unique_across_the_batch() -> Result<()> {
        let mut book = Workbook::new();
        book.insert_sheet(1, "Other")?;
        book.add_conditional_format(0, expression(7, "TRUE")?)?;
        let cap = CondFmtRuleCap {
            max_rules: 2,
            ..Default::default()
        };
        let mut rule = expression(7, "1")?;
        rule.sqref = vec![rect("Z9", "Z9")?];
        assert_eq!(
            cap.check_sheet(&book, 1, std::slice::from_ref(&rule))?
                .rules,
            1
        );
        assert!(matches!(
            cap.check_sheet(&book, 0, std::slice::from_ref(&rule)),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            cap.check_sheet(&book, 1, &[rule.clone(), rule.clone()]),
            Err(Error::Conflict(_))
        ));
        for bad in [0, 1 << 31, u32::MAX] {
            rule.priority = bad;
            assert!(matches!(
                cap.check_sheet(&book, 0, std::slice::from_ref(&rule)),
                Err(Error::Invalid(_))
            ));
        }
        rule.priority = i32::MAX as u32;
        assert_eq!(
            cap.check_sheet(&book, 0, std::slice::from_ref(&rule))?
                .rules,
            2
        );
        assert!(matches!(
            cap.check_sheet(&book, 0, &[rule, expression(1, "1")?]),
            Err(Error::LimitExceeded(_))
        ));
        assert_eq!(book.conditional_formats(0).len(), 1);
        Ok(())
    }

    #[test]
    fn charged_area_and_peak_depth_include_repeats_and_shared_corners() -> Result<()> {
        let mut book = Workbook::new();
        let mut first = expression(1, "TRUE")?;
        first.stop_if_true = true;
        book.add_conditional_format(0, first)?;
        let mut second = expression(2, "B2>0")?;
        second.sqref = vec![rect("B2", "C3")?, rect("B2", "B2")?];
        let batch = [second];
        let cap = CondFmtRuleCap {
            max_rules: 2,
            max_sqref_cells: 9,
            max_overlap_depth: 3,
        };
        assert_eq!(
            cap.check_sheet(&book, 0, &batch)?,
            CondFmtUsage {
                rules: 2,
                ranges: 3,
                sqref_cells: 9,
                peak_overlap: 3,
            }
        );
        for tight in [
            CondFmtRuleCap {
                max_sqref_cells: 8,
                ..cap
            },
            CondFmtRuleCap {
                max_overlap_depth: 2,
                ..cap
            },
        ] {
            assert!(matches!(
                tight.check_sheet(&book, 0, &batch),
                Err(Error::LimitExceeded(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn adjacent_edges_and_disjoint_intersections_do_not_inflate_depth() -> Result<()> {
        let mut rule = expression(1, "1")?;
        rule.sqref = vec![
            rect("A1", "A2")?,
            rect("B1", "B2")?,
            rect("A3", "B4")?,
            rect("A2", "B3")?,
            rect("XFD1048576", "XFD1048576")?,
        ];
        let cap = CondFmtRuleCap {
            max_overlap_depth: 2,
            ..Default::default()
        };
        let usage = cap.check_sheet(&Workbook::new(), 0, &[rule])?;
        assert_eq!((usage.sqref_cells, usage.peak_overlap), (13, 2));
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0C05),
            ..ProptestConfig::default()
        })]

        #[test]
        fn sweep_matches_cell_counts_on_a_small_grid(
            corners in proptest::collection::vec(prop::array::uniform4(1u32..=8), 1..=32)
        ) {
            let mut rule = expression(1, "TRUE")?;
            rule.sqref.clear();
            for [r1, c1, r2, c2] in corners {
                rule.sqref.push((
                    CellAddr::new(r1.min(r2), c1.min(c2))?,
                    CellAddr::new(r1.max(r2), c1.max(c2))?,
                ));
            }
            let mut area = 0;
            let mut peak = 0;
            for row in 1..=8 {
                for col in 1..=8 {
                    let count = rule.sqref.iter().filter(|(a, b)| {
                        (a.row()..=b.row()).contains(&row)
                            && (a.column()..=b.column()).contains(&col)
                    }).count();
                    area += count;
                    peak = peak.max(count);
                }
            }
            let usage = CondFmtRuleCap::default().check_sheet(&Workbook::new(), 0, &[rule])?;
            prop_assert_eq!((usage.sqref_cells, usage.peak_overlap), (area, peak));
        }
    }

    #[test]
    fn invalid_or_excessive_ranges_fail_before_expansion() -> Result<()> {
        let book = Workbook::new();
        let cap = CondFmtRuleCap::default();
        let mut rule = expression(1, "1")?;
        for invalid in [vec![], vec![rect("A2", "A1")?], vec![rect("B1", "A1")?]] {
            rule.sqref = invalid;
            assert!(matches!(
                cap.check_sheet(&book, 0, std::slice::from_ref(&rule)),
                Err(Error::Invalid(_))
            ));
        }
        rule.sqref = vec![rect("A1", "A1000000")?];
        assert_eq!(
            cap.check_sheet(&book, 0, std::slice::from_ref(&rule))?
                .sqref_cells,
            MAX_RANGE_CELLS
        );
        let cell = rect("A1", "A1")?;
        for excessive in [
            vec![rect("A1", "XFD1048576")?],
            vec![cell; MAX_SQREF_RANGES_PER_RULE + 1],
        ] {
            rule.sqref = excessive;
            assert!(matches!(
                cap.check_sheet(&book, 0, std::slice::from_ref(&rule)),
                Err(Error::LimitExceeded(_))
            ));
        }
        let mut batch = Vec::new();
        for row in 1..=MAX_SQREF_RANGES_PER_SHEET / MAX_SQREF_RANGES_PER_RULE {
            let mut rule = expression(row as u32, "TRUE")?;
            rule.sqref = (1..=MAX_SQREF_RANGES_PER_RULE)
                .map(|col| CellAddr::new(row as u32, col as u32).map(|addr| (addr, addr)))
                .collect::<Result<_>>()?;
            batch.push(rule);
        }
        assert_eq!(
            cap.check_sheet(&book, 0, &batch)?.ranges,
            MAX_SQREF_RANGES_PER_SHEET
        );
        batch.push(expression(100, "TRUE")?);
        assert!(matches!(
            cap.check_sheet(&book, 0, &batch),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn formula_syntax_is_distinct_from_literals_and_internal_references() -> Result<()> {
        let book = Workbook::with_sheet_name("Q1 data")?;
        let mut rule = expression(1, r#"=AND('Q1 Data'!$A$1>0,B2="RAND()|[book]")"#)?;
        let mut between = expression(3, "1")?;
        between.kind = CfRuleKind::CellIs {
            operator: CfOperator::Between,
            formulas: vec!["0".into(), "SUM(A1:B2)".into()],
        };
        let cap = CondFmtRuleCap::default();
        cap.check_sheet(&book, 0, &[rule.clone(), between])?;
        rule.kind = CfRuleKind::ContainsText {
            text: "TODAY()".into(),
        };
        cap.check_sheet(&book, 0, &[rule])?;
        Ok(())
    }

    #[test]
    fn unsafe_calls_and_malformed_references_are_blocked_without_echoing_input() -> Result<()> {
        let mut book = Workbook::new();
        let mut stop = expression(1, "TRUE")?;
        stop.stop_if_true = true;
        book.add_conditional_format(0, stop)?;
        let cap = CondFmtRuleCap::default();
        for body in [
            "'[other.xlsx]Data'!A1",
            "[1]Sheet1!A1",
            "'Missing'!A1",
            "service|'topic'!item",
            "dDe(A1,B1,C1)",
            "nOw()",
            "TODAY ()",
            "RAND()",
            "RANDBETWEEN(1,2)",
            "_xlfn.RandArray(2)",
            "OFFSET(A1,1,1)",
            r#"INDIRECT("A1")"#,
            r#"INFO("osversion")"#,
            r#"CELL("address",A1)"#,
            "MAP(A1:A2,RAND)",
            "UnknownName",
            "1+",
            "WEBSERVICE(A1)",
        ] {
            let formula = format!(r#"=IF(FALSE,{body},"private_marker")"#);
            let mut rule = expression(2, &formula)?;
            for kind in [
                rule.kind.clone(),
                CfRuleKind::CellIs {
                    operator: CfOperator::NotBetween,
                    formulas: vec!["1".into(), formula.clone()],
                },
            ] {
                rule.kind = kind;
                let error = cap
                    .check_sheet(&book, 0, std::slice::from_ref(&rule))
                    .unwrap_err();
                assert!(matches!(error, Error::Unsupported(_)));
                for diagnostic in [error.to_string(), format!("{error:?}")] {
                    assert!(!diagnostic.contains("private_marker"));
                    assert!(!diagnostic.contains(body));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn all_rule_strings_reject_controls_and_directional_overrides() -> Result<()> {
        let book = Workbook::new();
        let cap = CondFmtRuleCap::default();
        for ch in [
            '\t', '\n', '\u{0085}', '\u{061c}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}',
            '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            let text = format!("x{ch}y");
            let formula = expression(1, &format!("=\"{text}\""))?;
            let mut literal = expression(1, "1")?;
            literal.kind = CfRuleKind::EndsWith { text: text.clone() };
            let mut styled = expression(1, "1")?;
            styled.style.number_format = Some(text);
            for rule in [formula, literal, styled] {
                assert!(matches!(
                    cap.check_sheet(&book, 0, &[rule]),
                    Err(Error::Invalid(_))
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn operand_shape_length_and_parser_limits_are_enforced() -> Result<()> {
        let book = Workbook::new();
        let cap = CondFmtRuleCap::default();
        let mut rule = expression(1, "1")?;
        for formulas in [vec![], vec!["1".into()], vec!["0".into(); 3]] {
            rule.kind = CfRuleKind::CellIs {
                operator: CfOperator::Between,
                formulas,
            };
            assert!(matches!(
                cap.check_sheet(&book, 0, std::slice::from_ref(&rule)),
                Err(Error::Invalid(_))
            ));
        }
        let max = format!("=\"{}\"", "é".repeat(MAX_FORMULA_CHARS - 2));
        cap.check_sheet(&book, 0, &[expression(1, &max)?])?;
        assert!(matches!(
            cap.check_sheet(&book, 0, &[expression(1, &format!("{max}%"))?]),
            Err(Error::LimitExceeded(_))
        ));
        let at_limit = format!("SUM({}1)", "1,".repeat(254));
        cap.check_sheet(&book, 0, &[expression(1, &at_limit)?])?;
        let many = format!("SUM({}1)", "1,".repeat(255));
        assert!(matches!(
            cap.check_sheet(&book, 0, &[expression(1, &many)?]),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }
}
