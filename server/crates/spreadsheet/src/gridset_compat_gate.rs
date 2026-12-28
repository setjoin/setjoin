//! Offline Excel LTSC 2024 compatibility checks for a supplied fixture (#1535).
//!
//! Start with a fresh 1900-system workbook, warm its caches, apply literal edits,
//! then compare both incremental and full results to the same independent Excel
//! observations. A pass covers only those observations. No workbook is published,
//! no link is followed and no native Excel run is implied.
//!
//! This profile requires explicit cells (including blanks), static dependencies
//! and scalar formula outputs. Pivots use headerless in-memory ranges. Supply
//! the complete decoded link inventory independently of formula text.

use std::collections::BTreeMap;

use crate::calculation_guard::{lookup, Status};
use crate::compat_365::{Classification, MICROSOFT_365};
use crate::eval::{parse_with_bindings, Expr};
use crate::external_link_gate::{Inventory, Policy, RefusalReceipt};
use crate::formula_audit::{AuditError, AuditLimits, DependencyGraph};
use crate::formula_security_guard::scan_formula;
use crate::pivot_aggregator::{aggregate, PivotResult};
use crate::workbook_analytics_facade::PivotRequest;
use crate::{
    is_supported_error, CancelToken, CellAddr, CellLocation, CellValue, ExcelDate, LimitProfile,
    RecalcError, RecalcMode, VolatileContext, Workbook,
};

/// Local fixture budgets, in addition to the engine's reference visit, edge,
/// expression, evaluation, spill and pivot limits.
pub const MAX_CELLS: usize = 4096;
pub const MAX_DEPTH: usize = 64;
pub const MAX_BYTES: usize = 1024 * 1024;
const PROFILE: LimitProfile = LimitProfile {
    max_cells: MAX_CELLS,
    max_estimated_bytes: 32 * 1024 * 1024,
    ..LimitProfile::EXCEL_LTSC_2024
};

pub struct Input {
    pub cell: CellLocation,
    pub initial: CellValue,
    /// Applied once after the warm-up calculation. Use Some(Empty) to clear.
    pub edit: Option<CellValue>,
}

pub struct Formula<'a> {
    pub cell: CellLocation,
    pub expression: &'a str,
    /// Post-edit observation, including the exact worksheet error if applicable.
    pub expected: CellValue,
}

pub struct Pivot<'a> {
    pub request: &'a PivotRequest,
    /// Complete post-edit grid, margins and grand total in measure order.
    pub expected: &'a PivotResult,
}

pub struct Fixture<'a> {
    /// In zero-based sheet index order.
    pub sheets: &'a [&'a str],
    pub inputs: &'a [Input],
    pub formulas: &'a [Formula<'a>],
    pub pivot: Option<Pivot<'a>>,
    pub links: Inventory<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub formulas: usize,
    pub incremental_evaluations: usize,
    pub pivot_checked: bool,
}

/// Refusals retain no formula text, link targets, values or parser messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Links(RefusalReceipt),
    InvalidClock,
    InvalidFixture,
    DuplicateCell,
    LimitExceeded,
    UnsupportedFormula,
    IncompleteGraph,
    Cycle,
    Recalculation,
    FormulaMismatch { mode: RecalcMode, index: usize },
    InvalidPivot,
    PivotMismatch(RecalcMode),
}

fn audit_error(error: AuditError) -> Refusal {
    match error {
        AuditError::CircularReference(_) => Refusal::Cycle,
        AuditError::InvalidReference | AuditError::InvalidFormula(_) => Refusal::IncompleteGraph,
        AuditError::DepthLimitExceeded
        | AuditError::CellLimitExceeded
        | AuditError::WorkLimitExceeded => Refusal::LimitExceeded,
    }
}

// Charge strings before validating, parsing, formatting diagnostics or cloning.
fn charge(remaining: &mut usize, bytes: usize) -> Result<(), Refusal> {
    *remaining = remaining.checked_sub(bytes).ok_or(Refusal::LimitExceeded)?;
    Ok(())
}

fn validate_value(value: &CellValue, remaining: &mut usize) -> Result<(), Refusal> {
    if let CellValue::Text(s) | CellValue::Error(s) = value {
        charge(remaining, s.len())?;
    }
    value.validate().map_err(|_| Refusal::InvalidFixture)
}

/// Compare finite binary64 encodings exactly, including the sign of zero.
/// An error must be a supported literal on both sides, never display text.
fn parity(actual: &CellValue, expected: &CellValue) -> bool {
    match (actual, expected) {
        (CellValue::Number(a), CellValue::Number(b)) => a.is_finite() && a.to_bits() == b.to_bits(),
        (CellValue::Date(a), CellValue::Date(b)) => {
            a.in_system(false).serial().to_bits() == b.in_system(false).serial().to_bits()
        }
        (CellValue::Error(a), CellValue::Error(b)) => is_supported_error(a) && a == b,
        _ => actual == expected,
    }
}

fn values_match(actual: &[CellValue], expected: &[CellValue]) -> bool {
    actual.len() == expected.len() && actual.iter().zip(expected).all(|(a, b)| parity(a, b))
}

fn groups_match<K: Eq>(
    actual: &BTreeMap<K, Vec<CellValue>>,
    expected: &BTreeMap<K, Vec<CellValue>>,
) -> bool {
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected)
            .all(|((key, a), (other, b))| key == other && values_match(a, b))
}

impl Pivot<'_> {
    fn check(&self, book: &Workbook, mode: RecalcMode) -> Result<(), Refusal> {
        let source = self.request.source;
        let (first, last) = (source.start, source.end);
        if first.row() > last.row() || first.column() > last.column() {
            return Err(Refusal::InvalidPivot);
        }
        let rows = u64::from(last.row() - first.row() + 1);
        let cols = u64::from(last.column() - first.column() + 1);
        if rows * cols > MAX_CELLS as u64 || cols > crate::pivot::MAX_FIELDS as u64 {
            return Err(Refusal::LimitExceeded);
        }

        let mut records = Vec::new();
        let mut bytes = MAX_BYTES;
        for row in first.row()..=last.row() {
            let mut record = Vec::new();
            for column in first.column()..=last.column() {
                let addr = CellAddr::new(row, column).map_err(|_| Refusal::InvalidPivot)?;
                let value = book
                    .effective_value(source.sheet_index, addr)
                    .ok_or(Refusal::InvalidPivot)?;
                validate_value(value, &mut bytes)?;
                record.push(value.clone());
            }
            records.push(record);
        }
        let actual = aggregate(&records, &self.request.spec).map_err(|err| match err {
            crate::Error::LimitExceeded(_) => Refusal::LimitExceeded,
            _ => Refusal::InvalidPivot,
        })?;
        let expected = self.expected;
        if !values_match(&actual.grand_total, &expected.grand_total)
            || !groups_match(&actual.cells, &expected.cells)
            || !groups_match(&actual.row_totals, &expected.row_totals)
            || !groups_match(&actual.column_totals, &expected.column_totals)
        {
            return Err(Refusal::PivotMismatch(mode));
        }
        Ok(())
    }
}

// Inspect authored calls even in untaken branches. The security scan handles
// network functions and external references. Also exclude 365-only dispatch,
// preview calls and lookups into pivot caches absent from this fixture.
fn check_formula(text: &str) -> Result<(), Refusal> {
    scan_formula(text).map_err(|_| Refusal::UnsupportedFormula)?;
    let root = parse_with_bindings(text, false).map_err(|_| Refusal::UnsupportedFormula)?;
    let mut pending = vec![&root];
    while let Some(expr) = pending.pop() {
        match expr {
            Expr::Call { name, args } => {
                let profile = lookup(name);
                if !profile.recognized
                    || profile.parity == Status::Unsupported
                    || name.eq_ignore_ascii_case("GETPIVOTDATA")
                    || name.eq_ignore_ascii_case("_xlfn.GETPIVOTDATA")
                    || MICROSOFT_365.lookup(name).is_some_and(|entry| {
                        matches!(
                            entry.class,
                            Classification::AddedIn365 | Classification::PreviewOnly
                        )
                    })
                {
                    return Err(Refusal::UnsupportedFormula);
                }
                pending.extend(args);
            }
            Expr::Invoke { .. } => return Err(Refusal::UnsupportedFormula),
            Expr::Binary { left, right, .. } => {
                pending.push(left);
                pending.push(right);
            }
            Expr::Unary { operand, .. }
            | Expr::Percent(operand)
            | Expr::ImplicitIntersect(operand) => {
                pending.push(operand);
            }
            Expr::Array { values, .. } => pending.extend(values),
            _ => {}
        }
    }
    Ok(())
}

fn audit(book: &Workbook) -> Result<(), Refusal> {
    let graph = DependencyGraph::build(
        book,
        AuditLimits {
            max_cells: MAX_CELLS,
            max_depth: MAX_DEPTH,
        },
    )
    .map_err(audit_error)?;
    for cell in graph.evaluation_order().map_err(audit_error)? {
        let info = graph.formula_info(cell).ok_or(Refusal::IncompleteGraph)?;
        if info.unresolved
            || graph
                .precedents(cell)
                .any(|p| book.cell(p.sheet_index, p.address).is_none())
        {
            return Err(Refusal::IncompleteGraph);
        }
        // Excel's random stream is unavailable. A fixed UTC instant is replayable.
        if info
            .volatile_functions
            .iter()
            .any(|&name| !matches!(name, "NOW" | "TODAY"))
        {
            return Err(Refusal::UnsupportedFormula);
        }
    }
    Ok(())
}

fn calculate(book: &mut Workbook, mode: RecalcMode) -> Result<usize, Refusal> {
    let report = book
        .recalculate_with_limits(mode, &PROFILE, &CancelToken::new())
        .result
        .map_err(|error| match error {
            RecalcError::Cycle(_) => Refusal::Cycle,
            RecalcError::LimitExceeded { .. } => Refusal::LimitExceeded,
            _ => Refusal::Recalculation,
        })?;
    // A scalar observation cannot account for any spill followers, even in
    // the warm-up pass where an edit could subsequently remove them.
    if !book.calc.spill.ghost_values.is_empty() {
        return Err(Refusal::UnsupportedFormula);
    }
    Ok(report.recalculated)
}

impl Fixture<'_> {
    fn prepare(&self, now_utc: ExcelDate) -> Result<Workbook, Refusal> {
        Policy::BlockAll
            .check(self.links, &[])
            .map_err(Refusal::Links)?;
        if now_utc.to_ymd().is_none() {
            return Err(Refusal::InvalidClock);
        }
        if self.formulas.is_empty() && self.pivot.is_none() {
            return Err(Refusal::InvalidFixture);
        }
        if self.sheets.len() > crate::Limits::default().max_sheets
            || self.inputs.len().saturating_add(self.formulas.len()) > MAX_CELLS
        {
            return Err(Refusal::LimitExceeded);
        }
        let mut bytes = MAX_BYTES;
        for name in self.sheets {
            charge(&mut bytes, name.len())?;
        }
        let (first, rest) = self.sheets.split_first().ok_or(Refusal::InvalidFixture)?;
        let mut book = Workbook::with_sheet_name(first).map_err(|_| Refusal::InvalidFixture)?;
        for name in rest {
            book.add_sheet(name).map_err(|_| Refusal::InvalidFixture)?;
        }
        book.set_volatile_context(VolatileContext::fixed(now_utc, 0))
            .map_err(|_| Refusal::InvalidClock)?;
        for input in self.inputs {
            let cell = input.cell;
            if book.cell(cell.sheet_index, cell.address).is_some() {
                return Err(Refusal::DuplicateCell);
            }
            validate_value(&input.initial, &mut bytes)?;
            if let Some(edit) = &input.edit {
                validate_value(edit, &mut bytes)?;
            }
            book.set_cell_value(cell.sheet_index, cell.address, input.initial.clone())
                .map_err(|_| Refusal::InvalidFixture)?;
        }
        for formula in self.formulas {
            let cell = formula.cell;
            if book.cell(cell.sheet_index, cell.address).is_some() {
                return Err(Refusal::DuplicateCell);
            }
            charge(&mut bytes, formula.expression.len())?;
            validate_value(&formula.expected, &mut bytes)?;
            check_formula(formula.expression)?;
            book.set_formula(cell.sheet_index, cell.address, formula.expression)
                .map_err(|_| Refusal::UnsupportedFormula)?;
        }
        audit(&book)?;
        Ok(book)
    }

    fn compare(&self, book: &Workbook, mode: RecalcMode) -> Result<(), Refusal> {
        for (index, formula) in self.formulas.iter().enumerate() {
            let cell = formula.cell;
            let actual = book
                .effective_value(cell.sheet_index, cell.address)
                .ok_or(Refusal::Recalculation)?;
            if !parity(actual, &formula.expected) {
                return Err(Refusal::FormulaMismatch { mode, index });
            }
        }
        if let Some(pivot) = &self.pivot {
            pivot.check(book, mode)?;
        }
        Ok(())
    }

    /// Use the same UTC civil instant for all three calculations. No edits
    /// means the incremental pass checks reuse of the warmed caches.
    pub fn check(&self, now_utc: ExcelDate) -> Result<Report, Refusal> {
        let mut book = self.prepare(now_utc)?;
        calculate(&mut book, RecalcMode::Full)?;
        for input in self.inputs {
            if let Some(edit) = &input.edit {
                book.set_cell_value(input.cell.sheet_index, input.cell.address, edit.clone())
                    .map_err(|_| Refusal::InvalidFixture)?;
            }
        }
        let incremental_evaluations = calculate(&mut book, RecalcMode::Incremental)?;
        self.compare(&book, RecalcMode::Incremental)?;
        calculate(&mut book, RecalcMode::Full)?;
        self.compare(&book, RecalcMode::Full)?;
        Ok(Report {
            formulas: self.formulas.len(),
            incremental_evaluations,
            pivot_checked: self.pivot.is_some(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_link_gate::{Entry, RefreshFlags, Source};
    use crate::pivot::Item;
    use crate::pivot_aggregator::{Aggregation, PivotSpec};
    use crate::workbook_analytics_facade::SourceRange;
    use CellValue::{Boolean, Empty, Error, Number, Text};

    fn now() -> ExcelDate {
        ExcelDate::from_ymd_hms(2024, 6, 15, 12, 0, 0).unwrap()
    }

    fn at(sheet_index: usize, a1: &str) -> CellLocation {
        CellLocation {
            sheet_index,
            address: CellAddr::from_a1(a1).unwrap(),
        }
    }

    fn input(a1: &str, initial: CellValue) -> Input {
        Input {
            cell: at(0, a1),
            initial,
            edit: None,
        }
    }

    fn formula<'a>(a1: &str, expression: &'a str, expected: CellValue) -> Formula<'a> {
        Formula {
            cell: at(0, a1),
            expression,
            expected,
        }
    }

    fn fixture<'a>(inputs: &'a [Input], formulas: &'a [Formula<'a>]) -> Fixture<'a> {
        Fixture {
            sheets: &["Data", "Report"],
            inputs,
            formulas,
            pivot: None,
            links: Inventory {
                complete: true,
                entries: &[],
            },
        }
    }

    #[test]
    fn static_ltsc_probe_reuses_the_warm_cache() {
        // Repeat the SUMIFS control from crate::ltsc_2024_oracle.
        let inputs = [
            input("A1", Number(1.0)),
            input("A2", Number(5.0)),
            input("A3", Number(3.0)),
        ];
        let formulas = [formula("B1", r#"SUMIFS(A1:A3,A1:A3,"<5")"#, Number(4.0))];
        assert_eq!(
            fixture(&inputs, &formulas).check(now()),
            Ok(Report {
                formulas: 1,
                incremental_evaluations: 0,
                pivot_checked: false,
            })
        );
    }

    #[test]
    fn a_matching_anchor_cannot_hide_a_spill_in_either_state() {
        let formulas = [formula("B1", "SEQUENCE(A1)", Number(1.0))];
        for (initial, edit) in [(2.0, 1.0), (1.0, 2.0)] {
            let mut inputs = [input("A1", Number(initial))];
            inputs[0].edit = Some(Number(edit));
            assert_eq!(
                fixture(&inputs, &formulas).check(now()),
                Err(Refusal::UnsupportedFormula)
            );
        }
    }

    #[test]
    fn dirty_closure_crosses_sheets_and_preserves_clean_results() {
        let mut inputs = [input("A1", Number(2.0)), input("A2", Number(4.0))];
        inputs[0].edit = Some(Number(3.0));
        // Deliberately place the consumer before its producer.
        let formulas = [
            formula("B1", "Report!B2*2", Number(14.0)),
            formula("C1", "A2+1", Number(5.0)),
            Formula {
                cell: at(1, "B2"),
                expression: "=SUM(Data!$A$1:$A$2)",
                expected: Number(7.0),
            },
        ];
        let case = fixture(&inputs, &formulas);
        let expected = Ok(Report {
            formulas: 3,
            incremental_evaluations: 2,
            pivot_checked: false,
        });
        assert_eq!(case.check(now()), expected);
        assert_eq!(case.check(now()), expected);
    }

    #[test]
    fn fixed_utc_and_exact_error_propagation() {
        let mut inputs = [input("A1", Number(4.0))];
        inputs[0].edit = Some(Number(0.0));
        let formulas = [
            formula("B1", "8/A1", Error("#DIV/0!".into())),
            formula("C1", "B1+1", Error("#DIV/0!".into())),
            formula("D1", "NOW()", Number(45458.5)),
            formula("E1", "TODAY()", Number(45458.0)),
        ];
        let case = fixture(&inputs, &formulas);
        assert!(case.check(now()).is_ok());
        assert_eq!(
            case.check(ExcelDate::from_serial(60.0).unwrap()),
            Err(Refusal::InvalidClock)
        );
        let other = ExcelDate::from_ymd(2024, 6, 15).unwrap();
        assert_eq!(
            case.check(other),
            Err(Refusal::FormulaMismatch {
                mode: RecalcMode::Incremental,
                index: 2,
            })
        );
    }

    #[test]
    fn parity_is_typed_finite_and_bit_exact() {
        for value in [0.0, -0.0, f64::from_bits(1), f64::MAX] {
            assert!(parity(&Number(value), &Number(value)));
        }
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(!parity(&Number(value), &Number(value)));
            let formulas = [formula("A1", "1", Number(value))];
            assert_eq!(
                fixture(&[], &formulas).check(now()),
                Err(Refusal::InvalidFixture)
            );
        }
        assert!(!parity(&Number(0.0), &Number(-0.0)));
        assert!(!parity(&Number(1.0), &Boolean(true)));
        assert!(!parity(&Empty, &Text(String::new())));
        assert!(!parity(&Error("#N/A".into()), &Text("#N/A".into())));
        assert!(!parity(&Error("#CYCLE!".into()), &Error("#CYCLE!".into())));
        for (expression, expected) in [
            ("1", Number(f64::from_bits(1.0_f64.to_bits() + 1))),
            ("1/0", Error("#VALUE!".into())),
        ] {
            let formulas = [formula("A1", expression, expected)];
            assert_eq!(
                fixture(&[], &formulas).check(now()),
                Err(Refusal::FormulaMismatch {
                    mode: RecalcMode::Incremental,
                    index: 0,
                })
            );
        }
    }

    #[test]
    fn cycles_never_pass_as_matching_worksheet_errors() {
        let error = || Error("#VALUE!".into());
        let single = [formula("A1", "IF(FALSE,A1,1)", error())];
        assert_eq!(fixture(&[], &single).check(now()), Err(Refusal::Cycle));
        let cycle = [
            formula("A1", "B1+1", error()),
            formula("B1", "Report!B2", error()),
            Formula {
                cell: at(1, "B2"),
                expression: "SUM(Data!B1:B3)",
                expected: error(),
            },
        ];
        assert_eq!(fixture(&[], &cycle).check(now()), Err(Refusal::Cycle));
    }

    #[test]
    fn absent_or_ambiguous_cells_are_not_implicit_blanks() {
        let formulas = [formula("B1", "A1+1", Number(1.0))];
        assert_eq!(fixture(&[], &[]).check(now()), Err(Refusal::InvalidFixture));
        assert_eq!(
            fixture(&[], &formulas).check(now()),
            Err(Refusal::IncompleteGraph)
        );
        let inputs = [input("A1", Empty), input("A1", Number(0.0))];
        assert!(fixture(&inputs[..1], &formulas).check(now()).is_ok());
        assert_eq!(
            fixture(&inputs, &formulas).check(now()),
            Err(Refusal::DuplicateCell)
        );
        let collision = [input("B1", Empty)];
        assert_eq!(
            fixture(&collision, &formulas).check(now()),
            Err(Refusal::DuplicateCell)
        );
        let dynamic = [formula("B1", "OFFSET(A1,0,0)", Number(0.0))];
        assert_eq!(
            fixture(&inputs[..1], &dynamic).check(now()),
            Err(Refusal::IncompleteGraph)
        );
    }

    #[test]
    fn dependency_path_has_an_inclusive_limit() {
        let inputs = [input("A1", Number(1.0))];
        let expressions: Vec<_> = (1..=MAX_DEPTH + 1).map(|row| format!("A{row}+1")).collect();
        let formulas: Vec<_> = expressions
            .iter()
            .enumerate()
            .map(|(i, expr)| formula(&format!("A{}", i + 2), expr, Number((i + 2) as f64)))
            .collect();
        assert!(fixture(&inputs, &formulas[..MAX_DEPTH])
            .check(now())
            .is_ok());
        assert_eq!(
            fixture(&inputs, &formulas).check(now()),
            Err(Refusal::LimitExceeded)
        );
    }

    #[test]
    fn reject_oversized_ranges_payloads_and_cell_counts() {
        let formulas = [formula("B1", "SUM(A:A)", Number(0.0))];
        assert_eq!(
            fixture(&[], &formulas).check(now()),
            Err(Refusal::LimitExceeded)
        );
        let formulas = [formula("B1", "1", Number(1.0))];
        let mut inputs: Vec<_> = (0..MAX_CELLS).map(|_| input("A1", Empty)).collect();
        assert_eq!(
            fixture(&inputs, &formulas).check(now()),
            Err(Refusal::LimitExceeded)
        );
        inputs[0].edit = Some(Text("x".repeat(MAX_BYTES + 1)));
        assert_eq!(
            fixture(&inputs[..1], &formulas).check(now()),
            Err(Refusal::LimitExceeded)
        );
    }

    #[test]
    fn links_are_blocked_even_when_idle_and_before_calculation() {
        let formulas = [formula("A1", "1", Number(1.0))];
        let mut case = fixture(&[], &formulas);
        case.links.complete = false;
        assert_eq!(
            case.check(now()),
            Err(Refusal::Links(RefusalReceipt::IncompleteInventory))
        );
        for (automatic, reason) in [
            (true, RefusalReceipt::AutomaticRefresh { index: 0 }),
            (false, RefusalReceipt::BlockedByPolicy { index: 0 }),
        ] {
            let entries = [Entry {
                source: Source::Workbook("https://example.invalid/source.xlsx"),
                refresh: RefreshFlags {
                    update_links_on_open: automatic,
                    ..RefreshFlags::default()
                },
            }];
            let mut linked = fixture(&[], &formulas);
            linked.links.entries = &entries;
            assert_eq!(linked.check(now()), Err(Refusal::Links(reason)));
        }
    }

    #[test]
    fn external_dynamic_and_365_only_calls_cannot_hide_in_branches() {
        for expression in [
            "'[Book.xlsx]Sheet1'!A1",
            r#"IF(FALSE,WEBSERVICE("x"),1)"#,
            r#"IF(FALSE,INDIRECT("A1"),1)"#,
            r#"IF(FALSE,_xlfn.REGEXTEST("x","x"),1)"#,
            r#"IF(FALSE,FORMATNUMBER(1,"0"),1)"#,
            "IF(FALSE,RAND(),1)",
            "IF(FALSE,unknown(),1)",
            "1+",
        ] {
            let formulas = [formula("A1", expression, Number(1.0))];
            assert_eq!(
                fixture(&[], &formulas).check(now()),
                Err(Refusal::UnsupportedFormula),
                "{expression}"
            );
        }
        let formulas = [formula(
            "A1",
            r#""WEBSERVICE()""#,
            Text("WEBSERVICE()".into()),
        )];
        assert!(fixture(&[], &formulas).check(now()).is_ok());
    }

    fn pivot_request() -> PivotRequest {
        PivotRequest {
            source: SourceRange {
                sheet_index: 0,
                start: at(0, "A1").address,
                end: at(0, "B2").address,
            },
            spec: PivotSpec {
                rows: vec![0],
                values: vec![(1, Aggregation::Sum), (1, Aggregation::CountNums)],
                ..PivotSpec::default()
            },
        }
    }

    // Independent expected rows, without calling the implementation under test.
    fn grouped(sum: CellValue, count: f64) -> PivotResult {
        let key = vec![Item::new(Text("group".into())).unwrap()];
        let totals = vec![sum, Number(count)];
        PivotResult {
            cells: BTreeMap::from([((key.clone(), vec![]), totals.clone())]),
            row_totals: BTreeMap::from([(key, totals.clone())]),
            column_totals: BTreeMap::from([(vec![], totals.clone())]),
            grand_total: totals,
        }
    }

    #[test]
    fn pivot_uses_post_edit_formula_results_and_requires_all_margins() {
        let mut inputs = [
            input("A1", Text("group".into())),
            input("A2", Text("group".into())),
            input("B1", Number(3.0)),
        ];
        inputs[2].edit = Some(Number(5.0));
        let formulas = [formula("B2", "B1*2", Number(10.0))];
        let request = pivot_request();
        let check = |expected: &PivotResult| {
            let mut case = fixture(&inputs, &formulas);
            case.pivot = Some(Pivot {
                request: &request,
                expected,
            });
            case.check(now())
        };
        let mut expected = grouped(Number(15.0), 2.0);
        assert_eq!(
            check(&expected),
            Ok(Report {
                formulas: 1,
                incremental_evaluations: 1,
                pivot_checked: true,
            })
        );
        let mismatch = Err(Refusal::PivotMismatch(RecalcMode::Incremental));
        assert_eq!(check(&grouped(Number(9.0), 2.0)), mismatch);
        expected.row_totals.clear();
        assert_eq!(check(&expected), mismatch);
        expected = grouped(Number(15.0), 2.0);
        expected.column_totals.clear();
        assert_eq!(check(&expected), mismatch);
        expected = grouped(Number(15.0), 2.0);
        expected.cells.clear();
        assert_eq!(check(&expected), mismatch);
        expected = grouped(Number(15.0), 2.0);
        expected.grand_total[0] = Number(f64::from_bits(15.0_f64.to_bits() + 1));
        assert_eq!(check(&expected), mismatch);
    }

    #[test]
    fn pivot_errors_are_typed_and_invalid_sources_fail_closed() {
        let inputs = [
            input("A1", Text("group".into())),
            input("A2", Text("group".into())),
            input("B1", Error("#N/A".into())),
            input("B2", Number(2.0)),
        ];
        let expected = grouped(Error("#N/A".into()), 1.0);
        let check = |request: &PivotRequest, expected: &PivotResult| {
            let mut case = fixture(&inputs, &[]);
            case.pivot = Some(Pivot { request, expected });
            case.check(now())
        };
        let mut request = pivot_request();
        assert!(check(&request, &expected).is_ok());
        assert_eq!(
            check(&request, &grouped(Error("#NUM!".into()), 1.0)),
            Err(Refusal::PivotMismatch(RecalcMode::Incremental))
        );
        request.source.end = at(0, "B3").address;
        assert_eq!(check(&request, &expected), Err(Refusal::InvalidPivot));
        request.source.end = at(0, "XFD1048576").address;
        assert_eq!(check(&request, &expected), Err(Refusal::LimitExceeded));
        request.source.end = at(0, "B2").address;
        request.spec.values[0].0 = 2;
        assert_eq!(check(&request, &expected), Err(Refusal::InvalidPivot));
    }
}
