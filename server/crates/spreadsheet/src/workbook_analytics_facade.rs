//! Read-only workbook analytics. All projections use the same calculated view,
//! including spill cells. Stored pivot and chart objects are never refreshed.
//!
//! A default request audits formulas across all sheets. Add explicit worksheet
//! ranges for headerless pivot inputs and chart series, and select individual
//! locations for conditional formatting. Sheet indices are zero-based.
//! The workbook must fit the default [Limits] for sheets and explicit cells.
//! The chart planner preserves gaps and finite points. Pivot arithmetic
//! overflow yields `#NUM!`, and non-finite formatting bounds are rejected.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::chart_series_plan::{plan_series, ChartKind, ChartPlan, SeriesSource};
use crate::conditional_format::{Evaluator, RangeRule, MAX_CF_RULES_PER_SHEET};
use crate::formula_audit::{AuditError, AuditLimits, DependencyGraph, FormulaInfo};
use crate::pivot_aggregator::{self, PivotResult, PivotSpec};
use crate::{
    charts, eval, pivot, CellAddr, CellLocation, CellValue, EffectiveFormat, Error, Limits, Result,
    Workbook,
};

/// Shared across pivot inputs, chart positions and distinct extra rule ranges.
/// Blanks and repeated projections count before any filtering.
pub const MAX_SOURCE_CELLS: usize = 1_000_000;
pub const MAX_OVERLAYS: usize = 8_192;
/// Bounds both evaluation work and the number of retained matching styles.
pub const MAX_RULE_CHECKS: usize = 65_536;
/// Charge repeated text before cloning it into temporary pivot records.
pub const MAX_PIVOT_TEXT_BYTES: usize = 16 * 1024 * 1024;

/// Inclusive top-left and bottom-right corners on one worksheet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceRange {
    pub sheet_index: usize,
    pub start: CellAddr,
    pub end: CellAddr,
}

#[derive(Clone, Debug, Default)]
pub struct OverlayRequest {
    pub cells: BTreeSet<CellAddr>,
    /// Combined with this sheet's stored rules for the duration of the request.
    pub extra_rules: Vec<RangeRule>,
}

#[derive(Clone, Debug)]
pub struct PivotRequest {
    /// Every row is data. Field zero in the spec is the leftmost column.
    pub source: SourceRange,
    pub spec: PivotSpec,
}

#[derive(Clone, Debug)]
pub struct ChartRequest {
    pub kind: ChartKind,
    /// Each range is a single row or column. Blank positions retain their indices.
    pub series: Vec<SourceRange>,
}

#[derive(Clone, Debug, Default)]
pub struct AnalyticsRequest {
    /// One evaluator per sheet, keyed by worksheet index.
    pub overlays: BTreeMap<usize, OverlayRequest>,
    pub pivots: Vec<PivotRequest>,
    pub charts: Vec<ChartRequest>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct FormulaDiagnostics {
    /// Direct volatility and unresolved targets, including formulas in cycles.
    pub cells: BTreeMap<CellLocation, FormulaInfo>,
    /// Static dependency order. Empty if a cycle prevents ordering.
    pub evaluation_order: Vec<CellLocation>,
    /// First closed path reported by the static audit, excluding blocked consumers.
    pub cycle: Vec<CellLocation>,
    /// Calculated Excel error literals, including errors propagated to dependents.
    pub errors: BTreeMap<CellLocation, String>,
}

#[derive(Debug, PartialEq)]
pub struct AnalyticsReport {
    pub formulas: FormulaDiagnostics,
    /// Includes base formatting even when no conditional rule matched.
    pub overlays: BTreeMap<CellLocation, EffectiveFormat>,
    /// Pivot and chart outputs follow their respective request orders.
    pub pivots: Vec<PivotResult>,
    pub charts: Vec<ChartPlan>,
}

fn limit(what: &str) -> Error {
    Error::LimitExceeded(format!("workbook analytics {what}"))
}

fn charge(remaining: &mut usize, amount: usize, what: &str) -> Result<()> {
    *remaining = remaining.checked_sub(amount).ok_or_else(|| limit(what))?;
    Ok(())
}

fn check_sheet(book: &Workbook, index: usize) -> Result<()> {
    if book.sheet(index).is_none() {
        return Err(Error::Conflict(format!("unknown sheet index {index}")));
    }
    Ok(())
}

impl SourceRange {
    fn dimensions(self, book: &Workbook, remaining: &mut usize) -> Result<(usize, usize)> {
        check_sheet(book, self.sheet_index)?;
        let span = |first: u32, last: u32| {
            last.checked_sub(first)
                .and_then(|n| n.checked_add(1))
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| Error::Invalid("reversed analytics range".into()))
        };
        let rows = span(self.start.row(), self.end.row())?;
        let cols = span(self.start.column(), self.end.column())?;
        let area = rows
            .checked_mul(cols)
            .ok_or_else(|| limit("source cells"))?;
        charge(remaining, area, "source cells")?;
        Ok((rows, cols))
    }

    fn value(self, book: &Workbook, row: u32, column: u32) -> Result<&CellValue> {
        Ok(book
            .effective_value(self.sheet_index, CellAddr::new(row, column)?)
            .unwrap_or(&CellValue::Empty))
    }
}

impl AnalyticsRequest {
    // Check source sizes before recalculation or any dense allocation.
    fn validate(&self, book: &Workbook) -> Result<()> {
        let limits = Limits::default();
        if book.sheet_count() > limits.max_sheets
            || self.overlays.len() > limits.max_sheets
            || self.pivots.len() > pivot::MAX_PIVOTS
            || self.charts.len() > charts::MAX_CHARTS
        {
            return Err(limit("sheet, pivot or chart count"));
        }
        let mut explicit = limits.max_cells;
        for sheet in book.sheets() {
            charge(&mut explicit, sheet.cell_count(), "workbook cells")?;
        }

        let mut remaining = MAX_SOURCE_CELLS;
        let mut overlays = MAX_OVERLAYS;
        let mut checks = MAX_RULE_CHECKS;
        for (&sheet_index, request) in &self.overlays {
            check_sheet(book, sheet_index)?;
            let count = request.cells.len();
            charge(&mut overlays, count, "overlay cells")?;
            let rules = book
                .conditional_formats(sheet_index)
                .len()
                .checked_add(request.extra_rules.len())
                .filter(|&n| n <= MAX_CF_RULES_PER_SHEET)
                .ok_or_else(|| limit("conditional rules"))?;
            let work = count
                .checked_mul(rules)
                .ok_or_else(|| limit("rule checks"))?;
            charge(&mut checks, work, "rule checks")?;
            let mut seen = BTreeSet::new();
            for rule in &request.extra_rules {
                if seen.insert(rule.range) {
                    let (start, end) = rule.range;
                    SourceRange {
                        sheet_index,
                        start,
                        end,
                    }
                    .dimensions(book, &mut remaining)?;
                }
            }
        }
        for request in &self.pivots {
            let (rows, cols) = request.source.dimensions(book, &mut remaining)?;
            if rows > pivot::MAX_RECORDS || cols > pivot::MAX_FIELDS {
                return Err(limit("pivot dimensions"));
            }
        }
        for request in &self.charts {
            if request.series.len() > charts::MAX_SERIES {
                return Err(limit("chart series"));
            }
            let mut points = charts::MAX_POINTS;
            for source in &request.series {
                let (rows, cols) = source.dimensions(book, &mut remaining)?;
                if rows > 1 && cols > 1 {
                    return Err(Error::Invalid(
                        "chart series must be a row or column".into(),
                    ));
                }
                charge(&mut points, rows.max(cols), "chart positions")?;
            }
        }
        Ok(())
    }
}

fn audit(book: &Workbook) -> Result<FormulaDiagnostics> {
    let failure = |err: AuditError| match err {
        AuditError::CellLimitExceeded
        | AuditError::DepthLimitExceeded
        | AuditError::WorkLimitExceeded => Error::LimitExceeded(err.to_string()),
        _ => Error::Invalid(err.to_string()),
    };
    let graph = DependencyGraph::build(book, AuditLimits::default()).map_err(failure)?;
    let mut diagnostics = FormulaDiagnostics::default();
    match graph.evaluation_order() {
        Ok(order) => diagnostics.evaluation_order = order,
        Err(AuditError::CircularReference(path)) => diagnostics.cycle = path,
        Err(err) => return Err(failure(err)),
    }
    for (sheet_index, sheet) in book.sheets().iter().enumerate() {
        for (address, cell) in sheet.cells() {
            if cell.is_formula() {
                let location = CellLocation {
                    sheet_index,
                    address,
                };
                let info = graph.formula_info(location).ok_or_else(|| {
                    Error::Invalid("formula missing from dependency graph".into())
                })?;
                diagnostics.cells.insert(location, info.clone());
            }
        }
    }
    Ok(diagnostics)
}

fn pivot_table(book: &Workbook, request: &PivotRequest, bytes: &mut usize) -> Result<PivotResult> {
    let source = request.source;
    let mut records = Vec::new();
    for row in source.start.row()..=source.end.row() {
        let mut record = Vec::new();
        for col in source.start.column()..=source.end.column() {
            let value = source.value(book, row, col)?;
            if let CellValue::Text(text) = value {
                charge(bytes, text.len(), "pivot text")?;
            }
            record.push(value.clone());
        }
        records.push(record);
    }
    pivot_aggregator::aggregate(&records, &request.spec)
}

fn chart_plan(book: &Workbook, request: &ChartRequest) -> Result<ChartPlan> {
    let mut series = Vec::new();
    for source in &request.series {
        let mut values = Vec::new();
        for row in source.start.row()..=source.end.row() {
            for col in source.start.column()..=source.end.column() {
                // Keep source positions without copying labels into numeric plans.
                let value = source.value(book, row, col)?;
                values.push(match value {
                    CellValue::Number(_) | CellValue::Date(_) => value.clone(),
                    _ => CellValue::Empty,
                });
            }
        }
        series.push(values);
    }
    let sources: Vec<_> = series
        .iter()
        .map(|values| SeriesSource::Cells(values))
        .collect();
    plan_series(request.kind, &sources)
}

/// Build one report without mutating the workbook or trusting stale formula caches.
/// Static cycles and calculated cell errors are diagnostics. Invalid requests,
/// malformed formulas and exhausted budgets fail the entire report. The default
/// audit limits apply, and all pivots share the aggregator's output cell cap.
pub fn analyze_workbook(book: &Workbook, request: &AnalyticsRequest) -> Result<AnalyticsReport> {
    request.validate(book)?;
    let mut formulas = audit(book)?;
    let snapshot = eval::fresh_eval_workbook(book)?;
    let book = snapshot.as_ref();
    for &location in formulas.cells.keys() {
        if let Some(CellValue::Error(error)) =
            book.effective_value(location.sheet_index, location.address)
        {
            formulas.errors.insert(location, error.clone());
        }
    }

    let mut overlays = BTreeMap::new();
    for (&sheet_index, selection) in &request.overlays {
        let mut evaluator = Evaluator::new(book, sheet_index, &selection.extra_rules)?;
        for &address in &selection.cells {
            overlays.insert(
                CellLocation {
                    sheet_index,
                    address,
                },
                evaluator.evaluate(address)?,
            );
        }
    }

    let mut pivots = Vec::new();
    let mut bytes = MAX_PIVOT_TEXT_BYTES;
    let mut output = pivot_aggregator::MAX_CELLS;
    for table in &request.pivots {
        let result = pivot_table(book, table, &mut bytes)?;
        // Match the aggregator's dense budget, including both margins.
        let cells = result
            .row_totals
            .len()
            .checked_add(1)
            .and_then(|r| r.checked_mul(result.column_totals.len().checked_add(1)?))
            .and_then(|n| n.checked_mul(result.grand_total.len()))
            .ok_or_else(|| limit("pivot output"))?;
        charge(&mut output, cells, "pivot output")?;
        pivots.push(result);
    }
    let charts = request
        .charts
        .iter()
        .map(|chart| chart_plan(book, chart))
        .collect::<Result<_>>()?;
    Ok(AnalyticsReport {
        formulas,
        overlays,
        pivots,
        charts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chart_series_plan::PlannedPoint;
    use crate::conditional_format::RangeRuleKind;
    use crate::pivot_aggregator::Aggregation;
    use crate::{CalcMode, CfOperator, CfRuleKind, CfStyle, ConditionalFormatRule, Rgb};
    use CellValue::Number;

    fn addr(a1: &str) -> CellAddr {
        CellAddr::from_a1(a1).expect("test address")
    }

    fn at(a1: &str) -> CellLocation {
        CellLocation {
            sheet_index: 0,
            address: addr(a1),
        }
    }

    fn range(start: &str, end: &str) -> SourceRange {
        SourceRange {
            sheet_index: 0,
            start: addr(start),
            end: addr(end),
        }
    }

    fn sum(source: SourceRange, field: usize) -> PivotRequest {
        PivotRequest {
            source,
            spec: PivotSpec {
                values: vec![(field, Aggregation::Sum)],
                ..PivotSpec::default()
            },
        }
    }

    fn bars(source: SourceRange, bounds: Option<(f64, f64)>) -> OverlayRequest {
        OverlayRequest {
            cells: BTreeSet::from([source.start, source.end]),
            extra_rules: vec![RangeRule {
                range: (source.start, source.end),
                priority: 2,
                stop_if_true: false,
                kind: RangeRuleKind::DataBar {
                    color: Rgb::new(0, 80, 180),
                    bounds,
                },
                style: CfStyle::default(),
            }],
        }
    }

    #[test]
    fn reopened_workbook_projects_fresh_cross_sheet_values_without_mutation() -> Result<()> {
        let mut book = Workbook::new();
        let input = book.add_sheet("Inputs")?;
        book.set_cell_value(input, addr("A1"), Number(1.0))?;
        book.set_cell_value(0, addr("A1"), CellValue::Text("East".into()))?;
        book.set_cell_value(0, addr("A2"), CellValue::Text("West".into()))?;
        book.set_formula(0, addr("B1"), "Inputs!A1*2")?;
        book.set_formula(0, addr("B2"), "B1+4")?;
        book.add_conditional_format(
            0,
            ConditionalFormatRule::new(
                vec![(addr("B1"), addr("B2"))],
                1,
                false,
                CfRuleKind::CellIs {
                    operator: CfOperator::GreaterThan,
                    formulas: vec!["14".into()],
                },
                CfStyle {
                    bold: Some(true),
                    ..CfStyle::default()
                },
            ),
        )?;
        book.recalculate()?;
        let mut book = Workbook::from_bytes(&book.to_bytes()?)?;
        book.set_calc_mode(CalcMode::Manual)?;
        book.set_cell_value(input, addr("A1"), Number(6.0))?;
        assert_eq!(book.effective_value(0, addr("B2")), Some(&Number(6.0)));

        let source = range("B1", "B2");
        let mut table = sum(range("A1", "B2"), 1);
        table.spec.rows.push(0);
        let request = AnalyticsRequest {
            overlays: BTreeMap::from([(0, bars(source, None))]),
            pivots: vec![table],
            charts: vec![ChartRequest {
                kind: ChartKind::Column,
                series: vec![source],
            }],
        };
        let report = analyze_workbook(&book, &request)?;
        assert_eq!(report.formulas.evaluation_order, [at("B1"), at("B2")]);
        assert!(report.formulas.errors.is_empty());
        assert_eq!(
            report.overlays[&at("B1")].data_bar.map(|b| b.ratio),
            Some(0.0)
        );
        let high = &report.overlays[&at("B2")];
        assert_eq!(high.resolved_style.bold, Some(true));
        assert_eq!(high.data_bar.map(|b| b.ratio), Some(1.0));
        assert_eq!(high.matched_rules.len(), 2);
        let table = report.pivots.first().expect("pivot");
        assert_eq!(table.row_totals.len(), 2);
        assert_eq!(table.grand_total, [Number(28.0)]);
        assert_eq!(
            report.charts.first().expect("column chart").series,
            [vec![
                PlannedPoint {
                    index: 0,
                    value: 12.0
                },
                PlannedPoint {
                    index: 1,
                    value: 16.0
                },
            ]]
        );
        assert_eq!(book.effective_value(0, addr("B2")), Some(&Number(6.0)));
        assert!(book.is_stale(0, addr("B2")));
        assert_eq!(book.conditional_formats(0).len(), 1);
        Ok(())
    }

    #[test]
    fn cycle_and_cell_errors_leave_independent_series_and_spills_available() -> Result<()> {
        let mut book = Workbook::new();
        book.set_formula(0, addr("A1"), "B1")?;
        book.set_formula(0, addr("B1"), "A1")?;
        book.set_array_formula(0, addr("D1"), "SEQUENCE(1,2)")?;
        book.set_formula(0, addr("F1"), r#"INDIRECT("D1")"#)?;
        let request = AnalyticsRequest {
            charts: vec![ChartRequest {
                kind: ChartKind::Line,
                series: vec![range("A1", "E1")],
            }],
            pivots: vec![sum(range("A1", "B1"), 0), sum(range("E1", "E1"), 0)],
            ..AnalyticsRequest::default()
        };
        let report = analyze_workbook(&book, &request)?;
        assert_eq!(report.formulas.cycle, [at("A1"), at("B1"), at("A1")]);
        assert!(report.formulas.evaluation_order.is_empty());
        assert_eq!(report.formulas.errors[&at("A1")], "#VALUE!");
        let info = &report.formulas.cells[&at("F1")];
        assert!(info.unresolved && info.volatile_functions.contains("INDIRECT"));
        assert_eq!(
            report.pivots.first().expect("cycle pivot").grand_total,
            [CellValue::Error("#VALUE!".into())]
        );
        assert_eq!(
            report.pivots.get(1).expect("spill pivot").grand_total,
            [Number(2.0)]
        );
        assert_eq!(
            report.charts.first().expect("line chart").series,
            [vec![
                PlannedPoint {
                    index: 3,
                    value: 1.0
                },
                PlannedPoint {
                    index: 4,
                    value: 2.0
                },
            ]]
        );
        Ok(())
    }

    #[test]
    fn finite_extremes_keep_chart_and_bar_finite_and_overflow_is_an_excel_error() -> Result<()> {
        let mut book = Workbook::new();
        book.set_cell_value(0, addr("A1"), Number(f64::MAX))?;
        book.set_cell_value(0, addr("A2"), Number(f64::MAX))?;
        book.set_cell_value(0, addr("A3"), Number(f64::MIN))?;
        let source = range("A1", "A3");
        let request = AnalyticsRequest {
            overlays: BTreeMap::from([(0, bars(source, None))]),
            pivots: vec![sum(range("A1", "A2"), 0)],
            charts: [ChartKind::Line, ChartKind::Pie]
                .map(|kind| ChartRequest {
                    kind,
                    series: vec![source],
                })
                .into(),
        };
        let report = analyze_workbook(&book, &request)?;
        assert_eq!(
            report.pivots.first().expect("pivot").grand_total,
            [CellValue::Error("#NUM!".into())]
        );
        assert_eq!(
            report.overlays[&at("A1")].data_bar.map(|b| b.ratio),
            Some(1.0)
        );
        let axis = report
            .charts
            .first()
            .and_then(|chart| chart.axis)
            .expect("line axis");
        assert!(axis.min.is_finite() && axis.max.is_finite() && axis.step.is_finite());
        assert_eq!(
            report.charts.get(1).expect("pie chart").series,
            [vec![
                PlannedPoint {
                    index: 0,
                    value: 0.5
                },
                PlannedPoint {
                    index: 1,
                    value: 0.5
                },
            ]]
        );
        Ok(())
    }

    #[test]
    fn rejects_nonfinite_rules_and_invalid_sources() {
        let book = Workbook::new();
        for bad in [f64::NAN, f64::NEG_INFINITY, f64::INFINITY] {
            let request = AnalyticsRequest {
                overlays: BTreeMap::from([(0, bars(range("A1", "A1"), Some((bad, 1.0))))]),
                ..AnalyticsRequest::default()
            };
            assert!(matches!(
                analyze_workbook(&book, &request),
                Err(Error::Invalid(_))
            ));
        }
        for source in [
            range("A2", "A1"),
            range("A1", "B2"),
            SourceRange {
                sheet_index: usize::MAX,
                ..range("A1", "A1")
            },
        ] {
            let request = AnalyticsRequest {
                charts: vec![ChartRequest {
                    kind: ChartKind::Bar,
                    series: vec![source],
                }],
                ..AnalyticsRequest::default()
            };
            assert!(analyze_workbook(&book, &request).is_err());
        }
    }

    #[test]
    fn formatting_shares_range_statistics_and_source_budget_with_charts() -> Result<()> {
        let book = Workbook::new();
        let mut selection = bars(range("A1", "A1000000"), None);
        selection
            .extra_rules
            .extend(bars(range("A1", "A1000000"), None).extra_rules);
        let mut request = AnalyticsRequest {
            overlays: BTreeMap::from([(0, selection)]),
            ..AnalyticsRequest::default()
        };
        let report = analyze_workbook(&book, &request)?;
        assert_eq!(report.overlays.len(), 2);
        assert!(report
            .overlays
            .values()
            .all(|format| format.matched_rules.is_empty()));
        request.charts.push(ChartRequest {
            kind: ChartKind::Line,
            series: vec![range("A1", "A1")],
        });
        assert!(matches!(
            analyze_workbook(&book, &request),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn budgets_count_blank_positions_repeated_ranges_and_formula_references() -> Result<()> {
        let mut book = Workbook::new();
        let requests = [
            AnalyticsRequest {
                pivots: vec![sum(range("A1", "F100000"), 0); 2],
                ..AnalyticsRequest::default()
            },
            AnalyticsRequest {
                charts: vec![ChartRequest {
                    kind: ChartKind::Line,
                    series: vec![range("A1", "A20000"); 2],
                }],
                ..AnalyticsRequest::default()
            },
            AnalyticsRequest {
                pivots: vec![sum(range("A1", "XFD1048576"), 0)],
                ..AnalyticsRequest::default()
            },
        ];
        for request in requests {
            assert!(matches!(
                analyze_workbook(&book, &request),
                Err(Error::LimitExceeded(_))
            ));
        }
        book.set_formula(0, addr("B1"), "SUM(A:A)")?;
        assert!(matches!(
            analyze_workbook(&book, &AnalyticsRequest::default()),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }
}
