//! Package admission and versioned, cooperative recalculation limits.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::eval::{parse_with_bindings, Expr, RefShape, Value, RECALC_EVAL_WORK_BUDGET};
use crate::formula::normalize_formula;
use crate::model::MAX_FORMULA_CHARS;
use crate::recalc::{self, RecalcMode};
use crate::{Cell, CellAddr, CellLocation, CellValue, Error, RecalcReport, Workbook};

const DEFAULT_MAX_CELLS: usize = 1_000_000;

/// Bounds that keep hostile or accidentally huge packages from exhausting
/// memory. Defaults are deliberately small enough for the C01 narrow slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum compressed XLSX byte length accepted by `open`/`from_bytes`.
    pub max_package_bytes: usize,
    /// Maximum number of ZIP entries (directory entries included).
    pub max_entries: usize,
    /// Maximum uncompressed size of one part.
    pub max_part_bytes: usize,
    /// Maximum total uncompressed size across all parts.
    pub max_uncompressed_bytes: usize,
    /// Maximum worksheet count.
    pub max_sheets: usize,
    /// Maximum total number of explicit cells across all worksheets.
    pub max_cells: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_package_bytes: 64 * 1024 * 1024,
            max_entries: 512,
            max_part_bytes: 32 * 1024 * 1024,
            max_uncompressed_bytes: 128 * 1024 * 1024,
            max_sheets: 256,
            max_cells: DEFAULT_MAX_CELLS,
        }
    }
}

/// Grid and formula limits for a target version. The cell, memory and work
/// budgets are local engine policy. Native LTSC 2024 qualification is pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitProfile {
    pub max_rows: u32,
    pub max_columns: u32,
    /// Per function call, including omitted arguments.
    pub max_arguments: usize,
    /// Nested function calls. The parser also limits expression depth.
    pub max_nesting_depth: usize,
    pub max_formula_chars: usize,
    /// Explicit cells across all sheets, including styled blanks.
    pub max_cells: usize,
    pub max_estimated_bytes: usize,
    pub max_work_units: usize,
    /// Cooperative wall-clock deadline measured from entry to the commit check.
    pub max_elapsed: Option<Duration>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    Rows,
    Columns,
    Arguments,
    NestingDepth,
    FormulaLength,
    Cells,
    EstimatedBytes,
    WorkUnits,
    /// A hard dependency, evaluation or spill safety cap.
    Engine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelReason {
    Requested,
    Deadline,
}

/// A limit is never converted into a worksheet error value.
#[derive(Debug, PartialEq)]
pub enum RecalcError {
    LimitExceeded { kind: LimitKind, message: String },
    Syntax(String),
    Cycle(Vec<CellLocation>),
    Cancelled(CancelReason),
    Engine(Error),
}

impl std::fmt::Display for RecalcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LimitExceeded { message, .. } => {
                write!(f, "spreadsheet limit exceeded: {message}")
            }
            Self::Syntax(message) => write!(f, "formula syntax error: {message}"),
            Self::Cycle(cells) => write!(f, "circular dependency blocks {} cells", cells.len()),
            Self::Cancelled(reason) => write!(f, "recalculation cancelled: {reason:?}"),
            Self::Engine(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for RecalcError {}

impl From<Error> for RecalcError {
    fn from(error: Error) -> Self {
        match error {
            Error::LimitExceeded(message) => Self::LimitExceeded {
                kind: LimitKind::Engine,
                message,
            },
            other => Self::Engine(other),
        }
    }
}

impl From<RecalcError> for Error {
    fn from(error: RecalcError) -> Self {
        match error {
            RecalcError::LimitExceeded { message, .. } => Self::LimitExceeded(message),
            RecalcError::Engine(error) => error,
            RecalcError::Syntax(message) => Self::Invalid(message),
            RecalcError::Cycle(_) => Self::Conflict("circular dependency".to_owned()),
            RecalcError::Cancelled(reason) => {
                Self::Conflict(format!("recalculation cancelled: {reason:?}"))
            }
        }
    }
}

fn check(kind: LimitKind, actual: usize, limit: usize) -> Result<(), RecalcError> {
    if actual > limit {
        return Err(RecalcError::LimitExceeded {
            kind,
            message: format!("{kind:?}: {actual} exceeds {limit}"),
        });
    }
    Ok(())
}

impl Default for LimitProfile {
    fn default() -> Self {
        Self::EXCEL_LTSC_2024
    }
}

impl LimitProfile {
    pub const EXCEL_LTSC_2024: Self = Self {
        max_rows: CellAddr::MAX_ROW,
        max_columns: CellAddr::MAX_COLUMN,
        max_arguments: 255,
        max_nesting_depth: 64,
        max_formula_chars: MAX_FORMULA_CHARS,
        max_cells: DEFAULT_MAX_CELLS,
        max_estimated_bytes: 256 * 1024 * 1024,
        max_work_units: RECALC_EVAL_WORK_BUDGET,
        max_elapsed: None,
    };

    /// Check dimensions before constructing a bounded CellAddr.
    pub fn check_grid(&self, rows: u32, columns: u32) -> Result<(), RecalcError> {
        check(
            LimitKind::Rows,
            rows as usize,
            self.max_rows.min(CellAddr::MAX_ROW) as usize,
        )?;
        check(
            LimitKind::Columns,
            columns as usize,
            self.max_columns.min(CellAddr::MAX_COLUMN) as usize,
        )
    }

    /// Check a proposed formula without editing a workbook. Length follows
    /// set_formula (Unicode characters after removing the optional '=').
    pub fn check_formula(&self, text: &str) -> Result<(), RecalcError> {
        self.parse(normalize_formula(text)).map(|_| ())
    }

    fn parse(&self, text: &str) -> Result<(Expr, usize), RecalcError> {
        check(
            LimitKind::FormulaLength,
            text.chars().count(),
            self.max_formula_chars.min(MAX_FORMULA_CHARS),
        )?;
        // Only INDIRECT with a text literal can lose a call during binding.
        // Check the authored tree first when that fold is possible, then
        // validate and retain the bound references for the dependency graph.
        if text.contains('"') && text.contains('(') {
            self.parse_checked(text, false, false)?;
        }
        // SUMIF can shrink its third argument, including a bound INDIRECT target.
        // Check the original endpoints as well as the range actually read.
        if (self.max_rows < CellAddr::MAX_ROW || self.max_columns < CellAddr::MAX_COLUMN)
            && text
                .as_bytes()
                .windows(6)
                .any(|s| s.eq_ignore_ascii_case(b"SUMIF("))
        {
            self.parse_checked(text, true, false)?;
        }
        self.parse_checked(text, true, true)
    }

    fn parse_checked(
        &self,
        text: &str,
        bind_calls: bool,
        align_sumif: bool,
    ) -> Result<(Expr, usize), RecalcError> {
        let parsed = crate::eval::parse_with_options(text, bind_calls, align_sumif);
        let expression = parsed.map_err(|message| {
            // The C02 parser also has a hard expression-stack guard, which
            // can reject input before an AST is available for inspection.
            if message.starts_with("formula nesting exceeds ") {
                RecalcError::LimitExceeded {
                    kind: LimitKind::NestingDepth,
                    message,
                }
            } else {
                RecalcError::Syntax(message)
            }
        })?;
        let mut stack = vec![(&expression, 0)];
        let mut bytes = text.len();
        while let Some((node, depth)) = stack.pop() {
            bytes = bytes.saturating_add(size_of::<Expr>());
            match node {
                Expr::Call { args, .. } | Expr::Invoke { args, .. } => {
                    check(LimitKind::Arguments, args.len(), self.max_arguments)?;
                    check(LimitKind::NestingDepth, depth + 1, self.max_nesting_depth)?;
                    if let Expr::Invoke { callee, .. } = node {
                        stack.push((callee, depth + 1));
                    }
                    stack.extend(args.iter().map(|arg| (arg, depth + 1)));
                }
                Expr::Array { values, .. } => {
                    stack.extend(values.iter().map(|value| (value, depth)))
                }
                Expr::Unary { operand, .. }
                | Expr::Percent(operand)
                | Expr::ImplicitIntersect(operand) => stack.push((operand, depth)),
                Expr::Binary { left, right, .. } => {
                    stack.push((right, depth));
                    stack.push((left, depth));
                }
                Expr::Reference(reference) => match reference.shape {
                    RefShape::Cells {
                        start_row,
                        start_column,
                        end_row,
                        end_column,
                    } => self.check_grid(start_row.max(end_row), start_column.max(end_column))?,
                    RefShape::WholeColumns { start, end } => self.check_grid(0, start.max(end))?,
                    RefShape::WholeRows { start, end } => self.check_grid(start.max(end), 0)?,
                },
                Expr::SpillRef { row, column, .. } => self.check_grid(*row, *column)?,
                _ => {}
            }
        }
        Ok((expression, bytes))
    }
}

/// One-shot cancellation shared by all clones. No workbook lock is needed.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecalcTelemetry {
    pub elapsed: Duration,
    /// Evaluator invocations across all waves, including interrupted calls.
    pub evaluations: usize,
    /// Explicit cells scanned, dependency collector charges and evaluator work.
    pub work_units: usize,
    /// Estimated logical cell, AST, index, result and evaluation payloads.
    /// Excludes allocator overhead and is independent of process RSS.
    pub peak_estimated_bytes: usize,
    /// Explicit cells plus the largest single evaluation's materialized elements.
    pub peak_cells: usize,
    pub cancellation_reason: Option<CancelReason>,
}

#[derive(Debug)]
#[must_use]
pub struct RecalcOutcome {
    pub result: Result<RecalcReport, RecalcError>,
    pub telemetry: RecalcTelemetry,
}

impl Workbook {
    /// Strict, atomic full or incremental calculation. Syntax and cycle
    /// diagnostics also leave the previous caches intact. Cancellation is
    /// cooperative during graph construction, between bounded evaluator
    /// calls and during result staging, with a final check before publication.
    /// Publishing formula results invalidates chart snapshots. Refresh them
    /// with [Self::recalculate_incremental] before saving a charted workbook.
    pub fn recalculate_with_limits(
        &mut self,
        mode: RecalcMode,
        profile: &LimitProfile,
        cancel: &CancelToken,
    ) -> RecalcOutcome {
        self.recalculate_with_progress(mode, profile, cancel, |_| {})
    }

    /// Like [Self::recalculate_with_limits], with a synchronous checkpoint
    /// after each evaluation. The observer may cancel via a cloned token.
    pub fn recalculate_with_progress(
        &mut self,
        mode: RecalcMode,
        profile: &LimitProfile,
        cancel: &CancelToken,
        mut progress: impl FnMut(&RecalcTelemetry),
    ) -> RecalcOutcome {
        let mut run = RecalcRun {
            profile: Some(profile),
            cancel: Some(cancel),
            progress: Some(&mut progress),
            ..RecalcRun::default()
        };
        let result = recalc::run_controlled(self, mode, &mut run);
        // Chart projection is outside the controlled work budget. Withhold
        // old snapshots in the same exclusive borrow as formula publication.
        if result.as_ref().is_ok_and(|report| report.recalculated > 0) {
            self.invalidate_charts();
        }
        run.telemetry.elapsed = run.start.elapsed();
        if let Err(RecalcError::Cancelled(reason)) = &result {
            run.telemetry.cancellation_reason = Some(*reason);
        }
        RecalcOutcome {
            result,
            telemetry: run.telemetry,
        }
    }
}

pub(crate) struct RecalcRun<'a> {
    /// Comparison only. Never published as a spill, cache or diagnostic.
    pub(crate) comparison_shapes: Option<BTreeMap<CellLocation, (u32, u32)>>,
    // C02 and grid-edit dependency discovery retain their engine-only caps.
    profile: Option<&'a LimitProfile>,
    cancel: Option<&'a CancelToken>,
    progress: Option<&'a mut dyn FnMut(&RecalcTelemetry)>,
    start: Instant,
    telemetry: RecalcTelemetry,
    input_bytes: usize,
    cells: usize,
    graph_work: usize,
    index_bytes: usize,
}

impl Default for RecalcRun<'_> {
    fn default() -> Self {
        Self {
            comparison_shapes: None,
            profile: None,
            cancel: None,
            progress: None,
            start: Instant::now(),
            telemetry: RecalcTelemetry::default(),
            input_bytes: 0,
            cells: 0,
            graph_work: 0,
            index_bytes: 0,
        }
    }
}

impl RecalcRun<'_> {
    pub(crate) fn for_comparison() -> Self {
        Self {
            comparison_shapes: Some(BTreeMap::new()),
            ..Self::default()
        }
    }

    // Compatibility entry points still report cycles and syntax as cell
    // errors. The controlled API returns diagnostics without committing.
    pub(crate) fn strict(&self) -> bool {
        self.profile.is_some()
    }

    pub(crate) fn poll(&self) -> Result<(), RecalcError> {
        if self.cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(RecalcError::Cancelled(CancelReason::Requested));
        }
        if self
            .profile
            .and_then(|p| p.max_elapsed)
            .is_some_and(|limit| self.start.elapsed() >= limit)
        {
            return Err(RecalcError::Cancelled(CancelReason::Deadline));
        }
        Ok(())
    }

    pub(crate) fn work(&mut self, units: usize) -> Result<(), RecalcError> {
        if let Some(profile) = self.profile {
            self.telemetry.work_units = self.telemetry.work_units.saturating_add(units);
            check(
                LimitKind::WorkUnits,
                self.telemetry.work_units,
                profile.max_work_units,
            )?;
        }
        self.poll()
    }

    pub(crate) fn memory(&mut self, extra: usize) -> Result<(), RecalcError> {
        if let Some(profile) = self.profile {
            let bytes = self.input_bytes.saturating_add(extra);
            self.telemetry.peak_estimated_bytes = self.telemetry.peak_estimated_bytes.max(bytes);
            check(
                LimitKind::EstimatedBytes,
                bytes,
                profile.max_estimated_bytes,
            )?;
        }
        Ok(())
    }

    /// The collector counters are cumulative. Account for both directions
    /// of each edge and the node id in each reverse index entry.
    pub(crate) fn graph_checkpoint(
        &mut self,
        work: usize,
        edges: usize,
        reverse: usize,
    ) -> Result<(), RecalcError> {
        if self.strict() {
            let bytes = (2 * edges + reverse) * size_of::<usize>();
            self.input_bytes = self.input_bytes.saturating_add(bytes - self.index_bytes);
            self.index_bytes = bytes;
            let delta = work - self.graph_work;
            self.graph_work = work;
            self.work(delta)?;
            self.memory(0)?;
        }
        Ok(())
    }

    pub(crate) fn visit(&mut self, address: CellAddr, cell: &Cell) -> Result<(), RecalcError> {
        let Some(profile) = self.profile else {
            return Ok(());
        };
        self.work(1)?;
        profile.check_grid(address.row(), address.column())?;
        self.cells += 1;
        self.telemetry.peak_cells = self.cells;
        check(LimitKind::Cells, self.cells, profile.max_cells)?;
        let text_bytes = |value: &CellValue| match value {
            CellValue::Text(s) | CellValue::Error(s) => s.len(),
            _ => 0,
        };
        self.input_bytes = self
            .input_bytes
            .saturating_add(size_of::<Cell>())
            .saturating_add(text_bytes(&cell.value))
            .saturating_add(cell.cached.as_ref().map_or(0, text_bytes))
            .saturating_add(cell.formula.as_ref().map_or(0, String::len));
        self.memory(0)
    }

    pub(crate) fn parse(&mut self, text: &str) -> Result<Option<Expr>, RecalcError> {
        let Some(profile) = self.profile else {
            return Ok(parse_with_bindings(text, self.comparison_shapes.is_none()).ok());
        };
        self.poll()?;
        let (expr, bytes) = profile.parse(text)?;
        self.input_bytes = self.input_bytes.saturating_add(bytes);
        self.memory(0)?;
        Ok(Some(expr))
    }

    /// EvalBudget treats zero remaining as exhausted, so reserve a sentinel
    /// unit for inclusive caller limits without raising any engine hard cap.
    pub(crate) fn node_limits(&self, cache: usize, work: usize, elements: usize) -> (usize, usize) {
        let Some(profile) = self.profile else {
            return (work, elements);
        };
        let available = profile
            .max_estimated_bytes
            .saturating_sub(self.input_bytes)
            .saturating_sub(cache);
        (
            work.min(
                profile
                    .max_work_units
                    .saturating_sub(self.telemetry.work_units)
                    .saturating_add(1),
            ),
            elements.min((available / size_of::<Value>()).saturating_add(1)),
        )
    }

    pub(crate) fn evaluated(
        &mut self,
        work: usize,
        elements: usize,
        cache: usize,
        names: usize,
    ) -> Result<(), RecalcError> {
        if self.profile.is_some() {
            self.telemetry.evaluations += 1;
            self.telemetry.peak_cells = self
                .telemetry
                .peak_cells
                .max(self.cells.saturating_add(elements));
            let work_status = self.work(work);
            let memory_status = self.memory(
                cache
                    .saturating_add(names)
                    .saturating_add(elements.saturating_mul(size_of::<Value>())),
            );
            work_status?;
            memory_status?;
            if let Some(progress) = &mut self.progress {
                self.telemetry.elapsed = self.start.elapsed();
                progress(&self.telemetry);
                self.poll()?;
            }
        }
        Ok(())
    }

    pub(crate) fn check_spill(
        &self,
        anchor: CellAddr,
        rows: u32,
        columns: u32,
    ) -> Result<(), RecalcError> {
        if let Some(profile) = self.profile {
            profile.check_grid(
                anchor.row().saturating_add(rows.saturating_sub(1)),
                anchor.column().saturating_add(columns.saturating_sub(1)),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charts::{ChartDefinition, ChartRange, ChartSeries, ChartSource, SeriesName};
    use crate::{ExcelDate, VolatileContext};

    #[test]
    fn controlled_publication_withholds_stale_volatile_charts() -> crate::Result<()> {
        let mut book = Workbook::with_sheet_name("Data")?;
        let source = CellAddr::from_a1("B1")?;
        book.set_volatile_context(VolatileContext::fixed(ExcelDate::from_ymd(2024, 6, 15)?, 7))?;
        book.set_cell_value(0, CellAddr::from_a1("A1")?, CellValue::Number(1.0))?;
        book.set_formula(0, source, "RAND()")?;
        book.add_chart(ChartDefinition::new(
            "Samples",
            "Data",
            CellAddr::from_a1("D1")?,
            ChartSource::Ranges(vec![ChartSeries {
                name: SeriesName::Literal("Draw".into()),
                categories: ChartRange::parse("Data!A1")?,
                values: ChartRange::parse("Data!B1")?,
            }]),
        ))?;
        book.recalculate()?;
        let profile = LimitProfile::default();
        for mode in [RecalcMode::Incremental, RecalcMode::Full] {
            let previous = book.effective_value(0, source).cloned();
            let snapshot = book.charts()[0].current().cloned();
            assert!(snapshot.is_some());

            let cancel = CancelToken::new();
            let stopped =
                book.recalculate_with_progress(mode, &profile, &cancel, |_| cancel.cancel());
            assert_eq!(
                stopped.result,
                Err(RecalcError::Cancelled(CancelReason::Requested))
            );
            assert_eq!(book.effective_value(0, source), previous.as_ref());
            assert_eq!(book.charts()[0].current(), snapshot.as_ref());

            book.recalculate_with_limits(mode, &profile, &CancelToken::new())
                .result?;
            assert_ne!(book.effective_value(0, source), previous.as_ref());
            assert!(book.charts()[0].current().is_none());
            assert!(matches!(book.to_bytes(), Err(Error::Conflict(_))));
            book.recalculate_incremental()?;
            assert!(!book.to_bytes()?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn sumif_checks_both_original_and_aligned_grid_endpoints() -> crate::Result<()> {
        let profile = LimitProfile {
            max_rows: 2,
            max_columns: 3,
            ..LimitProfile::default()
        };
        profile.check_formula("=SUMIF(A1:A2,1,B1)")?;
        let token = CancelToken::new();
        for (formula, expected) in [
            ("=sUmIf(A1:A2,1,B1:B3)", LimitKind::Rows),
            (r#"=SUMIF(A1:A2,1,INDIRECT("B1:D2"))"#, LimitKind::Columns),
            ("=SUMIF(A1:A2,1,B2)", LimitKind::Rows),
        ] {
            assert!(matches!(
                profile.check_formula(formula),
                Err(RecalcError::LimitExceeded { kind, .. }) if kind == expected
            ));
            let mut book = Workbook::new();
            book.set_formula(0, CellAddr::from_a1("C1")?, formula)?;
            let refused = book.recalculate_with_limits(RecalcMode::Full, &profile, &token);
            assert!(matches!(
                refused.result,
                Err(RecalcError::LimitExceeded { kind, .. }) if kind == expected
            ));
            assert_eq!(refused.telemetry.evaluations, 0);
        }
        Ok(())
    }

    #[test]
    fn literal_indirect_checks_authored_calls_and_bound_grid() -> crate::Result<()> {
        let profile = LimitProfile {
            max_nesting_depth: 2,
            max_arguments: 2,
            max_rows: 1,
            ..LimitProfile::default()
        };
        let formula = r#"=SUM(iNdIrEcT("A1",))"#;
        profile.check_formula(formula)?;
        let mut book = Workbook::new();
        let target = CellAddr::from_a1("B1")?;
        book.set_cell_value(0, CellAddr::from_a1("A1")?, CellValue::Number(7.0))?;
        book.set_formula(0, target, formula)?;
        let token = CancelToken::new();
        for (limits, expected) in [
            (
                LimitProfile {
                    max_nesting_depth: 1,
                    ..profile
                },
                LimitKind::NestingDepth,
            ),
            (
                LimitProfile {
                    max_arguments: 1,
                    ..profile
                },
                LimitKind::Arguments,
            ),
        ] {
            assert!(matches!(
                limits.check_formula(formula),
                Err(RecalcError::LimitExceeded { kind, .. }) if kind == expected
            ));
            let refused = book.recalculate_with_limits(RecalcMode::Full, &limits, &token);
            assert!(matches!(
                refused.result,
                Err(RecalcError::LimitExceeded { kind, .. }) if kind == expected
            ));
            assert_eq!(refused.telemetry.evaluations, 0);
        }
        assert!(matches!(
            profile.check_formula(r#"=INDIRECT("A2")"#),
            Err(RecalcError::LimitExceeded {
                kind: LimitKind::Rows,
                ..
            })
        ));
        book.recalculate_with_limits(RecalcMode::Full, &profile, &token)
            .result?;
        assert_eq!(
            book.effective_value(0, target),
            Some(&CellValue::Number(7.0))
        );
        Ok(())
    }
}
