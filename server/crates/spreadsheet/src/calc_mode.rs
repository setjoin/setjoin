//! Workbook calculation policy, reproducible volatile inputs and bounded iteration.

use std::collections::BTreeSet;

use crate::{CellAddr, CellLocation, CellValue, Error, ExcelDate, RecalcReport, Result, Workbook};

pub const MAX_ITERATIONS: u32 = 10_000;
pub const MAX_ITERATION_CELLS: usize = 1_024;
pub(crate) const MAX_CALC_PR_BYTES: usize = 65_536;
pub(crate) const MAX_ITERATION_EVALUATIONS: usize = 1_000_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CalcMode {
    #[default]
    Automatic,
    Manual,
    /// Excel what-if data tables are outside the supported formula profile.
    AutomaticExceptTables,
}

impl CalcMode {
    pub(crate) fn xml(self) -> &'static str {
        match self {
            Self::Automatic => "auto",
            Self::Manual => "manual",
            Self::AutomaticExceptTables => "autoNoTable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IterationSettings {
    pub iterate: bool,
    pub max_iterations: u32,
    pub max_change: f64,
}

impl Default for IterationSettings {
    fn default() -> Self {
        Self {
            iterate: false,
            max_iterations: 100,
            max_change: 0.001,
        }
    }
}

impl IterationSettings {
    pub(crate) fn validate(self) -> Result<()> {
        if !(1..=MAX_ITERATIONS).contains(&self.max_iterations) {
            return Err(Error::Invalid(format!(
                "iterateCount must be in 1..={MAX_ITERATIONS}"
            )));
        }
        if !self.max_change.is_finite() || self.max_change < 0.0 {
            return Err(Error::Invalid(
                "iterateDelta must be finite and nonnegative".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IterationFailure {
    IterationLimit,
    NonNumericResult,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IterationDiagnostic {
    pub cells: Vec<CellLocation>,
    pub iterations_run: u32,
    /// Maximum absolute change across members in the last completed sweep.
    pub max_delta_observed: f64,
    pub converged: bool,
    pub failure: Option<IterationFailure>,
}

/// A fixed Excel calendar instant and a replayable random stream. The default
/// samples UTC once per calculation. Neither seed nor clock is saved to XLSX.
#[derive(Clone, Copy, Debug, Default)]
pub struct VolatileContext {
    fixed: Option<ExcelDate>,
    seed: u64,
}

impl VolatileContext {
    pub fn fixed(now: ExcelDate, seed: u64) -> Self {
        Self {
            fixed: Some(now),
            seed,
        }
    }
}

impl Workbook {
    /// OOXML defaults to automatic. Explicitly selecting an automatic mode
    /// also enables immediate evaluation for the batch editing API.
    pub fn calc_mode(&self) -> CalcMode {
        self.calc.mode.unwrap_or_default()
    }

    pub fn set_calc_mode(&mut self, mode: CalcMode) -> Result<()> {
        let was_manual = self.calc_mode() == CalcMode::Manual;
        if mode == CalcMode::Manual {
            self.calc.mode = Some(CalcMode::Manual);
            if !was_manual {
                self.calc.sheet_layout_changed = true;
            }
            return Ok(());
        }
        // INFO("recalc") must see the new policy during evaluation. Only
        // publish the mode, caches and chart projections together on success.
        let mut candidate = self.clone_without_undo();
        candidate.calc.mode = Some(mode);
        candidate.calc.sheet_layout_changed |= was_manual;
        candidate.recalculate_incremental()?;
        candidate.undo = std::mem::take(&mut self.undo);
        *self = candidate;
        Ok(())
    }

    /// The last successful calculation, including calculations triggered by
    /// edits or mode changes. Locations refer to the workbook at that time.
    pub fn last_recalc_report(&self) -> Option<&RecalcReport> {
        self.calc.last_report.as_ref()
    }

    pub fn iteration_settings(&self) -> IterationSettings {
        self.calc.iteration.unwrap_or_default()
    }

    pub fn set_iteration_settings(&mut self, settings: IterationSettings) -> Result<()> {
        settings.validate()?;
        let previous = self.calc.iteration.replace(settings);
        if let Err(error) = self.invalidate_calculation() {
            self.calc.iteration = previous;
            return Err(error);
        }
        Ok(())
    }

    pub fn set_volatile_context(&mut self, context: VolatileContext) -> Result<()> {
        let previous = std::mem::replace(&mut self.calc.local_clock, context.fixed);
        let seed = std::mem::replace(
            &mut self.calc.random_seed,
            context.fixed.map(|_| context.seed),
        );
        if let Err(error) = self.invalidate_calculation() {
            self.calc.local_clock = previous;
            self.calc.random_seed = seed;
            return Err(error);
        }
        Ok(())
    }

    fn invalidate_calculation(&mut self) -> Result<()> {
        let old = self.calc.dirty_all;
        self.calc.dirty_all = true;
        if let Err(error) = self.after_edit() {
            self.calc.dirty_all = old;
            return Err(error);
        }
        self.full_calc_on_load = true;
        Ok(())
    }

    /// Whether cell edits trigger immediate calculation. This is false in
    /// manual mode and in the original batch API with no explicit calcMode.
    pub fn calculates_on_edit(&self) -> bool {
        matches!(
            self.calc.mode,
            Some(CalcMode::Automatic | CalcMode::AutomaticExceptTables)
        )
    }

    /// Stage one user operation as a batch. Nested edits (e.g. calculated
    /// columns) must neither consume multiple random generations nor publish
    /// a half-edited workbook if evaluation hits a limit.
    pub(crate) fn automatic_edit<T>(
        &mut self,
        edit: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let mut candidate = self.clone_without_undo();
        candidate.calc.mode = None;
        let outcome = edit(&mut candidate)?;
        candidate.calc.mode = self.calc.mode;
        candidate.recalculate_incremental()?;
        candidate.undo = std::mem::take(&mut self.undo);
        *self = candidate;
        Ok(outcome)
    }

    pub(crate) fn after_edit(&mut self) -> Result<()> {
        if self.calculates_on_edit() {
            self.recalculate_incremental()?;
        }
        Ok(())
    }

    pub fn calculate_now(&mut self) -> Result<RecalcReport> {
        self.recalculate_incremental()
    }

    pub fn date1904(&self) -> bool {
        self.date_1904()
    }

    /// Choose the date base before authoring cells, avoiding an implicit
    /// conversion of existing serials, numeric constants and cached dates.
    pub fn with_date1904() -> Self {
        Self::with_date_system(crate::DateSystem::Excel1904)
    }

    /// Includes imported, unverified caches and stale spill followers.
    pub fn dirty_cells(&self) -> Result<BTreeSet<CellLocation>> {
        crate::recalc::stale_cells(self)
    }

    /// Fail closed if a graph limit prevents proving a value fresh.
    pub fn is_stale(&self, sheet_index: usize, address: CellAddr) -> bool {
        match self.dirty_cells() {
            Ok(cells) => cells.contains(&CellLocation {
                sheet_index,
                address,
            }),
            Err(_) => true,
        }
    }
}

/// Iterative DFS (Kosaraju) over consumer edges, then dependency edges.
/// The resulting components are in prerequisite-first order. No recursive
/// descent even for an adversarial chain leading into a cycle.
pub(crate) fn components(
    dirty: &BTreeSet<usize>,
    forward: &[Vec<usize>],
    dependents: &[Vec<usize>],
    extra_forward: &[BTreeSet<usize>],
    extra_dependents: &[BTreeSet<usize>],
) -> Result<Vec<Vec<usize>>> {
    let mut seen = vec![false; forward.len()];
    let mut finish = Vec::with_capacity(dirty.len());
    let mut stack = Vec::new();
    for &root in dirty {
        stack.push((root, false));
        while let Some((id, exit)) = stack.pop() {
            if exit {
                finish.push(id);
            } else if !seen[id] {
                seen[id] = true;
                stack.push((id, true));
                for &next in dependents[id].iter().chain(&extra_dependents[id]) {
                    if !seen[next] && dirty.contains(&next) {
                        stack.push((next, false));
                    }
                }
            }
        }
    }
    let mut ordered = Vec::new();
    let mut pending = Vec::new();
    for root in finish.into_iter().rev() {
        if !seen[root] {
            continue;
        }
        let mut members = Vec::new();
        pending.push(root);
        seen[root] = false;
        while let Some(id) = pending.pop() {
            members.push(id);
            if members.len() > MAX_ITERATION_CELLS {
                return Err(Error::LimitExceeded("iteration component too large".into()));
            }
            for &next in forward[id].iter().chain(&extra_forward[id]) {
                if seen[next] {
                    pending.push(next);
                    seen[next] = false;
                }
            }
        }
        members.sort_unstable();
        ordered.push(members);
    }
    Ok(ordered)
}

/// Sweep in workbook order. Each member sees earlier updates in this sweep
/// and the previous values of later members. Only the caller's calculation
/// overlay may supply starting values, never unverified XLSX display caches.
pub(crate) fn iterate(
    cells: Vec<CellLocation>,
    settings: IterationSettings,
    remaining: &mut usize,
    overlay: &mut crate::eval::ResultOverlay,
    mut evaluate: impl FnMut(
        usize,
        &crate::eval::ResultOverlay,
    ) -> std::result::Result<CellValue, crate::RecalcError>,
) -> std::result::Result<IterationDiagnostic, crate::RecalcError> {
    let key = |cell: &CellLocation| (cell.sheet_index, cell.address);
    for cell in &cells {
        let seed = overlay.entry(key(cell)).or_insert(CellValue::Number(0.0));
        if !matches!(seed, CellValue::Number(n) if n.is_finite()) {
            *seed = CellValue::Number(0.0);
        }
    }
    let mut diagnostic = IterationDiagnostic {
        cells,
        iterations_run: 0,
        max_delta_observed: 0.0,
        converged: false,
        failure: Some(IterationFailure::IterationLimit),
    };
    for sweep in 1..=settings.max_iterations {
        *remaining = remaining
            .checked_sub(diagnostic.cells.len())
            .ok_or_else(|| Error::LimitExceeded("iteration evaluation budget exhausted".into()))?;
        let mut delta = 0.0_f64;
        for (index, cell) in diagnostic.cells.iter().enumerate() {
            let value = evaluate(index, overlay)?;
            match (&overlay[&key(cell)], &value) {
                (CellValue::Number(old), CellValue::Number(new)) => {
                    delta = delta.max((new - old).abs());
                }
                _ => {
                    delta = f64::INFINITY;
                    diagnostic.failure = Some(IterationFailure::NonNumericResult);
                }
            }
            overlay.insert(key(cell), value);
        }
        diagnostic.iterations_run = sweep;
        diagnostic.max_delta_observed = delta;
        if delta <= settings.max_change {
            diagnostic.converged = true;
            diagnostic.failure = None;
            break;
        }
        if diagnostic.failure == Some(IterationFailure::NonNumericResult) {
            break;
        }
    }
    Ok(diagnostic)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_and_manual_modes_track_cell_format_dependencies() -> Result<()> {
        let mut book = Workbook::new();
        let input = CellAddr::new(1, 1)?;
        let output = CellAddr::new(1, 2)?;
        book.set_calc_mode(CalcMode::Automatic)?;
        book.set_formula(0, output, r#"CELL("format",A1)"#)?;
        book.set_number_format(0, input, "0.00%")?;
        assert_eq!(
            book.effective_value(0, output),
            Some(&CellValue::Text("P2".into()))
        );
        assert!(!book.is_stale(0, output));
        book.set_calc_mode(CalcMode::Manual)?;
        book.set_number_format(0, input, "0.00")?;
        assert!(book.is_stale(0, output));
        assert_eq!(
            book.effective_value(0, output),
            Some(&CellValue::Text("P2".into()))
        );
        book.calculate_now()?;
        assert_eq!(
            book.effective_value(0, output),
            Some(&CellValue::Text("F2".into()))
        );
        Ok(())
    }

    #[test]
    fn epoch_edits_keep_serials_and_refresh_calendar_formulas() -> Result<()> {
        let mut book = Workbook::with_date1904();
        let input = CellAddr::new(1, 1)?;
        let output = CellAddr::new(1, 2)?;
        book.set_cell_value(0, input, CellValue::Date(ExcelDate::from_serial(1.0)?))?;
        book.set_calc_mode(CalcMode::Automatic)?;
        book.set_formula(0, output, "YEAR(A1)")?;
        for (epoch, year) in [(true, 1904), (false, 1900), (true, 1904)] {
            book.set_date_1904(epoch)?;
            let Some(CellValue::Date(date)) = book.effective_value(0, input) else {
                return Err(Error::Invalid("missing date".into()));
            };
            assert_eq!(date.serial(), 1.0);
            assert_eq!(date.to_ymd().map(|d| d.0), Some(year));
            assert_eq!(
                book.effective_value(0, output),
                Some(&CellValue::Number(f64::from(year)))
            );
        }
        Ok(())
    }

    #[test]
    fn complementary_cycle_converges_in_workbook_order() -> Result<()> {
        let mut book = Workbook::new();
        let a = CellAddr::new(1, 1)?;
        let b = CellAddr::new(1, 2)?;
        let sum = CellAddr::new(1, 3)?;
        book.set_iteration_settings(IterationSettings {
            iterate: true,
            ..Default::default()
        })?;
        book.set_formula(0, a, "1-B1")?;
        book.set_formula(0, b, "1-A1")?;
        book.set_formula(0, sum, "A1+B1")?;

        let report = book.recalculate()?;
        assert_eq!(report.iterations.len(), 1);
        let cycle = &report.iterations[0];
        assert_eq!(cycle.iterations_run, 2);
        assert_eq!(cycle.max_delta_observed, 0.0);
        assert!(cycle.converged);
        assert_eq!(cycle.failure, None);
        assert_eq!(book.effective_value(0, a), Some(&CellValue::Number(1.0)));
        assert_eq!(book.effective_value(0, b), Some(&CellValue::Number(0.0)));
        assert_eq!(book.effective_value(0, sum), Some(&CellValue::Number(1.0)));

        // Trusting the saved pair as a seed would converge in just one sweep.
        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(reopened.recalculate()?.iterations, report.iterations);
        Ok(())
    }

    #[test]
    fn single_sweep_continues_from_numeric_overlay_values() -> Result<()> {
        let cell = CellLocation {
            sheet_index: 0,
            address: CellAddr::new(1, 1)?,
        };
        let key = (cell.sheet_index, cell.address);
        let settings = IterationSettings {
            iterate: true,
            max_iterations: 1,
            ..Default::default()
        };
        let mut overlay = crate::eval::ResultOverlay::new();
        let mut remaining = 2;
        for expected in [1.0, 2.0] {
            let diagnostic = iterate(
                vec![cell],
                settings,
                &mut remaining,
                &mut overlay,
                |_, values| {
                    assert_eq!(values[&key], CellValue::Number(expected - 1.0));
                    Ok(CellValue::Number(expected))
                },
            )?;
            assert_eq!(overlay[&key], CellValue::Number(expected));
            assert_eq!(diagnostic.max_delta_observed, 1.0);
            assert_eq!(diagnostic.failure, Some(IterationFailure::IterationLimit));
        }
        Ok(())
    }

    #[test]
    fn iteration_budget_is_shared_across_components() -> Result<()> {
        let mut overlay = crate::eval::ResultOverlay::new();
        let mut remaining = 1;
        for row in 1..=2 {
            let cells = vec![CellLocation {
                sheet_index: 0,
                address: CellAddr::new(row, 1)?,
            }];
            let result = iterate(
                cells,
                IterationSettings {
                    iterate: true,
                    ..Default::default()
                },
                &mut remaining,
                &mut overlay,
                |_, _| Ok(CellValue::Number(0.0)),
            );
            if row == 1 {
                assert!(result?.converged);
            } else {
                assert!(matches!(
                    result,
                    Err(crate::RecalcError::LimitExceeded { .. })
                ));
            }
        }
        Ok(())
    }
}
