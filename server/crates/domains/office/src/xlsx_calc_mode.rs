//! C03 workbook calculation policy. The spreadsheet engine owns dependencies,
//! dirty propagation and workbook-order Gauss-Seidel sweeps. Office publishes
//! a calculation only when every circular component has converged.
#![forbid(unsafe_code)]

pub use setjoin_spreadsheet::{CalcMode, IterationSettings, MAX_ITERATIONS};
use setjoin_spreadsheet::{
    CellAddr, CellValue, Error, IterationDiagnostic, RecalcReport, Workbook,
};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq)]
pub enum CalcError {
    Engine(Error),
    CircularReference,
    IterationFailed(IterationDiagnostic),
    InvalidReport,
}

impl From<Error> for CalcError {
    fn from(error: Error) -> Self {
        Self::Engine(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalculationTarget {
    /// Includes structured references to ordinary worksheet tables.
    Formula,
    WhatIfDataTable,
}

#[derive(Debug, PartialEq)]
pub enum CacheState<'a> {
    Missing,
    Dirty(Option<&'a CellValue>),
    Clean(&'a CellValue),
}

pub struct CalculationController {
    workbook: Workbook,
}

impl CalculationController {
    /// Revalidate even a previously calculated workbook. Its last incremental
    /// report may omit an earlier failed cycle. Manual admission defers all work.
    pub fn new(mut workbook: Workbook) -> Result<Self, CalcError> {
        let mode = workbook.calc_mode();
        workbook.set_calc_mode(CalcMode::Manual)?;
        // Reapplying the settings invalidates every formula without evaluating it.
        workbook.set_iteration_settings(workbook.iteration_settings())?;
        workbook.set_calc_mode(mode)?;
        Self::checked(workbook)
    }

    pub fn workbook(&self) -> &Workbook {
        &self.workbook
    }

    /// The caller schedules what-if data table previews separately from formula
    /// calculation. Explicit refresh is available in every mode.
    pub fn calculates_on_edit(&self, target: CalculationTarget) -> bool {
        match target {
            CalculationTarget::Formula => self.workbook.calculates_on_edit(),
            CalculationTarget::WhatIfDataTable => self.workbook.calc_mode() == CalcMode::Automatic,
        }
    }

    /// A missing display value can still belong to a dirty formula.
    pub fn cache_state(&self, sheet: usize, address: CellAddr) -> CacheState<'_> {
        let value = self.workbook.effective_value(sheet, address);
        if self.workbook.is_stale(sheet, address) {
            CacheState::Dirty(value)
        } else {
            value.map_or(CacheState::Missing, CacheState::Clean)
        }
    }

    pub fn set_calc_mode(&mut self, mode: CalcMode) -> Result<(), CalcError> {
        self.edit(|book| book.set_calc_mode(mode))
    }

    /// The engine rejects counts outside 1..=MAX_ITERATIONS and negative or
    /// non-finite tolerances, including when iteration is disabled.
    pub fn set_iteration_settings(&mut self, settings: IterationSettings) -> Result<(), CalcError> {
        self.edit(|book| book.set_iteration_settings(settings))
    }

    pub fn set_cell_value(
        &mut self,
        sheet: usize,
        address: CellAddr,
        value: CellValue,
    ) -> Result<(), CalcError> {
        self.edit(|book| book.set_cell_value(sheet, address, value))
    }

    pub fn set_formula(
        &mut self,
        sheet: usize,
        address: CellAddr,
        formula: &str,
    ) -> Result<(), CalcError> {
        self.edit(|book| book.set_formula(sheet, address, formula))
    }

    pub fn calculate_now(&mut self) -> Result<RecalcReport, CalcError> {
        let mut candidate = self.workbook.clone();
        let report = candidate.calculate_now()?;
        check_report(&report, candidate.iteration_settings())?;
        self.workbook = candidate;
        Ok(report)
    }

    fn edit(
        &mut self,
        apply: impl FnOnce(&mut Workbook) -> Result<(), Error>,
    ) -> Result<(), CalcError> {
        let mut candidate = self.workbook.clone();
        apply(&mut candidate)?;
        *self = Self::checked(candidate)?;
        Ok(())
    }

    fn checked(workbook: Workbook) -> Result<Self, CalcError> {
        // In manual mode the last report predates any pending edits.
        if workbook.calculates_on_edit() {
            let report = workbook
                .last_recalc_report()
                .ok_or(CalcError::InvalidReport)?;
            check_report(report, workbook.iteration_settings())?;
        }
        Ok(Self { workbook })
    }
}

fn check_report(report: &RecalcReport, settings: IterationSettings) -> Result<(), CalcError> {
    if !settings.iterate && report.has_cycles() {
        return Err(CalcError::CircularReference);
    }

    // A residual cycle without a numeric sweep (e.g. a blocked dependency)
    // cannot be certified by another component's convergence.
    let mut pending: BTreeSet<_> = report.cycle_cells.iter().copied().collect();
    for component in &report.iterations {
        if !settings.iterate
            || component.cells.is_empty()
            || !(1..=settings.max_iterations).contains(&component.iterations_run)
            || component.cells.iter().any(|cell| !pending.remove(cell))
        {
            return Err(CalcError::InvalidReport);
        }
        if !component.converged || component.failure.is_some() {
            return Err(CalcError::IterationFailed(component.clone()));
        }
        let delta = component.max_delta_observed;
        if !delta.is_finite() || !(0.0..=settings.max_change).contains(&delta) {
            return Err(CalcError::InvalidReport);
        }
    }
    if !pending.is_empty() {
        return Err(CalcError::InvalidReport);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_spreadsheet::IterationFailure;

    fn settings(max_iterations: u32, max_change: f64) -> IterationSettings {
        IterationSettings {
            iterate: true,
            max_iterations,
            max_change,
        }
    }

    #[test]
    fn manual_tracks_stale_values_and_dependents() -> Result<(), CalcError> {
        let mut calc = CalculationController::new(Workbook::new())?;
        let input = CellAddr::from_a1("A1")?;
        let output = CellAddr::from_a1("B1")?;
        let downstream = CellAddr::from_a1("C1")?;
        assert!(calc.calculates_on_edit(CalculationTarget::Formula));
        assert!(calc.calculates_on_edit(CalculationTarget::WhatIfDataTable));
        calc.set_cell_value(0, input, CellValue::Number(2.0))?;
        calc.set_formula(0, output, "A1*2")?;
        assert_eq!(
            calc.cache_state(0, output),
            CacheState::Clean(&CellValue::Number(4.0))
        );

        calc.set_calc_mode(CalcMode::Manual)?;
        assert!(!calc.calculates_on_edit(CalculationTarget::Formula));
        assert!(!calc.calculates_on_edit(CalculationTarget::WhatIfDataTable));
        calc.set_formula(0, downstream, "B1+1")?;
        assert_eq!(calc.cache_state(0, downstream), CacheState::Dirty(None));
        calc.calculate_now()?;
        calc.set_cell_value(0, input, CellValue::Number(3.0))?;
        assert_eq!(
            calc.cache_state(0, output),
            CacheState::Dirty(Some(&CellValue::Number(4.0)))
        );
        assert_eq!(
            calc.cache_state(0, downstream),
            CacheState::Dirty(Some(&CellValue::Number(5.0)))
        );

        calc.set_calc_mode(CalcMode::AutomaticExceptTables)?;
        assert!(calc.calculates_on_edit(CalculationTarget::Formula));
        assert!(!calc.calculates_on_edit(CalculationTarget::WhatIfDataTable));
        assert_eq!(
            calc.cache_state(0, downstream),
            CacheState::Clean(&CellValue::Number(7.0))
        );
        calc.set_cell_value(0, input, CellValue::Number(4.0))?;
        assert_eq!(
            calc.cache_state(0, downstream),
            CacheState::Clean(&CellValue::Number(9.0))
        );
        Ok(())
    }

    #[test]
    fn disabled_cycle_rolls_back_automatic_edit_and_failed_mode_switch() -> Result<(), CalcError> {
        let mut calc = CalculationController::new(Workbook::new())?;
        let a = CellAddr::from_a1("A1")?;
        calc.set_formula(0, a, "7")?;
        assert_eq!(
            calc.set_formula(0, a, "A1+1"),
            Err(CalcError::CircularReference)
        );
        assert_eq!(
            calc.cache_state(0, a),
            CacheState::Clean(&CellValue::Number(7.0))
        );

        calc.set_calc_mode(CalcMode::Manual)?;
        calc.set_formula(0, a, "A1+1")?;
        assert_eq!(calc.calculate_now(), Err(CalcError::CircularReference));
        assert_eq!(
            calc.set_calc_mode(CalcMode::Automatic),
            Err(CalcError::CircularReference)
        );
        assert_eq!(calc.workbook().calc_mode(), CalcMode::Manual);
        assert_eq!(
            calc.cache_state(0, a),
            CacheState::Dirty(Some(&CellValue::Number(7.0)))
        );
        Ok(())
    }

    #[test]
    fn admission_rechecks_cycles_omitted_from_the_last_report() -> Result<(), CalcError> {
        let mut book = Workbook::new();
        book.set_formula(0, CellAddr::from_a1("A1")?, "A1+1")?;
        assert!(book.calculate_now()?.has_cycles());
        assert!(!book.calculate_now()?.has_cycles());
        assert!(matches!(
            CalculationController::new(book),
            Err(CalcError::CircularReference)
        ));
        Ok(())
    }

    #[test]
    fn gauss_seidel_accepts_max_change_on_last_sweep() -> Result<(), CalcError> {
        let mut calc = CalculationController::new(Workbook::new())?;
        let a = CellAddr::from_a1("A1")?;
        let b = CellAddr::from_a1("B1")?;
        let sum = CellAddr::from_a1("C1")?;
        calc.set_calc_mode(CalcMode::Manual)?;
        calc.set_iteration_settings(settings(3, 2.0))?;
        calc.set_formula(0, a, "(B1+8)/2")?;
        calc.set_formula(0, b, "A1+0")?;
        calc.set_formula(0, sum, "A1+B1")?;
        // C03 evaluates B from the new A in each sweep. (0,0) -> (4,4) -> (6,6).
        let early = calc.calculate_now()?;
        let [cycle] = early.iterations.as_slice() else {
            return Err(CalcError::InvalidReport);
        };
        assert_eq!(cycle.iterations_run, 2);
        assert_eq!(cycle.max_delta_observed, 2.0);
        assert_eq!(
            calc.cache_state(0, sum),
            CacheState::Clean(&CellValue::Number(12.0))
        );

        // (0,0) -> (-3,4) -> (1,6) -> (3,7). B alone meets the tolerance
        // on sweep two, but A still changes by four.
        calc.set_formula(0, a, "B1-3")?;
        calc.set_formula(0, b, "(A1+11)/2")?;
        let report = calc.calculate_now()?;
        let [cycle] = report.iterations.as_slice() else {
            return Err(CalcError::InvalidReport);
        };
        assert_eq!(cycle.iterations_run, 3);
        assert_eq!(cycle.max_delta_observed, 2.0);
        assert_eq!(
            calc.cache_state(0, a),
            CacheState::Clean(&CellValue::Number(3.0))
        );
        assert_eq!(
            calc.cache_state(0, b),
            CacheState::Clean(&CellValue::Number(7.0))
        );
        assert_eq!(
            calc.cache_state(0, sum),
            CacheState::Clean(&CellValue::Number(10.0))
        );
        calc.set_iteration_settings(settings(3, 2.0))?;
        assert_eq!(calc.calculate_now()?, report);
        Ok(())
    }

    #[test]
    fn failed_settings_change_preserves_converged_values() -> Result<(), CalcError> {
        let mut calc = CalculationController::new(Workbook::new())?;
        let a = CellAddr::from_a1("A1")?;
        let original = settings(4, 0.5);
        calc.set_iteration_settings(original)?;
        calc.set_formula(0, a, "(A1+8)/2")?;
        assert!(matches!(
            calc.set_iteration_settings(settings(4, 0.25)),
            Err(CalcError::IterationFailed(_))
        ));
        assert_eq!(
            calc.set_iteration_settings(IterationSettings::default()),
            Err(CalcError::CircularReference)
        );
        assert_eq!(calc.workbook().iteration_settings(), original);
        assert_eq!(
            calc.cache_state(0, a),
            CacheState::Clean(&CellValue::Number(7.5))
        );
        Ok(())
    }

    #[test]
    fn exhausted_or_nonnumeric_sweeps_never_publish_partial_results() -> Result<(), CalcError> {
        let mut calc = CalculationController::new(Workbook::new())?;
        let a = CellAddr::from_a1("A1")?;
        calc.set_calc_mode(CalcMode::Manual)?;
        calc.set_iteration_settings(settings(5, 0.0))?;
        calc.set_formula(0, a, "1-A1")?;
        let Err(CalcError::IterationFailed(limit)) = calc.calculate_now() else {
            return Err(CalcError::InvalidReport);
        };
        assert_eq!(limit.failure, Some(IterationFailure::IterationLimit));
        assert_eq!(limit.iterations_run, 5);
        assert_eq!(limit.max_delta_observed, 1.0);
        assert_eq!(calc.cache_state(0, a), CacheState::Dirty(None));
        calc.set_formula(0, a, "A1/0")?;
        let Err(CalcError::IterationFailed(nonnumeric)) = calc.calculate_now() else {
            return Err(CalcError::InvalidReport);
        };
        assert_eq!(nonnumeric.failure, Some(IterationFailure::NonNumericResult));
        assert_eq!(nonnumeric.iterations_run, 1);
        assert_eq!(calc.cache_state(0, a), CacheState::Dirty(None));
        Ok(())
    }

    #[test]
    fn rejects_incomplete_or_inconsistent_convergence_reports() -> Result<(), CalcError> {
        let mut book = Workbook::new();
        let limits = settings(1, 0.0);
        book.set_iteration_settings(limits)?;
        book.set_formula(0, CellAddr::from_a1("A1")?, "A1+0")?;
        let mut report = book.calculate_now()?;
        check_report(&report, limits)?;
        assert_eq!(report.iterations.len(), 1);
        for delta in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 0.1] {
            report.iterations[0].max_delta_observed = delta;
            assert_eq!(check_report(&report, limits), Err(CalcError::InvalidReport));
        }
        report.iterations[0].max_delta_observed = 0.0;
        report.iterations[0].iterations_run = 2;
        assert_eq!(check_report(&report, limits), Err(CalcError::InvalidReport));
        report.iterations.clear();
        assert_eq!(check_report(&report, limits), Err(CalcError::InvalidReport));
        Ok(())
    }

    #[test]
    fn rejects_invalid_limits_without_changing_settings() -> Result<(), CalcError> {
        let mut calc = CalculationController::new(Workbook::new())?;
        let valid = settings(MAX_ITERATIONS, 0.0);
        calc.set_iteration_settings(valid)?;
        for bad in [
            settings(0, 0.0),
            settings(MAX_ITERATIONS + 1, 0.0),
            settings(1, -1.0),
            settings(1, f64::NAN),
            settings(1, f64::INFINITY),
            settings(1, f64::NEG_INFINITY),
        ] {
            assert!(matches!(
                calc.set_iteration_settings(bad),
                Err(CalcError::Engine(Error::Invalid(_)))
            ));
            assert_eq!(calc.workbook().iteration_settings(), valid);
        }
        Ok(())
    }
}
