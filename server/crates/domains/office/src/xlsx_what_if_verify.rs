//! C13 Stage A. In-memory analysis over the spreadsheet engine's scratch
//! recalculations. Only an explicit session commit retains workbook edits.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub use setjoin_spreadsheet::whatif::{
    Axis, DataTable, Failure, GoalSeek, RunLimits, Scenario, ScenarioRow, Solution, Variable,
    MAX_INPUTS, MAX_ITERATIONS, MAX_OUTPUTS, MAX_SCENARIOS, MAX_TABLE_CELLS, MAX_WORK,
};
use setjoin_spreadsheet::{
    formula_audit::{AuditError, AuditLimits, DependencyGraph},
    whatif::{self, SolveOutcome},
    CellAddr, CellLocation, CellValue, Workbook,
};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidTable,
    OutOfBounds,
    CircularDependency,
    UnresolvedDependency,
    Audit(AuditError),
    Engine(Failure),
    InvalidGoal,
    /// No verified point within tolerance, including exhausted search budgets.
    NonConvergence,
}

impl From<Failure> for Error {
    fn from(error: Failure) -> Self {
        Self::Engine(error)
    }
}

fn check_limits(limits: &RunLimits) -> Result<(), Error> {
    if limits.cancel.is_cancelled() {
        return Err(Failure::Cancelled.into());
    }
    if limits.max_iterations > MAX_ITERATIONS || limits.max_work_units > MAX_WORK {
        return Err(Failure::LimitExceeded.into());
    }
    Ok(())
}

/// Preview a result rectangle starting at `origin` (excluding headers).
/// One axis varies down rows for one or more formulas. A second axis varies
/// across columns for exactly one formula. The destination is never written.
pub fn data_table(
    book: &Workbook,
    origin: CellLocation,
    rows: Axis<'_>,
    columns: Option<Axis<'_>>,
    outputs: &[CellLocation],
    limits: &RunLimits,
) -> Result<DataTable, Error> {
    check_limits(limits)?;
    let height = rows.values.len();
    let width = columns.map_or(outputs.len(), |axis| axis.values.len());
    if height == 0
        || width == 0
        || outputs.is_empty()
        || columns.is_some_and(|axis| axis.input == rows.input || outputs.len() != 1)
    {
        return Err(Error::InvalidTable);
    }
    let cells = height.checked_mul(width).ok_or(Failure::LimitExceeded)?;
    let trials = if columns.is_some() { cells } else { height };
    if outputs.len() > MAX_OUTPUTS || cells > MAX_TABLE_CELLS || trials > limits.max_iterations {
        return Err(Failure::LimitExceeded.into());
    }
    let top = origin.address.row();
    let left = origin.address.column();
    if book.sheet(origin.sheet_index).is_none()
        || height > (CellAddr::MAX_ROW - top + 1) as usize
        || width > (CellAddr::MAX_COLUMN - left + 1) as usize
    {
        return Err(Error::OutOfBounds);
    }
    let row_range = (top as usize)..(top as usize + height);
    let column_range = (left as usize)..(left as usize + width);
    let overlaps = |cell: CellLocation| {
        cell.sheet_index == origin.sheet_index
            && row_range.contains(&(cell.address.row() as usize))
            && column_range.contains(&(cell.address.column() as usize))
    };
    for axis in [Some(rows), columns].into_iter().flatten() {
        if overlaps(axis.input) || outputs.contains(&axis.input) {
            return Err(Error::CircularDependency);
        }
    }
    check_dependencies(book, outputs, overlaps)?;
    Ok(whatif::data_table(book, rows, columns, outputs, limits)?)
}

fn check_dependencies(
    book: &Workbook,
    outputs: &[CellLocation],
    overlaps: impl Fn(CellLocation) -> bool,
) -> Result<(), Error> {
    // Bound the audit scan itself, including unreferenced literal cells,
    // before the engine charges for the first scratch copy.
    const MAX_SHEETS: usize = 256;
    let limits = AuditLimits::default();
    if book.sheet_count() > MAX_SHEETS
        || book
            .sheets()
            .iter()
            .flat_map(|sheet| sheet.cells())
            .nth(limits.max_cells)
            .is_some()
    {
        return Err(Failure::LimitExceeded.into());
    }
    let graph = DependencyGraph::build(book, limits).map_err(Error::Audit)?;
    let order = graph.evaluation_order().map_err(|error| match error {
        AuditError::CircularReference(_) => Error::CircularDependency,
        other => Error::Audit(other),
    })?;
    // Walk consumers before precedents so shared subgraphs are visited once.
    // Referenced blanks matter too. Filling one could feed the table back
    // into its own formula even when the current workbook is acyclic.
    let mut needed: BTreeSet<_> = outputs.iter().copied().collect();
    for cell in order.into_iter().rev() {
        if needed.contains(&cell) {
            if graph.formula_info(cell).is_some_and(|info| info.unresolved) {
                return Err(Error::UnresolvedDependency);
            }
            needed.extend(graph.precedents(cell));
        }
    }
    for cell in needed {
        if overlaps(cell) {
            return Err(Error::CircularDependency);
        }
        if book.is_spilled_cell(cell.sheet_index, cell.address) {
            return Err(Error::UnresolvedDependency);
        }
    }
    Ok(())
}

/// An exclusive transaction over the engine's immutable Original scenario.
/// Dropping the session rolls back every apply and confirmation since open.
pub struct ScenarioManager<'a> {
    inner: whatif::ScenarioManager<'a>,
    committed: bool,
}

impl<'a> ScenarioManager<'a> {
    pub fn new(book: &'a mut Workbook, inputs: &[CellLocation]) -> Result<Self, Error> {
        Ok(Self {
            inner: whatif::ScenarioManager::new(book, inputs)?,
            committed: false,
        })
    }

    pub fn workbook(&self) -> &Workbook {
        self.inner.workbook()
    }

    pub fn list(&self) -> impl Iterator<Item = &Scenario> {
        self.inner.list()
    }

    pub fn create(&mut self, name: &str, values: &[CellValue]) -> Result<(), Error> {
        Ok(self.inner.create(name, values)?)
    }

    pub fn compare(
        &self,
        names: &[&str],
        outputs: &[CellLocation],
        limits: &RunLimits,
    ) -> Result<Vec<ScenarioRow<'_>>, Error> {
        Ok(self.inner.compare(names, outputs, limits)?)
    }

    pub fn apply(&mut self, name: &str, limits: &RunLimits) -> Result<(), Error> {
        Ok(self.inner.apply(name, limits)?)
    }

    /// Return a single-use proposal. The engine brackets a monotone target,
    /// bisects and recalculates the candidate under one shared work budget.
    /// Only the absolute output residual can establish convergence.
    pub fn goal_seek(&self, goal: GoalSeek, limits: &RunLimits) -> Result<Solution, Error> {
        check_limits(limits)?;
        let Variable {
            input,
            lower,
            upper,
        } = goal.variable;
        if !lower.is_finite()
            || !upper.is_finite()
            || lower > upper
            || !goal.target.is_finite()
            || !goal.tolerance.is_finite()
            || goal.tolerance <= 0.0
            || input == goal.output
        {
            return Err(Error::InvalidGoal);
        }
        let solution = match self.inner.goal_seek(goal, limits) {
            SolveOutcome::Solved(solution) => solution,
            SolveOutcome::Infeasible | SolveOutcome::LimitExceeded => {
                return Err(Error::NonConvergence)
            }
            SolveOutcome::Cancelled => return Err(Failure::Cancelled.into()),
            SolveOutcome::InvalidModel(reason) => return Err(Failure::InvalidModel(reason).into()),
        };
        let [(cell, value)] = solution.changes() else {
            return Err(Error::InvalidGoal);
        };
        let residual = (solution.value() - goal.target).abs();
        if *cell != input
            || !(lower..=upper).contains(value)
            || !residual.is_finite()
            || residual > goal.tolerance
        {
            return Err(Error::NonConvergence);
        }
        Ok(solution)
    }

    /// Reject cancelled, foreign or superseded proposals before staging.
    pub fn confirm(&mut self, solution: Solution) -> Result<(), Error> {
        Ok(self.inner.confirm(solution)?)
    }

    /// Restore the original workbook, including caches and undo history,
    /// without recalculating or consuming any remaining trial budget.
    pub fn rollback(&mut self) {
        self.inner.restore();
    }

    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for ScenarioManager<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.rollback();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CellValue::Number;

    fn at(address: &str) -> CellLocation {
        CellLocation {
            sheet_index: 0,
            address: CellAddr::from_a1(address).unwrap(),
        }
    }

    fn workbook(formula: &str) -> Workbook {
        let mut book = Workbook::new();
        book.set_cell_value(0, at("A1").address, Number(2.))
            .unwrap();
        book.set_cell_value(0, at("B1").address, Number(3.))
            .unwrap();
        book.set_formula(0, at("C1").address, formula).unwrap();
        book
    }

    fn axis<'a>(address: &str, values: &'a [CellValue]) -> Axis<'a> {
        Axis {
            input: at(address),
            values,
        }
    }

    #[test]
    fn one_and_two_input_tables_recalculate_in_row_order_without_writes() {
        let mut book = workbook("A1*B1");
        book.set_formula(0, at("D1").address, "C1+1").unwrap();
        let original = book.to_bytes().unwrap();
        let limits = RunLimits::default();
        let values = [Number(1.), Number(4.)];
        let rows = axis("A1", &values);
        let one = data_table(&book, at("E1"), rows, None, &[at("C1"), at("D1")], &limits).unwrap();
        let two = data_table(
            &book,
            at("XFC1048575"),
            rows,
            Some(axis("B1", &[Number(2.), Number(5.)])),
            &[at("D1")],
            &limits,
        )
        .unwrap();
        let results = |table: DataTable| {
            table
                .rows
                .into_iter()
                .map(|row| row.into_iter().map(|cell| cell.value).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            results(one),
            [[Number(3.), Number(4.)], [Number(12.), Number(13.)]]
        );
        assert_eq!(
            results(two),
            [[Number(3.), Number(6.)], [Number(9.), Number(21.)]]
        );
        assert_eq!(book.to_bytes().unwrap(), original);
    }

    #[test]
    fn tables_reject_non_finite_values_and_insufficient_or_excessive_budgets() {
        let book = workbook("A1+B1");
        let original = book.to_bytes().unwrap();
        let run = |values: &[CellValue], limits: &RunLimits| {
            data_table(
                &book,
                at("D1"),
                axis("A1", values),
                None,
                &[at("C1")],
                limits,
            )
        };
        assert!(run(&[Number(f64::INFINITY)], &RunLimits::default()).is_err());
        for limits in [
            RunLimits {
                max_iterations: 1,
                ..RunLimits::default()
            },
            RunLimits {
                max_iterations: MAX_ITERATIONS + 1,
                ..RunLimits::default()
            },
            RunLimits {
                max_work_units: MAX_WORK + 1,
                ..RunLimits::default()
            },
        ] {
            assert_eq!(
                run(&[Number(2.), Number(4.)], &limits),
                Err(Error::Engine(Failure::LimitExceeded))
            );
        }
        assert_eq!(book.to_bytes().unwrap(), original);
    }

    #[test]
    fn table_shape_limits_and_last_row_and_column_are_checked_before_trials() {
        let book = workbook("A1+B1");
        let values = [Number(1.), Number(2.)];
        let rows = axis("A1", &values);
        let cols = Some(axis("B1", &values));
        let out = [at("C1")];
        let run = |origin, rows, cols, outputs: &[CellLocation]| {
            data_table(&book, origin, rows, cols, outputs, &RunLimits::default())
        };
        let start = at("D2");
        assert_eq!(run(start, rows, None, &[]), Err(Error::InvalidTable));
        assert_eq!(
            run(start, axis("A1", &[]), None, &out),
            Err(Error::InvalidTable)
        );
        assert_eq!(
            run(start, rows, Some(axis("B1", &[])), &out),
            Err(Error::InvalidTable)
        );
        assert_eq!(run(start, rows, Some(rows), &out), Err(Error::InvalidTable));
        assert_eq!(
            run(start, rows, cols, &[at("C1"), at("D1")]),
            Err(Error::InvalidTable)
        );
        assert_eq!(
            run(at("D1048576"), rows, None, &out),
            Err(Error::OutOfBounds)
        );
        assert_eq!(run(at("XFD2"), rows, cols, &out), Err(Error::OutOfBounds));
        let too_many = vec![Number(1.); MAX_TABLE_CELLS / 2 + 1];
        assert_eq!(
            run(start, axis("A1", &too_many), cols, &out),
            Err(Error::Engine(Failure::LimitExceeded))
        );
        assert_eq!(
            run(start, rows, None, &[at("C1"); MAX_OUTPUTS + 1]),
            Err(Error::Engine(Failure::LimitExceeded))
        );
    }

    #[test]
    fn table_detects_aliases_existing_cycles_and_feedback_through_a_blank() {
        let values = [Number(1.), Number(2.)];
        let run = |book: &Workbook, origin, output| {
            data_table(
                book,
                origin,
                axis("A1", &values),
                Some(axis("B1", &values)),
                &[output],
                &RunLimits::default(),
            )
        };
        let mut book = workbook("A1+B1");
        for address in ["A1", "B1", "C1"] {
            assert_eq!(
                run(&book, at(address), at("C1")),
                Err(Error::CircularDependency)
            );
        }
        assert_eq!(
            run(&book, at("E1"), at("A1")),
            Err(Error::CircularDependency)
        );
        book.set_formula(0, at("C1").address, "A1+B1+D1").unwrap();
        for (formula, expected) in [
            ("SUM(F2:G3)", Error::CircularDependency),
            ("C1", Error::CircularDependency),
            (r#"INDIRECT("F2")"#, Error::UnresolvedDependency),
        ] {
            book.set_formula(0, at("D1").address, formula).unwrap();
            assert_eq!(run(&book, at("E1"), at("C1")), Err(expected));
        }
    }

    fn goal(target: f64) -> GoalSeek {
        GoalSeek {
            variable: Variable {
                input: at("A1"),
                lower: 0.,
                upper: 10.,
            },
            output: at("C1"),
            target,
            tolerance: 1e-9,
        }
    }

    #[test]
    fn goal_seek_verifies_recalculated_residual_and_requires_commit() {
        let mut book = workbook("100-A1^2");
        let original = book.to_bytes().unwrap();
        let mut manager = ScenarioManager::new(&mut book, &[at("A1")]).unwrap();
        let limits = RunLimits::default();
        let endpoint = manager.goal_seek(goal(100.), &limits).unwrap();
        manager.confirm(endpoint).unwrap();
        manager.rollback();
        assert_eq!(manager.workbook().to_bytes().unwrap(), original);
        let target = goal(91.);
        let proposal = manager.goal_seek(target, &limits).unwrap();
        assert!((proposal.value() - target.target).abs() <= target.tolerance);
        assert_eq!(
            manager.workbook().effective_value(0, at("A1").address),
            Some(&Number(2.))
        );
        let stale = manager.goal_seek(goal(100.), &limits).unwrap();
        manager.confirm(proposal).unwrap();
        assert!(manager.confirm(stale).is_err());
        manager.commit();
        assert!(
            matches!(book.effective_value(0, at("A1").address), Some(Number(x)) if (x-3.).abs() <= 1e-9)
        );
        assert!(
            matches!(book.effective_value(0, at("C1").address), Some(Number(y)) if (y-91.).abs() <= 1e-9)
        );
    }

    #[test]
    fn invalid_targets_bounds_and_tolerances_never_produce_a_proposal() {
        let mut book = workbook("A1*2");
        let manager = ScenarioManager::new(&mut book, &[at("A1")]).unwrap();
        let limits = RunLimits::default();
        for tolerance in [0., -1., f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let model = GoalSeek {
                tolerance,
                ..goal(4.)
            };
            assert_eq!(
                manager.goal_seek(model, &limits).unwrap_err(),
                Error::InvalidGoal
            );
        }
        for model in [
            goal(f64::NAN),
            goal(f64::INFINITY),
            GoalSeek {
                variable: Variable {
                    lower: f64::NEG_INFINITY,
                    ..goal(4.).variable
                },
                ..goal(4.)
            },
            GoalSeek {
                variable: Variable {
                    upper: -1.,
                    ..goal(4.).variable
                },
                ..goal(4.)
            },
        ] {
            assert_eq!(
                manager.goal_seek(model, &limits).unwrap_err(),
                Error::InvalidGoal
            );
        }
    }

    #[test]
    fn a_discontinuity_unreachable_target_or_exhausted_budget_is_not_a_solution() {
        for (formula, target, iterations) in [
            ("IF(A1<5,0,2)", 1., 128),
            ("A1*2", 21., 128),
            ("A1*2", 7., 6),
            // Even an exact endpoint needs a final verification trial.
            ("A1*2", 0., 5),
        ] {
            let mut book = workbook(formula);
            let original = book.to_bytes().unwrap();
            let manager = ScenarioManager::new(&mut book, &[at("A1")]).unwrap();
            let limits = RunLimits {
                max_iterations: iterations,
                ..RunLimits::default()
            };
            assert_eq!(
                manager.goal_seek(goal(target), &limits).unwrap_err(),
                Error::NonConvergence
            );
            assert_eq!(manager.workbook().to_bytes().unwrap(), original);
        }
    }

    #[test]
    fn failed_scenario_and_cancelled_confirmation_preserve_the_last_staged_values() {
        let mut book = workbook("B1/A1");
        book.save_undo_point("before");
        let original = book.to_bytes().unwrap();
        {
            let mut manager = ScenarioManager::new(&mut book, &[at("A1"), at("B1")]).unwrap();
            let limits = RunLimits::default();
            manager.create("High", &[Number(4.), Number(20.)]).unwrap();
            manager
                .create("Invalid", &[Number(0.), Number(99.)])
                .unwrap();
            let rows = manager
                .compare(&["Original", "High"], &[at("C1")], &limits)
                .unwrap();
            assert_eq!(rows[0].outputs[0].value, Number(1.5));
            assert_eq!(rows[1].outputs[0].value, Number(5.));
            assert_eq!(manager.workbook().to_bytes().unwrap(), original);
            manager.apply("high", &limits).unwrap();
            let staged = manager.workbook().to_bytes().unwrap();
            assert!(manager.apply("Invalid", &limits).is_err());
            assert_eq!(manager.workbook().to_bytes().unwrap(), staged);
            manager.rollback();
            assert_eq!(manager.workbook().to_bytes().unwrap(), original);
            manager.apply("High", &limits).unwrap();
            let model = GoalSeek {
                variable: Variable {
                    input: at("B1"),
                    ..goal(2.).variable
                },
                ..goal(2.)
            };
            let proposal = manager.goal_seek(model, &limits).unwrap();
            limits.cancel.cancel();
            assert_eq!(
                manager.confirm(proposal),
                Err(Error::Engine(Failure::Cancelled))
            );
            assert_eq!(manager.workbook().to_bytes().unwrap(), staged);
        }
        assert_eq!(book.to_bytes().unwrap(), original);
        assert_eq!(book.undo_depth(), 1);
    }

    #[test]
    fn scenario_names_values_and_counts_are_bounded() {
        let mut book = workbook("A1*2");
        let mut manager = ScenarioManager::new(&mut book, &[at("A1")]).unwrap();
        assert!(manager.create("ORIGINAL", &[Number(1.)]).is_err());
        assert!(manager.create("extra", &[Number(f64::NAN)]).is_err());
        assert!(manager.create("missing", &[]).is_err());
        for i in 0..MAX_SCENARIOS {
            manager.create(&format!("s{i}"), &[Number(1.)]).unwrap();
        }
        assert_eq!(manager.list().count(), MAX_SCENARIOS + 1);
        assert_eq!(
            manager.create("extra", &[Number(2.)]),
            Err(Error::Engine(Failure::LimitExceeded))
        );
    }
}
