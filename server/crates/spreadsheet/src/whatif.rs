//! In-memory what-if analysis. Only explicit scenario application,
//! confirmation and restoration can write through a ScenarioManager.

mod analysis;
mod solver;

pub use analysis::{describe, Summary, MAX_BINS, MAX_SAMPLES};
pub use solver::{
    Constraint, GoalSeek, Objective, Relation, Solution, SolveOutcome, Solver, Variable,
    MAX_CONSTRAINTS, MAX_VARIABLES,
};

use std::sync::Arc;

use crate::{
    CancelToken, CellLocation, CellValue, LimitProfile, RecalcError, RecalcMode, Workbook,
};

pub const MAX_SCENARIOS: usize = 64;
pub const MAX_INPUTS: usize = 32;
pub const MAX_OUTPUTS: usize = 32;
pub const MAX_TABLE_CELLS: usize = 4096;
pub const MAX_ITERATIONS: usize = 65_536;
pub const MAX_WORK: usize = 16_000_000;
const MAX_BOOK_CELLS: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    InvalidModel(&'static str),
    LimitExceeded,
    Cancelled,
    Infeasible,
}

use Failure::*;
type Result<T> = std::result::Result<T, Failure>;

#[derive(Debug, Clone)]
pub struct RunLimits {
    /// Counts scenario rows, table trials, formula samples and simplex pivots,
    /// including a final verification trial for a successful search.
    pub max_iterations: usize,
    /// Shared across the entire operation, including every full recalc.
    pub max_work_units: usize,
    pub cancel: CancelToken,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            max_iterations: MAX_ITERATIONS,
            max_work_units: MAX_WORK,
            cancel: CancelToken::new(),
        }
    }
}

fn check_cancel(token: &CancelToken) -> Result<()> {
    if token.is_cancelled() {
        return Err(Cancelled);
    }
    Ok(())
}

struct Budget<'a> {
    remaining: usize,
    iterations: usize,
    cancel: &'a CancelToken,
}

impl<'a> Budget<'a> {
    fn new(limits: &'a RunLimits) -> Result<Self> {
        check_cancel(&limits.cancel)?;
        if limits.max_iterations > MAX_ITERATIONS || limits.max_work_units > MAX_WORK {
            return Err(LimitExceeded);
        }
        Ok(Self {
            remaining: limits.max_work_units,
            iterations: limits.max_iterations,
            cancel: &limits.cancel,
        })
    }

    fn charge(&mut self, units: usize) -> Result<()> {
        check_cancel(self.cancel)?;
        self.remaining = self.remaining.checked_sub(units).ok_or(LimitExceeded)?;
        Ok(())
    }

    fn step(&mut self, cost: usize) -> Result<()> {
        self.iterations = self.iterations.checked_sub(1).ok_or(LimitExceeded)?;
        self.charge(cost)
    }

    fn scratch(&mut self, book: &Workbook) -> Result<Workbook> {
        bounded(book.sheet_count(), 256)?;
        for part in &book.extras {
            self.charge(part.data.len())?;
        }
        if let Some(xml) = &book.meta.defined_names {
            self.charge(xml.len())?;
        }
        for pivot in &book.meta.pivots {
            pivot.charge_copy(|units| self.charge(units))?;
        }
        for chart in book.charts() {
            use crate::charts::{ChartSource, SeriesName};
            let def = chart.definition();
            self.charge(1 + def.name.len() + def.sheet.len())?;
            match &def.source {
                ChartSource::Pivot(name) => self.charge(name.len())?,
                ChartSource::Ranges(series) => {
                    for entry in series {
                        let title = match &entry.name {
                            SeriesName::Literal(text) => text.len(),
                            SeriesName::Cell(range) => range.sheet.len(),
                        };
                        self.charge(
                            1 + title + entry.categories.sheet.len() + entry.values.sheet.len(),
                        )?;
                    }
                }
            }
        }
        for sheet in book.sheets() {
            let threads = sheet
                .threaded_comments()
                .values()
                .flat_map(|thread| std::iter::once(&thread.root).chain(&thread.replies));
            let notes = sheet.legacy_notes().values().map(|note| &note.body);
            for message in threads.chain(notes) {
                self.charge(
                    1 + message.author.len() + message.timestamp.len() + message.text.len(),
                )?;
            }
            let layout = &sheet.layout;
            for (name, xml) in layout
                .root_attrs
                .iter()
                .chain(&layout.before_data)
                .chain(&layout.after_data)
            {
                self.charge(name.len() + xml.len())?;
            }
        }
        for value in book.calc.spill.ghost_values.values() {
            self.charge(1 + text_bytes(value))?;
        }
        // Bound the copy before allocating it, even for an in-memory book
        // constructed without the package reader's admission limits.
        for (i, (_, cell)) in book.sheets().iter().flat_map(|s| s.cells()).enumerate() {
            bounded(i + 1, MAX_BOOK_CELLS)?;
            self.charge(1 + cell.formula.as_ref().map_or(0, String::len))?;
            for value in std::iter::once(&cell.value).chain(&cell.cached) {
                self.charge(text_bytes(value))?;
            }
        }
        Ok(book.clone_without_undo())
    }

    fn recalculate(&mut self, book: &mut Workbook) -> Result<()> {
        let profile = LimitProfile {
            max_work_units: self.remaining,
            max_cells: MAX_BOOK_CELLS,
            ..LimitProfile::default()
        };
        let run = book.recalculate_with_limits(RecalcMode::Full, &profile, self.cancel);
        run.result.map_err(|error| match error {
            RecalcError::Cancelled(_) => Cancelled,
            RecalcError::LimitExceeded { .. } => LimitExceeded,
            _ => InvalidModel("full calculation failed"),
        })?;
        self.charge(run.telemetry.work_units)
    }
}

fn bounded(len: usize, max: usize) -> Result<()> {
    if len == 0 {
        return Err(InvalidModel("empty selection"));
    }
    if len > max {
        return Err(LimitExceeded);
    }
    Ok(())
}

fn finite(value: f64) -> Result<f64> {
    if !value.is_finite() {
        return Err(InvalidModel("non-finite number"));
    }
    Ok(value)
}

fn input(book: &Workbook, at: CellLocation) -> Result<&CellValue> {
    let cell = book
        .cell(at.sheet_index, at.address)
        .ok_or(InvalidModel("missing input"))?;
    if cell.is_formula() || book.is_spilled_cell(at.sheet_index, at.address) {
        return Err(InvalidModel("formula or spill input"));
    }
    // Blank cells may be spill followers even before the first calculation.
    if matches!(cell.value, CellValue::Empty | CellValue::Error(_)) {
        return Err(InvalidModel("expected a populated input"));
    }
    // Custom validation expressions have their own evaluator budget.
    if book
        .data_validations(at.sheet_index)
        .iter()
        .any(|rule| rule.covers(at.address))
    {
        return Err(InvalidModel("input has worksheet validation rules"));
    }
    Ok(&cell.value)
}

fn check_value(value: &CellValue) -> Result<()> {
    if matches!(value, CellValue::Empty | CellValue::Error(_))
        || text_bytes(value) > 3 * crate::MAX_TEXT_UNITS
        || value.validate().is_err()
    {
        return Err(InvalidModel("invalid input value"));
    }
    Ok(())
}

fn text_bytes(value: &CellValue) -> usize {
    if let CellValue::Text(text) | CellValue::Error(text) = value {
        return text.len();
    }
    0
}

fn formula(book: &Workbook, at: CellLocation) -> Result<&str> {
    book.cell(at.sheet_index, at.address)
        .and_then(|cell| cell.formula.as_deref())
        .ok_or(InvalidModel("expected a formula output"))
}

fn write(book: &mut Workbook, at: CellLocation, value: &CellValue) -> Result<()> {
    book.stage_cell_value(at.sheet_index, at.address, value.clone())
        .map_err(|_| InvalidModel("cannot set input"))
}

// Only invoked on a successfully recalculated candidate. Previews can
// display worksheet errors, but an errored trial cannot be committed.
fn verify_candidate(trial: &Workbook) -> Result<()> {
    if trial
        .calc
        .spill
        .ghost_values
        .values()
        .any(|v| matches!(v, CellValue::Error(_)))
    {
        return Err(InvalidModel("calculated spill contains errors"));
    }
    for (_, cell) in trial.sheets().iter().flat_map(|sheet| sheet.cells()) {
        if cell.is_formula() && matches!(cell.cached, None | Some(CellValue::Error(_))) {
            return Err(InvalidModel("calculated workbook contains errors"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResultCell {
    pub source: CellLocation,
    pub formula: Arc<str>,
    pub value: CellValue,
}

// Share formula text across rows and charge retained variable-sized results.
struct Outputs(Vec<(CellLocation, Arc<str>)>);

impl Outputs {
    fn new(book: &Workbook, locations: &[CellLocation]) -> Result<Self> {
        bounded(locations.len(), MAX_OUTPUTS)?;
        let mut columns = Vec::new();
        for &at in locations {
            columns.push((at, Arc::from(formula(book, at)?)));
        }
        Ok(Self(columns))
    }

    fn read(&self, calculated: &Workbook, budget: &mut Budget<'_>) -> Result<Vec<ResultCell>> {
        self.0
            .iter()
            .map(|(at, formula)| {
                let value = calculated
                    .effective_value(at.sheet_index, at.address)
                    .ok_or(InvalidModel("missing calculated value"))?;
                budget.charge(text_bytes(value))?;
                Ok(ResultCell {
                    source: *at,
                    formula: formula.clone(),
                    value: value.clone(),
                })
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Axis<'a> {
    pub input: CellLocation,
    pub values: &'a [CellValue],
}

/// Rows vary the first input. Columns select output formulas in a one-input
/// table or values of the second input for a single formula in a two-input table.
#[derive(Debug, PartialEq)]
pub struct DataTable {
    pub rows: Vec<Vec<ResultCell>>,
}

pub fn data_table(
    book: &Workbook,
    rows: Axis<'_>,
    columns: Option<Axis<'_>>,
    outputs: &[CellLocation],
    limits: &RunLimits,
) -> Result<DataTable> {
    let mut budget = Budget::new(limits)?;
    let formulas = Outputs::new(book, outputs)?;
    if let Some(axis) = columns {
        if axis.input == rows.input || outputs.len() != 1 {
            return Err(InvalidModel(
                "two inputs require distinct cells and one output",
            ));
        }
    }
    let width = columns.map_or(outputs.len(), |axis| axis.values.len());
    bounded(width.saturating_mul(rows.values.len()), MAX_TABLE_CELLS)?;
    for axis in [Some(rows), columns].into_iter().flatten() {
        input(book, axis.input)?;
        for value in axis.values {
            budget.charge(text_bytes(value))?;
            check_value(value)?;
        }
    }
    let mut trial = budget.scratch(book)?;
    let mut grid = Vec::new();
    for row in rows.values {
        let mut results = Vec::new();
        write(&mut trial, rows.input, row)?;
        for index in 0..columns.map_or(1, |axis| axis.values.len()) {
            budget.step(1)?;
            if let Some(axis) = columns {
                budget.charge(text_bytes(&axis.values[index]))?;
                write(&mut trial, axis.input, &axis.values[index])?;
            }
            budget.recalculate(&mut trial)?;
            results.extend(formulas.read(&trial, &mut budget)?);
        }
        grid.push(results);
    }
    Ok(DataTable { rows: grid })
}

#[derive(Debug, Clone, PartialEq)]
pub struct Scenario {
    pub name: String,
    /// Positional values in the manager's changing-cell order.
    pub values: Vec<CellValue>,
}

#[derive(Debug, PartialEq)]
pub struct ScenarioRow<'a> {
    pub scenario: &'a Scenario,
    pub outputs: Vec<ResultCell>,
}

/// Exclusive access keeps sheet indexes stable and prevents external edits
/// between preview and confirmation. Dropping the manager keeps the last commit.
pub struct ScenarioManager<'a> {
    live: &'a mut Workbook,
    original: Option<Workbook>,
    inputs: Vec<CellLocation>,
    baseline: Scenario,
    scenarios: Vec<Scenario>,
    revision: Arc<()>,
}

impl<'a> ScenarioManager<'a> {
    pub fn new(book: &'a mut Workbook, inputs: &[CellLocation]) -> Result<Self> {
        bounded(inputs.len(), MAX_INPUTS)?;
        let mut values = Vec::new();
        for (i, &at) in inputs.iter().enumerate() {
            if inputs[..i].contains(&at) {
                return Err(InvalidModel("duplicate changing cell"));
            }
            values.push(input(book, at)?.clone());
        }
        Ok(Self {
            live: book,
            original: None,
            inputs: inputs.to_vec(),
            baseline: Scenario {
                name: "Original".into(),
                values,
            },
            scenarios: Vec::new(),
            revision: Arc::new(()),
        })
    }

    pub fn workbook(&self) -> &Workbook {
        self.live
    }

    pub fn changing_cells(&self) -> &[CellLocation] {
        &self.inputs
    }

    pub fn list(&self) -> impl Iterator<Item = &Scenario> {
        std::iter::once(&self.baseline).chain(&self.scenarios)
    }

    fn find(&self, name: &str) -> Option<&Scenario> {
        if name.len() > 128 {
            return None;
        }
        self.list()
            .find(|s| crate::formula::sheet_names_equal(&s.name, name))
    }

    pub fn validate(&self, name: &str, values: &[CellValue]) -> Result<()> {
        if name.len() > 128
            || name.is_empty()
            || name.trim() != name
            || name.chars().any(char::is_control)
            || self.find(name).is_some()
        {
            return Err(InvalidModel("invalid or duplicate scenario name"));
        }
        if values.len() != self.inputs.len() {
            return Err(InvalidModel("one value required per changing cell"));
        }
        for value in values {
            check_value(value)?;
        }
        Ok(())
    }

    pub fn create(&mut self, name: &str, values: &[CellValue]) -> Result<()> {
        bounded(self.scenarios.len() + 1, MAX_SCENARIOS)?;
        self.validate(name, values)?;
        self.scenarios.push(Scenario {
            name: name.into(),
            values: values.to_vec(),
        });
        Ok(())
    }

    fn stage(&self, scenario: &Scenario, budget: &mut Budget<'_>) -> Result<Workbook> {
        budget.step(self.inputs.len())?;
        let mut trial = budget.scratch(self.original.as_ref().unwrap_or(self.live))?;
        for (&at, value) in self.inputs.iter().zip(&scenario.values) {
            budget.charge(text_bytes(value))?;
            write(&mut trial, at, value)?;
        }
        budget.recalculate(&mut trial)?;
        Ok(trial)
    }

    /// Select one name for a preview or several for a side-by-side comparison.
    pub fn compare(
        &self,
        names: &[&str],
        outputs: &[CellLocation],
        limits: &RunLimits,
    ) -> Result<Vec<ScenarioRow<'_>>> {
        bounded(names.len(), MAX_SCENARIOS + 1)?;
        let mut budget = Budget::new(limits)?;
        let formulas = Outputs::new(self.live, outputs)?;
        names
            .iter()
            .map(|name| {
                let scenario = self.find(name).ok_or(InvalidModel("unknown scenario"))?;
                let trial = self.stage(scenario, &mut budget)?;
                Ok(ScenarioRow {
                    scenario,
                    outputs: formulas.read(&trial, &mut budget)?,
                })
            })
            .collect()
    }

    pub fn apply(&mut self, name: &str, limits: &RunLimits) -> Result<()> {
        let mut budget = Budget::new(limits)?;
        let scenario = self.find(name).ok_or(InvalidModel("unknown scenario"))?;
        let trial = self.stage(scenario, &mut budget)?;
        verify_candidate(&trial)?;
        self.publish(trial, budget.cancel)
    }

    fn publish(&mut self, mut trial: Workbook, cancel: &CancelToken) -> Result<()> {
        check_cancel(cancel)?;
        trial.undo = std::mem::take(&mut self.live.undo);
        let previous = std::mem::replace(self.live, trial);
        if self.original.is_none() {
            self.original = Some(previous);
        }
        self.revision = Arc::new(());
        Ok(())
    }

    /// Restore the exact original workbook, including styles and dirty state.
    /// This needs neither a successful calculation nor a fresh work budget.
    pub fn restore(&mut self) {
        if let Some(mut original) = self.original.take() {
            original.undo = std::mem::take(&mut self.live.undo);
            *self.live = original;
            self.revision = Arc::new(());
        }
    }
}
