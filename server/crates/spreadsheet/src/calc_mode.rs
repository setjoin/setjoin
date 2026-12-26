//! Workbook calculation policy, reproducible volatile inputs and bounded iteration.

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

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
    generation: u64,
}

impl VolatileContext {
    pub fn fixed(now: ExcelDate, seed: u64) -> Self {
        Self {
            fixed: Some(now),
            seed,
            generation: 0,
        }
    }

    pub(crate) fn sample(self, date1904: bool) -> Sample {
        let now = self.fixed.map_or_else(
            || {
                let seconds = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or_else(|e| -e.duration().as_secs_f64(), |d| d.as_secs_f64());
                25_569.0 + seconds / 86_400.0 - if date1904 { 1462.0 } else { 0.0 }
            },
            |date| date.in_system(date1904).serial(),
        );
        Sample {
            now,
            state: mix(self.seed ^ mix(self.generation)),
        }
    }

    pub(crate) fn advance(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }
}

// SplitMix64 finalizer. Addressed streams keep the draws in a cell stable
// across dependency ordering, spill retries and fixed-point sweeps.
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Sample {
    pub now: f64,
    state: u64,
}

impl Sample {
    pub fn for_cell(self, (sheet, address): (usize, CellAddr)) -> Self {
        let key =
            ((sheet as u64) << 40) | (u64::from(address.row()) << 16) | u64::from(address.column());
        Self {
            state: mix(self.state ^ key),
            ..self
        }
    }

    pub fn rand(&mut self) -> f64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        (mix(self.state) >> 11) as f64 / (1u64 << 53) as f64
    }

    pub fn between(&mut self, bottom: f64, top: f64) -> Option<f64> {
        const MAX: f64 = ((1u64 << 53) - 1) as f64;
        let low = bottom.ceil();
        let high = top.floor();
        if low > high || low < -MAX || high > MAX || high - low > MAX {
            return None;
        }
        Some((low + (self.rand() * (high - low + 1.0)).floor()).min(high))
    }
}

pub(crate) fn volatile_function(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "NOW" | "TODAY" | "RAND" | "RANDBETWEEN"
    )
}

impl Workbook {
    /// OOXML defaults to automatic. Explicitly selecting an automatic mode
    /// also enables immediate evaluation for the batch editing API.
    pub fn calc_mode(&self) -> CalcMode {
        self.calc.mode.unwrap_or_default()
    }

    pub fn set_calc_mode(&mut self, mode: CalcMode) -> Result<()> {
        if mode != CalcMode::Manual {
            self.recalculate_incremental()?;
        }
        self.calc.mode = Some(mode);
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
        let previous = std::mem::replace(&mut self.calc.volatile, context);
        if let Err(error) = self.invalidate_calculation() {
            self.calc.volatile = previous;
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
        self.meta.date_1904
    }

    /// Choose the date base before authoring cells, avoiding an implicit
    /// conversion of existing serials, numeric constants and cached dates.
    pub fn with_date1904() -> Self {
        let mut workbook = Self::new();
        workbook.meta.date_1904 = true;
        workbook.meta.workbook_pr = Some("<workbookPr date1904=\"1\"/>".into());
        workbook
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

/// Jacobi sweeps read a complete prior snapshot. Never initialize from
/// visible caches, including those imported from an untrusted workbook.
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
        overlay.insert(key(cell), CellValue::Number(0.0));
    }
    let mut next = Vec::with_capacity(cells.len());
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
            next.push(value);
        }
        for (cell, value) in diagnostic.cells.iter().zip(next.drain(..)) {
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
