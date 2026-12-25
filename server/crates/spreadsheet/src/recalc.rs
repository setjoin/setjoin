//! Dependency graph, dirty propagation and topological recalculation.
//!
//! Formula cells are graph nodes. Each node's direct dependencies are parsed
//! from its AST, with defined names expanded in the caller's sheet context and
//! ranges indexed so a literal edit reaches formulas that reference the edited
//! cell through single references, ranges or names. Incremental recalculation
//! only evaluates the dirty closure in topological order; full recalculation
//! marks every formula cell dirty. Cached `<v>` values read from an XLSX file
//! are never used as inputs for dirty formulas and are overwritten by the
//! recomputed result. Defined-name expansions are memoized per caller sheet
//! and bounded by a hard work budget; circular dependencies are tracked
//! internally, reported through `RecalcReport::cycle_cells` and cached as the
//! native Excel error `#VALUE!` so no non-native `#CYCLE!` literal is written.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use crate::address::CellAddr;
use crate::error::{Error, Result};
use crate::eval::{
    evaluate_to_cell_value_with_budget, parse_defined_name_expressions, parse_formula, EvalBudget,
    Expr, ParsedNames, RefShape, Reference, ResultOverlay, EVAL_WORK_BUDGET,
    MAX_EVAL_VALUE_ELEMENTS, MAX_FORMULA_DEPTH, RECALC_EVAL_WORK_BUDGET,
};
use crate::grid::GridEdit;
use crate::model::Workbook;
use crate::names::parse_defined_names;
use crate::value::CellValue;

/// A cell location in the workbook (sheet index plus address).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CellLocation {
    /// Zero-based worksheet index.
    pub sheet_index: usize,
    /// Cell address.
    pub address: CellAddr,
}

/// Summary of one recalculation run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecalcReport {
    /// Total formula cells in the workbook after the run.
    pub total_formulas: usize,
    /// Formula cells evaluated during this run (including deterministic cycle
    /// assignments, whose native cached error is `#VALUE!`).
    pub recalculated: usize,
    /// Formula cells selected as dirty before evaluation.
    pub dirty: usize,
    /// Evaluated cells that are circular dependencies or their affected
    /// dependents, in workbook order. Their stored/cached value is the native
    /// Excel error `#VALUE!`; cycle state is kept here rather than in a
    /// non-native error literal.
    pub cycle_cells: Vec<CellLocation>,
}

impl RecalcReport {
    /// True when any evaluated formula cell is part of a cycle or depends on
    /// one.
    pub fn has_cycles(&self) -> bool {
        !self.cycle_cells.is_empty()
    }
}

/// Calculation state carried by a [`Workbook`].
#[derive(Clone, Debug, Default)]
pub(crate) struct CalcState {
    /// False until the engine has calculated every formula at least once. A
    /// workbook opened from XLSX starts false, so stale `<v>` caches can never
    /// satisfy an incremental calculation on their own.
    pub(crate) has_calculated: bool,
    /// Cells changed since the last calculation whose dependents may be dirty.
    pub(crate) dirty_cells: BTreeSet<(usize, CellAddr)>,
    /// Case-folded defined names changed since the last calculation.
    pub(crate) dirty_names: BTreeSet<String>,
    /// Conservative full-recalculation request (for example when pending dirty
    /// seeds cannot be shifted safely by a grid edit).
    pub(crate) dirty_all: bool,
}

impl CalcState {
    pub(crate) fn mark_cell(&mut self, sheet_index: usize, address: CellAddr) {
        self.dirty_cells.insert((sheet_index, address));
    }

    pub(crate) fn mark_name(&mut self, name: &str) {
        self.dirty_names.insert(name.to_lowercase());
    }
}

/// Shift pending dirty cell sheet indices after inserting a worksheet at
/// `inserted_at`.
pub(crate) fn shift_dirty_sheet_indices(state: &mut CalcState, inserted_at: usize) {
    let old = std::mem::take(&mut state.dirty_cells);
    let mut updated = BTreeSet::new();
    for (sheet_index, address) in old {
        let shifted = if sheet_index >= inserted_at {
            sheet_index + 1
        } else {
            sheet_index
        };
        updated.insert((shifted, address));
    }
    state.dirty_cells = updated;
}

/// Remap pending dirty cell sheet indices after `move_sheet(from, to)`.
pub(crate) fn remap_dirty_sheet_indices_for_move(state: &mut CalcState, from: usize, to: usize) {
    if from == to {
        return;
    }
    let old = std::mem::take(&mut state.dirty_cells);
    let mut updated = BTreeSet::new();
    for (sheet_index, address) in old {
        let mapped = if sheet_index == from {
            to
        } else if from < sheet_index && sheet_index <= to {
            sheet_index - 1
        } else if to <= sheet_index && sheet_index < from {
            sheet_index + 1
        } else {
            sheet_index
        };
        updated.insert((mapped, address));
    }
    state.dirty_cells = updated;
}

/// Move or remove pending dirty cells in the edited sheet according to a grid
/// edit. If a pending seed cannot be represented inside the grid, fall back to
/// a conservative full recalculation.
pub(crate) fn transform_dirty_for_grid_edit(
    state: &mut CalcState,
    sheet_index: usize,
    edit: GridEdit,
) {
    if state.dirty_all {
        return;
    }
    let old = std::mem::take(&mut state.dirty_cells);
    let mut updated = BTreeSet::new();
    for (sheet, address) in old {
        if sheet != sheet_index {
            updated.insert((sheet, address));
            continue;
        }
        let mut row = address.row();
        let mut column = address.column();
        let mut removed = false;
        match edit {
            GridEdit::InsertRows { at, count } => {
                if row >= at {
                    match row
                        .checked_add(count)
                        .filter(|value| *value <= CellAddr::MAX_ROW)
                    {
                        Some(shifted) => row = shifted,
                        None => {
                            state.dirty_all = true;
                            state.dirty_cells.clear();
                            return;
                        }
                    }
                }
            }
            GridEdit::DeleteRows { at, count } => {
                let end = at.saturating_add(count).saturating_sub(1);
                if row >= at && row <= end {
                    removed = true;
                } else if row > end {
                    row -= count;
                }
            }
            GridEdit::InsertColumns { at, count } => {
                if column >= at {
                    match column
                        .checked_add(count)
                        .filter(|value| *value <= CellAddr::MAX_COLUMN)
                    {
                        Some(shifted) => column = shifted,
                        None => {
                            state.dirty_all = true;
                            state.dirty_cells.clear();
                            return;
                        }
                    }
                }
            }
            GridEdit::DeleteColumns { at, count } => {
                let end = at.saturating_add(count).saturating_sub(1);
                if column >= at && column <= end {
                    removed = true;
                } else if column > end {
                    column -= count;
                }
            }
        }
        if removed {
            continue;
        }
        match CellAddr::new(row, column) {
            Ok(new_address) => {
                updated.insert((sheet, new_address));
            }
            Err(_) => {
                state.dirty_all = true;
                state.dirty_cells.clear();
                return;
            }
        }
    }
    state.dirty_cells = updated;
}

/// Whether to recalculate every formula or only the dirty closure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecalcMode {
    Full,
    Incremental,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Region {
    sheet: usize,
    row_start: u32,
    row_end: u32,
    column_start: u32,
    column_end: u32,
}

impl Region {
    fn single_cell(self) -> Option<CellAddr> {
        if self.row_start == self.row_end && self.column_start == self.column_end {
            CellAddr::new(self.row_start, self.column_start).ok()
        } else {
            None
        }
    }

    fn contains(self, address: CellAddr) -> bool {
        address.row() >= self.row_start
            && address.row() <= self.row_end
            && address.column() >= self.column_start
            && address.column() <= self.column_end
    }

    fn intersects_grid_edit(self, edited_sheet: usize, edit: GridEdit) -> bool {
        if self.sheet != edited_sheet {
            return false;
        }
        let start = edit.at();
        let end = edit.end();
        if edit.is_rows() {
            self.row_start <= end && self.row_end >= start
        } else {
            self.column_start <= end && self.column_end >= start
        }
    }
}

/// Hard work budget shared by one graph build or grid-edit seed pass: AST and
/// name expansion, every formula-index entry inspected while materializing
/// range edges, and every inserted dependency edge.
const COLLECT_WORK_BUDGET: usize = 10_000_000;
/// Hard cap on dependency edges materialized in one graph build. It fails
/// closed before overlapping whole-column/whole-row ranges can exhaust memory.
const MAX_GRAPH_EDGES: usize = 1_000_000;

#[derive(Clone, Default)]
struct NameExpansion {
    regions: BTreeSet<Region>,
    used_names: BTreeSet<String>,
    name_cycle: bool,
    min_cycle_stack: Option<usize>,
    max_depth: usize,
    depth_exceeded: bool,
}

#[derive(Default)]
struct Collected {
    regions: BTreeSet<Region>,
    used_names: BTreeSet<String>,
    max_depth: usize,
    name_cycle: bool,
    min_cycle_stack: Option<usize>,
    depth_exceeded: bool,
}

impl Collected {
    fn record_cycle(&mut self, stack_index: usize) {
        self.name_cycle = true;
        self.min_cycle_stack = Some(match self.min_cycle_stack {
            Some(current) => current.min(stack_index),
            None => stack_index,
        });
    }

    fn merge_cycle(&mut self, index: Option<usize>) {
        let Some(index) = index else {
            return;
        };
        self.name_cycle = true;
        self.min_cycle_stack = Some(match self.min_cycle_stack {
            Some(current) => current.min(index),
            None => index,
        });
    }
}

struct Collector {
    work: usize,
    budget: usize,
}

impl Collector {
    fn new() -> Self {
        Self {
            work: 0,
            budget: COLLECT_WORK_BUDGET,
        }
    }

    fn charge(&mut self, units: usize) -> Result<()> {
        self.work = self.work.saturating_add(units.max(1));
        if self.work > self.budget {
            return Err(Error::LimitExceeded(format!(
                "dependency graph exceeded {COLLECT_WORK_BUDGET} work units"
            )));
        }
        Ok(())
    }
}

struct ExpansionContext<'a> {
    workbook: &'a Workbook,
    names: &'a ParsedNames,
    expansions: &'a mut BTreeMap<(usize, String), Rc<NameExpansion>>,
    name_stack: Vec<String>,
    collector: &'a mut Collector,
}

#[derive(Default)]
struct FormulaIndex {
    by_row: BTreeMap<u32, BTreeSet<u32>>,
    by_column: BTreeMap<u32, BTreeSet<u32>>,
}

fn insert_graph_edge(
    node_id: usize,
    dependency_id: usize,
    forward_sets: &mut [BTreeSet<usize>],
    dependent_sets: &mut [BTreeSet<usize>],
    edge_count: &mut usize,
    collector: &mut Collector,
) -> Result<()> {
    if !forward_sets[node_id].insert(dependency_id) {
        return Ok(());
    }
    if *edge_count >= MAX_GRAPH_EDGES {
        return Err(Error::LimitExceeded(format!(
            "dependency graph exceeded {MAX_GRAPH_EDGES} edges"
        )));
    }
    *edge_count = edge_count.saturating_add(1);
    collector.charge(2)?;
    dependent_sets[dependency_id].insert(node_id);
    Ok(())
}

struct GraphNode {
    key: (usize, CellAddr),
    expression: Option<Expr>,
    used_names: BTreeSet<String>,
    name_cycle: bool,
    invalid: bool,
}

struct DependencyGraph {
    nodes: Vec<GraphNode>,
    names: ParsedNames,
    expansions: BTreeMap<(usize, String), Rc<NameExpansion>>,
    node_by_cell: BTreeMap<(usize, CellAddr), usize>,
    cell_rev: BTreeMap<(usize, CellAddr), Vec<usize>>,
    range_rev: BTreeMap<usize, Vec<(Region, usize)>>,
    name_dependents: BTreeMap<String, Vec<usize>>,
    forward: Vec<Vec<usize>>,
    dependents: Vec<Vec<usize>>,
}

fn resolve_reference_region(
    reference: &Reference,
    context_sheet: usize,
    workbook: &Workbook,
) -> Option<Region> {
    let target_sheet = match &reference.sheet {
        Some(name) => workbook.sheet_index(name)?,
        None => context_sheet,
    };
    workbook.sheet(target_sheet)?;
    let (row_start, row_end, column_start, column_end) = match reference.shape {
        RefShape::Cells {
            start_row,
            start_column,
            end_row,
            end_column,
        } => (
            start_row.min(end_row),
            start_row.max(end_row),
            start_column.min(end_column),
            start_column.max(end_column),
        ),
        RefShape::WholeColumns { start, end } => {
            (1, CellAddr::MAX_ROW, start.min(end), start.max(end))
        }
        RefShape::WholeRows { start, end } => {
            (start.min(end), start.max(end), 1, CellAddr::MAX_COLUMN)
        }
    };
    if row_start == 0
        || column_start == 0
        || row_start > CellAddr::MAX_ROW
        || row_end > CellAddr::MAX_ROW
        || column_start > CellAddr::MAX_COLUMN
        || column_end > CellAddr::MAX_COLUMN
    {
        return None;
    }
    Some(Region {
        sheet: target_sheet,
        row_start,
        row_end,
        column_start,
        column_end,
    })
}

impl ExpansionContext<'_> {
    fn collect_expression(
        &mut self,
        expression: &Expr,
        context_sheet: usize,
        depth: usize,
        output: &mut Collected,
    ) -> Result<()> {
        self.collector.charge(1)?;
        if depth > MAX_FORMULA_DEPTH {
            output.depth_exceeded = true;
            return Ok(());
        }
        output.max_depth = output.max_depth.max(depth);
        match expression {
            Expr::Reference(reference) => {
                let workbook = self.workbook;
                if let Some(region) = resolve_reference_region(reference, context_sheet, workbook) {
                    self.collector.charge(1)?;
                    output.regions.insert(region);
                }
                Ok(())
            }
            Expr::Name(name) => self.collect_name(name, context_sheet, depth, output),
            Expr::Unary { operand, .. } | Expr::Percent(operand) => {
                self.collect_expression(operand, context_sheet, depth + 1, output)
            }
            Expr::Binary { left, right, .. } => {
                self.collect_expression(left, context_sheet, depth + 1, output)?;
                self.collect_expression(right, context_sheet, depth + 1, output)
            }
            Expr::Call { args, .. } => {
                for argument in args {
                    self.collect_expression(argument, context_sheet, depth + 1, output)?;
                }
                Ok(())
            }
            Expr::Number(_) | Expr::Text(_) | Expr::Bool(_) | Expr::Error(_) | Expr::Missing => {
                Ok(())
            }
        }
    }

    fn collect_name(
        &mut self,
        name: &str,
        context_sheet: usize,
        depth: usize,
        output: &mut Collected,
    ) -> Result<()> {
        let folded = name.to_lowercase();
        self.collector.charge(1)?;
        output.used_names.insert(folded.clone());
        let names = self.names;
        let Some(definition) = names.get(&folded) else {
            return Ok(());
        };
        if let Some(stack_index) = self.name_stack.iter().position(|entry| entry == &folded) {
            output.record_cycle(stack_index);
            return Ok(());
        }
        let Some(program) = definition else {
            return Ok(());
        };
        if depth + 1 > MAX_FORMULA_DEPTH || self.name_stack.len() >= MAX_FORMULA_DEPTH {
            output.depth_exceeded = true;
            return Ok(());
        }
        let key = (context_sheet, folded.clone());
        let expansion = if let Some(cached) = self.expansions.get(&key) {
            Rc::clone(cached)
        } else {
            let stack_base = self.name_stack.len();
            self.name_stack.push(folded.clone());
            let mut collected = Collected::default();
            let program_base = depth + 1;
            self.collect_expression(program, context_sheet, program_base, &mut collected)?;
            self.name_stack.pop();
            let relative_max_depth = collected.max_depth.saturating_sub(program_base);
            let combined_depth_exceeded =
                collected.depth_exceeded || relative_max_depth > MAX_FORMULA_DEPTH;
            // A cycle that reaches an active caller outside this expansion is
            // context-dependent. A self-contained cycle inside this expansion
            // has no meaning for other callers' stack frames, so drop its raw
            // stack index and keep only the boolean `name_cycle`.
            let caller_stack_tainted = collected
                .min_cycle_stack
                .is_some_and(|index| index < stack_base);
            let min_cycle_stack = if caller_stack_tainted {
                collected.min_cycle_stack
            } else {
                None
            };
            let expansion = Rc::new(NameExpansion {
                regions: collected.regions,
                used_names: collected.used_names,
                name_cycle: collected.name_cycle,
                min_cycle_stack,
                max_depth: relative_max_depth,
                depth_exceeded: combined_depth_exceeded,
            });
            // Depth-truncated expansions stopped early and can differ across
            // callers, so only depth-complete, self-contained expansions are
            // memoized; caller-tainted cycles are likewise context-dependent.
            if !combined_depth_exceeded && !caller_stack_tainted {
                self.expansions.insert(key, Rc::clone(&expansion));
            }
            expansion
        };
        let actual_max_depth = depth + 1 + expansion.max_depth;
        if expansion.depth_exceeded || actual_max_depth > MAX_FORMULA_DEPTH {
            output.depth_exceeded = true;
        }
        output.max_depth = output
            .max_depth
            .max(actual_max_depth.min(MAX_FORMULA_DEPTH + 1));
        output.name_cycle |= expansion.name_cycle;
        output.merge_cycle(expansion.min_cycle_stack);
        let merge_cost = expansion
            .regions
            .len()
            .saturating_add(expansion.used_names.len())
            .saturating_mul(2);
        self.collector.charge(merge_cost.max(1))?;
        output.regions.extend(expansion.regions.iter().copied());
        output
            .used_names
            .extend(expansion.used_names.iter().cloned());
        Ok(())
    }
}

fn dedupe<T: Ord>(values: &mut Vec<T>) {
    values.sort();
    values.dedup();
}

impl DependencyGraph {
    fn build(workbook: &Workbook) -> Result<Self> {
        let entries = parse_defined_names(workbook.meta.defined_names.as_deref())?;
        let definitions: Vec<(String, String)> = entries
            .into_iter()
            .map(|entry| (entry.name, entry.formula))
            .collect();
        let names = parse_defined_name_expressions(&definitions);

        let mut nodes = Vec::new();
        let mut node_by_cell = BTreeMap::new();
        let mut formula_index: BTreeMap<usize, FormulaIndex> = BTreeMap::new();
        for (sheet_index, sheet) in workbook.sheets.iter().enumerate() {
            for (address, cell) in sheet.cells() {
                if cell.formula.is_none() {
                    continue;
                }
                let id = nodes.len();
                nodes.push(GraphNode {
                    key: (sheet_index, address),
                    expression: cell
                        .formula
                        .as_deref()
                        .and_then(|text| parse_formula(text).ok()),
                    used_names: BTreeSet::new(),
                    name_cycle: false,
                    invalid: false,
                });
                node_by_cell.insert((sheet_index, address), id);
                let index = formula_index.entry(sheet_index).or_default();
                index
                    .by_row
                    .entry(address.row())
                    .or_default()
                    .insert(address.column());
                index
                    .by_column
                    .entry(address.column())
                    .or_default()
                    .insert(address.row());
            }
        }

        let mut expansions: BTreeMap<(usize, String), Rc<NameExpansion>> = BTreeMap::new();
        let mut regions_per_node: Vec<Vec<Region>> = Vec::with_capacity(nodes.len());
        let mut collector = Collector::new();
        {
            let mut context = ExpansionContext {
                workbook,
                names: &names,
                expansions: &mut expansions,
                name_stack: Vec::new(),
                collector: &mut collector,
            };
            for node in &mut nodes {
                let mut collected = Collected::default();
                if let Some(expression) = &node.expression {
                    context.name_stack.clear();
                    context.collect_expression(expression, node.key.0, 0, &mut collected)?;
                }
                node.used_names = collected.used_names;
                node.name_cycle = collected.name_cycle;
                node.invalid = collected.depth_exceeded;
                regions_per_node.push(collected.regions.into_iter().collect());
            }
        }

        let node_count = nodes.len();
        let mut cell_rev: BTreeMap<(usize, CellAddr), Vec<usize>> = BTreeMap::new();
        let mut range_rev: BTreeMap<usize, Vec<(Region, usize)>> = BTreeMap::new();
        let mut name_dependents: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut forward_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); node_count];
        let mut dependent_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); node_count];
        let mut edge_count = 0usize;

        for (node_id, regions) in regions_per_node.into_iter().enumerate() {
            for region in regions {
                if let Some(address) = region.single_cell() {
                    let key = (region.sheet, address);
                    cell_rev.entry(key).or_default().push(node_id);
                    if let Some(dep_id) = node_by_cell.get(&key) {
                        collector.charge(1)?;
                        insert_graph_edge(
                            node_id,
                            *dep_id,
                            &mut forward_sets,
                            &mut dependent_sets,
                            &mut edge_count,
                            &mut collector,
                        )?;
                    }
                } else {
                    range_rev
                        .entry(region.sheet)
                        .or_default()
                        .push((region, node_id));
                    if let Some(index) = formula_index.get(&region.sheet) {
                        let row_span = u64::from(region.row_end) - u64::from(region.row_start);
                        let column_span =
                            u64::from(region.column_end) - u64::from(region.column_start);
                        if column_span <= row_span {
                            // Narrow column-filtered ranges such as `A:A` walk the
                            // column index so formulas in other columns cost nothing.
                            for (column, rows) in index
                                .by_column
                                .range(region.column_start..=region.column_end)
                            {
                                collector.charge(1)?;
                                for row in rows.range(region.row_start..=region.row_end) {
                                    collector.charge(1)?;
                                    let Ok(address) = CellAddr::new(*row, *column) else {
                                        continue;
                                    };
                                    if let Some(dep_id) = node_by_cell.get(&(region.sheet, address))
                                    {
                                        insert_graph_edge(
                                            node_id,
                                            *dep_id,
                                            &mut forward_sets,
                                            &mut dependent_sets,
                                            &mut edge_count,
                                            &mut collector,
                                        )?;
                                    }
                                }
                            }
                        } else {
                            // Wide column spans with few rows (`1:1`) walk the
                            // row index instead.
                            for (row, columns) in
                                index.by_row.range(region.row_start..=region.row_end)
                            {
                                collector.charge(1)?;
                                for column in columns.range(region.column_start..=region.column_end)
                                {
                                    collector.charge(1)?;
                                    let Ok(address) = CellAddr::new(*row, *column) else {
                                        continue;
                                    };
                                    if let Some(dep_id) = node_by_cell.get(&(region.sheet, address))
                                    {
                                        insert_graph_edge(
                                            node_id,
                                            *dep_id,
                                            &mut forward_sets,
                                            &mut dependent_sets,
                                            &mut edge_count,
                                            &mut collector,
                                        )?;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for name in &nodes[node_id].used_names {
                name_dependents
                    .entry(name.clone())
                    .or_default()
                    .push(node_id);
            }
        }
        for ids in cell_rev.values_mut() {
            dedupe(ids);
        }
        for ids in range_rev.values_mut() {
            ids.sort_by_key(|(region, node)| {
                (
                    region.sheet,
                    region.row_start,
                    region.row_end,
                    region.column_start,
                    region.column_end,
                    *node,
                )
            });
            ids.dedup_by_key(|(region, node)| {
                (
                    region.sheet,
                    region.row_start,
                    region.row_end,
                    region.column_start,
                    region.column_end,
                    *node,
                )
            });
        }
        for ids in name_dependents.values_mut() {
            dedupe(ids);
        }
        let forward: Vec<Vec<usize>> = forward_sets
            .into_iter()
            .map(|set| set.into_iter().collect())
            .collect();
        let dependents: Vec<Vec<usize>> = dependent_sets
            .into_iter()
            .map(|set| set.into_iter().collect())
            .collect();

        Ok(Self {
            nodes,
            names,
            expansions,
            node_by_cell,
            cell_rev,
            range_rev,
            name_dependents,
            forward,
            dependents,
        })
    }

    fn dirty_nodes(&self, state: &CalcState, full: bool) -> BTreeSet<usize> {
        if full || !state.has_calculated || state.dirty_all {
            return (0..self.nodes.len()).collect();
        }
        let mut dirty = BTreeSet::new();
        let mut queue = VecDeque::new();
        fn seed(id: usize, dirty: &mut BTreeSet<usize>, queue: &mut VecDeque<usize>) {
            if dirty.insert(id) {
                queue.push_back(id);
            }
        }
        for (sheet_index, address) in &state.dirty_cells {
            if let Some(id) = self.node_by_cell.get(&(*sheet_index, *address)) {
                seed(*id, &mut dirty, &mut queue);
            }
            if let Some(ids) = self.cell_rev.get(&(*sheet_index, *address)) {
                for id in ids {
                    seed(*id, &mut dirty, &mut queue);
                }
            }
            if let Some(ranges) = self.range_rev.get(sheet_index) {
                for (region, id) in ranges {
                    if region.contains(*address) {
                        seed(*id, &mut dirty, &mut queue);
                    }
                }
            }
        }
        for name in &state.dirty_names {
            if let Some(ids) = self.name_dependents.get(name) {
                for id in ids {
                    seed(*id, &mut dirty, &mut queue);
                }
            }
        }
        while let Some(id) = queue.pop_front() {
            if let Some(consumers) = self.dependents.get(id) {
                for consumer in consumers {
                    seed(*consumer, &mut dirty, &mut queue);
                }
            }
        }
        dirty
    }

    /// Nodes that full-graph Kahn ordering cannot process: cycle members and
    /// every downstream node that transitively depends on them. Computing this
    /// from the complete dependency graph keeps incremental recalculation in
    /// parity with full recalculation when a dirty node also depends on a
    /// clean cycle member.
    fn cycle_blocked_nodes(&self) -> BTreeSet<usize> {
        let count = self.nodes.len();
        let mut indegree: Vec<usize> = self.forward.iter().map(Vec::len).collect();
        let mut ready: VecDeque<usize> = indegree
            .iter()
            .enumerate()
            .filter_map(|(id, degree)| (*degree == 0).then_some(id))
            .collect();
        let mut processed = vec![false; count];
        while let Some(id) = ready.pop_front() {
            processed[id] = true;
            if let Some(consumers) = self.dependents.get(id) {
                for consumer in consumers {
                    if indegree[*consumer] > 0 {
                        indegree[*consumer] -= 1;
                        if indegree[*consumer] == 0 {
                            ready.push_back(*consumer);
                        }
                    }
                }
            }
        }
        let mut blocked: BTreeSet<usize> = (0..count)
            .filter(|id| !processed[*id] || self.nodes[*id].name_cycle)
            .collect();
        let mut queue: VecDeque<usize> = blocked.iter().copied().collect();
        while let Some(id) = queue.pop_front() {
            if let Some(consumers) = self.dependents.get(id) {
                for consumer in consumers {
                    if blocked.insert(*consumer) {
                        queue.push_back(*consumer);
                    }
                }
            }
        }
        blocked
    }

    fn nodes_affected_by_grid_edit(&self, edited_sheet: usize, edit: GridEdit) -> BTreeSet<usize> {
        let start = edit.at();
        let end = edit.end();
        let mut affected = BTreeSet::new();
        for ((sheet, address), node_ids) in &self.cell_rev {
            if *sheet != edited_sheet {
                continue;
            }
            let in_band = if edit.is_rows() {
                address.row() >= start && address.row() <= end
            } else {
                address.column() >= start && address.column() <= end
            };
            if in_band {
                affected.extend(node_ids.iter().copied());
            }
        }
        if let Some(entries) = self.range_rev.get(&edited_sheet) {
            for (region, node) in entries {
                if region.intersects_grid_edit(edited_sheet, edit) {
                    affected.insert(*node);
                }
            }
        }
        affected
    }

    fn names_affected_by_grid_edit(
        &mut self,
        workbook: &Workbook,
        edited_sheet: usize,
        edit: GridEdit,
    ) -> Result<BTreeSet<String>> {
        let mut affected = BTreeSet::new();
        let names = &self.names;
        let expansions = &mut self.expansions;
        let mut collector = Collector::new();
        let mut context = ExpansionContext {
            workbook,
            names,
            expansions,
            name_stack: Vec::new(),
            collector: &mut collector,
        };
        for (name, definition) in names {
            if definition.is_none() {
                continue;
            }
            let mut collected = Collected::default();
            context.name_stack.clear();
            context.collect_name(name, edited_sheet, 0, &mut collected)?;
            if collected
                .regions
                .iter()
                .any(|region| region.intersects_grid_edit(edited_sheet, edit))
            {
                affected.insert(name.clone());
            }
        }
        Ok(affected)
    }
}

/// Dirty seeds produced by a grid edit beyond rewritten formula/name text:
/// every formula node or defined name whose resolved references intersect the
/// inserted/deleted row or column band. This catches whole-column/whole-row
/// references whose formula text is unchanged by the edit.
pub(crate) struct GridEditSeeds {
    pub(crate) cells: BTreeSet<(usize, CellAddr)>,
    pub(crate) names: BTreeSet<String>,
}

pub(crate) fn grid_edit_affected_seeds(
    workbook: &Workbook,
    edited_sheet: usize,
    edit: GridEdit,
) -> Result<GridEditSeeds> {
    let mut graph = DependencyGraph::build(workbook)?;
    let cells = graph
        .nodes_affected_by_grid_edit(edited_sheet, edit)
        .into_iter()
        .map(|id| graph.nodes[id].key)
        .collect();
    let names = graph.names_affected_by_grid_edit(workbook, edited_sheet, edit)?;
    Ok(GridEditSeeds { cells, names })
}

#[derive(Clone, Copy)]
struct RecalcEvalLimits {
    node_work: usize,
    node_value_elements: usize,
    total_work: usize,
    total_value_elements: usize,
}

impl RecalcEvalLimits {
    const DEFAULT: Self = Self {
        node_work: EVAL_WORK_BUDGET,
        node_value_elements: MAX_EVAL_VALUE_ELEMENTS,
        total_work: RECALC_EVAL_WORK_BUDGET,
        total_value_elements: MAX_EVAL_VALUE_ELEMENTS,
    };
}

/// Recalculate formulas on `workbook`.
pub(crate) fn recalculate(workbook: &mut Workbook, mode: RecalcMode) -> Result<RecalcReport> {
    recalculate_with_limits(workbook, mode, RecalcEvalLimits::DEFAULT)
}

fn recalculate_with_limits(
    workbook: &mut Workbook,
    mode: RecalcMode,
    limits: RecalcEvalLimits,
) -> Result<RecalcReport> {
    let graph = DependencyGraph::build(workbook)?;
    let full = matches!(mode, RecalcMode::Full);
    let dirty = graph.dirty_nodes(&workbook.calc, full);
    let total_formulas = graph.nodes.len();
    let blocked = graph.cycle_blocked_nodes();
    let active_dirty: BTreeSet<usize> = dirty
        .iter()
        .copied()
        .filter(|id| !blocked.contains(id))
        .collect();

    let mut overlay: ResultOverlay = BTreeMap::new();
    // Only a workbook that has completed a valid calculation may reuse cached
    // formula results as inputs, and only for clean (non-dirty) nodes during
    // incremental work. Imported `<v>` caches start with `has_calculated ==
    // false` and are never seeded into the overlay.
    if workbook.calc.has_calculated && !full {
        for (id, node) in graph.nodes.iter().enumerate() {
            if dirty.contains(&id) {
                continue;
            }
            let Some(cell) = workbook.cell(node.key.0, node.key.1) else {
                continue;
            };
            if cell.formula.is_none() {
                continue;
            }
            if let Some(cached) = &cell.cached {
                overlay.insert(node.key, cached.clone());
            }
        }
    }
    let mut assignments: Vec<((usize, CellAddr), CellValue)> = Vec::with_capacity(dirty.len());
    let mut cycle_keys: BTreeSet<(usize, CellAddr)> = BTreeSet::new();
    let mut total_work = 0usize;
    let mut total_value_elements = 0usize;

    let mut indegree: BTreeMap<usize, usize> = BTreeMap::new();
    for id in &active_dirty {
        let mut count = 0usize;
        if let Some(dependencies) = graph.forward.get(*id) {
            for dependency in dependencies {
                if active_dirty.contains(dependency) {
                    count += 1;
                }
            }
        }
        indegree.insert(*id, count);
    }
    let mut ready: BTreeSet<usize> = active_dirty
        .iter()
        .filter(|id| indegree.get(id) == Some(&0))
        .copied()
        .collect();
    let mut evaluated: BTreeSet<usize> = BTreeSet::new();

    while let Some(id) = ready.pop_first() {
        let node = &graph.nodes[id];
        let (result, is_cycle) = if node.name_cycle {
            (CellValue::Error("#VALUE!".to_owned()), true)
        } else if node.invalid {
            return Err(Error::LimitExceeded(
                "recalculation formula or defined-name depth limit exceeded".to_owned(),
            ));
        } else if let Some(expression) = &node.expression {
            let mut node_budget =
                EvalBudget::with_value_limit(limits.node_work, limits.node_value_elements);
            let result = evaluate_to_cell_value_with_budget(
                expression,
                node.key.0,
                workbook,
                &graph.names,
                &overlay,
                &mut node_budget,
            );
            if node_budget.exhausted() {
                let reason = if node_budget.remaining_name_cache_bytes() == 0 {
                    "defined-name cache byte budget"
                } else if node_budget.remaining_value_elements() == 0 {
                    "materialized value element budget"
                } else if node_budget.remaining() == 0 {
                    "work budget"
                } else if node_budget.is_truncated() {
                    "formula depth limit"
                } else {
                    "evaluation budget"
                };
                return Err(Error::LimitExceeded(format!(
                    "recalculation cell evaluation exhausted the {reason}"
                )));
            }
            let node_work = limits.node_work.saturating_sub(node_budget.remaining());
            let node_value_elements = limits
                .node_value_elements
                .saturating_sub(node_budget.remaining_value_elements());
            total_work = total_work.saturating_add(node_work);
            total_value_elements = total_value_elements.saturating_add(node_value_elements);
            if total_work > limits.total_work || total_value_elements > limits.total_value_elements
            {
                return Err(Error::LimitExceeded(format!(
                    "recalculation exceeded {} work units or {} materialized value elements",
                    limits.total_work, limits.total_value_elements
                )));
            }
            (result, false)
        } else {
            (CellValue::Error("#VALUE!".to_owned()), false)
        };
        if is_cycle {
            cycle_keys.insert(node.key);
        }
        overlay.insert(node.key, result.clone());
        assignments.push((node.key, result));
        evaluated.insert(id);
        if let Some(consumers) = graph.dependents.get(id) {
            for consumer in consumers {
                let Some(entry) = indegree.get_mut(consumer) else {
                    continue;
                };
                if *entry > 0 {
                    *entry -= 1;
                    if *entry == 0 && active_dirty.contains(consumer) {
                        ready.insert(*consumer);
                    }
                }
            }
        }
    }

    for id in &dirty {
        if evaluated.contains(id) {
            continue;
        }
        let key = graph.nodes[*id].key;
        let result = CellValue::Error("#VALUE!".to_owned());
        cycle_keys.insert(key);
        overlay.insert(key, result.clone());
        assignments.push((key, result));
    }

    let mut cycle_cells: Vec<CellLocation> = cycle_keys
        .into_iter()
        .map(|(sheet_index, address)| CellLocation {
            sheet_index,
            address,
        })
        .collect();
    cycle_cells.sort();

    let recalculated = assignments.len();
    let dirty_count = dirty.len();
    for ((sheet_index, address), result) in assignments {
        let Some(sheet) = workbook.sheets.get_mut(sheet_index) else {
            continue;
        };
        let Some(row) = sheet.rows.get_mut(&address.row()) else {
            continue;
        };
        let Some(cell) = row.cells.get_mut(&address.column()) else {
            continue;
        };
        if cell.formula.is_some() {
            cell.cached = Some(result);
        }
    }

    workbook.calc.has_calculated = true;
    workbook.calc.dirty_cells.clear();
    workbook.calc.dirty_names.clear();
    workbook.calc.dirty_all = false;
    workbook.drop_caches_on_save = false;

    Ok(RecalcReport {
        total_formulas,
        recalculated,
        dirty: dirty_count,
        cycle_cells,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> CellAddr {
        match CellAddr::from_a1(text) {
            Ok(address) => address,
            Err(error) => panic!("bad address {text}: {error}"),
        }
    }

    #[test]
    fn dirty_seed_transforms_follow_grid_edits_and_sheet_moves() {
        let mut state = CalcState {
            has_calculated: true,
            ..CalcState::default()
        };
        state.mark_cell(0, addr("A5"));
        state.mark_cell(0, addr("A2"));
        state.mark_cell(1, addr("A5"));
        transform_dirty_for_grid_edit(&mut state, 0, GridEdit::InsertRows { at: 3, count: 2 });
        assert_eq!(
            state.dirty_cells,
            BTreeSet::from([(0, addr("A2")), (0, addr("A7")), (1, addr("A5")),])
        );
        transform_dirty_for_grid_edit(&mut state, 0, GridEdit::DeleteRows { at: 6, count: 2 });
        assert_eq!(
            state.dirty_cells,
            BTreeSet::from([(0, addr("A2")), (1, addr("A5"))])
        );

        let mut columns = CalcState::default();
        columns.mark_cell(0, addr("B2"));
        transform_dirty_for_grid_edit(&mut columns, 0, GridEdit::InsertColumns { at: 2, count: 1 });
        assert_eq!(columns.dirty_cells, BTreeSet::from([(0, addr("C2"))]));
        transform_dirty_for_grid_edit(&mut columns, 0, GridEdit::DeleteColumns { at: 3, count: 1 });
        assert!(columns.dirty_cells.is_empty());

        let mut overflow = CalcState::default();
        if let Ok(bottom) = CellAddr::new(CellAddr::MAX_ROW, 1) {
            overflow.mark_cell(0, bottom);
        }
        transform_dirty_for_grid_edit(&mut overflow, 0, GridEdit::InsertRows { at: 1, count: 1 });
        assert!(overflow.dirty_all);
        assert!(overflow.dirty_cells.is_empty());

        let mut sheets = CalcState::default();
        sheets.mark_cell(0, addr("A1"));
        sheets.mark_cell(1, addr("B2"));
        shift_dirty_sheet_indices(&mut sheets, 1);
        assert_eq!(
            sheets.dirty_cells,
            BTreeSet::from([(0, addr("A1")), (2, addr("B2"))])
        );
        remap_dirty_sheet_indices_for_move(&mut sheets, 0, 2);
        assert_eq!(
            sheets.dirty_cells,
            BTreeSet::from([(1, addr("B2")), (2, addr("A1"))])
        );
    }

    #[test]
    fn recalc_report_cycle_predicate_reflects_cycle_cells() {
        let clean = RecalcReport {
            total_formulas: 2,
            recalculated: 2,
            dirty: 2,
            cycle_cells: Vec::new(),
        };
        assert!(!clean.has_cycles());
        let cyclic = RecalcReport {
            total_formulas: 1,
            recalculated: 1,
            dirty: 1,
            cycle_cells: vec![CellLocation {
                sheet_index: 0,
                address: addr("A1"),
            }],
        };
        assert!(cyclic.has_cycles());
    }

    #[test]
    fn recalculation_budget_exhaustion_fails_closed_without_mutating_state() {
        let mut workbook = Workbook::with_sheet_name("RecalcBudget").expect("workbook");
        workbook
            .set_cell_value(0, addr("Z1"), CellValue::Number(1.0))
            .expect("Z1");
        workbook
            .set_cell_value(0, addr("Z2"), CellValue::Number(2.0))
            .expect("Z2");
        workbook
            .set_cell_value(0, addr("Z3"), CellValue::Number(3.0))
            .expect("Z3");
        workbook
            .set_cell_value(0, addr("Z4"), CellValue::Number(4.0))
            .expect("Z4");
        workbook
            .set_formula(0, addr("A1"), "=SUM(Z1:Z4)")
            .expect("A1");
        workbook.set_formula(0, addr("A2"), "=1+1").expect("A2");
        let dirty_before = workbook.calc.dirty_cells.clone();

        let limits = RecalcEvalLimits {
            node_work: 1_000,
            node_value_elements: 1_000,
            total_work: 10,
            total_value_elements: 1_000,
        };
        let error = recalculate_with_limits(&mut workbook, RecalcMode::Full, limits)
            .expect_err("overall recalculation budget must fail closed");
        assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
        assert!(!workbook.calc.has_calculated);
        assert_eq!(workbook.calc.dirty_cells, dirty_before);
        assert!(workbook.calc.dirty_names.is_empty());
        assert!(!workbook.calc.dirty_all);
        assert!(workbook.drop_caches_on_save);
        assert!(workbook
            .cell(0, addr("A1"))
            .and_then(|cell| cell.cached.clone())
            .is_none());
        assert!(workbook
            .cell(0, addr("A2"))
            .and_then(|cell| cell.cached.clone())
            .is_none());

        let report = recalculate(&mut workbook, RecalcMode::Full).expect("default recalc");
        assert_eq!(report.total_formulas, 2);
        assert_eq!(report.recalculated, 2);
    }

    #[test]
    fn per_cell_eval_budget_truncation_fails_closed_without_mutating_state() {
        let mut workbook = Workbook::with_sheet_name("PerCellBudget").expect("workbook");
        for row in 1..=10u32 {
            let address = CellAddr::new(row, 26).expect("Z address");
            workbook
                .set_cell_value(0, address, CellValue::Number(f64::from(row)))
                .expect("set Z cell");
        }
        workbook
            .set_formula(0, addr("A1"), "=SUM(Z1:Z10)")
            .expect("A1");
        workbook.set_formula(0, addr("A2"), "=1+1").expect("A2");
        let dirty_before = workbook.calc.dirty_cells.clone();

        let limits = RecalcEvalLimits {
            node_work: 20,
            node_value_elements: 1_000,
            total_work: 1_000,
            total_value_elements: 1_000,
        };
        let error = recalculate_with_limits(&mut workbook, RecalcMode::Full, limits)
            .expect_err("per-cell budget exhaustion must fail recalculation closed");
        assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
        assert!(!workbook.calc.has_calculated);
        assert_eq!(workbook.calc.dirty_cells, dirty_before);
        assert!(workbook.calc.dirty_names.is_empty());
        assert!(!workbook.calc.dirty_all);
        assert!(workbook.drop_caches_on_save);
        assert!(workbook
            .cell(0, addr("A1"))
            .and_then(|cell| cell.cached.clone())
            .is_none());
        assert!(workbook
            .cell(0, addr("A2"))
            .and_then(|cell| cell.cached.clone())
            .is_none());

        let report = recalculate(&mut workbook, RecalcMode::Full).expect("default recalc");
        assert_eq!(report.total_formulas, 2);
        assert_eq!(report.recalculated, 2);
        assert_eq!(
            workbook
                .cell(0, addr("A1"))
                .and_then(|cell| cell.cached.clone()),
            Some(CellValue::Number(55.0))
        );
        assert_eq!(
            workbook
                .cell(0, addr("A2"))
                .and_then(|cell| cell.cached.clone()),
            Some(CellValue::Number(2.0))
        );
    }
}
