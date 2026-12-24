//! Dependency graph, dirty propagation and topological recalculation.
//!
//! Formula cells are graph nodes. Each node's direct dependencies are parsed
//! from its AST, with defined names expanded in the caller's sheet context and
//! ranges indexed so a literal edit reaches formulas that reference the edited
//! cell through single references, ranges or names. Incremental recalculation
//! only evaluates the dirty closure in topological order; full recalculation
//! marks every formula cell dirty. Cached `<v>` values read from an XLSX file
//! are never used as inputs for dirty formulas and are overwritten by the
//! recomputed result.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::address::CellAddr;
use crate::error::Result;
use crate::eval::{
    evaluate_to_cell_value, parse_defined_name_expressions, parse_formula, Expr, ParsedNames,
    RefShape, Reference, ResultOverlay, MAX_FORMULA_DEPTH,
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
    /// Formula cells evaluated during this run (including deterministic
    /// `#CYCLE!` assignments).
    pub recalculated: usize,
    /// Formula cells selected as dirty before evaluation.
    pub dirty: usize,
    /// Evaluated cells whose result is the engine's canonical `#CYCLE!` error
    /// (cycle members and their affected dependents), in workbook order.
    pub cycle_cells: Vec<CellLocation>,
}

impl RecalcReport {
    /// True when any evaluated formula cell ended with `#CYCLE!`.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

#[derive(Default)]
struct Collector {
    regions: Vec<Region>,
    used_names: BTreeSet<String>,
    name_cycle: bool,
    depth_exceeded: bool,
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

fn collect_expr(
    expression: &Expr,
    context_sheet: usize,
    workbook: &Workbook,
    names: &ParsedNames,
    name_stack: &mut Vec<String>,
    depth: usize,
    collector: &mut Collector,
) {
    if depth > MAX_FORMULA_DEPTH {
        collector.depth_exceeded = true;
        return;
    }
    match expression {
        Expr::Reference(reference) => {
            if let Some(region) = resolve_reference_region(reference, context_sheet, workbook) {
                collector.regions.push(region);
            }
        }
        Expr::Name(name) => {
            let folded = name.to_lowercase();
            collector.used_names.insert(folded.clone());
            let Some(definition) = names.get(&folded) else {
                return;
            };
            if name_stack.iter().any(|entry| entry == &folded) {
                collector.name_cycle = true;
                return;
            }
            let Some(expression) = definition else {
                return;
            };
            name_stack.push(folded);
            collect_expr(
                expression,
                context_sheet,
                workbook,
                names,
                name_stack,
                depth + 1,
                collector,
            );
            name_stack.pop();
        }
        Expr::Unary { operand, .. } | Expr::Percent(operand) => collect_expr(
            operand,
            context_sheet,
            workbook,
            names,
            name_stack,
            depth + 1,
            collector,
        ),
        Expr::Binary { left, right, .. } => {
            collect_expr(
                left,
                context_sheet,
                workbook,
                names,
                name_stack,
                depth + 1,
                collector,
            );
            collect_expr(
                right,
                context_sheet,
                workbook,
                names,
                name_stack,
                depth + 1,
                collector,
            );
        }
        Expr::Call { args, .. } => {
            for argument in args {
                collect_expr(
                    argument,
                    context_sheet,
                    workbook,
                    names,
                    name_stack,
                    depth + 1,
                    collector,
                );
            }
        }
        Expr::Number(_) | Expr::Text(_) | Expr::Bool(_) | Expr::Error(_) | Expr::Missing => {}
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
        let mut formula_index: BTreeMap<usize, BTreeMap<u32, BTreeSet<u32>>> = BTreeMap::new();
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
                formula_index
                    .entry(sheet_index)
                    .or_default()
                    .entry(address.row())
                    .or_default()
                    .insert(address.column());
            }
        }

        let mut regions_per_node: Vec<Vec<Region>> = Vec::with_capacity(nodes.len());
        for node in &mut nodes {
            let mut collector = Collector::default();
            if let Some(expression) = &node.expression {
                let mut name_stack = Vec::new();
                collect_expr(
                    expression,
                    node.key.0,
                    workbook,
                    &names,
                    &mut name_stack,
                    0,
                    &mut collector,
                );
            }
            node.used_names = std::mem::take(&mut collector.used_names);
            node.name_cycle = collector.name_cycle;
            node.invalid = collector.depth_exceeded;
            regions_per_node.push(collector.regions);
        }

        let node_count = nodes.len();
        let mut cell_rev: BTreeMap<(usize, CellAddr), Vec<usize>> = BTreeMap::new();
        let mut range_rev: BTreeMap<usize, Vec<(Region, usize)>> = BTreeMap::new();
        let mut name_dependents: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut forward_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); node_count];
        let mut dependent_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); node_count];

        for (node_id, regions) in regions_per_node.into_iter().enumerate() {
            for region in regions {
                if let Some(address) = region.single_cell() {
                    let key = (region.sheet, address);
                    cell_rev.entry(key).or_default().push(node_id);
                    if let Some(dep_id) = node_by_cell.get(&key) {
                        forward_sets[node_id].insert(*dep_id);
                        dependent_sets[*dep_id].insert(node_id);
                    }
                } else {
                    range_rev
                        .entry(region.sheet)
                        .or_default()
                        .push((region, node_id));
                    if let Some(rows) = formula_index.get(&region.sheet) {
                        for (row, columns) in rows.range(region.row_start..=region.row_end) {
                            for column in columns.range(region.column_start..=region.column_end) {
                                let Some(address) = CellAddr::new(*row, *column).ok() else {
                                    continue;
                                };
                                if let Some(dep_id) = node_by_cell.get(&(region.sheet, address)) {
                                    forward_sets[node_id].insert(*dep_id);
                                    dependent_sets[*dep_id].insert(node_id);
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
        (0..count).filter(|id| !processed[*id]).collect()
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
        &self,
        workbook: &Workbook,
        edited_sheet: usize,
        edit: GridEdit,
    ) -> BTreeSet<String> {
        let mut affected = BTreeSet::new();
        for (name, definition) in &self.names {
            let Some(expression) = definition else {
                continue;
            };
            let mut collector = Collector::default();
            let mut name_stack = Vec::new();
            collect_expr(
                expression,
                edited_sheet,
                workbook,
                &self.names,
                &mut name_stack,
                0,
                &mut collector,
            );
            if collector
                .regions
                .iter()
                .any(|region| region.intersects_grid_edit(edited_sheet, edit))
            {
                affected.insert(name.clone());
            }
        }
        affected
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
    let graph = DependencyGraph::build(workbook)?;
    let cells = graph
        .nodes_affected_by_grid_edit(edited_sheet, edit)
        .into_iter()
        .map(|id| graph.nodes[id].key)
        .collect();
    let names = graph.names_affected_by_grid_edit(workbook, edited_sheet, edit);
    Ok(GridEditSeeds { cells, names })
}

/// Recalculate formulas on `workbook`.
pub(crate) fn recalculate(workbook: &mut Workbook, mode: RecalcMode) -> Result<RecalcReport> {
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
    let mut assignments: Vec<((usize, CellAddr), CellValue)> = Vec::with_capacity(dirty.len());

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
        let result = if node.name_cycle {
            CellValue::Error("#CYCLE!".to_owned())
        } else if node.invalid {
            CellValue::Error("#VALUE!".to_owned())
        } else if let Some(expression) = &node.expression {
            evaluate_to_cell_value(expression, node.key.0, workbook, &graph.names, &overlay)
        } else {
            CellValue::Error("#VALUE!".to_owned())
        };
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
        let result = CellValue::Error("#CYCLE!".to_owned());
        overlay.insert(key, result.clone());
        assignments.push((key, result));
    }

    let mut cycle_cells: Vec<CellLocation> = assignments
        .iter()
        .filter_map(|((sheet_index, address), result)| match result {
            CellValue::Error(literal) if literal == "#CYCLE!" => Some(CellLocation {
                sheet_index: *sheet_index,
                address: *address,
            }),
            _ => None,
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
}
