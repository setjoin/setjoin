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
//! internally and reported through `RecalcReport::cycle_cells`. With iteration
//! disabled, ordinary self-references confined to IF results block only when
//! read. Actual cycles cache the native Excel error `#VALUE!`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use crate::address::CellAddr;
use crate::calc_mode::{self, CalcMode, IterationDiagnostic, IterationSettings};
use crate::error::{Error, Result};
use crate::eval::random_seq::{Generator, RandomStream};
use crate::eval::{
    evaluate_for_spill_with_budget, functions_x01, functions_x06, EvalBudget, EvalOutput, Expr,
    ParsedNames, RefShape, Reference, ResultOverlay, EVAL_WORK_BUDGET, MAX_EVAL_VALUE_ELEMENTS,
    MAX_FORMULA_DEPTH, MAX_NAME_CACHE_BYTES, RECALC_EVAL_WORK_BUDGET,
};
use crate::grid::GridEdit;
use crate::limits::{LimitKind, RecalcError, RecalcRun};
use crate::model::{Workbook, MAX_FORMULA_CHARS};
use crate::names::parse_defined_names;
use crate::spill::{
    check_spill_obstruction, parse_merge_ranges, remap_array_anchors_for_move, shift_array_anchors,
    SpillBlockerKind, SpillDiagnostic, SpillRange, SpillState,
};
use crate::table::resolve_structured_ref;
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
#[derive(Clone, Debug, PartialEq)]
pub struct RecalcReport {
    /// Total formula cells in the workbook after the run.
    pub total_formulas: usize,
    /// Formula cells evaluated during this run (including deterministic cycle
    /// assignments, whose native cached error is `#VALUE!`).
    pub recalculated: usize,
    /// Formula cells selected as dirty before evaluation.
    pub dirty: usize,
    /// Evaluated cells that are circular dependencies or their affected
    /// dependents, in workbook order. In iterative mode only actual cycle
    /// members are listed. See `iterations` for their termination status.
    pub cycle_cells: Vec<CellLocation>,
    /// One entry per evaluated circular component, in dependency order.
    pub iterations: Vec<IterationDiagnostic>,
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
    /// Only set on a disposable evaluation clone. Never loaded or saved.
    pub(crate) language_stub: BTreeMap<crate::LanguageRequest, String>,
    pub(crate) mode: Option<CalcMode>,
    pub(crate) last_report: Option<RecalcReport>,
    pub(crate) iteration: Option<IterationSettings>,
    /// Explicit replay state only. XLSX never supplies or persists a seed.
    pub(crate) random_seed: Option<u64>,
    pub(crate) local_clock: Option<crate::ExcelDate>,
    /// False until the engine has calculated every formula at least once. A
    /// workbook opened from XLSX starts false, so stale `<v>` caches can never
    /// satisfy an incremental calculation on their own.
    pub(crate) has_calculated: bool,
    /// Active IF self-reads from the last calculation of each cell. A clean
    /// cycle must still block dirty consumers, even through IFERROR.
    pub(crate) conditional_cycles: BTreeSet<(usize, CellAddr)>,
    /// Anchors and readers whose cycle prevented publishing the spill
    /// followers that would otherwise connect them on the next run.
    pub(crate) spill_cycle_cells: BTreeSet<(usize, CellAddr)>,
    /// Cells changed since the last calculation whose dependents may be dirty.
    pub(crate) dirty_cells: BTreeSet<(usize, CellAddr)>,
    /// Case-folded defined names changed since the last calculation.
    pub(crate) dirty_names: BTreeSet<String>,
    /// Case-folded structured table names changed/resized/removed since last calculation.
    pub(crate) dirty_tables: BTreeSet<String>,
    /// Conservative full-recalculation request (for example when pending dirty
    /// seeds cannot be shifted safely by a grid edit).
    pub(crate) dirty_all: bool,
    /// Sheet positions/counts can change without changing any cell.
    pub(crate) sheet_layout_changed: bool,
    pub(crate) format_changed: bool,
    /// Formula cells explicitly marked as dynamic array (`t="array"`) formulas
    /// and their optional declared range end address from OOXML `ref`.
    pub(crate) array_anchors: BTreeMap<(usize, CellAddr), Option<CellAddr>>,
    /// Live dynamic array spill ranges, ghost cells and `#SPILL!` diagnostics.
    pub(crate) spill: SpillState,
}

impl CalcState {
    fn invalidate_dynamic_cycles(&mut self) {
        self.dirty_cells.append(&mut self.conditional_cycles);
        self.dirty_cells.append(&mut self.spill_cycle_cells);
    }

    pub(crate) fn is_clean(&self) -> bool {
        self.has_calculated
            && self.dirty_cells.is_empty()
            && self.dirty_names.is_empty()
            && self.dirty_tables.is_empty()
            && !self.sheet_layout_changed
            && !self.format_changed
            && !self.dirty_all
    }

    pub(crate) fn mark_cell(&mut self, sheet_index: usize, address: CellAddr) {
        self.dirty_cells.insert((sheet_index, address));
    }

    pub(crate) fn mark_name(&mut self, name: &str) {
        self.dirty_names.insert(name.to_lowercase());
    }

    pub(crate) fn mark_table(&mut self, name: &str) {
        self.dirty_tables.insert(name.to_lowercase());
    }
}

/// Shift pending dirty cell sheet indices after inserting a worksheet at
/// `inserted_at`.
pub(crate) fn shift_dirty_sheet_indices(state: &mut CalcState, inserted_at: usize) {
    state.invalidate_dynamic_cycles();
    state.sheet_layout_changed = true;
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
    shift_array_anchors(&mut state.array_anchors, inserted_at);
    state.spill.shift_sheet_indices(inserted_at);
}

/// Remap pending dirty cell sheet indices after `move_sheet(from, to)`.
pub(crate) fn remap_dirty_sheet_indices_for_move(state: &mut CalcState, from: usize, to: usize) {
    if from == to {
        return;
    }
    state.invalidate_dynamic_cycles();
    state.sheet_layout_changed = true;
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
    remap_array_anchors_for_move(&mut state.array_anchors, from, to);
    state.spill.remap_sheet_indices_for_move(from, to);
}

/// Remove pending dirty state for `deleted_sheet` and decrement higher sheet indices.
pub(crate) fn remove_dirty_sheet_index(state: &mut CalcState, deleted_sheet: usize) {
    state.conditional_cycles.clear(); // Sheet deletion forces a full calculation.
    state.spill_cycle_cells.clear();
    let old = std::mem::take(&mut state.dirty_cells);
    let mut updated = BTreeSet::new();
    for (sheet_index, address) in old {
        if sheet_index == deleted_sheet {
            continue;
        }
        let shifted = if sheet_index > deleted_sheet {
            sheet_index - 1
        } else {
            sheet_index
        };
        updated.insert((shifted, address));
    }
    state.dirty_cells = updated;
    let old_anchors = std::mem::take(&mut state.array_anchors);
    for ((sheet_index, address), end) in old_anchors {
        if sheet_index == deleted_sheet {
            continue;
        }
        let shifted = if sheet_index > deleted_sheet {
            sheet_index - 1
        } else {
            sheet_index
        };
        state.array_anchors.insert((shifted, address), end);
    }
    state.spill.clear_all();
    state.dirty_all = true;
}

pub(crate) fn transform_addr_for_grid_edit(addr: CellAddr, edit: GridEdit) -> Option<CellAddr> {
    let mut row = addr.row();
    let mut column = addr.column();
    match edit {
        GridEdit::InsertRows { at, count } => {
            if row >= at {
                row = row.checked_add(count).filter(|v| *v <= CellAddr::MAX_ROW)?;
            }
        }
        GridEdit::DeleteRows { at, count } => {
            let end = at.saturating_add(count).saturating_sub(1);
            if row >= at && row <= end {
                return None;
            } else if row > end {
                row -= count;
            }
        }
        GridEdit::InsertColumns { at, count } => {
            if column >= at {
                column = column
                    .checked_add(count)
                    .filter(|v| *v <= CellAddr::MAX_COLUMN)?;
            }
        }
        GridEdit::DeleteColumns { at, count } => {
            let end = at.saturating_add(count).saturating_sub(1);
            if column >= at && column <= end {
                return None;
            } else if column > end {
                column -= count;
            }
        }
    }
    CellAddr::new(row, column).ok()
}

/// In manual mode an intact spill moves with its anchor until the next
/// calculation. An insertion through a spill would split its old display,
/// so discard that rectangle instead of filling the inserted band.
fn shift_manual_spill_displays(spill: &mut SpillState, sheet_index: usize, edit: GridEdit) {
    let SpillState {
        ranges,
        mut ghost_values,
        ..
    } = std::mem::take(spill);
    for ((sheet, anchor), range) in ranges {
        let shift = |addr| {
            if sheet == sheet_index {
                transform_addr_for_grid_edit(addr, edit)
            } else {
                Some(addr)
            }
        };
        let Some(moved) = shift(anchor)
            .and_then(|start| SpillRange::new(sheet, start, range.rows, range.cols))
            .filter(|moved| shift(range.end) == Some(moved.end))
        else {
            continue;
        };
        for (old, new) in range.ghost_cells().into_iter().zip(moved.ghost_cells()) {
            if let Some(value) = ghost_values.remove(&(sheet, old)) {
                spill.ghost_values.insert((sheet, new), value);
                spill.ghost_to_anchor.insert((sheet, new), moved.anchor);
            }
        }
        spill.ranges.insert((sheet, moved.anchor), moved);
    }
}

/// Move or remove pending dirty cells in the edited sheet according to a grid
/// edit. If a pending seed cannot be represented inside the grid, fall back to
/// a conservative full recalculation.
pub(crate) fn transform_dirty_for_grid_edit(
    state: &mut CalcState,
    sheet_index: usize,
    edit: GridEdit,
) {
    state.invalidate_dynamic_cycles();
    // Shift explicit array-anchor metadata separately from display caches.
    let old_anchors = std::mem::take(&mut state.array_anchors);
    for ((sheet, anchor), end_opt) in old_anchors {
        if sheet != sheet_index {
            state.array_anchors.insert((sheet, anchor), end_opt);
            continue;
        }
        if let Some(new_anchor) = transform_addr_for_grid_edit(anchor, edit) {
            let new_end = end_opt.and_then(|end| transform_addr_for_grid_edit(end, edit));
            state.array_anchors.insert((sheet, new_anchor), new_end);
        }
    }
    if !state.spill.ranges.is_empty() || !state.spill.blocked.is_empty() {
        if state.mode == Some(CalcMode::Manual)
            && matches!(
                edit,
                GridEdit::InsertRows { .. } | GridEdit::InsertColumns { .. }
            )
        {
            shift_manual_spill_displays(&mut state.spill, sheet_index, edit);
        } else {
            state.spill.clear_all();
        }
        state.dirty_all = true;
    }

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
pub enum RecalcMode {
    Full,
    Incremental,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Region {
    sheet: usize,
    formula_text_only: bool,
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
/// Hard cumulative cap on reverse-index entries (values, formula text, ranges,
/// names and tables) materialized in one graph build. It fails closed before
/// millions of range entries can make incremental dirty scans quadratic.
const MAX_REVERSE_INDEX_ENTRIES: usize = MAX_GRAPH_EDGES;
/// Maximum region comparisons performed by one incremental dirty-selection
/// pass. Exceeding it falls back to a full recalculation instead of letting
/// dirty-cell range scans run unbounded.
const DIRTY_SCAN_BUDGET: usize = COLLECT_WORK_BUDGET;
/// Hard cap on dynamic spill convergence waves per recalculation run.
const MAX_SPILL_WAVES: usize = 32;
/// Hard cumulative budget for cached formula results retained by one
/// recalculation run, covering clean-cache seeding, the evaluation overlay and
/// the pending assignments. Exceeding it fails closed before any cache commits.
const RECALC_CACHE_BYTES_BUDGET: usize = 64 * 1024 * 1024;

/// Strongest recalculation requirement of a formula and its expanded names.
/// A pivot refresh or literal INDIRECT can change the result without a dirty
/// source cell. Computed addresses additionally need the results of formulas
/// with no statically known consumers.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum RuntimeDependency {
    #[default]
    Static,
    Recheck,
    DynamicTarget,
}

#[derive(Clone, Default)]
struct NameExpansion {
    reference_only: bool,
    runtime: RuntimeDependency,
    uses_sheet_layout: bool,
    regions: BTreeSet<Region>,
    used_names: BTreeSet<u32>,
    used_tables: BTreeSet<String>,
    volatile: bool,
    uses_caller_cell: bool,
    caller_specific_regions: bool,
    name_cycle: bool,
    min_cycle_stack: Option<usize>,
    max_depth: usize,
    depth_exceeded: bool,
}

#[derive(Default)]
struct Collected {
    caller: Option<(usize, CellAddr)>,
    in_if_result: bool,
    in_formula_text: bool,
    requires_self: bool,
    reference_only: bool,
    runtime: RuntimeDependency,
    uses_sheet_layout: bool,
    regions: BTreeSet<Region>,
    used_names: BTreeSet<u32>,
    used_tables: BTreeSet<String>,
    volatile: bool,
    uses_caller_cell: bool,
    caller_specific_regions: bool,
    max_depth: usize,
    name_cycle: bool,
    min_cycle_stack: Option<usize>,
    depth_exceeded: bool,
}

/// Interns case-folded defined-name identifiers to compact IDs so per-node
/// dependency sets and memoized expansions never retain cloned strings.
#[derive(Default)]
struct NameInterner {
    ids: BTreeMap<String, u32>,
    bytes: usize,
}

impl NameInterner {
    fn new() -> Self {
        Self::default()
    }

    fn intern(&mut self, name: &str, collector: &mut Collector) -> Result<u32> {
        if let Some(id) = self.ids.get(name) {
            return Ok(*id);
        }
        let next_bytes = self.bytes.saturating_add(name.len());
        if next_bytes > MAX_NAME_CACHE_BYTES {
            return Err(Error::LimitExceeded(format!(
                "dependency graph name interner exceeded {MAX_NAME_CACHE_BYTES} bytes"
            )));
        }
        let id = u32::try_from(self.ids.len()).map_err(|_| {
            Error::LimitExceeded(
                "dependency graph name interner exceeded identifier capacity".to_owned(),
            )
        })?;
        collector.charge(name.len().max(1))?;
        self.bytes = next_bytes;
        self.ids.insert(name.to_owned(), id);
        Ok(id)
    }

    fn get(&self, name: &str) -> Option<u32> {
        self.ids.get(name).copied()
    }
}

impl Collected {
    fn record_region(&mut self, region: Region) {
        if let Some((sheet, address)) = self.caller {
            self.requires_self |=
                !region.formula_text_only && region.sheet == sheet && region.contains(address);
        }
        self.regions.insert(region);
    }

    fn merge_cycle(&mut self, index: Option<usize>) {
        let Some(index) = index else {
            return;
        };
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

/// Charge the collector for retaining one parsed formula AST: one unit per AST
/// node plus payload bytes for identifiers, text/error literals and sheet
/// qualifiers. The traversal is iterative so a deep AST cannot overflow the
/// stack while charging.
fn charge_expression_ast(expression: &Expr, collector: &mut Collector) -> Result<()> {
    let mut stack = vec![expression];
    while let Some(node) = stack.pop() {
        collector.charge(1)?;
        match node {
            Expr::Text(text) | Expr::Error(text) | Expr::Name(text) => {
                collector.charge(text.len())?;
            }
            Expr::Reference(reference) => {
                if let Some(sheet) = &reference.sheet {
                    collector.charge(sheet.len())?;
                }
            }
            Expr::SpillRef { sheet, .. } => {
                if let Some(sheet) = sheet {
                    collector.charge(sheet.len())?;
                }
            }
            Expr::StructuredRef(sref) => {
                if let Some(name) = &sref.table_name {
                    collector.charge(name.len())?;
                }
                if let Some(col) = &sref.start_column {
                    collector.charge(col.len())?;
                }
                if let Some(col) = &sref.end_column {
                    collector.charge(col.len())?;
                }
            }
            Expr::Call { name, args } => {
                collector.charge(name.len())?;
                for argument in args {
                    stack.push(argument);
                }
            }
            Expr::Invoke { callee, args } => {
                stack.push(callee);
                stack.extend(args);
            }
            Expr::Array { values, .. } => {
                for value in values {
                    stack.push(value);
                }
            }
            Expr::Unary { operand, .. }
            | Expr::Percent(operand)
            | Expr::ImplicitIntersect(operand) => stack.push(operand),
            Expr::Binary { left, right, .. } => {
                stack.push(left);
                stack.push(right);
            }
            Expr::Number(_) | Expr::Bool(_) | Expr::Missing => {}
        }
    }
    Ok(())
}

struct LocalTaintedExpansion {
    expansion: Rc<NameExpansion>,
    /// Active caller frames `(stack_index, name_id)` present when this
    /// expansion ran that were short-circuited on (`used_names.contains`).
    /// Reusing this entry requires every listed `(stack_index, name_id)` to
    /// remain at the same stack slot and no other active frame to appear in
    /// `expansion.used_names`.
    stack_deps: Vec<(usize, u32)>,
}

struct ExpansionContext<'a> {
    locals: Vec<String>,
    workbook: &'a Workbook,
    names: &'a ParsedNames,
    expansions: &'a mut BTreeMap<(usize, u32), Rc<NameExpansion>>,
    local_tainted_cache: BTreeMap<(usize, u32), LocalTaintedExpansion>,
    interner: &'a mut NameInterner,
    /// Active (name ID, is a LAMBDA definition) frames.
    name_stack: Vec<(u32, bool)>,
    caller_cell: Option<CellAddr>,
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

fn charge_reverse_entry(entries: &mut usize, collector: &mut Collector) -> Result<()> {
    if *entries >= MAX_REVERSE_INDEX_ENTRIES {
        return Err(Error::LimitExceeded(format!(
            "dependency graph reverse index exceeded {MAX_REVERSE_INDEX_ENTRIES} entries"
        )));
    }
    collector.charge(1)?;
    *entries = entries.saturating_add(1);
    Ok(())
}

struct GraphNode {
    conditional_self: bool,
    runtime: RuntimeDependency,
    uses_sheet_layout: bool,
    uses_caller_cell: bool,
    key: (usize, CellAddr),
    expression: Option<Expr>,
    volatile: bool,
    name_cycle: bool,
    invalid: bool,
}

struct DependencyGraph {
    nodes: Vec<GraphNode>,
    names: ParsedNames,
    expansions: BTreeMap<(usize, u32), Rc<NameExpansion>>,
    interner: NameInterner,
    node_by_cell: BTreeMap<(usize, CellAddr), usize>,
    cell_rev: BTreeMap<(usize, CellAddr), Vec<usize>>,
    formula_text_rev: BTreeMap<(usize, CellAddr), Vec<usize>>,
    range_rev: BTreeMap<usize, Vec<(Region, usize)>>,
    name_dependents: BTreeMap<u32, Vec<usize>>,
    table_dependents: BTreeMap<String, Vec<usize>>,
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
        formula_text_only: false,
        row_start,
        row_end,
        column_start,
        column_end,
    })
}

impl ExpansionContext<'_> {
    fn has_ordinary_frame_from(&self, index: usize) -> bool {
        self.name_stack[index..].iter().any(|(_, lambda)| !lambda)
    }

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
                if reference.literal_indirect {
                    // The graph knows this target, so retain its edges without
                    // keeping the entire workbook alive for a dynamic lookup.
                    output.runtime = output.runtime.max(RuntimeDependency::Recheck);
                }
                let workbook = self.workbook;
                if let Some(mut region) =
                    resolve_reference_region(reference, context_sheet, workbook)
                {
                    self.collector.charge(1)?;
                    if output.in_formula_text {
                        region.formula_text_only = true;
                        region.row_end = region.row_start;
                        region.column_end = region.column_start;
                    }
                    // Ordinary references use the evaluator's pending-target
                    // hook. Keep every region for invalidation and accounting.
                    if output.in_if_result {
                        output.regions.insert(region);
                    } else {
                        output.record_region(region);
                    }
                }
                Ok(())
            }
            Expr::SpillRef { sheet, row, column } => {
                let target_sheet = match sheet {
                    Some(name) => self.workbook.sheet_index(name),
                    None => Some(context_sheet),
                };
                if let (Some(target_sheet), Ok(addr)) = (target_sheet, CellAddr::new(*row, *column))
                {
                    self.collector.charge(1)?;
                    output.record_region(Region {
                        sheet: target_sheet,
                        formula_text_only: false,
                        row_start: addr.row(),
                        row_end: addr.row(),
                        column_start: addr.column(),
                        column_end: addr.column(),
                    });
                }
                Ok(())
            }
            Expr::Array { values, .. } => {
                for value in values {
                    self.collect_expression(value, context_sheet, depth + 1, output)?;
                }
                Ok(())
            }
            Expr::Name(name) => self.collect_name(name, context_sheet, depth, output),
            Expr::StructuredRef(sref) => {
                self.collector.charge(1)?;
                if sref.table_name.is_none()
                    || sref.specifier == crate::table::StructuredRefSpecifier::ThisRow
                {
                    output.uses_caller_cell = true;
                    output.caller_specific_regions = true;
                }
                if let Some(table_name) = &sref.table_name {
                    output.used_tables.insert(table_name.to_lowercase());
                } else if let Some(cell) = self.caller_cell {
                    if let Some(table) = self
                        .workbook
                        .tables
                        .iter()
                        .find(|t| t.sheet_index == context_sheet && t.contains(cell))
                    {
                        output.used_tables.insert(table.name.to_lowercase());
                    }
                }
                if let Ok((target_sheet, start, end)) = resolve_structured_ref(
                    sref,
                    &self.workbook.tables,
                    context_sheet,
                    self.caller_cell,
                ) {
                    let end = if output.in_formula_text { start } else { end };
                    output.record_region(Region {
                        sheet: target_sheet,
                        formula_text_only: output.in_formula_text,
                        row_start: start.row(),
                        row_end: end.row(),
                        column_start: start.column(),
                        column_end: end.column(),
                    });
                }
                Ok(())
            }
            Expr::ImplicitIntersect(operand) => {
                output.uses_caller_cell = true;
                self.collect_expression(operand, context_sheet, depth + 1, output)
            }
            Expr::Unary { operand, .. } | Expr::Percent(operand) => {
                self.collect_expression(operand, context_sheet, depth + 1, output)
            }
            Expr::Binary { left, right, .. } => {
                self.collect_expression(left, context_sheet, depth + 1, output)?;
                self.collect_expression(right, context_sheet, depth + 1, output)
            }
            Expr::Call { name, args }
                if name.eq_ignore_ascii_case("LET") || name.eq_ignore_ascii_case("LAMBDA") =>
            {
                let base = self.locals.len();
                if let Some((body, bindings)) = args.split_last() {
                    let stride = if name.eq_ignore_ascii_case("LET") {
                        2
                    } else {
                        1
                    };
                    for binding in bindings.chunks_exact(stride) {
                        self.collector.charge(1)?;
                        if let Some(value) = binding.get(1) {
                            self.collect_expression(value, context_sheet, depth + 1, output)?;
                        }
                        if let Expr::Name(local) = &binding[0] {
                            self.locals.push(local.to_lowercase());
                        }
                    }
                    self.collect_expression(body, context_sheet, depth + 1, output)?;
                }
                self.locals.truncate(base);
                Ok(())
            }
            // ISOMITTED inspects the parameter slot, never an external value.
            Expr::Call { name, .. } if name.eq_ignore_ascii_case("ISOMITTED") => Ok(()),
            Expr::Invoke { callee, args } => {
                self.collect_expression(callee, context_sheet, depth + 1, output)?;
                for argument in args {
                    self.collect_expression(argument, context_sheet, depth + 1, output)?;
                }
                Ok(())
            }
            Expr::Call { name, args } => {
                self.collect_call(name, args, context_sheet, depth, output)
            }
            Expr::Number(_) | Expr::Text(_) | Expr::Bool(_) | Expr::Error(_) | Expr::Missing => {
                Ok(())
            }
        }
    }

    fn collect_call(
        &mut self,
        name: &str,
        args: &[Expr],
        context_sheet: usize,
        depth: usize,
        output: &mut Collected,
    ) -> Result<()> {
        let upper = name.to_ascii_uppercase();
        if upper == "IF" && matches!(args.len(), 2 | 3) {
            self.collect_expression(&args[0], context_sheet, depth + 1, output)?;
            let outer = output.in_if_result;
            output.in_if_result = true;
            for branch in &args[1..] {
                self.collect_expression(branch, context_sheet, depth + 1, output)?;
            }
            output.in_if_result = outer;
            return Ok(());
        }
        if !crate::eval::is_builtin(&upper) {
            self.collect_name(name, context_sheet, depth, output)?;
        }
        let name = functions_x06::canonical(&upper);
        match name {
            "OFFSET" | "INDIRECT" => output.runtime = RuntimeDependency::DynamicTarget,
            "GETPIVOTDATA" => output.runtime = output.runtime.max(RuntimeDependency::Recheck),
            "FORMULATEXT"
                if matches!(
                    args,
                    [Expr::Reference(_) | Expr::StructuredRef(_) | Expr::Name(_)]
                ) =>
            {
                output.in_formula_text = true;
                self.collect_expression(&args[0], context_sheet, depth + 1, output)?;
                output.in_formula_text = false;
                return Ok(());
            }
            "ROW" | "COLUMN" | "ROWS" | "COLUMNS" | "AREAS" if args.len() == 1 => {
                // Direct areas contribute coordinates only. Leave the
                // expressions intact so evaluation checks sheet names.
                for area in functions_x06::areas(&args[0]) {
                    if let Expr::Reference(reference) = area {
                        // A previously missing sheet in quoted text can be added.
                        output.uses_sheet_layout |=
                            reference.literal_indirect && reference.sheet.is_some();
                    } else {
                        self.collect_expression(area, context_sheet, depth + 1, output)?;
                    }
                }
                return Ok(());
            }
            _ => {}
        }
        output.uses_sheet_layout |= crate::eval::uses_sheet_layout(name);
        output.uses_caller_cell |= (args.len() == 1 && name == "CELL")
            || (args.is_empty() && matches!(name, "ROW" | "COLUMN"));
        output.volatile |= Generator::parse(name).is_some_and(Generator::is_volatile);
        output.volatile |= crate::eval::functions_x13::volatile_function(name);
        // Only the arguments of this aggregate can introduce implicit
        // table-filter dependencies, never sibling expressions.
        let filters = if self.workbook.tables.is_empty() {
            0..0
        } else {
            functions_x01::filter_arguments(name, args)
        };
        for (index, argument) in args.iter().enumerate() {
            if !filters.contains(&index) || functions_x01::calculated_array(argument) {
                self.collect_expression(argument, context_sheet, depth + 1, output)?;
                continue;
            }
            let mut regions = std::mem::take(&mut output.regions);
            self.collect_expression(argument, context_sheet, depth + 1, output)?;
            for region in &output.regions {
                self.collector.charge(1)?;
                for addr in functions_x01::filter_inputs(
                    self.workbook,
                    region.sheet,
                    region.row_start,
                    region.row_end,
                    |cost| self.collector.charge(cost),
                    &mut output.used_tables,
                )? {
                    output.requires_self |= output.caller == Some((region.sheet, addr));
                    regions.insert(Region {
                        sheet: region.sheet,
                        formula_text_only: false,
                        row_start: addr.row(),
                        row_end: addr.row(),
                        column_start: addr.column(),
                        column_end: addr.column(),
                    });
                }
            }
            regions.extend(std::mem::take(&mut output.regions));
            output.regions = regions;
        }
        Ok(())
    }

    fn collect_name(
        &mut self,
        name: &str,
        context_sheet: usize,
        depth: usize,
        output: &mut Collected,
    ) -> Result<()> {
        let folded = name.to_lowercase();
        self.collector.charge(1 + self.locals.len())?;
        if self.locals.contains(&folded) {
            return Ok(());
        }
        let name_id = self.interner.intern(&folded, self.collector)?;
        output.used_names.insert(name_id);
        let names = self.names;
        let Some(definition) = names
            .get(&(Some(context_sheet), folded.clone()))
            .or_else(|| names.get(&(None, folded)))
        else {
            return Ok(());
        };
        if let Some(stack_index) = self.name_stack.iter().position(|(id, _)| *id == name_id) {
            // Only a loop entirely through already constructed closures is
            // recursive invocation. An ordinary name in the loop needs its
            // own unfinished value, regardless of which name closed the loop.
            output.merge_cycle(Some(stack_index));
            output.name_cycle |= self.has_ordinary_frame_from(stack_index);
            return Ok(());
        }
        let Some(program) = definition else {
            return Ok(());
        };
        if depth + 1 > MAX_FORMULA_DEPTH || self.name_stack.len() >= MAX_FORMULA_DEPTH {
            output.depth_exceeded = true;
            return Ok(());
        }
        // Match the evaluator's direct reference shortcut without caching a
        // text-only expansion for other uses of the name.
        if output.in_formula_text && matches!(program, Expr::Reference(_)) {
            return self.collect_expression(program, context_sheet, depth + 1, output);
        }
        let key = (context_sheet, name_id);
        // Check caller-tainted expansions scoped to the active root stack
        // first, then the global memo. A caller-tainted entry is valid only
        // when every recorded `(stack_index, name_id)` dependency still sits
        // at the same stack slot and no other active frame appears in its
        // `used_names` (so no new cycle short-circuit is introduced).
        let mut reusable = None;
        if !self.name_stack.is_empty() {
            if let Some(cached) = self.local_tainted_cache.get(&key) {
                self.collector.charge(self.name_stack.len().max(1))?;
                let deps_match = cached.stack_deps.iter().all(|(idx, id)| {
                    self.name_stack
                        .get(*idx)
                        .is_some_and(|(active, _)| active == id)
                });
                // A sibling path can insert an ordinary frame between the
                // same recursive target and this call without changing IDs
                // in stack_deps. Re-evaluate that formerly lambda-only loop.
                let mixed_path = !cached.expansion.name_cycle
                    && cached.expansion.min_cycle_stack.is_some_and(|index| {
                        index < self.name_stack.len() && self.has_ordinary_frame_from(index)
                    });
                if deps_match && !mixed_path {
                    let overlap_count = self
                        .name_stack
                        .iter()
                        .filter(|(active, _)| cached.expansion.used_names.contains(active))
                        .count();
                    if overlap_count == cached.stack_deps.len() {
                        reusable = Some(Rc::clone(&cached.expansion));
                    }
                }
            }
        }
        // Even a previously cycle-free expansion must be revisited if it
        // depends on an ordinary name currently being evaluated.
        if reusable.is_none() {
            if let Some(cached) = self.expansions.get(&key) {
                self.collector.charge(self.name_stack.len())?;
                if !self.name_stack.iter().any(|(active, lambda)| {
                    (cached.name_cycle || !lambda) && cached.used_names.contains(active)
                }) {
                    reusable = Some(Rc::clone(cached));
                }
            }
        }
        let expansion = if let Some(cached) = reusable {
            cached
        } else {
            let stack_base = self.name_stack.len();
            let is_lambda =
                matches!(program, Expr::Call { name, .. } if name.eq_ignore_ascii_case("LAMBDA"));
            self.name_stack.push((name_id, is_lambda));
            let mut collected = Collected {
                reference_only: matches!(program, Expr::Reference(_) | Expr::Name(_)),
                ..Collected::default()
            };
            let program_base = depth + 1;
            let caller = std::mem::take(&mut self.locals);
            self.collect_expression(program, context_sheet, program_base, &mut collected)?;
            self.locals = caller;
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
                reference_only: collected.reference_only,
                runtime: collected.runtime,
                uses_sheet_layout: collected.uses_sheet_layout,
                regions: collected.regions,
                used_names: collected.used_names,
                used_tables: collected.used_tables,
                volatile: collected.volatile,
                uses_caller_cell: collected.uses_caller_cell,
                caller_specific_regions: collected.caller_specific_regions,
                name_cycle: collected.name_cycle,
                min_cycle_stack,
                max_depth: relative_max_depth,
                depth_exceeded: combined_depth_exceeded,
            });
            // @ and ROW() change the value at the caller, but their collected
            // regions remain reusable. [@Col] can select different edges.
            // Self-contained expansions go into the global cache;
            // caller-tainted cyclic expansions go into the local per-root
            // memo keyed by their exact active stack dependencies so diamond
            // cycles stay linear instead of re-expanding exponentially.
            if !combined_depth_exceeded && !expansion.caller_specific_regions {
                if caller_stack_tainted {
                    self.collector.charge(self.name_stack.len().max(1))?;
                    let stack_deps = self
                        .name_stack
                        .iter()
                        .enumerate()
                        .filter(|(_, (id, _))| expansion.used_names.contains(id))
                        .map(|(idx, (id, _))| (idx, *id))
                        .collect();
                    self.local_tainted_cache.insert(
                        key,
                        LocalTaintedExpansion {
                            expansion: Rc::clone(&expansion),
                            stack_deps,
                        },
                    );
                } else {
                    self.expansions.insert(key, Rc::clone(&expansion));
                }
            }
            if self.name_stack.is_empty() {
                self.local_tainted_cache.clear();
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
        output.reference_only &= expansion.reference_only;
        output.name_cycle |= expansion.name_cycle;
        output.volatile |= expansion.volatile;
        output.runtime = output.runtime.max(expansion.runtime);
        output.uses_sheet_layout |= expansion.uses_sheet_layout;
        output.uses_caller_cell |= expansion.uses_caller_cell;
        output.caller_specific_regions |= expansion.caller_specific_regions;
        output.merge_cycle(expansion.min_cycle_stack);
        let merge_cost = expansion
            .regions
            .len()
            .saturating_add(expansion.used_names.len())
            .saturating_add(expansion.used_tables.len())
            .saturating_mul(2);
        self.collector.charge(merge_cost.max(1))?;
        for &region in &expansion.regions {
            if output.in_if_result && expansion.reference_only {
                output.regions.insert(region);
            } else {
                output.record_region(region);
            }
        }
        output
            .used_names
            .extend(expansion.used_names.iter().copied());
        output
            .used_tables
            .extend(expansion.used_tables.iter().cloned());
        Ok(())
    }
}

fn dedupe<T: Ord>(values: &mut Vec<T>) {
    values.sort();
    values.dedup();
}

enum DirtyNodes {
    Selected(BTreeSet<usize>),
    /// Selection exceeded its bounded scan budget (or uses a full mode); the
    /// caller recalculates every formula node without mutating workbook state.
    All,
}

fn collect_defined_names(
    workbook: &Workbook,
    run: &mut RecalcRun<'_>,
    collector: &mut Collector,
) -> std::result::Result<ParsedNames, RecalcError> {
    let mut names = ParsedNames::new();
    for entry in parse_defined_names(workbook.meta.defined_names.as_deref())? {
        collector.charge(entry.name.len())?;
        collector.charge(entry.formula.len())?;
        run.graph_checkpoint(collector.work, 0, 0)?;
        if entry.formula.chars().nth(MAX_FORMULA_CHARS).is_some() {
            return Err(RecalcError::LimitExceeded {
                kind: LimitKind::FormulaLength,
                message: format!("defined name formula exceeds {MAX_FORMULA_CHARS} characters"),
            });
        }
        let expression = run.parse(&entry.formula)?;
        if let Some(expr) = &expression {
            charge_expression_ast(expr, collector)?;
        }
        names.insert(
            (entry.local_sheet_id, entry.name.to_lowercase()),
            expression,
        );
    }
    Ok(names)
}

pub(crate) fn standalone_names(workbook: &Workbook) -> Result<ParsedNames> {
    collect_defined_names(workbook, &mut RecalcRun::default(), &mut Collector::new())
        .map_err(Error::from)
}

impl DependencyGraph {
    fn build(
        workbook: &Workbook,
        run: &mut RecalcRun<'_>,
    ) -> std::result::Result<Self, RecalcError> {
        // The collector starts before any formula text is parsed so AST
        // parsing and retention are charged incrementally and fail closed
        // before a large collection of wide formulas can exhaust memory.
        let mut collector = Collector::new();
        run.poll()?;
        let names = collect_defined_names(workbook, run, &mut collector)?;

        let mut nodes = Vec::new();
        let mut node_by_cell = BTreeMap::new();
        let mut formula_index: BTreeMap<usize, FormulaIndex> = BTreeMap::new();
        for (sheet_index, sheet) in workbook.sheets.iter().enumerate() {
            for (address, cell) in sheet.cells() {
                run.visit(address, cell)?;
                if cell.formula.is_none() {
                    continue;
                }
                collector.charge(1)?;
                let id = nodes.len();
                nodes.push(GraphNode {
                    conditional_self: false,
                    runtime: RuntimeDependency::Static,
                    uses_sheet_layout: false,
                    uses_caller_cell: false,
                    key: (sheet_index, address),
                    expression: None,
                    volatile: false,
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

        run.graph_checkpoint(collector.work, 0, 0)?;
        let node_count = nodes.len();
        let mut expansions: BTreeMap<(usize, u32), Rc<NameExpansion>> = BTreeMap::new();
        let mut interner = NameInterner::new();
        let mut cell_rev: BTreeMap<(usize, CellAddr), Vec<usize>> = BTreeMap::new();
        let mut formula_text_rev: BTreeMap<(usize, CellAddr), Vec<usize>> = BTreeMap::new();
        let mut range_rev: BTreeMap<usize, Vec<(Region, usize)>> = BTreeMap::new();
        let mut name_dependents: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        let mut table_dependents: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut forward_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); node_count];
        let mut dependent_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); node_count];
        let mut edge_count = 0usize;
        let mut reverse_entries = 0usize;
        {
            let mut context = ExpansionContext {
                locals: Vec::new(),
                workbook,
                names: &names,
                expansions: &mut expansions,
                local_tainted_cache: BTreeMap::new(),
                interner: &mut interner,
                name_stack: Vec::new(),
                caller_cell: None,
                collector: &mut collector,
            };
            for (node_id, node) in nodes.iter_mut().enumerate() {
                let key = node.key;
                let mut collected = Collected {
                    caller: Some(key),
                    ..Collected::default()
                };
                if let Some(text) = workbook
                    .cell(key.0, key.1)
                    .and_then(|cell| cell.formula.as_deref())
                {
                    context.collector.charge(text.len())?;
                    if let Some(expression) = run.parse(text)? {
                        charge_expression_ast(&expression, &mut *context.collector)?;
                        context.name_stack.clear();
                        context.caller_cell = Some(key.1);
                        context.collect_expression(&expression, key.0, 0, &mut collected)?;
                        node.expression = Some(expression);
                    }
                }
                node.name_cycle = collected.name_cycle;
                node.volatile = collected.volatile;
                node.runtime = collected.runtime;
                node.uses_sheet_layout = collected.uses_sheet_layout;
                node.uses_caller_cell = collected.uses_caller_cell;
                node.invalid = collected.depth_exceeded;
                let Collected {
                    requires_self,
                    regions,
                    used_names,
                    used_tables,
                    ..
                } = collected;
                for &region in &regions {
                    run.graph_checkpoint(context.collector.work, edge_count, reverse_entries)?;
                    if let Some(address) = region.single_cell() {
                        let key = (region.sheet, address);
                        charge_reverse_entry(&mut reverse_entries, &mut *context.collector)?;
                        if region.formula_text_only {
                            // A value read already covers edits to the same cell.
                            if !regions.contains(&Region {
                                formula_text_only: false,
                                ..region
                            }) {
                                formula_text_rev.entry(key).or_default().push(node_id);
                            }
                            continue;
                        }
                        cell_rev.entry(key).or_default().push(node_id);
                        if let Some(dep_id) = node_by_cell.get(&key) {
                            context.collector.charge(1)?;
                            insert_graph_edge(
                                node_id,
                                *dep_id,
                                &mut forward_sets,
                                &mut dependent_sets,
                                &mut edge_count,
                                &mut *context.collector,
                            )?;
                        }
                    } else {
                        charge_reverse_entry(&mut reverse_entries, &mut *context.collector)?;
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
                                    context.collector.charge(1)?;
                                    for row in rows.range(region.row_start..=region.row_end) {
                                        run.graph_checkpoint(
                                            context.collector.work,
                                            edge_count,
                                            reverse_entries,
                                        )?;
                                        context.collector.charge(1)?;
                                        let Ok(address) = CellAddr::new(*row, *column) else {
                                            continue;
                                        };
                                        if let Some(dep_id) =
                                            node_by_cell.get(&(region.sheet, address))
                                        {
                                            insert_graph_edge(
                                                node_id,
                                                *dep_id,
                                                &mut forward_sets,
                                                &mut dependent_sets,
                                                &mut edge_count,
                                                &mut *context.collector,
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
                                    context.collector.charge(1)?;
                                    for column in
                                        columns.range(region.column_start..=region.column_end)
                                    {
                                        run.graph_checkpoint(
                                            context.collector.work,
                                            edge_count,
                                            reverse_entries,
                                        )?;
                                        context.collector.charge(1)?;
                                        let Ok(address) = CellAddr::new(*row, *column) else {
                                            continue;
                                        };
                                        if let Some(dep_id) =
                                            node_by_cell.get(&(region.sheet, address))
                                        {
                                            insert_graph_edge(
                                                node_id,
                                                *dep_id,
                                                &mut forward_sets,
                                                &mut dependent_sets,
                                                &mut edge_count,
                                                &mut *context.collector,
                                            )?;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // Only defer a self-edge if every occurrence is guarded by
                // a valid IF. Keep other edges and iterative SCCs intact.
                if !requires_self
                    && !workbook.iteration_settings().iterate
                    && forward_sets[node_id].remove(&node_id)
                {
                    dependent_sets[node_id].remove(&node_id);
                    node.conditional_self = true;
                }
                for name_id in used_names {
                    charge_reverse_entry(&mut reverse_entries, &mut *context.collector)?;
                    name_dependents.entry(name_id).or_default().push(node_id);
                }
                for table_name in used_tables {
                    charge_reverse_entry(&mut reverse_entries, &mut *context.collector)?;
                    table_dependents
                        .entry(table_name)
                        .or_default()
                        .push(node_id);
                }
                run.graph_checkpoint(context.collector.work, edge_count, reverse_entries)?;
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
        for ids in table_dependents.values_mut() {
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
            interner,
            node_by_cell,
            cell_rev,
            formula_text_rev,
            range_rev,
            name_dependents,
            table_dependents,
            forward,
            dependents,
        })
    }

    fn dirty_nodes(&self, state: &CalcState, full: bool) -> DirtyNodes {
        if full || !state.has_calculated || state.dirty_all {
            return DirtyNodes::All;
        }
        let mut dirty = BTreeSet::new();
        let mut queue = VecDeque::new();
        fn seed(id: usize, dirty: &mut BTreeSet<usize>, queue: &mut VecDeque<usize>) {
            if dirty.insert(id) {
                queue.push_back(id);
            }
        }
        for (id, node) in self.nodes.iter().enumerate() {
            if node.volatile
                || node.runtime != RuntimeDependency::Static
                || (state.sheet_layout_changed && node.uses_sheet_layout)
            {
                seed(id, &mut dirty, &mut queue);
            }
        }
        // An edit can obstruct the unpublished range or remove its anchor.
        // Replay both ends even on volatile runs, without reviving stale edges.
        if !state.is_clean() || !queue.is_empty() {
            for key in &state.spill_cycle_cells {
                if let Some(&id) = self.node_by_cell.get(key) {
                    seed(id, &mut dirty, &mut queue);
                }
            }
        }
        let mut range_scan_work = 0usize;
        let mut cells = state.dirty_cells.iter().peekable();
        while let Some(entry) = cells.peek() {
            let (sheet_index, _) = **entry;
            let mut addresses = Vec::new();
            while let Some(entry) = cells.peek() {
                let (sheet, address) = **entry;
                if sheet != sheet_index {
                    break;
                }
                cells.next();
                addresses.push(address);
                if let Some(id) = self.node_by_cell.get(&(sheet_index, address)) {
                    seed(*id, &mut dirty, &mut queue);
                }
                for index in [&self.cell_rev, &self.formula_text_rev] {
                    if let Some(ids) = index.get(&(sheet_index, address)) {
                        for id in ids {
                            seed(*id, &mut dirty, &mut queue);
                        }
                    }
                }
                for anchor in state.spill.anchors_overlapping_cell(sheet_index, address) {
                    if let Some(id) = self.node_by_cell.get(&(sheet_index, anchor)) {
                        seed(*id, &mut dirty, &mut queue);
                    }
                }
            }
            if let Some(ranges) = self.range_rev.get(&sheet_index) {
                let comparisons = ranges.len().saturating_mul(addresses.len());
                range_scan_work = range_scan_work.saturating_add(comparisons);
                if range_scan_work > DIRTY_SCAN_BUDGET {
                    return DirtyNodes::All;
                }
                for address in &addresses {
                    for (region, id) in ranges {
                        if region.contains(*address) {
                            seed(*id, &mut dirty, &mut queue);
                        }
                    }
                }
            }
        }
        for name in &state.dirty_names {
            if let Some(name_id) = self.interner.get(name) {
                if let Some(ids) = self.name_dependents.get(&name_id) {
                    for id in ids {
                        seed(*id, &mut dirty, &mut queue);
                    }
                }
            }
        }
        for table_name in &state.dirty_tables {
            if let Some(ids) = self.table_dependents.get(table_name) {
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
        DirtyNodes::Selected(dirty)
    }

    /// Nodes that full-graph Kahn ordering cannot process: cycle members and
    /// every downstream node that transitively depends on them. Computing this
    /// from the complete dependency graph keeps incremental recalculation in
    /// parity with full recalculation when a dirty node also depends on a
    /// clean cycle member.
    fn cycle_blocked_nodes(
        &self,
        dyn_forward: &[BTreeSet<usize>],
        dyn_dependents: &[BTreeSet<usize>],
        clean_cycles: &BTreeSet<(usize, CellAddr)>,
    ) -> BTreeSet<usize> {
        let count = self.nodes.len();
        let mut indegree: Vec<usize> = self
            .forward
            .iter()
            .enumerate()
            .map(|(id, static_deps)| {
                let mut total = static_deps.len();
                if let Some(extra) = dyn_forward.get(id) {
                    for dep in extra {
                        if static_deps.binary_search(dep).is_err() {
                            total += 1;
                        }
                    }
                }
                total
            })
            .collect();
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
            if let Some(extra_consumers) = dyn_dependents.get(id) {
                for consumer in extra_consumers {
                    let already_static = self
                        .dependents
                        .get(id)
                        .is_some_and(|s| s.binary_search(consumer).is_ok());
                    if !already_static && indegree[*consumer] > 0 {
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
        blocked.extend(
            clean_cycles
                .iter()
                .filter_map(|key| self.node_by_cell.get(key)),
        );
        let mut queue: VecDeque<usize> = blocked.iter().copied().collect();
        while let Some(id) = queue.pop_front() {
            if let Some(consumers) = self.dependents.get(id) {
                for consumer in consumers {
                    if blocked.insert(*consumer) {
                        queue.push_back(*consumer);
                    }
                }
            }
            if let Some(extra_consumers) = dyn_dependents.get(id) {
                for consumer in extra_consumers {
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
        for (id, node) in self.nodes.iter().enumerate() {
            // Also mark the workbook dirty for manual views when the only
            // change was moving data underneath an unchanged quoted address.
            if node.runtime != RuntimeDependency::Static
                || (node.uses_caller_cell && node.key.0 == edited_sheet)
            {
                affected.insert(id);
            }
        }
        for ((sheet, address), node_ids) in self.cell_rev.iter().chain(&self.formula_text_rev) {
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
        let interner = &mut self.interner;
        let mut collector = Collector::new();
        let mut context = ExpansionContext {
            locals: Vec::new(),
            workbook,
            names,
            expansions,
            local_tainted_cache: BTreeMap::new(),
            interner,
            name_stack: Vec::new(),
            caller_cell: None,
            collector: &mut collector,
        };
        for ((scope, name), definition) in names {
            if definition.is_none() {
                continue;
            }
            let context_sheet = scope.unwrap_or(edited_sheet);
            let mut collected = Collected::default();
            context.name_stack.clear();
            context.collect_name(name, context_sheet, 0, &mut collected)?;
            if collected.regions.iter().any(|region| {
                region.sheet == edited_sheet
                    && if edit.is_rows() {
                        region.row_end >= edit.at()
                    } else {
                        region.column_end >= edit.at()
                    }
            }) {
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
    let mut graph = DependencyGraph::build(workbook, &mut RecalcRun::default())?;
    let cells = graph
        .nodes_affected_by_grid_edit(edited_sheet, edit)
        .into_iter()
        .map(|id| graph.nodes[id].key)
        .collect();
    let names = graph.names_affected_by_grid_edit(workbook, edited_sheet, edit)?;
    Ok(GridEditSeeds { cells, names })
}

// The parser already bounds AST depth. The static graph cannot determine a
// range constructed at evaluation time, even inside a defined name.
fn dynamic_reference(expr: &Expr) -> bool {
    match expr {
        Expr::Call { name, args } => {
            let function = name.rsplit('.').next().unwrap_or(name);
            function.eq_ignore_ascii_case("INDIRECT")
                || function.eq_ignore_ascii_case("OFFSET")
                || args.iter().any(dynamic_reference)
        }
        Expr::Invoke { callee, args } => {
            dynamic_reference(callee) || args.iter().any(dynamic_reference)
        }
        Expr::Array { values, .. } => values.iter().any(dynamic_reference),
        Expr::Unary { operand, .. } | Expr::Percent(operand) | Expr::ImplicitIntersect(operand) => {
            dynamic_reference(operand)
        }
        Expr::Binary { left, right, .. } => dynamic_reference(left) || dynamic_reference(right),
        Expr::Number(_)
        | Expr::Text(_)
        | Expr::Bool(_)
        | Expr::Error(_)
        | Expr::Missing
        | Expr::Name(_)
        | Expr::Reference(_)
        | Expr::SpillRef { .. }
        | Expr::StructuredRef(_) => false,
    }
}

/// Reuse the evaluator's name/table expansion and range indexes. A missing
/// parse is not proof that a formula has no dependencies.
pub(crate) fn visit_dependencies(
    workbook: &Workbook,
    mut visit: impl FnMut((usize, CellAddr), usize, CellAddr, CellAddr) -> Result<()>,
) -> Result<()> {
    let graph = DependencyGraph::build(workbook, &mut RecalcRun::for_comparison())?;
    if graph.nodes.iter().any(|n| {
        n.runtime != RuntimeDependency::Static
            || n.expression.as_ref().is_none_or(dynamic_reference)
            || n.invalid
            || n.name_cycle
    }) || graph
        .names
        .values()
        .any(|e| e.as_ref().is_none_or(dynamic_reference))
    {
        return Err(Error::Unsupported(
            "incomplete formula dependency graph".into(),
        ));
    }
    for ((sheet, addr), consumers) in graph.cell_rev.into_iter().chain(graph.formula_text_rev) {
        for id in consumers {
            visit(graph.nodes[id].key, sheet, addr, addr)?;
        }
    }
    for (sheet, ranges) in graph.range_rev {
        for (range, id) in ranges {
            let start = CellAddr::new(range.row_start, range.column_start)?;
            let end = CellAddr::new(range.row_end, range.column_end)?;
            visit(graph.nodes[id].key, sheet, start, end)?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct RecalcEvalLimits {
    node_work: usize,
    node_value_elements: usize,
    total_work: usize,
    total_value_elements: usize,
    total_cache_bytes: usize,
}

impl RecalcEvalLimits {
    const DEFAULT: Self = Self {
        node_work: EVAL_WORK_BUDGET,
        node_value_elements: MAX_EVAL_VALUE_ELEMENTS,
        total_work: RECALC_EVAL_WORK_BUDGET,
        total_value_elements: MAX_EVAL_VALUE_ELEMENTS,
        total_cache_bytes: RECALC_CACHE_BYTES_BUDGET,
    };
}

fn cell_value_payload_bytes(value: &CellValue) -> usize {
    std::mem::size_of::<CellValue>().saturating_add(match value {
        CellValue::Text(s) | CellValue::Error(s) => s.len(),
        _ => 0,
    })
}

fn charge_cache_bytes(
    run: &mut RecalcRun<'_>,
    used: &mut usize,
    add: usize,
    limit: usize,
) -> std::result::Result<(), RecalcError> {
    let next = used
        .checked_add(add)
        .filter(|n| *n <= limit)
        .ok_or_else(|| {
            Error::LimitExceeded(format!(
                "recalculation exceeded {limit}-byte cached result budget"
            ))
        })?;
    run.poll()?;
    run.memory(next)?;
    *used = next;
    Ok(())
}

fn charge_scan(scan_work: &mut usize, units: usize) -> Result<()> {
    *scan_work = scan_work.saturating_add(units);
    if *scan_work > DIRTY_SCAN_BUDGET {
        return Err(Error::LimitExceeded(
            "recalculation ghost dependency scan exceeded budget".to_owned(),
        ));
    }
    Ok(())
}

/// Collect every node transitively upstream of `start` via static or dynamic
/// ghost-cell edges under the shared `DIRTY_SCAN_BUDGET`.
fn collect_upstream_nodes(
    start: usize,
    static_forward: &[Vec<usize>],
    dyn_forward: &[BTreeSet<usize>],
    scan_work: &mut usize,
) -> Result<BTreeSet<usize>> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(start);
    visited.insert(start);
    while let Some(node) = queue.pop_front() {
        charge_scan(scan_work, 1)?;
        if let Some(deps) = static_forward.get(node) {
            for &dep in deps {
                charge_scan(scan_work, 1)?;
                if visited.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }
        if let Some(deps) = dyn_forward.get(node) {
            for &dep in deps {
                charge_scan(scan_work, 1)?;
                if visited.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }
    }
    Ok(visited)
}

/// Record dynamic `consumer -> anchor` edges for every formula referencing a
/// spilled ghost cell directly or through a range. Returns true when at least
/// one new dynamic edge was added.
fn discover_ghost_edges(
    graph: &DependencyGraph,
    ghost_to_anchor: &BTreeMap<(usize, CellAddr), CellAddr>,
    skip_anchors: Option<&BTreeSet<usize>>,
    dyn_forward: &mut [BTreeSet<usize>],
    dyn_dependents: &mut [BTreeSet<usize>],
    scan_work: &mut usize,
) -> Result<bool> {
    let mut added = false;
    for ((sheet_index, ghost_addr), anchor_addr) in ghost_to_anchor {
        charge_scan(scan_work, 1)?;
        let Some(&anchor_id) = graph.node_by_cell.get(&(*sheet_index, *anchor_addr)) else {
            continue;
        };
        if skip_anchors.is_some_and(|dirty| dirty.contains(&anchor_id)) {
            continue;
        }
        let mut record = |consumer_id: usize| {
            let already_static = graph
                .forward
                .get(consumer_id)
                .is_some_and(|s| s.binary_search(&anchor_id).is_ok());
            if !already_static && dyn_forward[consumer_id].insert(anchor_id) {
                dyn_dependents[anchor_id].insert(consumer_id);
                added = true;
            }
        };
        if let Some(ids) = graph.cell_rev.get(&(*sheet_index, *ghost_addr)) {
            for &consumer_id in ids {
                record(consumer_id);
            }
        }
        if let Some(ranges) = graph.range_rev.get(sheet_index) {
            charge_scan(scan_work, ranges.len())?;
            for (region, consumer_id) in ranges {
                if region.contains(*ghost_addr) {
                    record(*consumer_id);
                }
            }
        }
    }
    Ok(added)
}

/// Read the same dirty closure as incremental evaluation without sampling
/// the clock, advancing the generator or trusting a file cache.
pub(crate) fn stale_cells(workbook: &Workbook) -> Result<BTreeSet<CellLocation>> {
    let state = &workbook.calc;
    if state.is_clean() {
        return Ok(BTreeSet::new());
    }
    let graph = DependencyGraph::build(workbook, &mut RecalcRun::default())?;
    let mut dirty = match graph.dirty_nodes(state, false) {
        DirtyNodes::All => (0..graph.nodes.len()).collect(),
        DirtyNodes::Selected(ids) => ids,
    };
    let mut cells = BTreeSet::new();
    // An insertion can move the display of an already replaced anchor.
    // Its last range still identifies stale followers even under dirty_all.
    let mut queue: VecDeque<_> = dirty.iter().map(|id| graph.nodes[*id].key).collect();
    queue.extend(
        state
            .spill
            .ranges
            .keys()
            .copied()
            .filter(|key| !graph.node_by_cell.contains_key(key)),
    );
    let mut work = 0;
    while let Some((sheet_index, address)) = queue.pop_front() {
        if let Some(id) = graph.node_by_cell.get(&(sheet_index, address)) {
            cells.insert(CellLocation {
                sheet_index,
                address,
            });
            for &next in &graph.dependents[*id] {
                if dirty.insert(next) {
                    queue.push_back(graph.nodes[next].key);
                }
            }
        }
        if let Some(range) = state.spill.ranges.get(&(sheet_index, address)) {
            for ghost in range.ghost_cells() {
                charge_scan(&mut work, 1)?;
                if workbook
                    .cell(sheet_index, ghost)
                    .is_none_or(|cell| cell.value.is_empty())
                {
                    cells.insert(CellLocation {
                        sheet_index,
                        address: ghost,
                    });
                }
                let direct = graph
                    .cell_rev
                    .get(&(sheet_index, ghost))
                    .into_iter()
                    .flatten();
                let ranges = graph
                    .range_rev
                    .get(&sheet_index)
                    .map_or(&[][..], Vec::as_slice);
                charge_scan(&mut work, ranges.len())?;
                let range_users = ranges
                    .iter()
                    .filter_map(|(region, id)| region.contains(ghost).then_some(id));
                // Releasing this ghost can unblock a spill without any formula
                // reference from the blocked anchor to the old spill.
                charge_scan(&mut work, state.spill.blocked.len())?;
                let overlapping = state
                    .spill
                    .anchors_overlapping_cell(sheet_index, ghost)
                    .into_iter()
                    .filter_map(|anchor| graph.node_by_cell.get(&(sheet_index, anchor)));
                for &next in direct.chain(range_users).chain(overlapping) {
                    if dirty.insert(next) {
                        queue.push_back(graph.nodes[next].key);
                    }
                }
            }
        }
    }
    Ok(cells)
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
    calculate(workbook, mode, limits, &mut RecalcRun::default()).map_err(Error::from)
}

pub(crate) fn run_controlled(
    workbook: &mut Workbook,
    mode: RecalcMode,
    run: &mut RecalcRun<'_>,
) -> std::result::Result<RecalcReport, RecalcError> {
    calculate(workbook, mode, RecalcEvalLimits::DEFAULT, run)
}

fn calculate(
    workbook: &mut Workbook,
    mode: RecalcMode,
    limits: RecalcEvalLimits,
    run: &mut RecalcRun<'_>,
) -> std::result::Result<RecalcReport, RecalcError> {
    let graph = DependencyGraph::build(workbook, run)?;
    // Depth-truncated formulas are rejected before any node is evaluated or
    // assigned a cycle-blocked `#VALUE!`, so a self-referencing formula that
    // also expands an over-depth name cannot commit a cache instead of
    // failing closed atomically.
    if graph.nodes.iter().any(|node| node.invalid) {
        return Err(RecalcError::LimitExceeded {
            kind: LimitKind::NestingDepth,
            message: "recalculation formula or defined-name depth limit exceeded".to_owned(),
        });
    }
    let full = matches!(mode, RecalcMode::Full);
    // Replaying a cell during spill discovery must not change its draws.
    let run_seed = workbook
        .calc
        .random_seed
        .unwrap_or_else(RandomStream::fresh_seed);
    let clock_sample = graph
        .nodes
        .iter()
        .any(|node| node.volatile)
        .then(|| workbook.clock_sample());
    let total_formulas = graph.nodes.len();
    let merges_by_sheet = workbook
        .sheets
        .iter()
        .map(parse_merge_ranges)
        .collect::<Result<Vec<_>>>()?;

    let mut base_dirty = match graph.dirty_nodes(&workbook.calc, full) {
        DirtyNodes::Selected(dirty) => dirty,
        DirtyNodes::All => (0..total_formulas).collect(),
    };
    let is_full_selection = base_dirty.len() == total_formulas;
    let max_waves = MAX_SPILL_WAVES.min(total_formulas.saturating_add(2)).max(1);

    // Dynamic ghost-cell dependency edges discovered from live spill ranges.
    // These persist across waves so full, reopen, and incremental runs all
    // evaluate ghost-cell consumers strictly after their anchors and detect
    // ghost-cell cycles deterministically.
    let mut dyn_forward: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); total_formulas];
    let mut dyn_dependents: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); total_formulas];
    let mut forced_overlap_losers: BTreeMap<(usize, CellAddr), SpillDiagnostic> = BTreeMap::new();
    let mut scan_work = 0usize;
    let mut total_work = 0usize;
    let mut total_value_elements = 0usize;

    // Seed dynamic edges ONLY from clean, untouched live spills on incremental
    // runs so dirty or removed anchors never inject stale cycle edges.
    if workbook.calc.has_calculated && !full && !is_full_selection {
        discover_ghost_edges(
            &graph,
            &workbook.calc.spill.ghost_to_anchor,
            Some(&base_dirty),
            &mut dyn_forward,
            &mut dyn_dependents,
            &mut scan_work,
        )?;
    }

    let mut final_assignments: Vec<((usize, CellAddr), CellValue)> = Vec::new();
    let settings = workbook.iteration_settings();
    let mut iteration_budget = calc_mode::MAX_ITERATION_EVALUATIONS;
    let mut final_iterations = Vec::new();
    let mut final_cycle_cells: Vec<CellLocation> = Vec::new();
    let mut conditional_cycles = BTreeSet::new();
    let mut spill_cycle_cells = BTreeSet::new();
    let mut final_dirty_count = 0usize;
    let mut final_spill = SpillState::default();
    let mut converged = false;

    for _wave in 0..max_waves {
        run.poll()?;
        let dirty = base_dirty.clone();
        // A dirty selector can make a previous self-read unreachable. Replay
        // those decisions from scratch on every spill wave.
        conditional_cycles.clear();
        if dirty.len() < total_formulas {
            for key in &workbook.calc.conditional_cycles {
                if graph
                    .node_by_cell
                    .get(key)
                    .is_some_and(|id| !dirty.contains(id))
                {
                    conditional_cycles.insert(*key);
                }
            }
        }
        let blocked = graph.cycle_blocked_nodes(&dyn_forward, &dyn_dependents, &conditional_cycles);
        let active_dirty: BTreeSet<usize> = dirty
            .iter()
            .copied()
            .filter(|id| !blocked.contains(id))
            .collect();
        // Kahn handles the acyclic prefix exactly as in C02. In iterative
        // mode its residual graph also needs upstream values in the overlay.
        let consumers_needed = if settings.iterate {
            &dirty
        } else {
            &active_dirty
        };
        let dynamic = |id: usize| graph.nodes[id].runtime == RuntimeDependency::DynamicTarget;
        let retain_all = consumers_needed.iter().any(|&id| dynamic(id));
        let retain_result = |id: usize| {
            retain_all
                || graph
                    .dependents
                    .get(id)
                    .is_some_and(|consumers| consumers.iter().any(|c| consumers_needed.contains(c)))
                || dyn_dependents
                    .get(id)
                    .is_some_and(|consumers| consumers.iter().any(|c| consumers_needed.contains(c)))
        };

        let mut overlay: ResultOverlay = BTreeMap::new();
        let mut total_cache_bytes = 0usize;
        if let Some(shapes) = &mut run.comparison_shapes {
            shapes.clear();
        }
        let mut next_spill = if full || !workbook.calc.has_calculated || is_full_selection {
            SpillState::default()
        } else {
            let mut state = workbook.calc.spill.clone();
            for id in &dirty {
                let key = graph.nodes[*id].key;
                state.clear_anchor(key.0, key.1);
            }
            // Also clear any formerly live spill anchor whose formula cell was
            // deleted or replaced with a literal since the previous run.
            let stale_anchors: Vec<(usize, CellAddr)> = state
                .ranges
                .keys()
                .copied()
                .filter(|key| !graph.node_by_cell.contains_key(key))
                .collect();
            for (sheet_index, anchor) in stale_anchors {
                state.clear_anchor(sheet_index, anchor);
            }
            let stale_blocked: Vec<(usize, CellAddr)> = state
                .blocked
                .keys()
                .copied()
                .filter(|key| !graph.node_by_cell.contains_key(key))
                .collect();
            for (sheet_index, anchor) in stale_blocked {
                state.clear_anchor(sheet_index, anchor);
            }
            state
        };

        // Only a workbook that has completed a valid calculation may reuse cached
        // formula results (and clean spilled ghost values) as inputs, and only for
        // clean (non-dirty) nodes during incremental work. Imported `<v>` caches
        // start with `has_calculated == false` and are never seeded into the
        // overlay.
        if workbook.calc.has_calculated && !full && !is_full_selection {
            for range in next_spill.ranges.values() {
                run.check_spill(range.anchor, range.rows, range.cols)?;
            }
            for (id, node) in graph.nodes.iter().enumerate() {
                if dirty.contains(&id) || (!settings.iterate && blocked.contains(&id)) {
                    continue;
                }
                if !retain_result(id) {
                    continue;
                }
                let Some(cell) = workbook.cell(node.key.0, node.key.1) else {
                    continue;
                };
                if cell.formula.is_none() {
                    continue;
                }
                if let Some(cached) = &cell.cached {
                    charge_cache_bytes(
                        run,
                        &mut total_cache_bytes,
                        cell_value_payload_bytes(cached),
                        limits.total_cache_bytes,
                    )?;
                    overlay.insert(node.key, cached.clone());
                }
            }
            // Seed clean spilled ghost values so dirty formulas referencing
            // clean ghost cells (directly or via `A1#`) observe live values.
            for ((sheet_index, ghost_addr), value) in &next_spill.ghost_values {
                charge_cache_bytes(
                    run,
                    &mut total_cache_bytes,
                    cell_value_payload_bytes(value),
                    limits.total_cache_bytes,
                )?;
                overlay.insert((*sheet_index, *ghost_addr), value.clone());
            }
        }

        let mut assignments: Vec<((usize, CellAddr), CellValue)> = Vec::with_capacity(dirty.len());
        let mut cycle_keys: BTreeSet<(usize, CellAddr)> = BTreeSet::new();
        let mut new_overlap_evictions: Vec<((usize, CellAddr), SpillDiagnostic)> = Vec::new();

        let mut indegree: BTreeMap<usize, usize> = BTreeMap::new();
        for id in &active_dirty {
            run.poll()?;
            let mut count = 0usize;
            if let Some(dependencies) = graph.forward.get(*id) {
                for dependency in dependencies {
                    if active_dirty.contains(dependency) {
                        count += 1;
                    }
                }
            }
            if let Some(extra_deps) = dyn_forward.get(*id) {
                for dependency in extra_deps {
                    let already_static = graph
                        .forward
                        .get(*id)
                        .is_some_and(|s| s.binary_search(dependency).is_ok());
                    if !already_static && active_dirty.contains(dependency) {
                        count += 1;
                    }
                }
            }
            indegree.insert(*id, count);
        }
        // Complete all ready static nodes (including spill obstruction checks)
        // before evaluating computed addresses, independent of worksheet order.
        let priority = |id| (dynamic(id), id);
        let mut ready: BTreeSet<_> = active_dirty
            .iter()
            .filter(|id| indegree.get(id) == Some(&0))
            .copied()
            .map(priority)
            .collect();
        let mut evaluated: BTreeSet<usize> = BTreeSet::new();
        let mut dynamic_depths = BTreeMap::new();
        // Enable pending-target tracking for IF self-reads without counting
        // a static consumer as another computed-address hop.
        let no_dynamic_inputs = BTreeMap::new();
        let mut waiting: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        let mut suspended = BTreeMap::new();

        let mut evaluate = |expression: &Expr,
                            (sheet_index, anchor): (usize, CellAddr),
                            overlay: &ResultOverlay,
                            next_spill: &SpillState,
                            run: &mut RecalcRun<'_>,
                            total_cache_bytes: usize,
                            resume: Option<EvalBudget>,
                            depths: Option<&BTreeMap<(usize, CellAddr), usize>>|
         -> std::result::Result<(EvalOutput, EvalBudget), RecalcError> {
            run.poll()?;
            let remaining_work = limits.total_work.saturating_sub(total_work);
            let remaining_elements = limits
                .total_value_elements
                .saturating_sub(total_value_elements);
            if remaining_work == 0 || remaining_elements == 0 {
                return Err(Error::LimitExceeded(format!(
                    "recalculation exceeded {} work units or {} materialized value elements",
                    limits.total_work, limits.total_value_elements
                ))
                .into());
            }
            let (node_work_limit, node_element_limit) = run.node_limits(
                total_cache_bytes,
                limits.node_work.min(remaining_work),
                limits.node_value_elements.min(remaining_elements),
            );
            let mut node_budget = resume.unwrap_or_else(|| {
                EvalBudget::with_value_limit(node_work_limit, node_element_limit)
            });
            node_budget.restrict_to_run(node_work_limit, node_element_limit);
            let node_work_limit = node_budget.remaining();
            let node_element_limit = node_budget.remaining_value_elements();
            node_budget.clock_sample = clock_sample;
            let output = evaluate_for_spill_with_budget(
                expression,
                CellLocation {
                    sheet_index,
                    address: anchor,
                },
                workbook,
                &graph.names,
                overlay,
                depths,
                next_spill,
                run_seed,
                &mut node_budget,
            );
            let node_work = node_work_limit.saturating_sub(node_budget.remaining());
            let node_value_elements =
                node_element_limit.saturating_sub(node_budget.remaining_value_elements());
            run.evaluated(
                node_work,
                node_value_elements,
                total_cache_bytes,
                MAX_NAME_CACHE_BYTES.saturating_sub(node_budget.remaining_name_cache_bytes()),
            )?;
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
                ))
                .into());
            }
            total_work = total_work.saturating_add(node_work);
            total_value_elements = total_value_elements.saturating_add(node_value_elements);
            if total_work > limits.total_work || total_value_elements > limits.total_value_elements
            {
                return Err(Error::LimitExceeded(format!(
                    "recalculation exceeded {} work units or {} materialized value elements",
                    limits.total_work, limits.total_value_elements
                ))
                .into());
            }
            Ok((output, node_budget))
        };
        let mut iterations = Vec::new();
        let mut residual = if settings.iterate && !blocked.is_empty() {
            let nodes = dirty.intersection(&blocked).copied().collect();
            calc_mode::components(
                &nodes,
                &graph.forward,
                &graph.dependents,
                &dyn_forward,
                &dyn_dependents,
            )?
        } else {
            Vec::new()
        }
        .into_iter();

        loop {
            run.poll()?;
            let id = if let Some((_, id)) = ready.pop_first() {
                id
            } else if let Some(members) = residual.next() {
                let id = members[0];
                if members.len() > 1
                    || graph.forward[id].contains(&id)
                    || dyn_forward[id].contains(&id)
                    || graph.nodes[id].name_cycle
                {
                    let cells = members
                        .iter()
                        .map(|&id| {
                            let (sheet_index, address) = graph.nodes[id].key;
                            CellLocation {
                                sheet_index,
                                address,
                            }
                        })
                        .collect();
                    let diagnostic = calc_mode::iterate(
                        cells,
                        settings,
                        &mut iteration_budget,
                        &mut overlay,
                        |index, overlay| {
                            let node = &graph.nodes[members[index]];
                            if let Some(expr) = &node.expression {
                                if !node.name_cycle {
                                    if let (EvalOutput::Scalar(value), _) = evaluate(
                                        expr,
                                        node.key,
                                        overlay,
                                        &next_spill,
                                        run,
                                        total_cache_bytes,
                                        None,
                                        None,
                                    )? {
                                        return Ok(value);
                                    }
                                }
                            }
                            Ok(CellValue::Error("#VALUE!".into()))
                        },
                    )?;
                    iterations.push(diagnostic);
                    for member in members {
                        let key = graph.nodes[member].key;
                        cycle_keys.insert(key);
                        evaluated.insert(member);
                        let value = &overlay[&key];
                        charge_cache_bytes(
                            run,
                            &mut total_cache_bytes,
                            2 * cell_value_payload_bytes(value),
                            limits.total_cache_bytes,
                        )?;
                        assignments.push((key, value.clone()));
                        if let Some(consumers) = waiting.remove(&member) {
                            ready.extend(consumers.into_iter().map(priority));
                        }
                    }
                    continue;
                }
                // A downstream singleton sees the final values of its SCC inputs.
                id
            } else {
                break;
            };
            let node = &graph.nodes[id];
            let (sheet_index, anchor) = node.key;
            let (result, is_cycle) = if node.name_cycle {
                next_spill.clear_anchor(sheet_index, anchor);
                (CellValue::Error("#VALUE!".to_owned()), true)
            } else if let Some(expression) = &node.expression {
                let (output, mut node_budget) = evaluate(
                    expression,
                    node.key,
                    &overlay,
                    &next_spill,
                    run,
                    total_cache_bytes,
                    suspended.remove(&id),
                    if dynamic(id) {
                        Some(&dynamic_depths)
                    } else {
                        node.conditional_self.then_some(&no_dynamic_inputs)
                    },
                )?;
                // Wait on at most one unresolved producer per consumer. Retry
                // work is charged above. Cycles never become ready and follow
                // the same path as statically blocked nodes below.
                if let Some(target) = node_budget.pending_target.take() {
                    if node.conditional_self && target == node.key {
                        // The selected branch read its own unpublished value.
                        // Leave it and its waiting consumers unresolved.
                        conditional_cycles.insert(target);
                        continue;
                    }
                    if let Some(&producer) = graph.node_by_cell.get(&target) {
                        if consumers_needed.contains(&producer) && !evaluated.contains(&producer) {
                            waiting.entry(producer).or_default().push(id);
                            suspended.insert(id, node_budget);
                        }
                    }
                    continue;
                }
                if dynamic(id) {
                    dynamic_depths.insert(node.key, node_budget.dynamic_depth);
                }
                if let (Some(shapes), Some((rows, cols))) =
                    (&mut run.comparison_shapes, node_budget.branch_shape)
                {
                    if (rows > 1 || cols > 1) && workbook.is_array_formula(sheet_index, anchor) {
                        shapes.insert(
                            CellLocation {
                                sheet_index,
                                address: anchor,
                            },
                            (rows, cols),
                        );
                    }
                }
                let anchor_value = match output {
                    EvalOutput::Scalar(value) => {
                        next_spill.clear_anchor(sheet_index, anchor);
                        value
                    }
                    EvalOutput::EmptyArray => {
                        next_spill.clear_anchor(sheet_index, anchor);
                        CellValue::Error("#CALC!".to_owned())
                    }
                    EvalOutput::BoundaryOverflow { rows, cols } => {
                        run.check_spill(anchor, rows, cols)?;
                        next_spill.record_blocked(SpillDiagnostic {
                            anchor: CellLocation {
                                sheet_index,
                                address: anchor,
                            },
                            kind: SpillBlockerKind::Boundary,
                            target_rows: rows,
                            target_cols: cols,
                            blockers: vec![anchor],
                            message: format!(
                                "spill from {} ({rows}x{cols}) overflows worksheet boundary ({} rows x {} cols)",
                                anchor.to_a1(),
                                CellAddr::MAX_ROW,
                                CellAddr::MAX_COLUMN
                            ),
                        });
                        CellValue::Error("#SPILL!".to_owned())
                    }
                    EvalOutput::Array { rows, cols, values } => {
                        run.check_spill(anchor, rows, cols)?;
                        // A newly discovered ghost input can resize this spill.
                        if forced_overlap_losers
                            .get(&node.key)
                            .is_some_and(|d| (d.target_rows, d.target_cols) != (rows, cols))
                        {
                            forced_overlap_losers.remove(&node.key);
                        }
                        if let Some(forced_diag) = forced_overlap_losers.get(&node.key) {
                            next_spill.record_blocked(forced_diag.clone());
                            CellValue::Error("#SPILL!".to_owned())
                        } else {
                            let merges = merges_by_sheet
                                .get(sheet_index)
                                .map(Vec::as_slice)
                                .unwrap_or(&[]);
                            if let Some(sheet) = workbook.sheet(sheet_index) {
                                if let Some(diag) = check_spill_obstruction(
                                    sheet_index,
                                    sheet,
                                    anchor,
                                    rows,
                                    cols,
                                    merges,
                                    &next_spill.ranges,
                                ) {
                                    // Deterministic workbook-order overlap resolution:
                                    // only evict later-order overlapping spills when
                                    // (a) no non-overlap blocker or earlier live spill
                                    //     already blocks this anchor, and
                                    // (b) this anchor does not transitively depend on
                                    //     the overlapping live spill.
                                    if diag.kind == SpillBlockerKind::Overlap {
                                        if let Some(candidate_range) =
                                            SpillRange::new(sheet_index, anchor, rows, cols)
                                        {
                                            let empty_live = BTreeMap::new();
                                            let has_non_overlap_blocker = check_spill_obstruction(
                                                sheet_index,
                                                sheet,
                                                anchor,
                                                rows,
                                                cols,
                                                merges,
                                                &empty_live,
                                            )
                                            .is_some();
                                            let current_key = (sheet_index, anchor);
                                            let has_earlier_overlap = next_spill.ranges.iter().any(
                                                |((other_sheet, other_anchor), r)| {
                                                    (*other_sheet, *other_anchor) < current_key
                                                        && candidate_range.overlaps(r)
                                                },
                                            );
                                            if !has_non_overlap_blocker && !has_earlier_overlap {
                                                let later_overlaps: Vec<(
                                                    usize,
                                                    CellAddr,
                                                    SpillRange,
                                                )> = next_spill
                                                    .ranges
                                                    .iter()
                                                    .filter(|((other_sheet, other_anchor), r)| {
                                                        (*other_sheet, *other_anchor) > current_key
                                                            && candidate_range.overlaps(r)
                                                    })
                                                    .map(|((os, oa), r)| (*os, *oa, r.clone()))
                                                    .collect();
                                                if !later_overlaps.is_empty() {
                                                    let upstream = collect_upstream_nodes(
                                                        id,
                                                        &graph.forward,
                                                        &dyn_forward,
                                                        &mut scan_work,
                                                    )?;
                                                    // All-or-none dependency protection: if this
                                                    // candidate depends on ANY overlapping live
                                                    // spill, it is blocked itself and must evict
                                                    // ZERO overlapping spills.
                                                    let blocked_by_dep =
                                                        later_overlaps.iter().any(|(os, oa, _)| {
                                                            graph
                                                                .node_by_cell
                                                                .get(&(*os, *oa))
                                                                .is_some_and(|loser_id| {
                                                                    upstream.contains(loser_id)
                                                                })
                                                        });
                                                    if !blocked_by_dep {
                                                        for (os, oa, other_range) in later_overlaps
                                                        {
                                                            if !forced_overlap_losers
                                                                .contains_key(&(os, oa))
                                                            {
                                                                let r_lo = other_range
                                                                    .anchor
                                                                    .row()
                                                                    .max(anchor.row());
                                                                let c_lo = other_range
                                                                    .anchor
                                                                    .column()
                                                                    .max(anchor.column());
                                                                let blocker_coord =
                                                                    CellAddr::new(r_lo, c_lo)
                                                                        .unwrap_or(
                                                                            other_range.anchor,
                                                                        );
                                                                let loser_diag = SpillDiagnostic {
                                                                    anchor: CellLocation {
                                                                        sheet_index: os,
                                                                        address: oa,
                                                                    },
                                                                    kind: SpillBlockerKind::Overlap,
                                                                    target_rows: other_range.rows,
                                                                    target_cols: other_range.cols,
                                                                    blockers: vec![blocker_coord],
                                                                    message: format!(
                                                                        "spill from {} ({}:{}) overlaps another spill range at {}",
                                                                        oa.to_a1(),
                                                                        oa.to_a1(),
                                                                        other_range.end.to_a1(),
                                                                        blocker_coord.to_a1()
                                                                    ),
                                                                };
                                                                new_overlap_evictions
                                                                    .push(((os, oa), loser_diag));
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    next_spill.record_blocked(diag);
                                    CellValue::Error("#SPILL!".to_owned())
                                } else if let Some(range) =
                                    SpillRange::new(sheet_index, anchor, rows, cols)
                                {
                                    let first =
                                        values.first().cloned().unwrap_or(CellValue::Number(0.0));
                                    next_spill.record_range(range.clone(), values);
                                    // Expose ghost values in the run overlay so both
                                    // `A1#` and direct references to ghost cells see
                                    // live results during this run.
                                    for ghost in range.ghost_cells() {
                                        if let Some(gval) =
                                            next_spill.ghost_values.get(&(sheet_index, ghost))
                                        {
                                            charge_cache_bytes(
                                                run,
                                                &mut total_cache_bytes,
                                                cell_value_payload_bytes(gval),
                                                limits.total_cache_bytes,
                                            )?;
                                            overlay.insert((sheet_index, ghost), gval.clone());
                                        }
                                    }
                                    first
                                } else {
                                    next_spill.clear_anchor(sheet_index, anchor);
                                    CellValue::Error("#SPILL!".to_owned())
                                }
                            } else {
                                CellValue::Error("#REF!".to_owned())
                            }
                        }
                    }
                };
                (anchor_value, false)
            } else {
                next_spill.clear_anchor(sheet_index, anchor);
                (CellValue::Error("#VALUE!".to_owned()), false)
            };
            if is_cycle {
                cycle_keys.insert(node.key);
            }
            let payload_bytes = cell_value_payload_bytes(&result);
            charge_cache_bytes(
                run,
                &mut total_cache_bytes,
                payload_bytes,
                limits.total_cache_bytes,
            )?;
            if retain_result(id) {
                charge_cache_bytes(
                    run,
                    &mut total_cache_bytes,
                    payload_bytes,
                    limits.total_cache_bytes,
                )?;
                overlay.insert(node.key, result.clone());
            }
            assignments.push((node.key, result));
            evaluated.insert(id);
            if let Some(consumers) = waiting.remove(&id) {
                ready.extend(consumers.into_iter().map(priority));
            }
            if let Some(consumers) = graph.dependents.get(id) {
                for consumer in consumers {
                    let Some(entry) = indegree.get_mut(consumer) else {
                        continue;
                    };
                    if *entry > 0 {
                        *entry -= 1;
                        if *entry == 0 && active_dirty.contains(consumer) {
                            ready.insert(priority(*consumer));
                        }
                    }
                }
            }
            if let Some(extra_consumers) = dyn_dependents.get(id) {
                for consumer in extra_consumers {
                    let already_static = graph
                        .dependents
                        .get(id)
                        .is_some_and(|s| s.binary_search(consumer).is_ok());
                    if already_static {
                        continue;
                    }
                    let Some(entry) = indegree.get_mut(consumer) else {
                        continue;
                    };
                    if *entry > 0 {
                        *entry -= 1;
                        if *entry == 0 && active_dirty.contains(consumer) {
                            ready.insert(priority(*consumer));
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
            next_spill.clear_anchor(key.0, key.1);
            let result = CellValue::Error("#VALUE!".to_owned());
            cycle_keys.insert(key);
            charge_cache_bytes(
                run,
                &mut total_cache_bytes,
                cell_value_payload_bytes(&result),
                limits.total_cache_bytes,
            )?;
            assignments.push((key, result));
        }

        let mut extra_dirty: BTreeSet<usize> = BTreeSet::new();
        let mut discovered_new_edge = false;

        // Deterministic overlap eviction: force later-order overlapping spills
        // into `#SPILL!` and re-run so the earlier anchor claims the range.
        for ((os, oa), loser_diag) in new_overlap_evictions {
            forced_overlap_losers.insert((os, oa), loser_diag);
            if let Some(&loser_id) = graph.node_by_cell.get(&(os, oa)) {
                extra_dirty.insert(loser_id);
            }
        }

        // Rebuild dynamic ghost-cell dependency edges FRESH from this wave's
        // live `SpillState` so provisional/evicted edges never accumulate or
        // cause false cycles across waves. Preserve edges owned by anchors
        // that were cycle-blocked in this wave (and thus not re-evaluated),
        // preventing 2-wave oscillation on true ghost cycles like `A1={1,B1}`.
        let mut next_dyn_forward: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); total_formulas];
        let mut next_dyn_dependents: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); total_formulas];
        discover_ghost_edges(
            &graph,
            &next_spill.ghost_to_anchor,
            None,
            &mut next_dyn_forward,
            &mut next_dyn_dependents,
            &mut scan_work,
        )?;
        for (consumer_id, deps) in dyn_forward.iter().enumerate() {
            for &anchor_id in deps {
                if blocked.contains(&anchor_id) && next_dyn_forward[consumer_id].insert(anchor_id) {
                    next_dyn_dependents[anchor_id].insert(consumer_id);
                }
            }
        }
        if next_dyn_forward != dyn_forward {
            for node_id in 0..total_formulas {
                if next_dyn_forward[node_id] != dyn_forward[node_id] {
                    extra_dirty.insert(node_id);
                    for &dep in
                        next_dyn_forward[node_id].symmetric_difference(&dyn_forward[node_id])
                    {
                        extra_dirty.insert(dep);
                    }
                }
            }
            dyn_forward = next_dyn_forward;
            dyn_dependents = next_dyn_dependents;
            discovered_new_edge = true;
        }

        // If this incremental run changed any spilled ghost cell (expanded,
        // shrank, became blocked, or cleared), wake any clean formula that
        // references that ghost cell directly or any blocked anchor whose
        // target overlapped it.
        if !full && !is_full_selection {
            let mut changed_ghosts: BTreeSet<(usize, CellAddr)> = BTreeSet::new();
            for (key, old_val) in &workbook.calc.spill.ghost_values {
                if next_spill.ghost_values.get(key) != Some(old_val) {
                    changed_ghosts.insert(*key);
                }
            }
            for (key, new_val) in &next_spill.ghost_values {
                if workbook.calc.spill.ghost_values.get(key) != Some(new_val) {
                    changed_ghosts.insert(*key);
                }
            }
            for (sheet_index, ghost_addr) in changed_ghosts {
                charge_scan(&mut scan_work, 1)?;
                if let Some(ids) = graph.cell_rev.get(&(sheet_index, ghost_addr)) {
                    for id in ids {
                        if !base_dirty.contains(id) {
                            extra_dirty.insert(*id);
                        }
                    }
                }
                if let Some(ranges) = graph.range_rev.get(&sheet_index) {
                    charge_scan(&mut scan_work, ranges.len())?;
                    for (region, id) in ranges {
                        if region.contains(ghost_addr) && !base_dirty.contains(id) {
                            extra_dirty.insert(*id);
                        }
                    }
                }
                for blocked_anchor in next_spill.anchors_overlapping_cell(sheet_index, ghost_addr) {
                    if let Some(id) = graph.node_by_cell.get(&(sheet_index, blocked_anchor)) {
                        if !base_dirty.contains(id) {
                            extra_dirty.insert(*id);
                        }
                    }
                }
            }
        }

        if discovered_new_edge || !extra_dirty.is_empty() {
            let mut queue: VecDeque<usize> = extra_dirty.iter().copied().collect();
            while let Some(id) = queue.pop_front() {
                if base_dirty.insert(id) {
                    if let Some(consumers) = graph.dependents.get(id) {
                        for consumer in consumers {
                            if !base_dirty.contains(consumer) {
                                queue.push_back(*consumer);
                            }
                        }
                    }
                    if let Some(extra_consumers) = dyn_dependents.get(id) {
                        for consumer in extra_consumers {
                            if !base_dirty.contains(consumer) {
                                queue.push_back(*consumer);
                            }
                        }
                    }
                }
            }
            continue;
        }

        // An earlier spill can itself lose a later wave. Retry the evicted
        // anchor if its recorded crossing no longer has an earlier owner.
        let forced_count = forced_overlap_losers.len();
        charge_scan(&mut scan_work, forced_count)?;
        forced_overlap_losers.retain(|&(sheet, anchor), diag| {
            diag.blockers
                .first()
                .and_then(|&addr| next_spill.ghost_to_anchor.get(&(sheet, addr)))
                .is_some_and(|&owner| owner < anchor)
        });
        if forced_overlap_losers.len() != forced_count {
            continue;
        }

        for id in blocked {
            let consumers = &dyn_dependents[id];
            let anchor = graph.nodes[id].key;
            if !consumers.is_empty() && !next_spill.ranges.contains_key(&anchor) {
                spill_cycle_cells.insert(anchor);
                spill_cycle_cells.extend(consumers.iter().map(|&reader| graph.nodes[reader].key));
            }
        }
        let mut cycle_cells: Vec<CellLocation> = cycle_keys
            .into_iter()
            .map(|(sheet_index, address)| CellLocation {
                sheet_index,
                address,
            })
            .collect();
        cycle_cells.sort();

        final_assignments = assignments;
        final_cycle_cells = cycle_cells;
        final_iterations = iterations;
        final_dirty_count = dirty.len();
        final_spill = next_spill;
        converged = true;
        break;
    }

    if !converged {
        return Err(Error::LimitExceeded(
            "recalculation exceeded dynamic spill wave limit".to_owned(),
        )
        .into());
    }

    // Last fallible checkpoint. Publication below must remain indivisible.
    run.poll()?;
    if run.strict() && !final_cycle_cells.is_empty() {
        return Err(RecalcError::Cycle(final_cycle_cells));
    }
    if !final_assignments.is_empty() {
        workbook.invalidate_recalculated_pivots(&final_assignments, &final_spill);
    }
    if graph.nodes.iter().any(|node| node.volatile) {
        if let Some(seed) = &mut workbook.calc.random_seed {
            *seed = seed.wrapping_add(1);
        }
    }
    let recalculated = final_assignments.len();
    for ((sheet_index, address), result) in final_assignments {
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

    workbook.calc.spill = final_spill;
    workbook.calc.conditional_cycles = conditional_cycles;
    // A no-op incremental run never rediscovered the missing edges.
    if !workbook.calc.is_clean() || !base_dirty.is_empty() {
        workbook.calc.spill_cycle_cells = spill_cycle_cells;
    }
    workbook.calc.has_calculated = true;
    workbook.calc.dirty_cells.clear();
    workbook.calc.dirty_names.clear();
    workbook.calc.dirty_tables.clear();
    workbook.calc.dirty_all = false;
    workbook.calc.sheet_layout_changed = false;
    workbook.calc.format_changed = false;
    workbook.drop_caches_on_save = false;

    let report = RecalcReport {
        total_formulas,
        recalculated,
        dirty: final_dirty_count,
        cycle_cells: final_cycle_cells,
        iterations: final_iterations,
    };
    workbook.calc.last_report = Some(report.clone());
    Ok(report)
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
            iterations: Vec::new(),
            cycle_cells: Vec::new(),
        };
        assert!(!clean.has_cycles());
        let cyclic = RecalcReport {
            total_formulas: 1,
            recalculated: 1,
            dirty: 1,
            iterations: Vec::new(),
            cycle_cells: vec![CellLocation {
                sheet_index: 0,
                address: addr("A1"),
            }],
        };
        assert!(cyclic.has_cycles());
    }

    #[test]
    fn formulatext_tracks_edits_without_creating_value_cycles() -> Result<()> {
        let mut book = Workbook::new();
        book.set_formula(0, addr("A1"), "FORMULATEXT(A1)")?;
        book.set_formula(0, addr("B1"), "_xlfn.FORMULATEXT(C1:C2)")?;
        book.set_formula(0, addr("C1"), "B1")?;
        assert!(!book.recalculate()?.has_cycles());
        assert_eq!(
            book.effective_value(0, addr("A1")),
            Some(&CellValue::Text("=FORMULATEXT(A1)".into()))
        );
        assert_eq!(
            book.effective_value(0, addr("B1")),
            Some(&CellValue::Text("=B1".into()))
        );
        book.set_formula(0, addr("C1"), "1+2")?;
        assert!(!book.recalculate_incremental()?.has_cycles());
        assert_eq!(
            book.effective_value(0, addr("B1")),
            Some(&CellValue::Text("=1+2".into()))
        );
        book.set_formula(0, addr("A1"), "FORMULATEXT(A1)&A1")?;
        assert!(book.recalculate_incremental()?.has_cycles());
        Ok(())
    }

    #[test]
    fn formulatext_of_spill_ghost_only_tracks_authored_edits() -> Result<()> {
        let mut book = Workbook::new();
        book.set_formula(0, addr("A1"), "SEQUENCE(1,2)+C1")?;
        book.set_formula(0, addr("C1"), "IFNA(FORMULATEXT(B1),0)")?;
        assert!(!book.recalculate()?.has_cycles());
        assert_eq!(
            book.spilled_value(0, addr("B1")),
            Some(&CellValue::Number(2.0))
        );

        book.set_formula(0, addr("A1"), "SEQUENCE(1,2,10)+C1")?;
        assert_eq!(book.recalculate_incremental()?.recalculated, 1);
        assert_eq!(
            book.spilled_value(0, addr("B1")),
            Some(&CellValue::Number(11.0))
        );

        book.set_formula(0, addr("C1"), "IFNA(FORMULATEXT(B1),0)+B1")?;
        let cycles = ["A1", "C1"].map(|cell| CellLocation {
            sheet_index: 0,
            address: addr(cell),
        });
        assert_eq!(book.recalculate_incremental()?.cycle_cells, cycles);
        Ok(())
    }

    #[test]
    fn formulatext_reads_named_and_table_references_without_value_edges() -> Result<()> {
        let mut book = Workbook::new();
        book.set_defined_name("Here", "=$A$1:$A$2")?;
        book.set_formula(0, addr("A1"), "FORMULATEXT(Here)")?;
        book.set_cell_value(0, addr("B1"), CellValue::Text("Item".into()))?;
        book.add_table(0, "Catalog", addr("B1"), addr("B3"), 1, 0, false)?;
        book.set_formula(0, addr("B2"), "FORMULATEXT(Catalog[Item])")?;
        assert!(!book.recalculate()?.has_cycles());
        for (cell, formula) in [
            ("A1", "=FORMULATEXT(Here)"),
            ("B2", "=FORMULATEXT(Catalog[Item])"),
        ] {
            assert_eq!(
                book.effective_value(0, addr(cell)),
                Some(&CellValue::Text(formula.into()))
            );
        }

        book.set_defined_name("Here", "=$B$2")?;
        assert!(!book.recalculate_incremental()?.has_cycles());
        assert_eq!(
            book.effective_value(0, addr("A1")),
            Some(&CellValue::Text("=FORMULATEXT(Catalog[Item])".into()))
        );
        Ok(())
    }

    #[test]
    fn inactive_if_self_references_do_not_block_recalculation() -> Result<()> {
        let mut book = Workbook::new();
        book.set_formula(0, addr("A1"), "=IF(FALSE,A1,42)")?;
        book.set_formula(0, addr("B1"), "=IF(TRUE,A1+1,B1)")?;
        book.set_formula(0, addr("C1"), "=IF(FALSE,C1)")?;
        book.set_formula(0, addr("D1"), "=IF(TRUE,IF(FALSE,SUM(D1:D2),B1),D1)")?;

        let report = book.recalculate()?;
        assert!(!report.has_cycles());
        for (cell, expected) in [
            ("A1", CellValue::Number(42.0)),
            ("B1", CellValue::Number(43.0)),
            ("C1", CellValue::Boolean(false)),
            ("D1", CellValue::Number(43.0)),
        ] {
            assert_eq!(
                book.effective_value(0, addr(cell)),
                Some(&expected),
                "{cell}"
            );
        }
        assert_eq!(book.recalculate_incremental()?.recalculated, 0);
        Ok(())
    }

    #[test]
    fn if_defers_self_reads_through_named_references_until_selected() -> Result<()> {
        let mut book = Workbook::new();
        book.set_defined_name("Here", "=$A$1")?;
        book.set_formula(0, addr("A1"), "=IF(B1,Here,42)")?;
        book.set_cell_value(0, addr("B1"), CellValue::Boolean(false))?;
        assert!(!book.recalculate()?.has_cycles());
        assert_eq!(
            book.effective_value(0, addr("A1")),
            Some(&CellValue::Number(42.0))
        );

        book.set_cell_value(0, addr("B1"), CellValue::Boolean(true))?;
        let cycle = CellLocation {
            sheet_index: 0,
            address: addr("A1"),
        };
        assert_eq!(book.recalculate_incremental()?.cycle_cells, [cycle]);
        book.set_cell_value(0, addr("B1"), CellValue::Boolean(false))?;
        assert!(!book.recalculate_incremental()?.has_cycles());
        book.set_formula(0, addr("A1"), "=IF(B1,Here,42)+Here")?;
        assert_eq!(book.recalculate_incremental()?.cycle_cells, [cycle]);
        Ok(())
    }

    #[test]
    fn if_defers_self_reads_through_reference_aliases() -> Result<()> {
        let mut book = Workbook::new();
        book.set_defined_name("Here", "=$A$1")?;
        book.set_defined_name("Alias", "=Here")?;
        book.set_defined_name("IndirectAlias", "=Alias")?;
        book.set_formula(0, addr("A1"), "=IF(B1,IndirectAlias,42)")?;
        book.set_cell_value(0, addr("B1"), CellValue::Boolean(false))?;
        assert!(!book.recalculate()?.has_cycles());
        let cycle = CellLocation {
            sheet_index: 0,
            address: addr("A1"),
        };
        book.set_cell_value(0, addr("B1"), CellValue::Boolean(true))?;
        assert_eq!(book.recalculate_incremental()?.cycle_cells, [cycle]);
        book.set_cell_value(0, addr("B1"), CellValue::Boolean(false))?;
        assert!(!book.recalculate_incremental()?.has_cycles());
        assert_eq!(
            book.effective_value(0, addr("A1")),
            Some(&CellValue::Number(42.0))
        );
        book.set_formula(0, addr("A1"), "=IF(B1,IndirectAlias,42)+Alias")?;
        assert_eq!(book.recalculate_incremental()?.cycle_cells, [cycle]);
        Ok(())
    }

    #[test]
    fn if_self_cycle_follows_the_calculated_condition_across_edits() -> Result<()> {
        let mut book = Workbook::new();
        book.set_formula(0, addr("A1"), "=IF(B1,A1+1,42)")?;
        book.set_formula(0, addr("B1"), "=C1>0")?;
        book.set_cell_value(0, addr("C1"), CellValue::Number(0.0))?;
        book.set_formula(0, addr("D1"), "=IFERROR(A1,E1)")?;
        assert!(!book.recalculate()?.has_cycles());

        let [a, d] = ["A1", "D1"].map(|cell| CellLocation {
            sheet_index: 0,
            address: addr(cell),
        });
        book.set_cell_value(0, addr("C1"), CellValue::Number(1.0))?;
        let strict = book.recalculate_with_limits(
            RecalcMode::Incremental,
            &crate::LimitProfile::EXCEL_LTSC_2024,
            &crate::CancelToken::new(),
        );
        assert!(matches!(strict.result, Err(RecalcError::Cycle(cells)) if cells == [a, d]));
        assert!(book.calc.conditional_cycles.is_empty());
        assert_eq!(
            book.effective_value(0, a.address),
            Some(&CellValue::Number(42.0))
        );
        assert_eq!(book.recalculate_incremental()?.cycle_cells, [a, d]);
        let error = CellValue::Error("#VALUE!".into());
        assert_eq!(book.effective_value(0, a.address), Some(&error));

        // Only the handler is dirty. The clean cycle is still uncatchable.
        book.set_cell_value(0, addr("E1"), CellValue::Number(99.0))?;
        assert_eq!(book.recalculate_incremental()?.cycle_cells, [d]);
        assert_eq!(book.effective_value(0, d.address), Some(&error));

        book.set_cell_value(0, addr("C1"), CellValue::Number(0.0))?;
        assert!(!book.recalculate_incremental()?.has_cycles());
        assert_eq!(
            book.effective_value(0, d.address),
            Some(&CellValue::Number(42.0))
        );
        Ok(())
    }

    #[test]
    fn selected_and_unconditional_if_self_reads_still_report_cycles() -> Result<()> {
        for formula in [
            "=IF(TRUE,A1,42)",
            "=IF(TRUE,SUM(A1:A2),42)",
            "=IF(FALSE,42,A1)",
            "=IF(A1,1,2)",
            "=IF(FALSE,A1,42)+A1",
            "=IF(FALSE,A1,42,0)",
        ] {
            let mut book = Workbook::new();
            book.set_formula(0, addr("A1"), formula)?;
            assert!(book.recalculate()?.has_cycles(), "{formula}");
        }
        Ok(())
    }

    #[test]
    fn evicted_spill_rechecks_shape_after_discovering_a_ghost_input() -> Result<()> {
        let mut book = Workbook::new();
        book.set_formula(0, addr("D1"), "=F4+{1;2;1}")?;
        book.set_formula(0, addr("F4"), "=0")?;
        // Initially spans B2:D2. Once D1 spills, D3 shortens it to B2:C2.
        book.set_formula(0, addr("B2"), "=SEQUENCE(1,3-D3)")?;
        assert!(!book.recalculate()?.has_cycles());
        assert_eq!(book.spill_anchor_of(0, addr("D2")), Some(addr("D1")));
        assert_eq!(book.spill_anchor_of(0, addr("C2")), Some(addr("B2")));
        assert_eq!(
            book.effective_value(0, addr("C2")),
            Some(&CellValue::Number(2.0))
        );
        assert!(book.spill_diagnostic(0, addr("B2")).is_none());
        Ok(())
    }

    #[test]
    fn evicted_spill_recovers_when_its_blocker_also_loses() -> Result<()> {
        let mut book = Workbook::new();
        // The dependencies make B3, C2 and D1 ready in reverse priority.
        // C2 contests C3 with B3, then loses D2 to D1.
        for (cell, formula) in [
            ("D1", "=F4+{1;2}"),
            ("C2", "=E4+{3,4;5,6}"),
            ("B3", "={7,8}"),
            ("E4", "=0"),
            ("F4", "=0"),
            ("G4", "=C3+1"),
        ] {
            book.set_formula(0, addr(cell), formula)?;
        }
        for reopen in [false, true] {
            if reopen {
                book = Workbook::from_bytes(&book.to_bytes()?)?;
            }
            assert!(!book.recalculate()?.has_cycles());
            assert_eq!(book.spill_anchor_of(0, addr("D2")), Some(addr("D1")));
            let blocked = book.spill_diagnostic(0, addr("C2")).unwrap();
            assert_eq!(blocked.kind, SpillBlockerKind::Overlap);
            assert_eq!(blocked.blockers, [addr("D2")]);
            assert!(book.spill_diagnostic(0, addr("B3")).is_none());
            assert_eq!(book.spill_anchor_of(0, addr("C3")), Some(addr("B3")));
            for (cell, n) in [("B3", 7.0), ("C3", 8.0), ("G4", 9.0)] {
                assert_eq!(
                    book.effective_value(0, addr(cell)),
                    Some(&CellValue::Number(n))
                );
            }
            assert_eq!(book.recalculate_incremental()?.recalculated, 0);
        }
        Ok(())
    }

    #[test]
    fn spill_cycle_and_empty_string_blocker_recover_across_edits() -> Result<()> {
        let mut book = Workbook::new();
        book.set_formula(0, addr("A1"), "=SEQUENCE(1,3)+B1")?;
        book.set_formula(0, addr("D1"), "=SUM(A1#)")?;
        book.set_formula(0, addr("E1"), "=B1+1")?;
        book.set_formula(0, addr("F1"), "=42")?;
        let cycles = ["A1", "D1", "E1"].map(|cell| CellLocation {
            sheet_index: 0,
            address: addr(cell),
        });
        assert_eq!(book.recalculate()?.cycle_cells, cycles);
        assert_eq!(book.recalculate_incremental()?.recalculated, 0);

        // C1 lies inside the unpublished target. No formula references it.
        book.set_formula(0, addr("C1"), r#"="""#)?;
        let report = book.recalculate_incremental()?;
        assert!(!report.has_cycles());
        assert_eq!(report.recalculated, 4);
        let diagnostic = book.spill_diagnostic(0, addr("A1")).expect("obstruction");
        assert_eq!(diagnostic.kind, SpillBlockerKind::Occupied);
        assert_eq!(diagnostic.blockers, [addr("C1")]);
        let spill = CellValue::Error("#SPILL!".into());
        assert_eq!(book.effective_value(0, addr("A1")), Some(&spill));
        assert_eq!(book.effective_value(0, addr("D1")), Some(&spill));
        assert_eq!(
            book.effective_value(0, addr("C1")),
            Some(&CellValue::Text(String::new()))
        );
        assert_eq!(
            book.effective_value(0, addr("E1")),
            Some(&CellValue::Number(1.0))
        );
        assert!(book.spilled_value(0, addr("B1")).is_none());

        book.clear_cell(0, addr("C1"))?;
        assert_eq!(book.recalculate_incremental()?.cycle_cells, cycles);
        assert!(book.spill_diagnostic(0, addr("A1")).is_none());
        assert!(book.spill_range(0, addr("A1")).is_none());
        for cell in cycles {
            assert_eq!(
                book.effective_value(0, cell.address),
                Some(&CellValue::Error("#VALUE!".into()))
            );
        }

        book.set_formula(0, addr("A1"), "=SEQUENCE(1,3)")?;
        assert!(!book.recalculate_incremental()?.has_cycles());
        for (cell, number) in [("B1", 2.0), ("C1", 3.0), ("D1", 6.0), ("E1", 3.0)] {
            assert_eq!(
                book.effective_value(0, addr(cell)),
                Some(&CellValue::Number(number))
            );
        }
        Ok(())
    }

    #[test]
    fn volatile_spill_replays_after_strict_cycle_rejection() -> Result<()> {
        let mut control = Workbook::new();
        control.set_random_seed(u64::MAX);
        control.set_formula(0, addr("A1"), "=RANDARRAY(2)")?;
        let mut book = control.clone();
        book.set_formula(0, addr("B1"), "=A2")?;
        book.set_formula(0, addr("D1"), "=SEQUENCE(1,2)+E1")?;
        book.set_formula(0, addr("F1"), "=IFERROR(D1,RAND())")?;
        let cycles = ["D1", "F1"].map(|cell| CellLocation {
            sheet_index: 0,
            address: addr(cell),
        });
        let strict = book.recalculate_with_limits(
            RecalcMode::Full,
            &crate::LimitProfile::EXCEL_LTSC_2024,
            &crate::CancelToken::new(),
        );
        assert!(matches!(strict.result, Err(RecalcError::Cycle(cells)) if cells == cycles));
        assert_eq!(book.calc.random_seed, Some(u64::MAX));
        assert!(book.calc.spill_cycle_cells.is_empty());
        assert!(book.effective_value(0, addr("A1")).is_none());
        assert!(book.spilled_value(0, addr("A2")).is_none());

        // Only the test workbook needs retries to discover follower edges.
        for next_seed in [0, 1] {
            control.recalculate()?;
            assert_eq!(book.recalculate_incremental()?.cycle_cells, cycles);
            assert_eq!(book.calc.random_seed, Some(next_seed));
            for (cell, source) in [("A1", "A1"), ("A2", "A2"), ("B1", "A2")] {
                let draw = control.effective_value(0, addr(source)).expect("draw");
                assert!(matches!(draw, CellValue::Number(n) if (0.0..1.0).contains(n)));
                assert_eq!(book.effective_value(0, addr(cell)), Some(draw));
            }
            assert_eq!(
                book.effective_value(0, addr("F1")),
                Some(&CellValue::Error("#VALUE!".into()))
            );
        }
        Ok(())
    }

    #[test]
    fn generated_arrays_charge_work_and_elements_even_in_error_handlers() -> Result<()> {
        for function in ["SEQUENCE", "RANDARRAY"] {
            let mut book = Workbook::new();
            book.set_formula(0, addr("A1"), &format!("IFERROR({function}(10,10),0)"))?;
            for limits in [
                RecalcEvalLimits {
                    node_work: 90,
                    ..RecalcEvalLimits::DEFAULT
                },
                RecalcEvalLimits {
                    total_value_elements: 90,
                    ..RecalcEvalLimits::DEFAULT
                },
            ] {
                assert!(matches!(
                    recalculate_with_limits(&mut book, RecalcMode::Full, limits),
                    Err(Error::LimitExceeded(_))
                ));
                assert!(!book.calc.has_calculated);
                assert!(book.effective_value(0, addr("A1")).is_none());
                assert!(book.spill_ranges(0).is_empty());
            }
        }
        Ok(())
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
            total_cache_bytes: RECALC_CACHE_BYTES_BUDGET,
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
            total_cache_bytes: RECALC_CACHE_BYTES_BUDGET,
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

    #[test]
    fn cached_result_byte_budget_fails_closed_on_full_recalculation() {
        let mut workbook = Workbook::with_sheet_name("CacheBudgetFull").expect("workbook");
        workbook
            .set_cell_value(0, addr("Z1"), CellValue::Number(1.0))
            .expect("Z1");
        workbook
            .set_formula(0, addr("A1"), "=\"abcdefghij\"")
            .expect("A1");
        workbook
            .set_formula(0, addr("B1"), "=A1&\"klmnop\"")
            .expect("B1");
        let report = recalculate(&mut workbook, RecalcMode::Full).expect("initial recalc");
        assert_eq!(report.recalculated, 2);
        let before_bytes = workbook.to_bytes().expect("serialize before");
        let a1_before = workbook
            .cell(0, addr("A1"))
            .and_then(|cell| cell.cached.clone());
        let b1_before = workbook
            .cell(0, addr("B1"))
            .and_then(|cell| cell.cached.clone());
        assert_eq!(a1_before, Some(CellValue::Text("abcdefghij".to_owned())));
        assert_eq!(
            b1_before,
            Some(CellValue::Text("abcdefghijklmnop".to_owned()))
        );
        assert!(workbook.calc.has_calculated);
        assert!(!workbook.drop_caches_on_save);

        let limits = RecalcEvalLimits {
            total_cache_bytes: 1,
            ..RecalcEvalLimits::DEFAULT
        };
        let error = recalculate_with_limits(&mut workbook, RecalcMode::Full, limits)
            .expect_err("cached result budget must fail full recalculation closed");
        assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
        assert!(
            error.to_string().contains("cached result budget"),
            "{error}"
        );
        assert_eq!(
            workbook.to_bytes().expect("serialize after failed recalc"),
            before_bytes,
            "failed cache-budget recalculation must not mutate workbook state"
        );
        assert_eq!(
            workbook
                .cell(0, addr("A1"))
                .and_then(|cell| cell.cached.clone()),
            a1_before
        );
        assert_eq!(
            workbook
                .cell(0, addr("B1"))
                .and_then(|cell| cell.cached.clone()),
            b1_before
        );
        assert!(workbook.calc.has_calculated);
        assert!(workbook.calc.dirty_cells.is_empty());
        assert!(workbook.calc.dirty_names.is_empty());
        assert!(!workbook.calc.dirty_all);
        assert!(!workbook.drop_caches_on_save);
    }

    #[test]
    fn cached_result_byte_budget_fails_closed_during_incremental_clean_cache_seeding() {
        let mut workbook = Workbook::with_sheet_name("CacheBudgetIncremental").expect("workbook");
        workbook
            .set_cell_value(0, addr("Z1"), CellValue::Number(1.0))
            .expect("Z1");
        workbook
            .set_formula(0, addr("A1"), "=\"abcdefghij\"")
            .expect("A1");
        workbook.set_formula(0, addr("B1"), "=A1&Z1").expect("B1");
        let report = recalculate(&mut workbook, RecalcMode::Full).expect("initial recalc");
        assert_eq!(report.recalculated, 2);
        workbook
            .set_cell_value(0, addr("Z1"), CellValue::Number(2.0))
            .expect("edit Z1");
        let before_bytes = workbook.to_bytes().expect("serialize before");
        let a1_before = workbook
            .cell(0, addr("A1"))
            .and_then(|cell| cell.cached.clone());
        let b1_before = workbook
            .cell(0, addr("B1"))
            .and_then(|cell| cell.cached.clone());
        assert_eq!(a1_before, Some(CellValue::Text("abcdefghij".to_owned())));
        assert_eq!(b1_before, Some(CellValue::Text("abcdefghij1".to_owned())));
        let dirty_before = workbook.calc.dirty_cells.clone();
        assert!(dirty_before.contains(&(0, addr("Z1"))));
        assert!(workbook.calc.has_calculated);
        assert!(workbook.drop_caches_on_save);

        let limits = RecalcEvalLimits {
            total_cache_bytes: 1,
            ..RecalcEvalLimits::DEFAULT
        };
        let error = recalculate_with_limits(&mut workbook, RecalcMode::Incremental, limits)
            .expect_err("clean-cache seeding must respect the cached result budget");
        assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
        assert!(
            error.to_string().contains("cached result budget"),
            "{error}"
        );
        assert_eq!(
            workbook
                .to_bytes()
                .expect("serialize after failed incremental recalc"),
            before_bytes,
            "failed incremental cache-budget recalculation must not mutate workbook state"
        );
        assert_eq!(
            workbook
                .cell(0, addr("A1"))
                .and_then(|cell| cell.cached.clone()),
            a1_before
        );
        assert_eq!(
            workbook
                .cell(0, addr("B1"))
                .and_then(|cell| cell.cached.clone()),
            b1_before
        );
        assert!(workbook.calc.has_calculated);
        assert_eq!(workbook.calc.dirty_cells, dirty_before);
        assert!(workbook.calc.dirty_names.is_empty());
        assert!(!workbook.calc.dirty_all);
        assert!(workbook.drop_caches_on_save);
    }

    #[test]
    fn dirty_sheet_remap_and_grid_edit_transform_cover_all_branches() {
        let mut state = CalcState::default();
        state.dirty_cells.insert((0, addr("A1")));
        state.dirty_cells.insert((1, addr("B2")));
        state.dirty_cells.insert((3, addr("C3")));

        // No-op move leaves dirty cells unchanged.
        let before = state.dirty_cells.clone();
        remap_dirty_sheet_indices_for_move(&mut state, 1, 1);
        assert_eq!(state.dirty_cells, before);

        // Moving sheet 2 before sheet 1 shifts sheet 1 right while sheet 0 and 3 stay put.
        remap_dirty_sheet_indices_for_move(&mut state, 2, 1);
        assert!(state.dirty_cells.contains(&(0, addr("A1"))));
        assert!(state.dirty_cells.contains(&(2, addr("B2"))));
        assert!(state.dirty_cells.contains(&(3, addr("C3"))));

        // DeleteColumns shifts columns strictly to the right of the deleted range.
        state.dirty_cells.clear();
        state.dirty_cells.insert((0, addr("E1")));
        transform_dirty_for_grid_edit(&mut state, 0, GridEdit::DeleteColumns { at: 2, count: 2 });
        assert_eq!(state.dirty_cells, BTreeSet::from([(0, addr("C1"))]));

        // Once dirty_all is set, grid edits are a no-op.
        state.dirty_all = true;
        transform_dirty_for_grid_edit(&mut state, 0, GridEdit::DeleteColumns { at: 1, count: 1 });
        assert!(state.dirty_all);

        // Region intersection returns false for edits targeting a different sheet.
        let region = Region {
            sheet: 0,
            formula_text_only: false,
            row_start: 1,
            row_end: 5,
            column_start: 1,
            column_end: 5,
        };
        assert!(!region.intersects_grid_edit(1, GridEdit::InsertRows { at: 2, count: 1 }));
    }

    #[test]
    fn stored_name_length_is_bounded_before_recalculation_and_standalone_eval() -> Result<()> {
        let mut book = Workbook::new();
        let literal = "é".repeat(MAX_FORMULA_CHARS - 2);
        for suffix in ["", "x"] {
            book.meta.defined_names = Some(format!(
                r#"<definedNames><definedName name="Label">"{literal}{suffix}"</definedName></definedNames>"#
            ));
            let value = crate::eval::evaluate_formula_text(&book, 0, None, "Label");
            if suffix.is_empty() {
                assert_eq!(value?, CellValue::Text(literal.clone()));
                book.recalculate()?;
            } else {
                assert!(matches!(value, Err(Error::LimitExceeded(_))));
                assert!(matches!(book.recalculate(), Err(Error::LimitExceeded(_))));
            }
        }
        Ok(())
    }

    #[test]
    fn unused_name_ast_counts_toward_graph_work_before_cache_publication() -> Result<()> {
        let mut book = Workbook::new();
        let target = addr("A1");
        book.set_formula(0, target, "B1+1")?;
        book.recalculate()?;
        book.set_cell_value(0, addr("B1"), CellValue::Number(2.0))?;
        book.set_defined_name("Label", &format!(r#""{}""#, "x".repeat(800)))?;
        let profile = crate::LimitProfile {
            max_work_units: 1_000,
            ..crate::LimitProfile::default()
        };
        let refused = book.recalculate_with_limits(
            RecalcMode::Incremental,
            &profile,
            &crate::CancelToken::new(),
        );
        assert!(matches!(
            refused.result,
            Err(RecalcError::LimitExceeded {
                kind: LimitKind::WorkUnits,
                ..
            })
        ));
        assert_eq!(refused.telemetry.evaluations, 0);
        assert_eq!(
            book.effective_value(0, target),
            Some(&CellValue::Number(1.0))
        );
        book.recalculate_incremental()?;
        assert_eq!(
            book.effective_value(0, target),
            Some(&CellValue::Number(3.0))
        );
        Ok(())
    }

    #[test]
    fn name_interner_enforces_byte_budget() {
        let mut interner = NameInterner::new();
        let mut collector = Collector::new();
        let huge = "x".repeat(MAX_NAME_CACHE_BYTES + 1);
        let error = interner
            .intern(&huge, &mut collector)
            .expect_err("interner must reject names exceeding MAX_NAME_CACHE_BYTES");
        assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
        assert!(error.to_string().contains("name interner"), "{error}");
    }

    #[test]
    fn recalculate_handles_cyclic_defined_names_duplicate_edges_and_undefined_names() {
        let mut workbook = Workbook::with_sheet_name("Names").expect("workbook");
        workbook
            .set_cell_value(0, addr("A1"), CellValue::Number(5.0))
            .expect("A1");
        workbook
            .set_formula(0, addr("B1"), "=A1+A1")
            .expect("duplicate dep edge");
        workbook
            .set_formula(0, addr("C1"), "=LoopA")
            .expect("cyclic name ref");
        workbook
            .set_formula(0, addr("D1"), "=MissingName")
            .expect("undefined name ref");
        workbook.set_defined_name("LoopA", "=LoopB").expect("LoopA");
        workbook.set_defined_name("LoopB", "=LoopA").expect("LoopB");

        let report = recalculate(&mut workbook, RecalcMode::Full).expect("recalc");
        assert_eq!(report.recalculated, 3);
        assert_eq!(
            workbook.cell(0, addr("B1")).and_then(|c| c.cached.clone()),
            Some(CellValue::Number(10.0))
        );
        assert_eq!(
            workbook.cell(0, addr("C1")).and_then(|c| c.cached.clone()),
            Some(CellValue::Error("#VALUE!".to_owned()))
        );
        assert!(report.cycle_cells.contains(&CellLocation {
            sheet_index: 0,
            address: addr("C1"),
        }));
        assert_eq!(
            workbook.cell(0, addr("D1")).and_then(|c| c.cached.clone()),
            Some(CellValue::Error("#NAME?".to_owned()))
        );
    }
}
