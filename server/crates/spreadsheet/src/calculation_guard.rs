//! Read-only Stage B preflight for an explicit Excel calculation policy and a
//! batch of dynamic array results (#1075–#1103). The caller supplies the current
//! authorized revision and actual target shapes. Recheck on any change. No cache,
//! imported extent or compatibility observation grants permission to write.
//!
//! The report counts calls in worksheet cells, including untaken branches.
//! It does not expand names, evaluate formulas or predict convergence. Keep the
//! engine's evaluation, iteration and publication limits in force at execution.

#![forbid(unsafe_code)]

use std::fmt;

use crate::eval::{is_builtin, parse_with_bindings, Expr};
use crate::ltsc_2024_oracle as oracle;
use crate::sheet_protection_policy::ServerAcl;
use crate::spill_dependency_guard::{analyze_spill, SpillAnalysis};
use crate::{
    CalcMode, Cell, CellAddr, CellLocation, CellValue, IterationSettings, LimitProfile, Limits,
    SpillBlockerKind, SpillRange, Workbook,
};

const PROFILE: LimitProfile = LimitProfile::EXCEL_LTSC_2024;
const MAX_FORMULA_BYTES: usize = 16 * 1024 * 1024;
const MAX_MERGE_SCAN_BYTES: usize = 16 * 1024 * 1024;
/// Bounds pairwise intersection checks and repeated live range scans.
pub const MAX_TARGETS: usize = 128;
/// Stage B accepts exact convergence (zero) through one absolute unit.
pub const MAX_TOLERANCE: f64 = 1.0;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: u64,
    pub owner_id: u64,
    pub workbook_id: u64,
    pub generation: u64,
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scope([redacted])")
    }
}

/// Current server decision for the supplied workbook, independent of the request.
/// This profile admits only the authenticated owner.
#[derive(Clone, Copy)]
pub struct Access {
    pub actor_id: u64,
    pub scope: Scope,
    pub acl: ServerAcl,
}

impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Access([redacted])")
    }
}

#[derive(Clone, Copy)]
pub struct SpillTarget {
    /// Stable, positive XLSX sheetId, independent of tab order.
    pub sheet_id: u32,
    /// An existing formula in the staged workbook.
    pub anchor: CellAddr,
    pub rows: u32,
    pub columns: u32,
}

impl fmt::Debug for SpillTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpillTarget([redacted])")
    }
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub scope: Scope,
    pub mode: CalcMode,
    pub iteration: IterationSettings,
    pub targets: &'a [SpillTarget],
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("mode", &self.mode)
            .field("target_count", &self.targets.len())
            .finish_non_exhaustive()
    }
}

/// No source text, coordinates, IDs or parser diagnostics escape on refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Unauthorized,
    InvalidIteration,
    InvalidSheet,
    SheetLimit,
    GridBoundary,
    CellLimit,
    ByteLimit,
    FormulaLimit,
    InvalidFormula,
    InvalidTarget,
    SpillLimit,
    InvalidMergeInventory,
    SpillBlocked(SpillBlockerKind),
    TableCollision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Verified,
    Partial,
    Unsupported,
    Unverified,
}

/// Evidence for the LTSC build in [crate::ltsc_2024_oracle]. A successful
/// native call verifies availability for that probe only. No current entry
/// establishes full Setjoin result parity for a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compatibility {
    /// The evaluator can dispatch this spelling, including offline refusals.
    pub recognized: bool,
    pub native_probe: Status,
    pub parity: Status,
}

/// Look up a single worksheet function identifier, never a formula or a prefix
/// match. Require the evaluator to recognize the actual OOXML spelling before
/// associating it with a canonical probe. Unknown names have no evidence.
pub fn lookup(name: &str) -> Compatibility {
    use Status::*;

    let unknown = Compatibility {
        recognized: false,
        native_probe: Unverified,
        parity: Unverified,
    };
    if name.is_empty() || name.len() > 255 || !name.is_ascii() {
        return unknown;
    }
    let upper = name.to_ascii_uppercase();
    let builtin = is_builtin(&upper);
    let canonical = if builtin {
        let bare = upper.strip_prefix("_XLFN.").unwrap_or(&upper);
        bare.strip_prefix("_XLWS.").unwrap_or(bare)
    } else {
        upper.as_str()
    };
    let native_probe = if oracle::BASELINE.contains(&canonical) {
        Verified
    } else if oracle::NAME_ERRORS.contains(&canonical) {
        Unsupported
    } else if oracle::SPECIAL_ERRORS.iter().any(|&(n, _)| n == canonical) {
        Partial
    } else {
        Unverified
    };
    // X28/X29 dispatch also recognizes inert calls that only return errors.
    // Local handling of a refusal is never evidence of a computed result.
    let parity = match canonical {
        "CALL" | "REGISTER.ID" | "RTD" | "WEBSERVICE" | "IMAGE" | "STOCKHISTORY" | "CUBEMEMBER"
        | "CUBEMEMBERPROPERTY" | "CUBEKPIMEMBER" | "CUBERANKEDMEMBER" | "CUBESET"
        | "CUBESETCOUNT" | "CUBEVALUE" | "PY" => Unsupported,
        _ if native_probe == Unsupported => Unsupported,
        _ if !builtin => Unverified,
        "FILTERXML" | "HYPERLINK" | "FIELDVALUE" => Partial,
        _ if native_probe == Verified => Partial,
        _ => Unverified,
    };
    Compatibility {
        recognized: builtin,
        native_probe,
        parity,
    }
}

/// Counts of call sites, never test outcomes or pass rates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallCounts {
    pub verified: usize,
    pub partial: usize,
    pub unsupported: usize,
    pub unverified: usize,
}

impl CallCounts {
    fn record(&mut self, status: Status) {
        // The aggregate formula byte budget bounds the number of syntax nodes.
        match status {
            Status::Verified => self.verified += 1,
            Status::Partial => self.partial += 1,
            Status::Unsupported => self.unsupported += 1,
            Status::Unverified => self.unverified += 1,
        }
    }

    fn inspect(&mut self, text: &str) -> Result<(), Refusal> {
        PROFILE.check_formula(text).map_err(|error| match error {
            crate::RecalcError::LimitExceeded { .. } => Refusal::FormulaLimit,
            _ => Refusal::InvalidFormula,
        })?;
        if !text.contains('(') {
            return Ok(());
        }
        // Binding can fold literal INDIRECT calls. Count the authored tree.
        let root = parse_with_bindings(text, false).map_err(|_| Refusal::InvalidFormula)?;
        let mut pending = vec![&root];
        while let Some(node) = pending.pop() {
            match node {
                Expr::Call { name, args } => {
                    // X06 represents a parenthesized reference union as a call.
                    if name != "<union>" {
                        self.record(lookup(name).parity);
                    }
                    pending.extend(args);
                }
                Expr::Invoke { callee, args } => {
                    if let Expr::Name(name) = callee.as_ref() {
                        self.record(lookup(name).parity);
                    } else {
                        self.record(Status::Unverified);
                        pending.push(callee);
                    }
                    pending.extend(args);
                }
                Expr::Array { values, .. } => pending.extend(values),
                Expr::Binary { left, right, .. } => {
                    pending.push(left);
                    pending.push(right);
                }
                Expr::Unary { operand, .. }
                | Expr::Percent(operand)
                | Expr::ImplicitIntersect(operand) => pending.push(operand),
                _ => {}
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    Edit,
    WhatIfDataTable,
    CalculateNow,
}

/// A successful preflight covers the requested policy, input limits and placement.
/// Unsupported calls remain visible in the report and retain their offline errors.
/// Recheck authorization and generation before publishing any results.
#[derive(Clone, Copy, Debug, PartialEq)]
#[must_use]
pub struct Plan {
    pub mode: CalcMode,
    pub iteration: IterationSettings,
    pub explicit_cells: usize,
    /// Total proposed output cells, including the formula anchors.
    pub spill_cells: usize,
    pub calls: CallCounts,
}

impl Plan {
    /// Scheduling only. Ordinary structured references use Edit. This does
    /// not add support for importing what-if tables.
    pub fn should_calculate(&self, trigger: Trigger) -> bool {
        match trigger {
            Trigger::CalculateNow => true,
            Trigger::Edit => self.mode != CalcMode::Manual,
            Trigger::WhatIfDataTable => self.mode == CalcMode::Automatic,
        }
    }
}

/// Validate a proposed policy even when manual mode or disabled iteration
/// would defer its use. Reject the entire batch on the first refusal.
pub fn preflight(book: &Workbook, access: Access, request: Request<'_>) -> Result<Plan, Refusal> {
    let scope = access.scope;
    if scope.tenant_id == 0
        || scope.owner_id == 0
        || scope.workbook_id == 0
        || scope.generation == 0
        || access.actor_id != scope.owner_id
        || scope != request.scope
        || !access.acl.read
        || !access.acl.edit
    {
        return Err(Refusal::Unauthorized);
    }
    if request.iteration.validate().is_err() || request.iteration.max_change > MAX_TOLERANCE {
        return Err(Refusal::InvalidIteration);
    }
    if request.targets.len() > MAX_TARGETS || book.tables().len() > crate::table::MAX_TABLES {
        return Err(Refusal::SpillLimit);
    }
    let sheets = book.sheets();
    if sheets.is_empty() || sheets.len() > Limits::default().max_sheets {
        return Err(Refusal::SheetLimit);
    }

    let mut plan = Plan {
        mode: request.mode,
        iteration: request.iteration,
        explicit_cells: 0,
        spill_cells: 0,
        calls: CallCounts::default(),
    };
    let mut sheet_ids = std::collections::BTreeMap::new();
    let mut rows_left = PROFILE.max_cells;
    let mut budget = InputBudget {
        formula_bytes: MAX_FORMULA_BYTES,
        bytes: PROFILE.max_estimated_bytes,
    };
    for (index, sheet) in sheets.iter().enumerate() {
        if sheet.sheet_id() == 0 || sheet_ids.insert(sheet.sheet_id(), index).is_some() {
            return Err(Refusal::InvalidSheet);
        }
        // An empty formatted row still costs an entry. Never multiply the
        // bounding dimensions of a sparse worksheet to estimate its size.
        rows_left = rows_left
            .checked_sub(sheet.rows.len())
            .ok_or(Refusal::CellLimit)?;
        for (&row, data) in &sheet.rows {
            if !(1..=PROFILE.max_rows).contains(&row) {
                return Err(Refusal::GridBoundary);
            }
            plan.explicit_cells = add_cells(plan.explicit_cells, data.cells.len())?;
            for (&column, cell) in &data.cells {
                if !(1..=PROFILE.max_columns).contains(&column) {
                    return Err(Refusal::GridBoundary);
                }
                budget.inspect(cell, &mut plan.calls)?;
            }
        }
    }

    // Stage results alongside all current display values, including stale
    // followers in manual mode. A proposed anchor is already an explicit cell.
    let mut cells = add_cells(plan.explicit_cells, book.calc.spill.ghost_values.len())?;
    for value in book.calc.spill.ghost_values.values() {
        budget.charge(size_of::<CellValue>())?;
        budget.value(value)?;
    }
    let mut merge_bytes = MAX_MERGE_SCAN_BYTES;
    let mut ranges = Vec::with_capacity(request.targets.len());
    for target in request.targets {
        let &index = sheet_ids
            .get(&target.sheet_id)
            .ok_or(Refusal::InvalidSheet)?;
        let range = check_target(book, index, target, &mut merge_bytes)?;
        if ranges.iter().any(|other| range.overlaps(other)) {
            return Err(Refusal::SpillBlocked(SpillBlockerKind::Overlap));
        }
        // analyze_spill has already enforced positive dimensions, checked
        // grid endpoints and the engine's per-array dense cell ceiling.
        let area = range
            .rows
            .checked_mul(range.cols)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Refusal::SpillLimit)?;
        let followers = area.checked_sub(1).ok_or(Refusal::InvalidTarget)?;
        cells = add_cells(cells, followers)?;
        budget.charge(
            area.checked_mul(size_of::<CellValue>())
                .ok_or(Refusal::ByteLimit)?,
        )?;
        plan.spill_cells = add_cells(plan.spill_cells, area)?;
        ranges.push(range);
    }
    Ok(plan)
}

// Follow the C09 input estimate. The engine accounts for graph storage,
// intermediate arrays and actual output string sizes during evaluation.
struct InputBudget {
    formula_bytes: usize,
    bytes: usize,
}

impl InputBudget {
    fn charge(&mut self, bytes: usize) -> Result<(), Refusal> {
        self.bytes = self.bytes.checked_sub(bytes).ok_or(Refusal::ByteLimit)?;
        Ok(())
    }

    fn value(&mut self, value: &CellValue) -> Result<(), Refusal> {
        if let CellValue::Text(text) | CellValue::Error(text) = value {
            self.charge(text.len())?;
        }
        Ok(())
    }

    fn inspect(&mut self, cell: &Cell, calls: &mut CallCounts) -> Result<(), Refusal> {
        self.charge(size_of::<Cell>())?;
        self.value(&cell.value)?;
        if let Some(cache) = &cell.cached {
            self.value(cache)?;
        }
        if let Some(text) = &cell.formula {
            self.formula_bytes = self
                .formula_bytes
                .checked_sub(text.len())
                .ok_or(Refusal::FormulaLimit)?;
            self.charge(text.len())?;
            calls.inspect(text)?;
        }
        Ok(())
    }
}

fn add_cells(current: usize, additional: usize) -> Result<usize, Refusal> {
    current
        .checked_add(additional)
        .filter(|&count| count <= PROFILE.max_cells)
        .ok_or(Refusal::CellLimit)
}

fn check_target(
    book: &Workbook,
    index: usize,
    target: &SpillTarget,
    merge_bytes: &mut usize,
) -> Result<SpillRange, Refusal> {
    let sheet = book.sheet(index).ok_or(Refusal::InvalidSheet)?;
    let address = target.anchor;
    if target.rows == 0 || target.columns == 0 {
        return Err(Refusal::InvalidTarget);
    }
    // A single-cell result has no followers, but cannot take another
    // anchor's live follower or replace a literal at its own origin.
    if book.is_spilled_cell(index, address) {
        return Err(Refusal::SpillBlocked(SpillBlockerKind::Overlap));
    }
    if !sheet.cell(address).is_some_and(Cell::is_formula) {
        return Err(Refusal::InvalidTarget);
    }

    // The shared analyzer parses one merge fragment per placement. Charge
    // repeated scans and refuse ambiguous inventories before the first match.
    let mut seen = false;
    for (name, raw) in &sheet.layout.after_data {
        if name == "mergeCells" {
            if seen {
                return Err(Refusal::InvalidMergeInventory);
            }
            seen = true;
            *merge_bytes = merge_bytes
                .checked_sub(crate::grid::merge_input_bytes(
                    raw,
                    &sheet.layout.root_attrs,
                ))
                .ok_or(Refusal::SpillLimit)?;
        }
    }
    let anchor = CellLocation {
        sheet_index: index,
        address,
    };
    let analysis =
        analyze_spill(book, anchor, target.rows, target.columns).map_err(|error| match error {
            crate::Error::LimitExceeded(_) => Refusal::SpillLimit,
            _ => Refusal::InvalidMergeInventory,
        })?;
    let range = match analysis {
        SpillAnalysis::Blocked(diagnostic) => return Err(Refusal::SpillBlocked(diagnostic.kind)),
        SpillAnalysis::Clear(range) => range,
    };
    // A blank table cell is still reserved for structured data.
    if (range.rows > 1 || range.cols > 1)
        && book.tables().iter().any(|table| {
            table.sheet_index == index
                && range.anchor.row() <= table.end.row()
                && range.end.row() >= table.start.row()
                && range.anchor.column() <= table.end.column()
                && range.end.column() >= table.start.column()
        })
    {
        return Err(Refusal::TableCollision);
    }
    Ok(range)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_ITERATIONS;
    use Refusal::*;

    const SCOPE: Scope = Scope {
        tenant_id: 90101,
        owner_id: 90202,
        workbook_id: 90303,
        generation: 90404,
    };
    const ACCESS: Access = Access {
        actor_id: SCOPE.owner_id,
        scope: SCOPE,
        acl: ServerAcl {
            read: true,
            edit: true,
        },
    };

    fn request(targets: &[SpillTarget]) -> Request<'_> {
        Request {
            scope: SCOPE,
            mode: CalcMode::Automatic,
            iteration: IterationSettings::default(),
            targets,
        }
    }

    fn at(address: &str) -> CellAddr {
        CellAddr::from_a1(address).unwrap()
    }

    fn target(address: &str, rows: u32, columns: u32) -> SpillTarget {
        SpillTarget {
            sheet_id: 1,
            anchor: at(address),
            rows,
            columns,
        }
    }

    fn check(book: &Workbook, targets: &[SpillTarget]) -> Result<Plan, Refusal> {
        preflight(book, ACCESS, request(targets))
    }

    #[test]
    fn authorization_precedes_all_workbook_and_policy_diagnostics() {
        let mut book = Workbook::new();
        book.sheets.clear();
        let mut req = request(&[]);
        req.iteration.max_iterations = 0;
        for actor_id in [0, SCOPE.owner_id + 1] {
            let access = Access { actor_id, ..ACCESS };
            assert_eq!(preflight(&book, access, req), Err(Unauthorized));
        }
        for acl in [
            ServerAcl::default(),
            ServerAcl {
                read: true,
                edit: false,
            },
            ServerAcl {
                read: false,
                edit: true,
            },
        ] {
            assert_eq!(
                preflight(&book, Access { acl, ..ACCESS }, req),
                Err(Unauthorized)
            );
        }
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                owner_id: 0,
                ..SCOPE
            },
            Scope {
                workbook_id: 0,
                ..SCOPE
            },
            Scope {
                generation: 0,
                ..SCOPE
            },
        ] {
            let access = Access {
                scope,
                actor_id: scope.owner_id,
                ..ACCESS
            };
            assert_eq!(
                preflight(&book, access, Request { scope, ..req }),
                Err(Unauthorized)
            );
        }
        for scope in [
            Scope {
                tenant_id: 1,
                ..SCOPE
            },
            Scope {
                owner_id: 1,
                ..SCOPE
            },
            Scope {
                workbook_id: 1,
                ..SCOPE
            },
            Scope {
                generation: SCOPE.generation - 1,
                ..SCOPE
            },
            Scope {
                generation: SCOPE.generation + 1,
                ..SCOPE
            },
        ] {
            assert_eq!(
                preflight(&book, ACCESS, Request { scope, ..req }),
                Err(Unauthorized)
            );
        }
        assert_eq!(preflight(&book, ACCESS, req), Err(InvalidIteration));
        assert_eq!(check(&book, &[]), Err(SheetLimit));
    }

    #[test]
    fn modes_schedule_ordinary_edits_tables_and_explicit_runs_separately() {
        let book = Workbook::new();
        for (mode, edit, table) in [
            (CalcMode::Automatic, true, true),
            (CalcMode::AutomaticExceptTables, true, false),
            (CalcMode::Manual, false, false),
        ] {
            let plan = preflight(
                &book,
                ACCESS,
                Request {
                    mode,
                    ..request(&[])
                },
            )
            .unwrap();
            assert_eq!(plan.should_calculate(Trigger::Edit), edit);
            assert_eq!(plan.should_calculate(Trigger::WhatIfDataTable), table);
            assert!(plan.should_calculate(Trigger::CalculateNow));
            assert_eq!(plan.calls, CallCounts::default());
        }
        assert!(!book.calculates_on_edit());
    }

    #[test]
    fn iteration_limits_also_apply_to_disabled_and_deferred_settings() {
        let book = Workbook::new();
        let mut req = request(&[]);
        req.mode = CalcMode::Manual;
        for iterate in [false, true] {
            req.iteration.iterate = iterate;
            for count in [0, 1, MAX_ITERATIONS, MAX_ITERATIONS + 1, u32::MAX] {
                req.iteration.max_iterations = count;
                let result = preflight(&book, ACCESS, req);
                if matches!(count, 1 | MAX_ITERATIONS) {
                    assert!(result.is_ok());
                } else {
                    assert_eq!(result, Err(InvalidIteration));
                }
            }
            req.iteration.max_iterations = 1;
            for delta in [0.0, 0.001, MAX_TOLERANCE] {
                req.iteration.max_change = delta;
                assert!(preflight(&book, ACCESS, req).is_ok());
            }
            for delta in [
                -f64::EPSILON,
                MAX_TOLERANCE.next_up(),
                f64::NAN,
                f64::INFINITY,
                f64::NEG_INFINITY,
            ] {
                req.iteration.max_change = delta;
                assert_eq!(preflight(&book, ACCESS, req), Err(InvalidIteration));
            }
            req.iteration.max_change = 0.001;
        }
    }

    #[test]
    fn sparse_edges_and_dense_spill_limits_are_independent() {
        let mut book = Workbook::new();
        for anchor in ["A1", "XFD1048576"] {
            book.set_formula(0, at(anchor), "1").unwrap();
        }
        let edge = target("XFD1048576", 1, 1);
        let plan = check(&book, &[target("A1", 256, 256), edge]).unwrap();
        assert_eq!(plan.explicit_cells, 2);
        assert_eq!(plan.spill_cells, 65_537);
        for (rows, columns) in [(2, 1), (1, 2), (u32::MAX, u32::MAX)] {
            let over = SpillTarget {
                rows,
                columns,
                ..edge
            };
            assert_eq!(
                check(&book, &[over]),
                Err(SpillBlocked(SpillBlockerKind::Boundary))
            );
        }
        for (rows, columns) in [(65_537, 1), (CellAddr::MAX_ROW, CellAddr::MAX_COLUMN)] {
            assert_eq!(
                check(&book, &[target("A1", rows, columns)]),
                Err(SpillLimit)
            );
        }
        for bad in [target("A1", 0, 1), target("A1", 1, 0), target("D4", 1, 1)] {
            assert_eq!(check(&book, &[bad]), Err(InvalidTarget));
        }
        assert_eq!(check(&book, &[edge; MAX_TARGETS + 1]), Err(SpillLimit));
    }

    #[test]
    fn invalid_inventory_cannot_disappear_from_sparse_iteration() {
        let mut book = Workbook::new();
        book.set_formula(0, at("A1"), "1").unwrap();
        for row in [0, CellAddr::MAX_ROW + 1] {
            book.sheets[0].rows.insert(row, Default::default());
            assert_eq!(check(&book, &[]), Err(GridBoundary));
            book.sheets[0].rows.remove(&row);
        }
        let cell = book.cell(0, at("A1")).unwrap().clone();
        for column in [0, CellAddr::MAX_COLUMN + 1] {
            book.sheets[0]
                .rows
                .entry(1)
                .or_default()
                .cells
                .insert(column, cell.clone());
            assert_eq!(check(&book, &[]), Err(GridBoundary));
            book.sheets[0]
                .rows
                .entry(1)
                .or_default()
                .cells
                .remove(&column);
        }
        book.sheets[0].sheet_id = 0;
        assert_eq!(check(&book, &[]), Err(InvalidSheet));
        book.sheets[0].sheet_id = 1;
        let sheet = book.sheets[0].clone();
        book.sheets.push(sheet.clone());
        assert_eq!(check(&book, &[]), Err(InvalidSheet));
        book.sheets.resize(Limits::default().max_sheets + 1, sheet);
        assert_eq!(check(&book, &[]), Err(SheetLimit));
    }

    #[test]
    fn cell_budget_includes_formula_and_cached_payload_bytes() {
        let cell = Cell {
            value: CellValue::Empty,
            formula: Some("1".into()),
            cached: Some(CellValue::Text("ab".into())),
            style: None,
        };
        let exact = size_of::<Cell>() + 3;
        let mut budget = InputBudget {
            bytes: exact,
            formula_bytes: 1,
        };
        let mut counts = CallCounts::default();
        budget.inspect(&cell, &mut counts).unwrap();
        assert_eq!((budget.bytes, budget.formula_bytes), (0, 0));
        budget.bytes = exact;
        assert_eq!(budget.inspect(&cell, &mut counts), Err(FormulaLimit));
        budget.formula_bytes = 1;
        budget.bytes = exact - 1;
        assert_eq!(budget.inspect(&cell, &mut counts), Err(ByteLimit));
        budget.bytes = 2;
        assert_eq!(budget.value(&CellValue::Text("abc".into())), Err(ByteLimit));
    }

    #[test]
    fn aggregate_limit_counts_all_anchors_and_followers_without_materializing_them() {
        assert_eq!(add_cells(usize::MAX, 1), Err(CellLimit));
        let mut book = Workbook::new();
        let mut targets = Vec::new();
        for column in 1..=16 {
            let anchor = CellAddr::new(1, column).unwrap();
            book.set_formula(0, anchor, "1").unwrap();
            targets.push(SpillTarget {
                anchor,
                ..target("A1", 62_500, 1)
            });
        }
        assert_eq!(
            check(&book, &targets).unwrap().spill_cells,
            PROFILE.max_cells
        );
        book.set_number_format(0, at("Q1"), "0.00").unwrap();
        assert_eq!(check(&book, &targets), Err(CellLimit));
    }

    #[test]
    fn crossed_proposals_collide_even_when_both_anchors_are_clear() {
        let mut book = Workbook::new();
        book.set_formula(0, at("B1"), "SEQUENCE(2)").unwrap();
        book.set_formula(0, at("A2"), "SEQUENCE(1,2)").unwrap();
        let vertical = target("B1", 2, 1);
        let horizontal = target("A2", 1, 2);
        let before = format!("{book:?}");
        assert!(check(&book, &[vertical]).is_ok());
        assert!(check(&book, &[horizontal]).is_ok());
        for pair in [
            [vertical, horizontal],
            [horizontal, vertical],
            [vertical, vertical],
        ] {
            assert_eq!(
                check(&book, &pair),
                Err(SpillBlocked(SpillBlockerKind::Overlap))
            );
        }
        assert!(check(&book, &[target("B1", 1, 1), horizontal]).is_ok());
        assert_eq!(before, format!("{book:?}"));
    }

    #[test]
    fn stable_ids_survive_moves_and_do_not_conflate_identical_coordinates() {
        let mut book = Workbook::new();
        book.add_sheet("Second").unwrap();
        let second = book.sheets()[1].sheet_id();
        for index in 0..=1 {
            book.set_formula(index, at("A1"), "SEQUENCE(2)").unwrap();
        }
        let first = target("A1", 2, 1);
        let other = SpillTarget {
            sheet_id: second,
            ..first
        };
        assert_eq!(check(&book, &[first, other]).unwrap().spill_cells, 4);
        book.set_cell_value(1, at("A2"), CellValue::Number(0.0))
            .unwrap();
        book.move_sheet(1, 0).unwrap();
        assert!(check(&book, &[first]).is_ok());
        assert_eq!(
            check(&book, &[other]),
            Err(SpillBlocked(SpillBlockerKind::Occupied))
        );
        for sheet_id in [0, u32::MAX] {
            assert_eq!(
                check(&book, &[SpillTarget { sheet_id, ..first }]),
                Err(InvalidSheet)
            );
        }
    }

    #[test]
    fn live_followers_are_reusable_only_by_their_own_anchor() {
        let mut book = Workbook::new();
        book.set_formula(0, at("B1"), "SEQUENCE(2)").unwrap();
        book.recalculate().unwrap();
        book.set_formula(0, at("A2"), "SEQUENCE(1,2)").unwrap();
        let before = format!("{book:?}");
        assert!(check(&book, &[target("B1", 3, 1)]).is_ok());
        for other in [target("A2", 1, 2), target("B2", 1, 1)] {
            assert_eq!(
                check(&book, &[other]),
                Err(SpillBlocked(SpillBlockerKind::Overlap))
            );
        }
        assert_eq!(before, format!("{book:?}"));
    }

    #[test]
    fn inherited_merge_namespaces_consume_the_repeated_scan_budget() {
        let mut book = Workbook::new();
        book.set_formula(0, at("B2"), "SEQUENCE(2,2)").unwrap();
        let raw = r#"<m:mergeCells><m:mergeCell ref="G2:G3"/></m:mergeCells>"#;
        let layout = &mut book.sheets[0].layout;
        layout
            .root_attrs
            .push(("xmlns:m".into(), crate::xml::MAIN_NS.into()));
        layout.after_data.push(("mergeCells".into(), raw.into()));
        let bytes = raw.len() + r#" xmlns:m="""#.len() + crate::xml::MAIN_NS.len();
        let mut remaining = bytes * 2 - 1;
        let proposal = target("B2", 2, 2);
        assert!(check_target(&book, 0, &proposal, &mut remaining).is_ok());
        assert_eq!(remaining, bytes - 1);
        assert_eq!(
            check_target(&book, 0, &proposal, &mut remaining),
            Err(SpillLimit)
        );
    }

    #[test]
    fn occupied_values_formulas_merges_and_tables_block_but_formatting_does_not() {
        let mut book = Workbook::new();
        let targets = [target("B2", 2, 2)];
        book.set_formula(0, at("B2"), "SEQUENCE(2,2)").unwrap();
        book.set_cell_value(0, at("C3"), CellValue::Boolean(false))
            .unwrap();
        let occupied = Err(SpillBlocked(SpillBlockerKind::Occupied));
        assert_eq!(check(&book, &targets), occupied);
        assert_eq!(check(&book, &[target("C3", 1, 1)]), Err(InvalidTarget));
        book.set_formula(0, at("C3"), r#""""#).unwrap();
        assert_eq!(check(&book, &targets), occupied);
        book.clear_cell(0, at("C3")).unwrap();
        book.set_number_format(0, at("C3"), "0.00").unwrap();
        assert!(check(&book, &targets).is_ok());

        let raw = r#"<mergeCells><mergeCell ref="A3:B4"/></mergeCells>"#;
        let fragment = ("mergeCells".to_owned(), raw.to_owned());
        book.sheets[0].layout.after_data.push(fragment.clone());
        assert_eq!(
            check(&book, &targets),
            Err(SpillBlocked(SpillBlockerKind::Merged))
        );
        book.sheets[0].layout.after_data.push(fragment);
        assert_eq!(check(&book, &targets), Err(InvalidMergeInventory));
        book.sheets[0].layout.after_data.pop();
        book.sheets[0].layout.after_data[0].1 = "<mergeCells>".into();
        assert_eq!(check(&book, &targets), Err(InvalidMergeInventory));
        book.sheets[0].layout.after_data.clear();
        book.add_table(0, "Sales", at("C3"), at("D5"), 1, 0, false)
            .unwrap();
        assert_eq!(check(&book, &targets), Err(TableCollision));
    }

    #[test]
    fn dispatch_across_x01_through_x29_is_independent_of_verification() {
        // One worksheet spelling from each function pack, in pack order.
        let names = [
            "SUMIFS",
            "ABS",
            "SIN",
            "MMULT",
            "SEQUENCE",
            "XLOOKUP",
            "FILTER",
            "TAKE",
            "IF",
            "LET",
            "LEN",
            "TEXT",
            "DATE",
            "AVERAGE",
            "STDEV.S",
            "CORREL",
            "NORM.DIST",
            "T.TEST",
            "BINOM.DIST",
            "NPV",
            "PRICE",
            "SLN",
            "CONVERT",
            "COMPLEX",
            "ISNUMBER",
            "DSUM",
            "STDEV",
            "ENCODEURL",
            "CUBEVALUE",
        ];
        for name in names {
            let entry = lookup(name);
            assert!(entry.recognized, "{name}");
            assert_ne!(entry.parity, Status::Verified, "{name}");
        }
        let mut counts = CallCounts::default();
        counts.inspect("SUM((A1,A2))").unwrap();
        assert_eq!(
            counts,
            CallCounts {
                unverified: 1,
                ..CallCounts::default()
            }
        );
    }

    #[test]
    fn native_availability_does_not_verify_result_parity() {
        use Status::*;
        for &name in oracle::BASELINE {
            let entry = lookup(name);
            assert_eq!(entry.native_probe, Verified, "{name}");
            assert_ne!(entry.parity, Verified, "{name}");
        }
        for &name in oracle::NAME_ERRORS {
            assert_eq!(lookup(name).native_probe, Unsupported);
            assert_eq!(lookup(name).parity, Unsupported);
        }
        for &(name, _) in oracle::SPECIAL_ERRORS {
            assert_eq!(lookup(name).native_probe, Partial);
            assert_ne!(lookup(name).parity, Verified);
        }
        assert_eq!(lookup("_xlfn._xlws.FiLtEr"), lookup("FILTER"));
        assert_eq!(lookup("filter").parity, Partial);
        assert_eq!(lookup("FILTERXML").parity, Partial);
        assert_eq!(lookup("SUM").parity, Unverified);
        for name in [
            "",
            " FILTER",
            "FILTER()",
            "FILTERED",
            "FILTER\0",
            "_xlfn._xlfn.FILTER",
            "任意",
            &"A".repeat(256),
        ] {
            assert_eq!(
                lookup(name),
                Compatibility {
                    recognized: false,
                    native_probe: Unverified,
                    parity: Unverified
                }
            );
        }
    }

    #[test]
    fn offline_errors_and_caches_never_count_as_successes() {
        for name in [
            "CALL",
            "REGISTER.ID",
            "RTD",
            "WEBSERVICE",
            "IMAGE",
            "STOCKHISTORY",
            "CUBEMEMBER",
            "CUBEMEMBERPROPERTY",
            "CUBEKPIMEMBER",
            "CUBERANKEDMEMBER",
            "CUBESET",
            "CUBESETCOUNT",
            "CUBEVALUE",
        ] {
            assert_eq!(lookup(name).parity, Status::Unsupported);
            assert_eq!(lookup(&format!("_xlfn.{name}")).parity, Status::Unsupported);
        }
        let mut book = Workbook::new();
        book.set_calc_mode(CalcMode::Manual).unwrap();
        book.set_cell_value(0, at("A1"), CellValue::Number(42.0))
            .unwrap();
        book.set_formula(0, at("A1"), r#"IF(FALSE,CUBEVALUE("sample"),"SUM()")"#)
            .unwrap();
        book.set_formula(0, at("B1"), r#"INDIRECT("A1")"#).unwrap();
        book.set_formula(0, at("C1"), "WEBSERVICE (A1)").unwrap();
        let plan = check(&book, &[]).unwrap();
        assert_eq!(
            plan.calls,
            CallCounts {
                verified: 0,
                partial: 1,
                unsupported: 2,
                unverified: 1
            }
        );
    }

    #[test]
    fn formula_limits_and_diagnostics_omit_sensitive_details() {
        let mut book = Workbook::new();
        let formula = |count| format!("SUM({})", vec!["1"; count].join(","));
        book.set_formula(0, at("A1"), &formula(255)).unwrap();
        assert!(check(&book, &[]).is_ok());
        book.set_formula(0, at("A1"), &formula(256)).unwrap();
        assert_eq!(check(&book, &[]), Err(FormulaLimit));
        book.set_formula(0, at("A1"), "confidential(").unwrap();
        let targets = [target("XFD1048576", 1, 1)];
        let req = request(&targets);
        let err = preflight(&book, ACCESS, req).unwrap_err();
        assert_eq!(err, InvalidFormula);
        let debug = format!("{SCOPE:?} {ACCESS:?} {req:?} {targets:?} {err:?}");
        for hidden in [
            "90101",
            "90202",
            "90303",
            "90404",
            "confidential",
            "1048576",
        ] {
            assert!(!debug.contains(hidden));
        }
    }
}
