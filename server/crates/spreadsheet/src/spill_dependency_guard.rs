//! Read-only placement checks and incremental recalculation plans for a workbook
//! snapshot. No formula evaluation, cache writes or volatile draws.
//!
//! Plan against the current spill layout. Rebuild after a resize or removal,
//! including vacated and newly covered cells in the changes. A proposed spill
//! does not reserve cells or change the dependency graph.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::eval::{is_builtin, parse_with_bindings, Expr};
use crate::formula_audit::{AuditError, AuditLimits, DependencyGraph};
use crate::spill::{bounded_merge_ranges, check_spill_obstruction, MAX_SPILL_CELLS};
use crate::{CellLocation, Error, Limits, SpillDiagnostic, SpillRange, Workbook};

const MAX_MERGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_BLOCKER_COMPARISONS: usize = 1_000_000;

/// Placement is all-or-nothing. A blocked result carries the same `#SPILL!`
/// diagnostic as the evaluator. A 1x1 result has no followers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpillAnalysis {
    Clear(SpillRange),
    Blocked(SpillDiagnostic),
}

/// Check a prospective array at its own formula cell. Existing followers of
/// that anchor are reusable. An off-grid target is a boundary obstruction,
/// while an in-grid target beyond the dense spill budget is a hard refusal.
pub fn analyze_spill(
    workbook: &Workbook,
    anchor: CellLocation,
    rows: u32,
    cols: u32,
) -> crate::Result<SpillAnalysis> {
    let sheet = workbook
        .sheet(anchor.sheet_index)
        .ok_or_else(|| Error::Invalid("unknown spill sheet".into()))?;
    if rows == 0 || cols == 0 {
        return Err(Error::Invalid("empty spill dimension".into()));
    }
    let range = SpillRange::new(anchor.sheet_index, anchor.address, rows, cols);
    let live = &workbook.calc.spill.ranges;
    let mut merges = Vec::new();
    if range.is_some() {
        let count = rows.checked_mul(cols).and_then(|n| usize::try_from(n).ok());
        if count.is_none_or(|n| n > MAX_SPILL_CELLS)
            || live.len() > AuditLimits::default().max_cells
        {
            return Err(Error::LimitExceeded("spill cell budget".into()));
        }
        if count != Some(1) {
            merges = bounded_merge_ranges(sheet, MAX_MERGE_BYTES, MAX_SPILL_CELLS)?;
        }
    }
    if let Some(diagnostic) = check_spill_obstruction(
        anchor.sheet_index,
        sheet,
        anchor.address,
        rows,
        cols,
        &merges,
        live,
    ) {
        return Ok(SpillAnalysis::Blocked(diagnostic));
    }
    range
        .map(SpillAnalysis::Clear)
        .ok_or_else(|| Error::Invalid("invalid spill bounds".into()))
}

/// Only formula cells are scheduled. The tainted set includes both direct
/// volatile calls and every formula that consumes one, even through a spill.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InvalidationPlan {
    pub order: Vec<CellLocation>,
    pub volatile_taint: BTreeSet<CellLocation>,
}

struct Pending {
    remaining: usize,
    depth: usize,
    dirty: bool,
    volatile: bool,
}

fn spill_owner(book: &Workbook, cell: CellLocation) -> CellLocation {
    let address = book
        .spill_anchor_of(cell.sheet_index, cell.address)
        .unwrap_or(cell.address);
    CellLocation { address, ..cell }
}

// An edit can replace a follower before the next calculation retires its
// old display value. Only the authored cell can produce the new value.
fn producer(book: &Workbook, cell: CellLocation) -> CellLocation {
    let owner = spill_owner(book, cell);
    if owner != cell
        && book
            .cell(cell.sheet_index, cell.address)
            .is_some_and(|entry| entry.is_formula() || !entry.value.is_empty())
    {
        return cell;
    }
    owner
}

// An explicit A1# contributes its anchor as a precedent. The audit also
// flags it as unresolved because its extent can change. Accept this case
// only if the *rest* of the expression has no hidden inputs.
fn check_static_inputs(text: &str) -> Result<(), AuditError> {
    let root = parse_with_bindings(text, false).map_err(AuditError::InvalidFormula)?;
    let mut stack = vec![&root];
    while let Some(expr) = stack.pop() {
        match expr {
            Expr::Call { name, args } => {
                let upper = name.to_ascii_uppercase();
                let bare = upper.strip_prefix("_XLFN.").unwrap_or(&upper);
                if !is_builtin(&upper) || matches!(bare, "INDIRECT" | "OFFSET" | "GETPIVOTDATA") {
                    return Err(AuditError::InvalidReference);
                }
                stack.extend(args);
            }
            Expr::Array { values, .. } => stack.extend(values),
            Expr::Unary { operand, .. }
            | Expr::Percent(operand)
            | Expr::ImplicitIntersect(operand) => stack.push(operand),
            Expr::Binary { left, right, .. } => {
                stack.push(left);
                stack.push(right);
            }
            Expr::Name(_) | Expr::StructuredRef(_) | Expr::Invoke { .. } => {
                return Err(AuditError::InvalidReference)
            }
            Expr::Error(error) if error.eq_ignore_ascii_case("#REF!") => {
                return Err(AuditError::InvalidReference)
            }
            Expr::SpillRef { .. }
            | Expr::Reference(_)
            | Expr::Number(_)
            | Expr::Text(_)
            | Expr::Bool(_)
            | Expr::Error(_)
            | Expr::Missing => {}
        }
    }
    Ok(())
}

fn dirty_seeds(
    book: &Workbook,
    changed: &[CellLocation],
) -> Result<BTreeSet<CellLocation>, AuditError> {
    let mut seeds = BTreeSet::new();
    for &cell in changed {
        if book.sheet(cell.sheet_index).is_none() {
            return Err(AuditError::InvalidReference);
        }
        seeds.insert(cell);
        seeds.insert(spill_owner(book, cell));
    }
    // Watch the entire desired rectangle, including blockers omitted from
    // the truncated diagnostic. Never expand a boundary-sized rectangle.
    let mut comparisons = MAX_BLOCKER_COMPARISONS;
    for diagnostic in book.calc.spill.blocked.values() {
        for &cell in changed {
            comparisons = comparisons
                .checked_sub(1)
                .ok_or(AuditError::WorkLimitExceeded)?;
            if diagnostic.anchor.sheet_index == cell.sheet_index
                && diagnostic.target_contains(cell.address)
            {
                seeds.insert(diagnostic.anchor);
                break;
            }
        }
    }
    Ok(seeds)
}

fn check_inventory(
    book: &Workbook,
    changed: &[CellLocation],
    limits: AuditLimits,
) -> Result<(), AuditError> {
    let spill = &book.calc.spill;
    if book.sheets().len() > Limits::default().max_sheets
        || changed.len() > limits.max_cells
        || spill.blocked.len() > limits.max_cells
        || spill.ghost_to_anchor.len() > limits.max_cells
    {
        return Err(AuditError::CellLimitExceeded);
    }
    let mut cells = limits.max_cells;
    let mut rows = limits.max_cells;
    for sheet in book.sheets() {
        rows = rows
            .checked_sub(sheet.rows.len())
            .ok_or(AuditError::CellLimitExceeded)?;
        for row in sheet.rows.values() {
            cells = cells
                .checked_sub(row.cells.len())
                .ok_or(AuditError::CellLimitExceeded)?;
        }
    }
    Ok(())
}

/// Compute the dirty closure over explicit A1 references, ranges and live
/// spill followers. Include volatile calls even if `changed` is empty.
/// Pass edits explicitly, including edits to formulas themselves. Use the
/// evaluator for names, structured references or computed addresses.
///
/// The entire graph must be acyclic. Ties in the full topological order
/// break by sheet, row and column. Clean formulas are omitted from the result.
/// Uses the audit graph's cell, depth, formula-byte and reference-visit budgets.
pub fn plan_invalidation(
    book: &Workbook,
    changed: &[CellLocation],
) -> Result<InvalidationPlan, AuditError> {
    let limits = AuditLimits::default();
    check_inventory(book, changed, limits)?;
    let seeds = dirty_seeds(book, changed)?;
    let graph = DependencyGraph::build(book, limits)?;
    let mut pending = BTreeMap::new();
    let mut ready = BTreeSet::new();
    // Only index followers actually referenced by formulas. This bounds
    // additional storage by the audit graph, independent of spill sizes.
    let mut followers: BTreeMap<CellLocation, BTreeSet<CellLocation>> = BTreeMap::new();
    for (sheet_index, sheet) in book.sheets().iter().enumerate() {
        for (address, cell) in sheet.cells() {
            let Some(text) = cell.formula.as_deref() else {
                continue;
            };
            let location = CellLocation {
                sheet_index,
                address,
            };
            let info = graph
                .formula_info(location)
                .ok_or(AuditError::InvalidReference)?;
            // The audit marks spill references unresolved, but treats
            // pivot reads as builtins. Inspect both cases before scheduling.
            if info.unresolved || text.to_ascii_uppercase().contains("GETPIVOTDATA") {
                check_static_inputs(text)?;
            }
            let mut node = Pending {
                dirty: seeds.contains(&location),
                volatile: !info.volatile_functions.is_empty(),
                remaining: 0,
                depth: 0,
            };
            // Count distinct referenced coordinates, even when multiple
            // followers share the same producer. Release each exactly once.
            for input in graph.precedents(location) {
                let source = producer(book, input);
                node.dirty |= seeds.contains(&input) || seeds.contains(&source);
                if graph.formula_info(source).is_some() {
                    if source != input {
                        followers.entry(source).or_default().insert(input);
                    }
                    node.remaining = node
                        .remaining
                        .checked_add(1)
                        .ok_or(AuditError::WorkLimitExceeded)?;
                } else {
                    // Literal inputs are ready, but still contribute one edge.
                    node.depth = 1;
                }
            }
            if node.remaining == 0 {
                ready.insert(location);
            }
            pending.insert(location, node);
        }
    }

    let mut plan = InvalidationPlan::default();
    while let Some(cell) = ready.pop_first() {
        let node = pending.remove(&cell).ok_or(AuditError::InvalidReference)?;
        if node.depth > limits.max_depth {
            return Err(AuditError::DepthLimitExceeded);
        }
        if node.volatile {
            plan.volatile_taint.insert(cell);
        }
        if node.dirty || node.volatile {
            plan.order.push(cell);
        }
        let outputs = followers.remove(&cell).into_iter().flatten();
        for output in std::iter::once(cell).chain(outputs) {
            for dependent in graph.dependents(output) {
                let next = pending
                    .get_mut(&dependent)
                    .ok_or(AuditError::InvalidReference)?;
                next.dirty |= node.dirty;
                next.volatile |= node.volatile;
                let depth = node
                    .depth
                    .checked_add(1)
                    .ok_or(AuditError::DepthLimitExceeded)?;
                next.depth = next.depth.max(depth);
                next.remaining = next
                    .remaining
                    .checked_sub(1)
                    .ok_or(AuditError::InvalidReference)?;
                if next.remaining == 0 {
                    ready.insert(dependent);
                }
            }
        }
    }
    // The remainder can include downstream nodes. Follow pending producers
    // until one repeats to report just the closed cycle, without recursion.
    if let Some(&first) = pending.keys().next() {
        let mut path = Vec::new();
        let mut positions = BTreeMap::new();
        let mut cell = first;
        loop {
            if let Some(start) = positions.insert(cell, path.len()) {
                path.push(cell);
                return Err(AuditError::CircularReference(
                    path.into_iter().skip(start).collect(),
                ));
            }
            path.push(cell);
            cell = graph
                .precedents(cell)
                .map(|input| producer(book, input))
                .find(|producer| pending.contains_key(producer))
                .ok_or(AuditError::InvalidReference)?;
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CellAddr, CellValue, SpillBlockerKind};

    fn at(sheet_index: usize, address: &str) -> CellLocation {
        CellLocation {
            sheet_index,
            address: CellAddr::from_a1(address).unwrap(),
        }
    }

    fn book(formulas: &[(usize, &str, &str)]) -> Workbook {
        let mut book = Workbook::new();
        book.add_sheet("Data Set").unwrap();
        for &(sheet, address, text) in formulas {
            book.set_formula(sheet, at(sheet, address).address, text)
                .unwrap();
        }
        book
    }

    #[test]
    fn rectangular_placement_ignores_anchor_blanks_and_other_sheets() {
        let mut book = book(&[(0, "B2", "SEQUENCE(2,3)"), (0, "E2", "1"), (1, "D3", "1")]);
        let anchor = at(0, "B2");
        book.set_cell_value(0, at(0, "C2").address, CellValue::Empty)
            .unwrap();
        assert!(matches!(analyze_spill(&book, anchor, 2, 3),
            Ok(SpillAnalysis::Clear(range)) if range.end == at(0, "D3").address));
        book.set_formula(0, at(0, "D3").address, r#""""#).unwrap();
        book.set_cell_value(0, at(0, "D2").address, CellValue::Number(0.0))
            .unwrap();
        let SpillAnalysis::Blocked(d) = analyze_spill(&book, anchor, 2, 3).unwrap() else {
            panic!("occupied rectangle")
        };
        assert_eq!(d.kind, SpillBlockerKind::Occupied);
        assert_eq!(d.blockers, [at(0, "D2").address, at(0, "D3").address]);
        assert_eq!(
            book.cell(0, d.blockers[0]).unwrap().value,
            CellValue::Number(0.0)
        );
    }

    #[test]
    fn merges_intersect_even_when_their_origin_is_outside_the_target() {
        let mut book = Workbook::new();
        let anchor = at(0, "B2");
        let raw = r#"<mergeCells><mergeCell ref="A3:C4"/></mergeCells>"#;
        book.sheets[0]
            .layout
            .after_data
            .push(("mergeCells".into(), raw.into()));
        assert!(matches!(analyze_spill(&book, anchor, 2, 2),
            Ok(SpillAnalysis::Blocked(d)) if d.kind == SpillBlockerKind::Merged
            && d.blockers == [at(0, "B3").address]));
        book.sheets[0].layout.after_data[0].1 = "<mergeCells>".into();
        assert!(matches!(
            analyze_spill(&book, anchor, 2, 2),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn unreadable_merge_inventory_preserves_caches() -> crate::Result<()> {
        let mut book = book(&[(0, "B2", "SEQUENCE(2,2)")]);
        book.recalculate()?;
        let anchor = at(0, "B2");
        let raw = r#"<m:mergeCells><m:mergeCell ref="G2:G3"/></m:mergeCells>"#;
        let layout = &mut book.sheets[0].layout;
        layout.after_data.push(("mergeCells".into(), raw.into()));
        for malformed in [
            raw,
            r#"<mergeCells><mergeCell ref="C4:A1"/></mergeCells>"#,
            "<mergeCells>",
        ] {
            book.sheets[0].layout.after_data[0].1 = malformed.into();
            let before = format!("{book:?}");
            assert!(matches!(
                analyze_spill(&book, anchor, 2, 2),
                Err(Error::Invalid(_))
            ));
            assert!(matches!(book.recalculate(), Err(Error::Invalid(_))));
            assert!(matches!(
                book.recalculate_incremental(),
                Err(Error::Invalid(_))
            ));
            assert_eq!(format!("{book:?}"), before);
        }
        let layout = &mut book.sheets[0].layout;
        layout.after_data[0].1 = raw.into();
        layout
            .root_attrs
            .push(("xmlns:m".into(), crate::xml::MAIN_NS.into()));
        let sheet = &book.sheets[0];
        assert!(matches!(
            bounded_merge_ranges(sheet, raw.len(), 1),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            bounded_merge_ranges(sheet, MAX_MERGE_BYTES, 0),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            analyze_spill(&book, anchor, 2, 2),
            Ok(SpillAnalysis::Clear(_))
        ));
        book.recalculate()?;
        assert_eq!(
            book.spilled_value(0, at(0, "C3").address),
            Some(&CellValue::Number(4.))
        );
        Ok(())
    }

    #[test]
    fn grid_edges_and_hard_cell_caps_have_distinct_outcomes() {
        let book = Workbook::new();
        let edge = at(0, "XFD1048576");
        assert!(matches!(
            analyze_spill(&book, edge, 1, 1),
            Ok(SpillAnalysis::Clear(_))
        ));
        for (rows, cols) in [(2, 1), (1, 2), (u32::MAX, u32::MAX)] {
            assert!(matches!(analyze_spill(&book, edge, rows, cols),
                Ok(SpillAnalysis::Blocked(d)) if d.kind == SpillBlockerKind::Boundary));
        }
        let origin = at(0, "A1");
        assert!(analyze_spill(&book, origin, 256, 256).is_ok());
        for (rows, cols) in [(65_537, 1), (CellAddr::MAX_ROW, CellAddr::MAX_COLUMN)] {
            assert!(matches!(
                analyze_spill(&book, origin, rows, cols),
                Err(Error::LimitExceeded(_))
            ));
        }
        assert!(analyze_spill(&book, origin, 0, 3).is_err());
        assert!(analyze_spill(&book, origin, 1, 0).is_err());
        assert!(analyze_spill(&book, at(1, "A1"), 1, 1).is_err());
    }

    #[test]
    fn volatile_followers_taint_cross_sheet_consumers_without_edits() {
        let mut book = book(&[
            (0, "A1", "SUM('Data Set'!C2:D3)+'Data Set'!D3"),
            (0, "B1", "SUM('Data Set'!C2#)"),
            (0, "C1", "A1+B1"),
            (0, "D1", r#""RAND()""#),
            (1, "C2", "_xlfn.RANDARRAY(2,2)"),
        ]);
        book.recalculate().unwrap();
        let anchor = at(1, "C2");
        assert!(matches!(
            analyze_spill(&book, anchor, 2, 2),
            Ok(SpillAnalysis::Clear(_))
        ));
        assert!(matches!(analyze_spill(&book, at(1, "D1"), 2, 1),
            Ok(SpillAnalysis::Blocked(d)) if d.kind == SpillBlockerKind::Overlap));
        let plan = plan_invalidation(&book, &[]).unwrap();
        assert_eq!(plan.order, [anchor, at(0, "A1"), at(0, "B1"), at(0, "C1")]);
        assert_eq!(plan.volatile_taint, plan.order.iter().copied().collect());
        assert_eq!(plan_invalidation(&book, &[]).unwrap(), plan);
    }

    #[test]
    fn changes_and_volatile_calls_have_separate_closures_and_stable_ties() {
        let book = book(&[
            (1, "A1", "Sheet1!C1+Sheet1!B1"),
            (0, "C1", "SUM(A1:A3)"),
            (0, "B1", "A2+A2"),
            (1, "C1", "A1+B1"),
            (1, "B1", "IF(FALSE,nOw(),0)"),
            (0, "D1", "42"),
        ]);
        let edit = at(0, "A2");
        let plan = plan_invalidation(&book, &[edit, edit]).unwrap();
        assert_eq!(
            plan.order,
            [
                at(0, "B1"),
                at(0, "C1"),
                at(1, "A1"),
                at(1, "B1"),
                at(1, "C1")
            ]
        );
        assert_eq!(
            plan.volatile_taint,
            BTreeSet::from([at(1, "B1"), at(1, "C1")])
        );
        assert_eq!(plan_invalidation(&book, &[edit]).unwrap(), plan);
        assert_eq!(
            plan_invalidation(&book, &[]).unwrap().order,
            [at(1, "B1"), at(1, "C1")]
        );
    }

    #[test]
    fn edits_to_blockers_and_live_followers_requeue_the_anchor() {
        let mut book = book(&[
            (0, "A1", "SEQUENCE(2,2)"),
            (1, "A1", "SUM(Sheet1!A1#)"),
            (1, "B1", "Sheet1!B2"),
        ]);
        let edit = at(0, "B2");
        book.set_cell_value(0, edit.address, CellValue::Number(1.0))
            .unwrap();
        book.recalculate().unwrap();
        assert_eq!(
            plan_invalidation(&book, &[edit]).unwrap().order,
            [at(0, "A1"), at(1, "A1"), at(1, "B1")]
        );
        book.clear_cell(0, edit.address).unwrap();
        book.recalculate().unwrap();
        assert_eq!(
            plan_invalidation(&book, &[at(0, "A2")]).unwrap().order,
            [at(0, "A1"), at(1, "A1"), at(1, "B1")]
        );
    }

    #[test]
    fn edited_followers_have_one_producer_and_removed_anchors_dirty_old_readers() {
        let mut book = book(&[(0, "A1", "SEQUENCE(2)"), (1, "A1", "Sheet1!A2")]);
        book.recalculate().unwrap();
        let anchor = at(0, "A1");
        let follower = at(0, "A2");
        let reader = at(1, "A1");
        let mut removed = book.clone();
        removed.clear_cell(0, anchor.address).unwrap();
        assert_eq!(
            plan_invalidation(&removed, &[anchor]).unwrap().order,
            [reader]
        );

        book.set_formula(0, follower.address, "RAND()").unwrap();
        let plan = plan_invalidation(&book, &[follower]).unwrap();
        assert_eq!(plan.order, [anchor, follower, reader]);
        assert_eq!(plan.volatile_taint, BTreeSet::from([follower, reader]));
    }

    #[test]
    fn longest_path_counts_literals_and_live_spill_edges_even_when_clean() {
        let mut book = book(&[(0, "A1", "SEQUENCE(2)+C1")]);
        book.recalculate().unwrap();
        let limit = AuditLimits::default().max_depth;
        // A2 is a follower of A1. Reading it adds one edge after C1 -> A1.
        for row in 3..=limit + 1 {
            let cell = at(0, &format!("A{row}"));
            book.set_formula(0, cell.address, &format!("A{}", row - 1))
                .unwrap();
        }
        let exact = plan_invalidation(&book, &[at(0, "C1")]).unwrap();
        assert_eq!(exact.order.len(), limit);
        let last = at(0, &format!("A{}", limit + 2));
        book.set_formula(0, last.address, &format!("A{}+C1", limit + 1))
            .unwrap();
        assert_eq!(
            plan_invalidation(&book, &[]),
            Err(AuditError::DepthLimitExceeded)
        );
    }

    #[test]
    fn refuses_self_and_cross_sheet_cycles_even_outside_the_dirty_closure() {
        let a = at(0, "B1");
        let b = at(1, "A1");
        let cycle = book(&[
            (0, "A1", "B1"),
            (0, "B1", "'Data Set'!A1"),
            (1, "A1", "Sheet1!B1"),
        ]);
        assert_eq!(
            plan_invalidation(&cycle, &[]),
            Err(AuditError::CircularReference(vec![a, b, a]))
        );
        let direct = book(&[(0, "B1", "RAND()+B1")]);
        assert_eq!(
            plan_invalidation(&direct, &[]),
            Err(AuditError::CircularReference(vec![a, a]))
        );
    }

    #[test]
    fn detects_feedback_through_a_live_spill_follower() {
        let mut book = book(&[(0, "A1", "SEQUENCE(2,1)+'Data Set'!A1")]);
        book.recalculate().unwrap();
        book.set_formula(1, at(1, "A1").address, "Sheet1!A2+TODAY()")
            .unwrap();
        let a = at(0, "A1");
        let b = at(1, "A1");
        assert_eq!(
            plan_invalidation(&book, &[]),
            Err(AuditError::CircularReference(vec![a, b, a]))
        );
    }

    #[test]
    fn refuses_hidden_inputs_and_excess_work_without_a_partial_plan() {
        for formula in [
            "INDIRECT(A1)",
            "SUM(A1#)+OFFSET(A1,1,1)",
            "MissingName+A1#",
            r#"GETPIVOTDATA("x",A1)"#,
        ] {
            assert_eq!(
                plan_invalidation(&book(&[(0, "B1", formula)]), &[]),
                Err(AuditError::InvalidReference)
            );
        }
        assert_eq!(
            plan_invalidation(&book(&[(0, "B1", "SUM(A:A)")]), &[]),
            Err(AuditError::CellLimitExceeded)
        );
        let book = Workbook::new();
        assert_eq!(
            plan_invalidation(&book, &[at(1, "A1")]),
            Err(AuditError::InvalidReference)
        );
        let too_many = vec![at(0, "A1"); AuditLimits::default().max_cells + 1];
        assert_eq!(
            plan_invalidation(&book, &too_many),
            Err(AuditError::CellLimitExceeded)
        );
    }
}
