//! C04 Stage A. Preview spill placement after a batch of workbook edits.
//! Only the calculation layer owns followers. Applying the plan means adopting
//! the calculated workbook as a whole, never writing cells from a rectangle.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::{CellLocation, Result, SpillDiagnostic, SpillRange, Workbook};
use std::collections::BTreeMap;

/// Preflight a proposed shape against the current layout without calculating
/// formulas. Use [`plan_spill_recovery`] after edits that can move other spills.
pub use setjoin_spreadsheet::spill_dependency_guard::{analyze_spill, SpillAnalysis};

/// A placement change relative to the input's last calculated layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpillChange {
    /// The anchor displays `#SPILL!`. Also reported when the blockers change.
    Blocked(SpillDiagnostic),
    Materialized(SpillRange),
    Recovered(SpillRange),
    Resized {
        previous: SpillRange,
        current: SpillRange,
    },
    /// The formula was removed, replaced or now yields a scalar.
    Retired(SpillRange),
}

#[derive(Debug)]
pub struct SpillRecoveryPlan {
    /// Complete preview, including unchanged spills, current diagnostics,
    /// anchor caches and values of dependent formulas.
    pub workbook: Workbook,
    /// Sheet, row and column order. Value-only changes stay in the preview.
    pub changes: BTreeMap<CellLocation, SpillChange>,
}

/// Plan once after each edit batch, including edits that clear a blocker.
/// Pass the last preview with the new edits to retain transition history.
/// Already auto-calculated edits have their new placement in the input.
///
/// Recalculate all competing anchors together. The spreadsheet engine checks
/// grid endpoints before expanding ranges, resolves overlaps in dependency
/// and workbook order, and rebuilds followers separately from authored cells.
/// A propagated `#SPILL!` without a local diagnostic is not a collision.
pub fn plan_spill_recovery(edited: &Workbook) -> Result<SpillRecoveryPlan> {
    let mut workbook = edited.clone();
    workbook.recalculate()?;

    let mut changes = BTreeMap::new();
    for (sheet_index, sheet) in workbook.sheets().iter().enumerate() {
        for (address, cell) in sheet.cells() {
            if !cell.is_formula() {
                continue;
            }
            let anchor = CellLocation {
                sheet_index,
                address,
            };
            let previous = edited.spill_diagnostic(sheet_index, address);
            if let Some(blocked) = workbook.spill_diagnostic(sheet_index, address) {
                if previous != Some(blocked) {
                    changes.insert(anchor, SpillChange::Blocked(blocked.clone()));
                }
                continue;
            }
            let Some(current) = workbook.spill_range(sheet_index, address) else {
                continue;
            };
            let change = match edited.spill_range(sheet_index, address) {
                Some(old) if old == current => continue,
                Some(old) => SpillChange::Resized {
                    previous: old.clone(),
                    current: current.clone(),
                },
                None if previous.is_some() => SpillChange::Recovered(current.clone()),
                None => SpillChange::Materialized(current.clone()),
            };
            changes.insert(anchor, change);
        }

        // Removed anchors are absent from the authored cells above. A new
        // owner or an authored edit may already occupy their old followers.
        for old in edited.spill_ranges(sheet_index) {
            let address = old.anchor;
            if workbook.spill_range(sheet_index, address).is_none()
                && workbook.spill_diagnostic(sheet_index, address).is_none()
            {
                changes.insert(
                    CellLocation {
                        sheet_index,
                        address,
                    },
                    SpillChange::Retired(old.clone()),
                );
            }
        }
    }
    Ok(SpillRecoveryPlan { workbook, changes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_spreadsheet::{CellAddr, CellFormat, CellValue, SpillBlockerKind};

    fn addr(name: &str) -> CellAddr {
        CellAddr::from_a1(name).unwrap()
    }

    fn at(name: &str) -> CellLocation {
        CellLocation {
            sheet_index: 0,
            address: addr(name),
        }
    }

    fn assert_blocked(
        plan: &SpillRecoveryPlan,
        name: &str,
        kind: SpillBlockerKind,
        cells: &[&str],
    ) {
        let anchor = at(name);
        let book = &plan.workbook;
        let diagnostic = book.spill_diagnostic(0, anchor.address).unwrap();
        assert_eq!(diagnostic.kind, kind);
        assert_eq!(
            diagnostic.blockers,
            cells.iter().map(|name| addr(name)).collect::<Vec<_>>()
        );
        assert_eq!(
            plan.changes.get(&anchor),
            Some(&SpillChange::Blocked(diagnostic.clone()))
        );
        assert_eq!(
            book.effective_value(0, anchor.address),
            Some(&CellValue::Error("#SPILL!".into()))
        );
        assert!(book.spill_range(0, anchor.address).is_none());
    }

    #[test]
    fn preflight_checks_extreme_dimensions_and_allows_formatted_blanks() -> Result<()> {
        let mut book = Workbook::new();
        let anchor = at("B2");
        book.set_array_formula(0, anchor.address, "={1,2}")?;
        book.set_cell_format(
            0,
            addr("C2"),
            &CellFormat {
                bold: true,
                ..CellFormat::default()
            },
        )?;
        assert!(analyze_spill(&book, anchor, 0, 2).is_err());
        for (rows, cols) in [(u32::MAX, 1), (1, u32::MAX)] {
            assert!(matches!(analyze_spill(&book, anchor, rows, cols)?,
                SpillAnalysis::Blocked(d) if d.kind == SpillBlockerKind::Boundary));
        }
        let layout = analyze_spill(&book, anchor, 1, 2)?;
        assert!(book.spill_range(0, anchor.address).is_none());
        let plan = plan_spill_recovery(&book)?;
        let range = plan.workbook.spill_range(0, anchor.address).unwrap();
        assert_eq!(layout, SpillAnalysis::Clear(range.clone()));
        assert_eq!(plan.workbook.cell(0, addr("C2")), book.cell(0, addr("C2")));
        Ok(())
    }

    #[test]
    fn last_blocker_releases_the_whole_array_and_its_dependents() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Main")?;
        book.add_sheet("Summary")?;
        book.set_array_formula(0, addr("A1"), "={1,2;3,4}")?;
        book.set_formula(1, addr("A1"), "=SUM(Main!A1#)")?;
        book.set_formula(0, addr("C1"), "=B2+10")?;
        book.set_cell_value(0, addr("B2"), CellValue::Number(0.0))?;
        book.set_formula(0, addr("B1"), r#"="""#)?;
        let original = book.cell(0, addr("A1")).unwrap();

        let first = plan_spill_recovery(&book)?;
        assert_blocked(&first, "A1", SpillBlockerKind::Occupied, &["B1", "B2"]);
        assert_eq!(first.changes.len(), 1);
        assert_eq!(
            first
                .workbook
                .cell(0, addr("B1"))
                .unwrap()
                .formula
                .as_deref(),
            Some(r#""""#)
        );
        assert_eq!(
            first.workbook.effective_value(0, addr("B2")),
            Some(&CellValue::Number(0.0))
        );
        assert!(!first.workbook.is_spilled_cell(0, addr("A2")));
        assert!(first.workbook.is_array_formula(0, addr("A1")));
        assert_eq!(
            first.workbook.cell(0, addr("A1")).unwrap().formula,
            original.formula
        );
        assert!(book.spill_diagnostic(0, addr("A1")).is_none());

        let mut edited = first.workbook;
        edited.clear_cell(0, addr("B1"))?;
        let second = plan_spill_recovery(&edited)?;
        assert_blocked(&second, "A1", SpillBlockerKind::Occupied, &["B2"]);
        let mut edited = second.workbook;
        edited.clear_cell(0, addr("B2"))?;
        let recovered = plan_spill_recovery(&edited)?;
        assert!(matches!(recovered.changes.get(&at("A1")),
            Some(SpillChange::Recovered(range)) if range.end == addr("B2")));
        let live = recovered.workbook;
        assert!(live.spill_diagnostic(0, addr("A1")).is_none());
        assert_eq!(live.cell(0, addr("A1")).unwrap().formula, original.formula);
        assert!(live.is_array_formula(0, addr("A1")));
        for (name, value) in [
            ("A1", 1.0),
            ("B1", 2.0),
            ("A2", 3.0),
            ("B2", 4.0),
            ("C1", 14.0),
        ] {
            assert_eq!(
                live.effective_value(0, addr(name)),
                Some(&CellValue::Number(value))
            );
        }
        assert_eq!(
            live.effective_value(1, addr("A1")),
            Some(&CellValue::Number(10.0))
        );
        assert!(live.cell(0, addr("B2")).is_none());
        assert!(plan_spill_recovery(&live)?.changes.is_empty());
        Ok(())
    }

    #[test]
    fn merged_follower_blocks_even_when_the_merge_starts_outside_the_spill() -> Result<()> {
        let mut book = Workbook::from_bytes(include_bytes!(
            "../../../spreadsheet/tests/fixtures/grid_edit_workbook.xlsx"
        ))?;
        // Grid!B10:C11 is merged. C9:D10 only intersects its right edge.
        book.set_array_formula(0, addr("C9"), "={1,2;3,4}")?;
        let plan = plan_spill_recovery(&book)?;
        assert_blocked(&plan, "C9", SpillBlockerKind::Merged, &["C10"]);
        assert!(!plan.workbook.is_spilled_cell(0, addr("D9")));
        assert!(plan_spill_recovery(&plan.workbook)?.changes.is_empty());
        Ok(())
    }

    #[test]
    fn last_row_and_column_are_inclusive_and_whole_column_overflow_is_bounded() -> Result<()> {
        let mut book = Workbook::new();
        book.set_formula(0, addr("XFC1048575"), "={1,2;3,4}")?;
        book.set_formula(0, addr("XFD1"), "={1,2}")?;
        book.set_formula(0, addr("A1048576"), "={1;2}")?;
        book.set_formula(0, addr("B2"), "=Z:Z")?;
        let plan = plan_spill_recovery(&book)?;
        for name in ["XFD1", "A1048576", "B2"] {
            assert_blocked(&plan, name, SpillBlockerKind::Boundary, &[name]);
        }
        assert_eq!(
            plan.workbook.spilled_value(0, addr("XFD1048576")),
            Some(&CellValue::Number(4.0))
        );
        Ok(())
    }

    #[test]
    fn crossing_spills_transfer_followers_when_the_winner_is_removed() -> Result<()> {
        let mut book = Workbook::new();
        book.set_array_formula(0, addr("A2"), "={7,8,9}")?;
        book.set_array_formula(0, addr("B1"), "={1;2;3}")?;
        let plan = plan_spill_recovery(&book)?;
        assert_blocked(&plan, "A2", SpillBlockerKind::Overlap, &["B2"]);
        assert!(matches!(
            plan.changes.get(&at("B1")),
            Some(SpillChange::Materialized(_))
        ));
        let mut edited = plan.workbook;
        assert_eq!(edited.spill_anchor_of(0, addr("B2")), Some(addr("B1")));
        assert_eq!(
            edited.spilled_value(0, addr("B2")),
            Some(&CellValue::Number(2.0))
        );
        assert!(!edited.is_spilled_cell(0, addr("C2")));
        edited.clear_cell(0, addr("B1"))?;
        let plan = plan_spill_recovery(&edited)?;
        assert!(matches!(
            plan.changes.get(&at("B1")),
            Some(SpillChange::Retired(_))
        ));
        assert!(matches!(
            plan.changes.get(&at("A2")),
            Some(SpillChange::Recovered(_))
        ));
        assert_eq!(
            plan.workbook.spill_anchor_of(0, addr("B2")),
            Some(addr("A2"))
        );
        assert_eq!(
            plan.workbook.spilled_value(0, addr("B2")),
            Some(&CellValue::Number(8.0))
        );
        assert!(!plan.workbook.is_spilled_cell(0, addr("B3")));
        Ok(())
    }

    #[test]
    fn shrinking_then_editing_a_follower_retires_only_calculated_values() -> Result<()> {
        let mut book = Workbook::new();
        book.set_array_formula(0, addr("A1"), "={1,2;3,4}")?;
        book.recalculate()?;
        book.set_array_formula(0, addr("A1"), "={5,6}")?;
        let plan = plan_spill_recovery(&book)?;
        assert!(matches!(plan.changes.get(&at("A1")),
            Some(SpillChange::Resized { previous, current })
                if previous.end == addr("B2") && current.end == addr("B1")));
        let mut edited = plan.workbook;
        assert!(!edited.is_spilled_cell(0, addr("B2")));
        let literal = CellValue::Text("keep".into());
        edited.set_cell_value(0, addr("B1"), literal.clone())?;
        let plan = plan_spill_recovery(&edited)?;
        assert_blocked(&plan, "A1", SpillBlockerKind::Occupied, &["B1"]);
        assert!(!plan.workbook.is_spilled_cell(0, addr("B1")));
        assert_eq!(plan.workbook.effective_value(0, addr("B1")), Some(&literal));
        Ok(())
    }
}
