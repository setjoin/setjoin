//! Excel protection capabilities for one actor and workbook revision.
//!
//! The server must enforce current read/edit ACLs on every request. Excel's
//! `sheetProtection`, `protectedRanges` and `workbookProtection` only constrain
//! cooperating editors. They provide no encryption or security boundary against
//! offline file editing. A hidden formula can still be read from the package.
//!
//! Callers supply decoded flags, effective styles and resolved range grants
//! from the same snapshot. Refuse unknown protection metadata before evaluation.
//! This module neither verifies passwords nor changes XLSX import support.

#![forbid(unsafe_code)]

use crate::{CellAddr, CellLocation, Error, Result};

/// Count rectangles across all `protectedRanges` entries, including denied ones.
pub const MAX_EDIT_RANGES: usize = crate::validation::MAX_SQREF_RANGES_PER_SHEET;

/// Trusted server decisions for this actor. Missing access denies by default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServerAcl {
    pub read: bool,
    pub edit: bool,
}

/// Keep server denials distinct from restrictions imposed by the editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    ReadAccess,
    EditAccess,
    WrongSheet,
    LockedCell,
    HiddenFormula,
    SheetProtection,
    WorkbookStructure,
    WorkbookWindows,
}

pub type Decision = std::result::Result<(), Denial>;

impl ServerAcl {
    fn check_read(self) -> Decision {
        self.read.then_some(()).ok_or(Denial::ReadAccess)
    }

    fn check_edit(self) -> Decision {
        self.check_read()?;
        self.edit.then_some(()).ok_or(Denial::EditAccess)
    }
}

/// Effective style after inheritance. Excel defaults to locked, formula visible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellProtection {
    pub locked: bool,
    pub hidden: bool,
}

impl Default for CellProtection {
    fn default() -> Self {
        Self {
            locked: true,
            hidden: false,
        }
    }
}

/// OOXML flag polarity: when `sheet` is active, true prohibits the operation.
/// Defaults reflect omitted attributes of `sheetProtection`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SheetProtection {
    pub sheet: bool,
    pub objects: bool,
    pub scenarios: bool,
    pub format_cells: bool,
    pub format_columns: bool,
    pub format_rows: bool,
    pub insert_columns: bool,
    pub insert_rows: bool,
    pub insert_hyperlinks: bool,
    pub delete_columns: bool,
    pub delete_rows: bool,
    pub select_locked_cells: bool,
    pub sort: bool,
    pub auto_filter: bool,
    pub pivot_tables: bool,
    pub select_unlocked_cells: bool,
}

impl Default for SheetProtection {
    fn default() -> Self {
        Self {
            sheet: false,
            objects: false,
            scenarios: false,
            format_cells: true,
            format_columns: true,
            format_rows: true,
            insert_columns: true,
            insert_rows: true,
            insert_hyperlinks: true,
            delete_columns: true,
            delete_rows: true,
            select_locked_cells: false,
            sort: true,
            auto_filter: true,
            pivot_tables: true,
            select_unlocked_cells: false,
        }
    }
}

/// One inclusive rectangle of a `protectedRange`'s sqref. Resolve access for
/// the current actor externally. A range's mere presence never grants access.
/// An unresolved password or descriptor must leave `granted` false.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectedRange {
    pub sheet_index: usize,
    pub first: CellAddr,
    pub last: CellAddr,
    pub granted: bool,
}

impl ProtectedRange {
    fn grants(&self, cell: CellAddr) -> bool {
        self.granted
            && (self.first.row()..=self.last.row()).contains(&cell.row())
            && (self.first.column()..=self.last.column()).contains(&cell.column())
    }
}

/// Evaluate every affected cell before applying a multi-cell write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct CellCapabilities {
    pub read_value: Decision,
    pub view_formula: Decision,
    pub select: Decision,
    pub edit: Decision,
}

/// Sheet commands only. Formatting excludes changing protection bits.
/// For deletion check the entire rows or columns, including styled blanks.
/// For sorting check the full sort range. Unknown coverage counts as locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SheetAction {
    EditObjects,
    EditScenarios,
    FormatCells,
    FormatColumns,
    FormatRows,
    InsertColumns,
    InsertRows,
    InsertHyperlinks,
    DeleteColumns { all_cells_unlocked: bool },
    DeleteRows { all_cells_unlocked: bool },
    Sort { all_cells_unlocked: bool },
    UseAutoFilter,
    UsePivotTables,
}

/// Validated sheet-local policy. Rebuild on ACL, protection or revision changes.
pub struct SheetProtectionPolicy<'a> {
    acl: ServerAcl,
    sheet_index: usize,
    flags: SheetProtection,
    ranges: &'a [ProtectedRange],
}

impl<'a> SheetProtectionPolicy<'a> {
    /// Validate the complete list before using any grant. Never expand a
    /// rectangle into cells, even when it covers the entire Excel grid.
    pub fn new(
        acl: ServerAcl,
        sheet_index: usize,
        flags: SheetProtection,
        ranges: &'a [ProtectedRange],
    ) -> Result<Self> {
        if ranges.len() > MAX_EDIT_RANGES {
            return Err(Error::LimitExceeded("protected range count".into()));
        }
        for range in ranges {
            if range.sheet_index != sheet_index
                || range.first.row() > range.last.row()
                || range.first.column() > range.last.column()
            {
                return Err(Error::Invalid("invalid protected range".into()));
            }
        }
        Ok(Self {
            acl,
            sheet_index,
            flags,
            ranges,
        })
    }

    /// Overlapping grants form a union for editing contents only. Selection
    /// follows the style lock, and formula hiding is independent of both.
    pub fn cell_capabilities(&self, cell: CellLocation, style: CellProtection) -> CellCapabilities {
        let read_value = self.acl.check_read().and(
            (cell.sheet_index == self.sheet_index)
                .then_some(())
                .ok_or(Denial::WrongSheet),
        );
        let mut capabilities = CellCapabilities {
            read_value,
            view_formula: read_value,
            select: read_value,
            edit: read_value.and(self.acl.check_edit()),
        };
        let flags = self.flags;
        if read_value.is_err() || !flags.sheet {
            return capabilities;
        }
        if style.hidden {
            capabilities.view_formula = Err(Denial::HiddenFormula);
        }
        let selection_blocked = if style.locked {
            flags.select_locked_cells
        } else {
            flags.select_unlocked_cells
        };
        if selection_blocked {
            capabilities.select = Err(Denial::SheetProtection);
        }
        if capabilities.edit.is_ok()
            && style.locked
            && !self.ranges.iter().any(|r| r.grants(cell.address))
        {
            capabilities.edit = Err(Denial::LockedCell);
        }
        capabilities
    }

    /// Check the command flag. Commands that also write cell contents
    /// (such as inserting a hyperlink) additionally require cell edit access.
    pub fn check_action(&self, action: SheetAction) -> Decision {
        self.acl.check_edit()?;
        let flags = self.flags;
        if !flags.sheet {
            return Ok(());
        }
        let blocked = match action {
            SheetAction::EditObjects => flags.objects,
            SheetAction::EditScenarios => flags.scenarios,
            SheetAction::FormatCells => flags.format_cells,
            SheetAction::FormatColumns => flags.format_columns,
            SheetAction::FormatRows => flags.format_rows,
            SheetAction::InsertColumns => flags.insert_columns,
            SheetAction::InsertRows => flags.insert_rows,
            SheetAction::InsertHyperlinks => flags.insert_hyperlinks,
            SheetAction::DeleteColumns { all_cells_unlocked } => {
                flags.delete_columns || !all_cells_unlocked
            }
            SheetAction::DeleteRows { all_cells_unlocked } => {
                flags.delete_rows || !all_cells_unlocked
            }
            SheetAction::Sort { all_cells_unlocked } => flags.sort || !all_cells_unlocked,
            SheetAction::UseAutoFilter => flags.auto_filter,
            SheetAction::UsePivotTables => flags.pivot_tables,
        };
        if blocked {
            return Err(Denial::SheetProtection);
        }
        Ok(())
    }
}

/// Workbook locks are independent of sheet content and each other.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkbookProtection {
    pub lock_structure: bool,
    pub lock_windows: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkbookAction {
    /// Insert, delete, rename, move, copy, hide or unhide worksheets.
    ChangeStructure,
    /// Change saved workbook window layout, size or position.
    ChangeWindows,
}

impl WorkbookProtection {
    pub fn check_action(self, acl: ServerAcl, action: WorkbookAction) -> Decision {
        acl.check_edit()?;
        match action {
            WorkbookAction::ChangeStructure if self.lock_structure => {
                Err(Denial::WorkbookStructure)
            }
            WorkbookAction::ChangeWindows if self.lock_windows => Err(Denial::WorkbookWindows),
            WorkbookAction::ChangeStructure | WorkbookAction::ChangeWindows => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EDITOR: ServerAcl = ServerAcl {
        read: true,
        edit: true,
    };

    fn protected() -> SheetProtection {
        SheetProtection {
            sheet: true,
            ..SheetProtection::default()
        }
    }

    fn cell(address: &str) -> CellLocation {
        CellLocation {
            sheet_index: 0,
            address: CellAddr::from_a1(address).expect("valid test address"),
        }
    }

    fn grant(first: &str, last: &str) -> ProtectedRange {
        ProtectedRange {
            sheet_index: 0,
            first: cell(first).address,
            last: cell(last).address,
            granted: true,
        }
    }

    #[test]
    fn server_denials_take_precedence_even_with_an_edit_grant() -> Result<()> {
        let ranges = [grant("A1", "XFD1048576")];
        for flags in [SheetProtection::default(), protected()] {
            for acl in [
                ServerAcl::default(),
                ServerAcl {
                    read: false,
                    edit: true,
                },
                ServerAcl {
                    read: true,
                    edit: false,
                },
            ] {
                let policy = SheetProtectionPolicy::new(acl, 0, flags, &ranges)?;
                let read = if acl.read {
                    Ok(())
                } else {
                    Err(Denial::ReadAccess)
                };
                let edit = read.and(Err(Denial::EditAccess));
                for locked in [true, false] {
                    let caps = policy.cell_capabilities(
                        cell("A1"),
                        CellProtection {
                            locked,
                            hidden: false,
                        },
                    );
                    assert_eq!(caps.read_value, read);
                    assert_eq!(caps.view_formula, read);
                    assert_eq!(caps.select, read);
                    assert_eq!(caps.edit, edit);
                }
                assert_eq!(policy.check_action(SheetAction::FormatRows), edit);
                for action in [
                    WorkbookAction::ChangeStructure,
                    WorkbookAction::ChangeWindows,
                ] {
                    assert_eq!(
                        WorkbookProtection::default().check_action(acl, action),
                        edit
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn lock_hidden_and_selection_flags_are_independent() -> Result<()> {
        let default_style = CellProtection::default();
        assert!(default_style.locked);
        assert!(!default_style.hidden);
        assert!(!SheetProtection::default().sheet);
        for sheet in [false, true] {
            for select_locked_cells in [false, true] {
                let flags = SheetProtection {
                    sheet,
                    select_locked_cells,
                    select_unlocked_cells: !select_locked_cells,
                    ..SheetProtection::default()
                };
                let policy = SheetProtectionPolicy::new(EDITOR, 0, flags, &[])?;
                for locked in [false, true] {
                    for hidden in [false, true] {
                        let caps =
                            policy.cell_capabilities(cell("B3"), CellProtection { locked, hidden });
                        assert_eq!(caps.read_value, Ok(()));
                        assert_eq!(caps.edit.is_err(), sheet && locked);
                        assert_eq!(caps.view_formula.is_err(), sheet && hidden);
                        assert_eq!(
                            caps.select.is_err(),
                            sheet && (select_locked_cells == locked)
                        );
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn edit_exceptions_are_inclusive_sheet_local_and_only_affect_contents() -> Result<()> {
        let ranges = [
            ProtectedRange {
                granted: false,
                ..grant("A1", "B2")
            },
            grant("B2", "D4"),
            grant("XFD1048576", "XFD1048576"),
        ];
        let flags = SheetProtection {
            select_locked_cells: true,
            ..protected()
        };
        let policy = SheetProtectionPolicy::new(EDITOR, 0, flags, &ranges)?;
        let style = CellProtection {
            locked: true,
            hidden: true,
        };
        for address in ["B2", "C3", "D4", "XFD1048576"] {
            let caps = policy.cell_capabilities(cell(address), style);
            assert_eq!(caps.edit, Ok(()));
            assert_eq!(caps.view_formula, Err(Denial::HiddenFormula));
            assert_eq!(caps.select, Err(Denial::SheetProtection));
            assert_eq!(caps.read_value, Ok(()));
        }
        for address in ["A1", "A3", "E3", "C1", "C5"] {
            assert_eq!(
                policy.cell_capabilities(cell(address), style).edit,
                Err(Denial::LockedCell)
            );
        }
        assert_eq!(
            policy.check_action(SheetAction::FormatCells),
            Err(Denial::SheetProtection)
        );
        let other = CellLocation {
            sheet_index: 1,
            ..cell("C3")
        };
        let caps = policy.cell_capabilities(other, style);
        for decision in [caps.read_value, caps.edit, caps.select, caps.view_formula] {
            assert_eq!(decision, Err(Denial::WrongSheet));
        }
        Ok(())
    }

    #[test]
    fn reject_the_entire_inventory_on_bad_tail_or_excess_count() -> Result<()> {
        let valid = grant("A1", "XFD1048576");
        for bad in [
            grant("B2", "A3"),
            grant("A3", "B2"),
            ProtectedRange {
                sheet_index: 1,
                ..valid
            },
        ] {
            assert!(matches!(
                SheetProtectionPolicy::new(EDITOR, 0, protected(), &[valid, bad]),
                Err(Error::Invalid(_))
            ));
        }
        let mut ranges = vec![valid; MAX_EDIT_RANGES];
        let policy = SheetProtectionPolicy::new(EDITOR, 0, protected(), &ranges)?;
        assert_eq!(
            policy
                .cell_capabilities(cell("XFD1048576"), CellProtection::default())
                .edit,
            Ok(())
        );
        ranges.push(valid);
        assert!(matches!(
            SheetProtectionPolicy::new(EDITOR, 0, protected(), &ranges),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn sheet_commands_obey_individual_prohibition_flags() -> Result<()> {
        use SheetAction::*;
        let actions = [
            FormatCells,
            FormatRows,
            FormatColumns,
            InsertRows,
            InsertColumns,
            InsertHyperlinks,
            DeleteRows {
                all_cells_unlocked: true,
            },
            DeleteColumns {
                all_cells_unlocked: true,
            },
            Sort {
                all_cells_unlocked: true,
            },
            UseAutoFilter,
            UsePivotTables,
            EditObjects,
            EditScenarios,
        ];
        let inactive = SheetProtectionPolicy::new(EDITOR, 0, SheetProtection::default(), &[])?;
        let defaults = SheetProtectionPolicy::new(EDITOR, 0, protected(), &[])?;
        for action in actions {
            assert_eq!(inactive.check_action(action), Ok(()));
            assert_eq!(
                defaults.check_action(action).is_ok(),
                matches!(action, EditObjects | EditScenarios)
            );
            let mut flags = protected();
            let flag = match action {
                EditObjects => &mut flags.objects,
                EditScenarios => &mut flags.scenarios,
                FormatCells => &mut flags.format_cells,
                FormatRows => &mut flags.format_rows,
                FormatColumns => &mut flags.format_columns,
                InsertRows => &mut flags.insert_rows,
                InsertColumns => &mut flags.insert_columns,
                InsertHyperlinks => &mut flags.insert_hyperlinks,
                DeleteRows { .. } => &mut flags.delete_rows,
                DeleteColumns { .. } => &mut flags.delete_columns,
                Sort { .. } => &mut flags.sort,
                UseAutoFilter => &mut flags.auto_filter,
                UsePivotTables => &mut flags.pivot_tables,
            };
            *flag = !*flag;
            let changed = SheetProtectionPolicy::new(EDITOR, 0, flags, &[])?;
            for candidate in actions {
                assert_eq!(
                    changed.check_action(candidate) != defaults.check_action(candidate),
                    candidate == action
                );
            }
        }
        Ok(())
    }

    #[test]
    fn sort_and_delete_require_full_unlocked_coverage() -> Result<()> {
        let flags = SheetProtection {
            sort: false,
            delete_rows: false,
            delete_columns: false,
            ..protected()
        };
        let ranges = [grant("A1", "XFD1048576")];
        let policy = SheetProtectionPolicy::new(EDITOR, 0, flags, &ranges)?;
        for all_cells_unlocked in [false, true] {
            for action in [
                SheetAction::DeleteColumns { all_cells_unlocked },
                SheetAction::DeleteRows { all_cells_unlocked },
                SheetAction::Sort { all_cells_unlocked },
            ] {
                assert_eq!(policy.check_action(action).is_ok(), all_cells_unlocked);
            }
        }
        Ok(())
    }

    #[test]
    fn workbook_locks_are_independent() {
        for lock_structure in [false, true] {
            for lock_windows in [false, true] {
                let flags = WorkbookProtection {
                    lock_structure,
                    lock_windows,
                };
                assert_eq!(
                    flags
                        .check_action(EDITOR, WorkbookAction::ChangeStructure)
                        .is_err(),
                    lock_structure
                );
                assert_eq!(
                    flags
                        .check_action(EDITOR, WorkbookAction::ChangeWindows)
                        .is_err(),
                    lock_windows
                );
            }
        }
    }
}
