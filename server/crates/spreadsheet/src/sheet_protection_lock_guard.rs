//! Preflight one operation against a decoded workbook revision. Supply current
//! server access separately from the document. The two sets of restrictions
//! are cumulative. Recheck after any revision, style or access change.
//!
//! This stricter profile treats protected rectangles as additional locks on
//! an active sheet. It never applies range grants to override a style lock.
//! No password verification, package parsing or workbook mutation occurs here.

#![forbid(unsafe_code)]

use crate::sheet_move_guard::MAX_SHEETS;
use crate::sheet_protection_policy::{
    CellProtection, Denial, ServerAcl, SheetAction, SheetProtection, SheetProtectionPolicy,
    WorkbookAction, WorkbookProtection, MAX_EDIT_RANGES,
};
use crate::{CellAddr, CellLocation};

/// Nonzero server identities and a zero-based worksheet index.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: u64,
    pub workbook_id: u64,
    pub sheet_index: usize,
}

/// Positive server grants, required even when Excel protection is inactive.
#[derive(Clone, Copy, Default)]
pub struct Permissions {
    pub edit: bool,
    pub format_cells: bool,
    pub format_rows: bool,
    pub format_columns: bool,
    pub sort: bool,
    pub filter: bool,
    pub change_structure: bool,
}

/// Trusted authorization for the requested target. Never take these fields
/// from the workbook or an untrusted edit request.
#[derive(Clone, Copy)]
pub struct Access {
    pub scope: Scope,
    pub acl: ServerAcl,
    pub permissions: Permissions,
    pub strict_passwords: bool,
}

/// Classification only. Report any legacy fallback as Legacy, even alongside
/// a modern verifier. Malformed or unrecognized metadata is always Unknown.
#[derive(Clone, Copy)]
pub enum PasswordHash {
    Absent,
    Modern,
    Legacy,
    Unknown,
}

impl PasswordHash {
    fn check(self, strict: bool) -> Result<(), Refusal> {
        match self {
            Self::Unknown => Err(Refusal::InvalidPasswordMetadata),
            Self::Legacy if strict => Err(Refusal::WeakPasswordHash),
            Self::Absent | Self::Modern | Self::Legacy => Ok(()),
        }
    }
}

/// Inclusive, one-based bounds. Even a whole-sheet lock takes constant space.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CellRange {
    pub first_row: u32,
    pub first_column: u32,
    pub last_row: u32,
    pub last_column: u32,
}

impl CellRange {
    fn validate(self) -> Result<(), Refusal> {
        if self.first_row == 0
            || self.first_column == 0
            || self.first_row > self.last_row
            || self.first_column > self.last_column
            || self.last_row > CellAddr::MAX_ROW
            || self.last_column > CellAddr::MAX_COLUMN
        {
            return Err(Refusal::InvalidRange);
        }
        Ok(())
    }

    fn intersects(self, other: Self) -> bool {
        self.first_row <= other.last_row
            && other.first_row <= self.last_row
            && self.first_column <= other.last_column
            && other.first_column <= self.last_column
    }
}

#[derive(Clone, Copy)]
pub struct ProtectedRange {
    pub scope: Scope,
    pub bounds: CellRange,
    pub password: PasswordHash,
}

/// Complete protection inventory for one sheet and its owning workbook.
/// The sheet flags have OOXML polarity (true prohibits the command).
pub struct ProtectionPolicy<'a> {
    pub scope: Scope,
    pub sheet_count: usize,
    pub sheet: SheetProtection,
    pub workbook: WorkbookProtection,
    pub sheet_password: PasswordHash,
    pub workbook_password: PasswordHash,
    pub ranges: &'a [ProtectedRange],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Supply the effective style from the trusted snapshot. Check every
    /// destination before applying any part of a multi-cell write.
    Edit {
        cell: CellAddr,
        style: CellProtection,
    },
    /// Formatting never includes changing protection bits or cell contents.
    FormatCells,
    FormatRows,
    FormatColumns,
    /// Supply the entire affected rectangle. Unknown style coverage, including
    /// styled blanks, must leave all_cells_unlocked false.
    Sort {
        bounds: CellRange,
        all_cells_unlocked: bool,
    },
    /// Apply criteria to an existing filter only.
    UseAutoFilter,
    /// Insert, delete, rename, move, copy, hide or unhide worksheets.
    ChangeStructure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    InvalidScope,
    TooManyRanges,
    InvalidRange,
    InvalidPasswordMetadata,
    WeakPasswordHash,
    MissingPermission,
    Denied(Denial),
}

impl ProtectionPolicy<'_> {
    fn validate(&self, access: Access) -> Result<(), Refusal> {
        if self.ranges.len() > MAX_EDIT_RANGES {
            return Err(Refusal::TooManyRanges);
        }
        self.workbook_password.check(access.strict_passwords)?;
        self.sheet_password.check(access.strict_passwords)?;
        for range in self.ranges {
            if range.scope != self.scope {
                return Err(Refusal::InvalidScope);
            }
            range.bounds.validate()?;
            range.password.check(access.strict_passwords)?;
        }
        Ok(())
    }

    /// Check server access before inspecting protection metadata. Authorized
    /// commands require a valid inventory even when protection is inactive.
    pub fn check(&self, access: Access, action: Action) -> Result<(), Refusal> {
        if self.scope.tenant_id == 0
            || self.scope.workbook_id == 0
            || self.scope != access.scope
            || self.sheet_count > MAX_SHEETS
            || self.scope.sheet_index >= self.sheet_count
        {
            return Err(Refusal::InvalidScope);
        }
        if !access.acl.read {
            return Err(Refusal::Denied(Denial::ReadAccess));
        }
        if !access.acl.edit {
            return Err(Refusal::Denied(Denial::EditAccess));
        }
        let grants = access.permissions;
        let granted = match action {
            Action::Edit { .. } => grants.edit,
            Action::FormatCells => grants.format_cells,
            Action::FormatRows => grants.format_rows,
            Action::FormatColumns => grants.format_columns,
            Action::Sort { .. } => grants.sort,
            Action::UseAutoFilter => grants.filter,
            Action::ChangeStructure => grants.change_structure,
        };
        if !granted {
            return Err(Refusal::MissingPermission);
        }
        self.validate(access)?;

        // Deliberately supply no edit exceptions to the shared Excel policy.
        let index = self.scope.sheet_index;
        let sheet = SheetProtectionPolicy::new(access.acl, index, self.sheet, &[])
            .map_err(|_| Refusal::InvalidRange)?;
        let command = match action {
            Action::Edit { cell, mut style } => {
                let target = CellRange {
                    first_row: cell.row(),
                    last_row: cell.row(),
                    first_column: cell.column(),
                    last_column: cell.column(),
                };
                style.locked |= self.intersects_lock(target);
                let location = CellLocation {
                    sheet_index: index,
                    address: cell,
                };
                return sheet
                    .cell_capabilities(location, style)
                    .edit
                    .map_err(Refusal::Denied);
            }
            Action::FormatCells => SheetAction::FormatCells,
            Action::FormatRows => SheetAction::FormatRows,
            Action::FormatColumns => SheetAction::FormatColumns,
            Action::Sort {
                bounds,
                all_cells_unlocked,
            } => {
                bounds.validate()?;
                SheetAction::Sort {
                    all_cells_unlocked: all_cells_unlocked && !self.intersects_lock(bounds),
                }
            }
            Action::UseAutoFilter => SheetAction::UseAutoFilter,
            Action::ChangeStructure => {
                return self
                    .workbook
                    .check_action(access.acl, WorkbookAction::ChangeStructure)
                    .map_err(Refusal::Denied);
            }
        };
        sheet.check_action(command).map_err(Refusal::Denied)
    }

    fn intersects_lock(&self, target: CellRange) -> bool {
        self.ranges.iter().any(|r| r.bounds.intersects(target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        workbook_id: 2,
        sheet_index: 0,
    };
    const EDITOR: Access = Access {
        scope: SCOPE,
        acl: ServerAcl {
            read: true,
            edit: true,
        },
        permissions: Permissions {
            edit: true,
            format_cells: true,
            format_rows: true,
            format_columns: true,
            sort: true,
            filter: true,
            change_structure: true,
        },
        strict_passwords: true,
    };
    const GRID: CellRange = CellRange {
        first_row: 1,
        first_column: 1,
        last_row: CellAddr::MAX_ROW,
        last_column: CellAddr::MAX_COLUMN,
    };
    const LOCK: ProtectedRange = ProtectedRange {
        scope: SCOPE,
        bounds: CellRange {
            first_row: 2,
            first_column: 2,
            last_row: 4,
            last_column: 4,
        },
        password: PasswordHash::Absent,
    };

    fn policy(ranges: &[ProtectedRange]) -> ProtectionPolicy<'_> {
        ProtectionPolicy {
            scope: SCOPE,
            sheet_count: 2,
            sheet: SheetProtection {
                sheet: true,
                format_cells: false,
                format_rows: false,
                format_columns: false,
                sort: false,
                auto_filter: false,
                ..SheetProtection::default()
            },
            workbook: WorkbookProtection::default(),
            sheet_password: PasswordHash::Modern,
            workbook_password: PasswordHash::Absent,
            ranges,
        }
    }

    fn edit(row: u32, column: u32, locked: bool) -> Action {
        Action::Edit {
            cell: CellAddr::new(row, column).expect("test cell"),
            style: CellProtection {
                locked,
                hidden: false,
            },
        }
    }

    fn sort(bounds: CellRange) -> Action {
        Action::Sort {
            bounds,
            all_cells_unlocked: true,
        }
    }

    #[test]
    fn each_command_requires_its_own_grant_and_server_edit_access() {
        let actions = [
            edit(1, 1, false),
            Action::FormatCells,
            Action::FormatRows,
            Action::FormatColumns,
            sort(GRID),
            Action::UseAutoFilter,
            Action::ChangeStructure,
        ];
        for active in [false, true] {
            let mut p = policy(&[]);
            p.sheet.sheet = active;
            for action in actions {
                let mut permissions = Permissions::default();
                match action {
                    Action::Edit { .. } => permissions.edit = true,
                    Action::FormatCells => permissions.format_cells = true,
                    Action::FormatRows => permissions.format_rows = true,
                    Action::FormatColumns => permissions.format_columns = true,
                    Action::Sort { .. } => permissions.sort = true,
                    Action::UseAutoFilter => permissions.filter = true,
                    Action::ChangeStructure => permissions.change_structure = true,
                }
                let access = Access {
                    permissions,
                    ..EDITOR
                };
                for candidate in actions {
                    assert_eq!(p.check(access, candidate).is_ok(), candidate == action);
                }
                for acl in [
                    ServerAcl {
                        read: false,
                        edit: true,
                    },
                    ServerAcl {
                        read: true,
                        edit: false,
                    },
                ] {
                    assert!(p.check(Access { acl, ..EDITOR }, action).is_err());
                }
            }
        }
    }

    #[test]
    fn server_denials_hide_password_and_range_errors_after_scope_validation() {
        let mut weak = policy(&[]);
        weak.sheet_password = PasswordHash::Legacy;
        let mut malformed = policy(&[]);
        malformed.workbook_password = PasswordHash::Unknown;
        let ranges = [ProtectedRange {
            bounds: CellRange {
                first_row: 0,
                ..GRID
            },
            ..LOCK
        }];
        let action = Action::ChangeStructure;
        for p in [policy(&[]), weak, malformed, policy(&ranges)] {
            let mut access = EDITOR;
            access.acl.read = false;
            assert_eq!(
                p.check(access, action),
                Err(Refusal::Denied(Denial::ReadAccess))
            );
            access.acl.read = true;
            access.acl.edit = false;
            assert_eq!(
                p.check(access, action),
                Err(Refusal::Denied(Denial::EditAccess))
            );
            access.acl.edit = true;
            access.permissions.change_structure = false;
            assert_eq!(p.check(access, action), Err(Refusal::MissingPermission));
            access.scope.tenant_id = 9;
            assert_eq!(p.check(access, action), Err(Refusal::InvalidScope));
        }
    }

    #[test]
    fn sheet_prohibitions_and_structure_lock_are_independent() {
        let mut p = policy(&[]);
        p.sheet = SheetProtection {
            sheet: true,
            ..SheetProtection::default()
        };
        let commands = [
            Action::FormatCells,
            Action::FormatRows,
            Action::FormatColumns,
            sort(GRID),
            Action::UseAutoFilter,
        ];
        for command in commands {
            assert_eq!(
                p.check(EDITOR, command),
                Err(Refusal::Denied(Denial::SheetProtection))
            );
            let mut allowed = policy(&[]);
            allowed.sheet = p.sheet;
            match command {
                Action::FormatCells => allowed.sheet.format_cells = false,
                Action::FormatRows => allowed.sheet.format_rows = false,
                Action::FormatColumns => allowed.sheet.format_columns = false,
                Action::Sort { .. } => allowed.sheet.sort = false,
                Action::UseAutoFilter => allowed.sheet.auto_filter = false,
                Action::Edit { .. } | Action::ChangeStructure => unreachable!(),
            }
            for candidate in commands {
                assert_eq!(
                    allowed.check(EDITOR, candidate).is_ok(),
                    candidate == command
                );
            }
        }
        p.workbook.lock_windows = true;
        assert_eq!(p.check(EDITOR, Action::ChangeStructure), Ok(()));
        p.workbook.lock_structure = true;
        assert_eq!(p.check(EDITOR, edit(1, 1, false)), Ok(()));
        p.sheet.sheet = false;
        for command in commands {
            assert_eq!(p.check(EDITOR, command), Ok(()));
        }
        assert_eq!(
            p.check(EDITOR, Action::ChangeStructure),
            Err(Refusal::Denied(Denial::WorkbookStructure))
        );
    }

    #[test]
    fn style_and_range_locks_cannot_be_overridden_by_any_grant() {
        let mut p = policy(&[LOCK]);
        for (row, column) in [(1, 1), (2, 2), (3, 3), (4, 4), (4, 5)] {
            assert_eq!(
                p.check(EDITOR, edit(row, column, true)),
                Err(Refusal::Denied(Denial::LockedCell))
            );
            let inside = (2..=4).contains(&row) && (2..=4).contains(&column);
            assert_eq!(p.check(EDITOR, edit(row, column, false)).is_err(), inside);
        }
        let adjacent = CellRange {
            last_row: 1,
            ..GRID
        };
        assert_eq!(p.check(EDITOR, sort(adjacent)), Ok(()));
        let right = CellRange {
            first_column: 5,
            ..GRID
        };
        assert_eq!(p.check(EDITOR, sort(right)), Ok(()));
        let edge = CellRange {
            first_column: 4,
            ..GRID
        };
        assert!(p.check(EDITOR, sort(edge)).is_err());
        assert!(p
            .check(
                EDITOR,
                sort(CellRange {
                    last_row: 2,
                    ..GRID
                })
            )
            .is_err());
        assert!(p.check(EDITOR, sort(GRID)).is_err());
        assert!(p
            .check(
                EDITOR,
                Action::Sort {
                    bounds: adjacent,
                    all_cells_unlocked: false,
                }
            )
            .is_err());
        p.sheet.sheet = false;
        assert_eq!(p.check(EDITOR, edit(2, 2, true)), Ok(()));
        assert_eq!(p.check(EDITOR, sort(GRID)), Ok(()));
    }

    #[test]
    fn scope_must_match_the_target_and_every_range_even_on_an_inactive_sheet() {
        for scope in [
            Scope {
                tenant_id: 9,
                ..SCOPE
            },
            Scope {
                workbook_id: 9,
                ..SCOPE
            },
            Scope {
                sheet_index: 1,
                ..SCOPE
            },
        ] {
            let ranges = [LOCK, ProtectedRange { scope, ..LOCK }];
            let mut p = policy(&ranges);
            p.sheet.sheet = false;
            assert_eq!(
                p.check(EDITOR, Action::ChangeStructure),
                Err(Refusal::InvalidScope)
            );
            p.ranges = &[];
            assert_eq!(
                p.check(Access { scope, ..EDITOR }, Action::FormatCells),
                Err(Refusal::InvalidScope)
            );
        }
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                workbook_id: 0,
                ..SCOPE
            },
            Scope {
                sheet_index: 2,
                ..SCOPE
            },
        ] {
            let mut p = policy(&[]);
            p.scope = scope;
            assert_eq!(
                p.check(Access { scope, ..EDITOR }, Action::ChangeStructure),
                Err(Refusal::InvalidScope)
            );
        }
        let mut p = policy(&[]);
        p.sheet_count = MAX_SHEETS + 1;
        assert_eq!(
            p.check(EDITOR, Action::FormatRows),
            Err(Refusal::InvalidScope)
        );
    }

    #[test]
    fn invalid_tail_or_sort_bounds_fail_closed_and_full_grid_is_never_expanded() {
        for bounds in [
            CellRange {
                first_row: 0,
                ..GRID
            },
            CellRange {
                first_column: 0,
                ..GRID
            },
            CellRange {
                last_row: CellAddr::MAX_ROW + 1,
                ..GRID
            },
            CellRange {
                last_column: CellAddr::MAX_COLUMN + 1,
                ..GRID
            },
            CellRange {
                last_row: 1,
                ..LOCK.bounds
            },
            CellRange {
                last_column: 1,
                ..LOCK.bounds
            },
        ] {
            let ranges = [LOCK, ProtectedRange { bounds, ..LOCK }];
            let mut p = policy(&ranges);
            p.sheet.sheet = false;
            assert_eq!(
                p.check(EDITOR, Action::ChangeStructure),
                Err(Refusal::InvalidRange)
            );
            assert_eq!(
                policy(&[]).check(EDITOR, sort(bounds)),
                Err(Refusal::InvalidRange)
            );
        }
        let whole = ProtectedRange {
            bounds: GRID,
            ..LOCK
        };
        let mut ranges = vec![whole; MAX_EDIT_RANGES];
        let p = policy(&ranges);
        assert_eq!(p.check(EDITOR, Action::FormatCells), Ok(()));
        assert_eq!(
            p.check(EDITOR, edit(CellAddr::MAX_ROW, CellAddr::MAX_COLUMN, false)),
            Err(Refusal::Denied(Denial::LockedCell))
        );
        ranges.push(whole);
        assert_eq!(
            policy(&ranges).check(EDITOR, Action::FormatCells),
            Err(Refusal::TooManyRanges)
        );
    }

    #[test]
    fn strict_mode_checks_all_password_sources_without_exposing_payloads() {
        let compatible = Access {
            strict_passwords: false,
            ..EDITOR
        };
        for (password, reason) in [
            (PasswordHash::Legacy, Refusal::WeakPasswordHash),
            (PasswordHash::Unknown, Refusal::InvalidPasswordMetadata),
        ] {
            let ranges = [LOCK, ProtectedRange { password, ..LOCK }];
            let mut sheet = policy(&[]);
            sheet.sheet_password = password;
            let mut book = policy(&[]);
            book.workbook_password = password;
            for mut p in [sheet, book, policy(&ranges)] {
                p.sheet.sheet = false;
                assert_eq!(p.check(EDITOR, Action::ChangeStructure), Err(reason));
                let result = p.check(compatible, Action::ChangeStructure);
                if matches!(password, PasswordHash::Legacy) {
                    assert_eq!(result, Ok(()));
                    p.sheet.sheet = true;
                    assert_eq!(
                        p.check(compatible, edit(1, 1, true)),
                        Err(Refusal::Denied(Denial::LockedCell))
                    );
                } else {
                    assert_eq!(result, Err(reason));
                }
            }
        }
        assert_eq!(
            format!("{:?}", Refusal::WeakPasswordHash),
            "WeakPasswordHash"
        );
        assert_eq!(
            format!("{:?}", Refusal::Denied(Denial::LockedCell)),
            "Denied(LockedCell)"
        );
    }
}
