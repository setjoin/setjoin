//! Sheet protection is supplied by the caller for each workbook revision.
//! Only workbook state crosses the XLSX and undo/redo boundaries.

mod support;

use setjoin_spreadsheet::sheet_move_guard::{
    plan_sheet_mutation, Refusal as MoveRefusal, SheetDependency, SheetInfo, SheetMutation,
};
use setjoin_spreadsheet::sheet_protection_lock_guard::{
    Access, Action, CellRange, PasswordHash, Permissions, ProtectedRange, ProtectionPolicy,
    Refusal as LockRefusal, Scope,
};
use setjoin_spreadsheet::sheet_protection_policy::{
    CellProtection, Denial, ServerAcl, SheetProtection, WorkbookProtection,
};
use setjoin_spreadsheet::{CellValue::Number, Error, Result, Workbook};
use support::a1;

fn workbook() -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Inputs")?;
    book.add_sheet("Summary")?;
    book.add_sheet("Notes")?;
    book.set_cell_value(0, a1("A1"), Number(7.0))?;
    book.set_scoped_defined_name("Amount", "Inputs!$A$1", Some(0))?;
    book.set_formula(1, a1("A1"), "Inputs!A1*2")?;
    book.recalculate()?;
    Ok(book)
}

// The local name and the Summary formula both target Inputs in the initial order.
const DEPENDENCIES: [SheetDependency; 2] = [
    SheetDependency {
        owner: Some(0),
        target: 0,
    },
    SheetDependency {
        owner: Some(1),
        target: 0,
    },
];

fn inventory(book: &Workbook) -> Vec<SheetInfo<'_>> {
    book.sheets()
        .iter()
        .map(|sheet| SheetInfo {
            name: sheet.name(),
            hidden: false,
            protected: sheet.name() == "Inputs",
        })
        .collect()
}

fn scope(sheet_index: usize) -> Scope {
    Scope {
        tenant_id: 1,
        workbook_id: 2,
        sheet_index,
    }
}

fn editor(sheet_index: usize) -> Access {
    Access {
        scope: scope(sheet_index),
        acl: ServerAcl {
            read: true,
            edit: true,
        },
        permissions: Permissions {
            edit: true,
            change_structure: true,
            ..Permissions::default()
        },
        strict_passwords: true,
    }
}

fn inputs_policy<'a>(book: &Workbook, ranges: &'a [ProtectedRange]) -> ProtectionPolicy<'a> {
    let inputs = book.sheet_index("Inputs").expect("Inputs sheet");
    ProtectionPolicy {
        scope: scope(inputs),
        sheet_count: book.sheet_count(),
        sheet: SheetProtection {
            sheet: true,
            ..SheetProtection::default()
        },
        workbook: WorkbookProtection {
            lock_windows: true,
            lock_structure: false,
        },
        sheet_password: PasswordHash::Absent,
        workbook_password: PasswordHash::Absent,
        ranges,
    }
}

#[test]
fn protected_sheet_move_matches_plan_and_round_trips_as_one_checkpoint() -> Result<()> {
    let mut book = workbook()?;
    let before = book.to_bytes()?;
    let access = editor(0);
    let policy = inputs_policy(&book, &[]);
    assert_eq!(policy.check(access, Action::ChangeStructure), Ok(()));
    let plan = plan_sheet_mutation(
        access.acl,
        policy.workbook,
        &inventory(&book),
        Some(&DEPENDENCIES),
        SheetMutation::Move { from: 0, to: 2 },
    )
    .expect("window and cell locks allow sheet moves");
    assert!(plan.rewrite.is_none());
    assert!(plan.sheets.iter().map(|s| s.source).eq([1, 2, 0]));
    assert!(plan.sheets.iter().all(|s| !s.is_copy));
    assert!(plan.sheets[2].sheet.protected);
    let expected: Vec<_> = plan
        .sheets
        .iter()
        .map(|s| (s.sheet.name.to_owned(), book.sheets()[s.source].sheet_id()))
        .collect();

    let moved = book.with_undo_transaction("Move Inputs", |b| b.move_sheet(0, 2))?;
    assert_eq!(moved, 2);
    assert_eq!((book.undo_depth(), book.redo_depth()), (1, 0));
    let after = book.to_bytes()?;
    assert_eq!(book.undo().as_deref(), Some("Move Inputs"));
    assert_eq!(book.to_bytes()?, before);
    assert_eq!((book.undo_depth(), book.redo_depth()), (0, 1));
    assert_eq!(book.redo().as_deref(), Some("Move Inputs"));
    assert_eq!(book.to_bytes()?, after);

    let reopened = Workbook::from_bytes(&after)?;
    for current in [&book, &reopened] {
        let actual: Vec<_> = current
            .sheets()
            .iter()
            .map(|s| (s.name().to_owned(), s.sheet_id()))
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(current.active_sheet_index(), 2);
        assert_eq!(current.defined_name_in_scope("Amount", Some(0))?, None);
        assert_eq!(
            current.defined_name_in_scope("Amount", Some(2))?.as_deref(),
            Some("Inputs!$A$1")
        );
        let summary = current.cell(0, a1("A1")).expect("Summary formula");
        assert_eq!(summary.formula.as_deref(), Some("Inputs!A1*2"));
        assert_eq!(current.evaluate_cell(0, a1("A1"))?, Number(14.0));
    }
    assert!(!reopened.can_undo() && !reopened.can_redo());
    Ok(())
}

#[test]
fn structure_lock_and_access_denials_precede_dependency_validation() -> Result<()> {
    let book = workbook()?;
    let sheets = inventory(&book);
    let mut policy = inputs_policy(&book, &[]);
    policy.workbook.lock_structure = true;
    let writer = editor(0);
    let mut reader = writer;
    reader.acl.edit = false;
    let mut restricted = writer;
    restricted.permissions.change_structure = false;
    assert_eq!(
        policy.check(restricted, Action::ChangeStructure),
        Err(LockRefusal::MissingPermission)
    );
    for (access, reason) in [
        (reader, Denial::EditAccess),
        (writer, Denial::WorkbookStructure),
    ] {
        assert_eq!(
            policy.check(access, Action::ChangeStructure),
            Err(LockRefusal::Denied(reason))
        );
        for to in [0, 2] {
            let result = plan_sheet_mutation(
                access.acl,
                policy.workbook,
                &sheets,
                None,
                SheetMutation::Move { from: 0, to },
            );
            assert_eq!(result.err(), Some(MoveRefusal::Denied(reason)));
        }
    }
    policy.workbook.lock_structure = false;
    let plan = |deps: Option<&[SheetDependency]>, to| {
        plan_sheet_mutation(
            writer.acl,
            policy.workbook,
            &sheets,
            deps,
            SheetMutation::Move { from: 0, to },
        )
    };
    assert_eq!(
        plan(None, 2).err(),
        Some(MoveRefusal::IncompleteDependencies)
    );
    assert_eq!(
        plan(Some(&DEPENDENCIES), book.sheet_count()).err(),
        Some(MoveRefusal::InvalidIndex)
    );
    Ok(())
}

fn edit(address: &str, locked: bool) -> Action {
    Action::Edit {
        cell: a1(address),
        style: CellProtection {
            locked,
            hidden: false,
        },
    }
}

#[test]
fn range_denial_after_move_restores_workbook_and_pending_redo() -> Result<()> {
    let mut book = workbook()?;
    book.with_undo_transaction("Move Notes", |b| b.move_sheet(2, 0))?;
    let notes_first = book.to_bytes()?;
    assert_eq!(book.undo().as_deref(), Some("Move Notes"));
    let original = book.to_bytes()?;

    let result = book.with_undo_transaction("Move and edit", |b| {
        let to = b.move_sheet(0, 2)?;
        b.save_undo_point("After move");
        let access = editor(to);
        let ranges = [ProtectedRange {
            scope: access.scope,
            bounds: CellRange {
                first_row: 2,
                first_column: 2,
                last_row: 4,
                last_column: 4,
            },
            password: PasswordHash::Absent,
        }];
        let policy = inputs_policy(b, &ranges);
        assert_eq!(
            policy.check(editor(0), edit("A1", false)),
            Err(LockRefusal::InvalidScope)
        );
        assert_eq!(
            policy.check(access, edit("A1", true)),
            Err(LockRefusal::Denied(Denial::LockedCell))
        );
        assert_eq!(policy.check(access, edit("A1", false)), Ok(()));
        b.set_cell_value(to, a1("A1"), Number(9.0))?;
        b.recalculate_incremental()?;
        assert_eq!(
            b.cell(0, a1("A1")).expect("Summary").cached,
            Some(Number(18.0))
        );

        // A second edit hits the inclusive corner despite its unlocked style.
        policy.check(access, edit("D4", false)).map_err(|reason| {
            assert_eq!(reason, LockRefusal::Denied(Denial::LockedCell));
            Error::Conflict("locked destination".into())
        })?;
        b.set_cell_value(to, a1("D4"), Number(1.0))
    });
    assert_eq!(result, Err(Error::Conflict("locked destination".into())));
    assert_eq!(book.to_bytes()?, original);
    assert_eq!(
        book.cell(1, a1("A1")).expect("Summary").cached,
        Some(Number(14.0))
    );
    assert_eq!((book.undo_depth(), book.redo_depth()), (0, 1));
    assert_eq!(book.redo().as_deref(), Some("Move Notes"));
    assert_eq!(book.to_bytes()?, notes_first);
    assert_eq!(book.active_sheet_index(), 1);
    Ok(())
}

#[test]
fn bounded_move_history_evicts_the_oldest_frame_and_discards_divergent_redo() -> Result<()> {
    let mut book = workbook()?;
    for step in 0..65 {
        let from = step % 2;
        book.with_undo_transaction(&format!("Move {step}"), |b| b.move_sheet(from, 1 - from))?;
    }
    assert_eq!(book.undo_depth(), 64);
    for step in (1..65).rev() {
        assert_eq!(book.undo(), Some(format!("Move {step}")));
        assert_eq!(book.sheet_index("Inputs"), Some(step % 2));
    }
    assert_eq!(book.undo(), None);
    assert_eq!(book.redo_depth(), 64);
    assert_eq!(book.redo().as_deref(), Some("Move 1"));
    assert_eq!(book.sheet_index("Inputs"), Some(0));
    book.with_undo_transaction("New branch", |b| b.move_sheet(0, 2))?;
    assert_eq!(book.redo(), None);
    assert_eq!(book.undo().as_deref(), Some("New branch"));
    assert_eq!(book.undo().as_deref(), Some("Move 1"));
    assert_eq!(book.sheet_index("Inputs"), Some(1));
    Ok(())
}
