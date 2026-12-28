//! C09 (#1078) worksheet and formula boundaries through XLSX and recalculation.

mod support;

use setjoin_spreadsheet::{
    CancelToken, CellAddr, CellValue::Number, Error, LimitKind, LimitProfile, Limits, RecalcError,
    RecalcMode, Result, Workbook,
};
use support::{a1, replace_part_text};

const PROFILE: LimitProfile = LimitProfile::EXCEL_LTSC_2024;

fn assert_refused(book: &mut Workbook, profile: LimitProfile, expected: LimitKind) -> Result<()> {
    let pending = book.dirty_cells()?;
    for mode in [RecalcMode::Full, RecalcMode::Incremental] {
        let outcome = book.recalculate_with_limits(mode, &profile, &CancelToken::new());
        let error = outcome.result.expect_err("workbook exceeds profile");
        assert!(
            matches!(&error, RecalcError::LimitExceeded { kind, .. } if *kind == expected),
            "{mode:?} expected {expected:?}, got {error:?}"
        );
        assert_eq!(outcome.telemetry.evaluations, 0);
        assert_eq!(book.dirty_cells()?, pending);
    }
    Ok(())
}

#[test]
fn sparse_sheet_reaches_the_last_grid_cell_and_retries_a_pending_edit() -> Result<()> {
    assert!(matches!(
        PROFILE.check_grid(1_048_577, 1),
        Err(RecalcError::LimitExceeded {
            kind: LimitKind::Rows,
            ..
        })
    ));
    assert!(matches!(
        PROFILE.check_grid(1, 16_385),
        Err(RecalcError::LimitExceeded {
            kind: LimitKind::Columns,
            ..
        })
    ));

    let corner = a1("XFD1048576");
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(20.0))?;
    book.set_formula(0, corner, "=A1*2")?;
    let exact = LimitProfile {
        max_cells: 2,
        ..PROFILE
    };
    let token = CancelToken::new();
    let first = book.recalculate_with_limits(RecalcMode::Full, &exact, &token);
    assert_eq!(first.result?.recalculated, 1);
    assert_eq!(book.cell(0, corner).unwrap().cached, Some(Number(40.0)));

    book.set_cell_value(0, a1("A1"), Number(21.0))?;
    assert!(book.is_stale(0, corner));
    assert_refused(
        &mut book,
        LimitProfile {
            max_rows: 1_048_575,
            ..exact
        },
        LimitKind::Rows,
    )?;
    assert_refused(
        &mut book,
        LimitProfile {
            max_columns: 16_383,
            ..exact
        },
        LimitKind::Columns,
    )?;
    assert_eq!(book.cell(0, corner).unwrap().cached, Some(Number(40.0)));
    let retry = book.recalculate_with_limits(RecalcMode::Incremental, &exact, &token);
    assert_eq!(retry.result?.recalculated, 1);
    assert!(!book.is_stale(0, corner));
    let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(reopened.cell(0, corner).unwrap().cached, Some(Number(42.0)));
    Ok(())
}

#[test]
fn import_and_recalculation_count_explicit_cells_across_sheets() -> Result<()> {
    let mut book = Workbook::new();
    for row in 1..=1024 {
        book.set_cell_value(0, CellAddr::new(row, 1)?, Number(1.0))?;
    }
    let summary = book.add_sheet("Summary")?;
    book.set_formula(summary, a1("A1"), "=SUM(Sheet1!A1:A1024)")?;
    let bytes = book.to_bytes()?;
    let mut limits = Limits {
        max_cells: 1024,
        ..Limits::default()
    };
    assert_eq!(
        Workbook::from_bytes_with_limits(&bytes, &limits).unwrap_err(),
        Error::LimitExceeded("workbook exceeds 1024 explicit cells".into())
    );
    limits.max_cells = 1025;
    let mut reopened = Workbook::from_bytes_with_limits(&bytes, &limits)?;
    let mut profile = LimitProfile {
        max_cells: 1024,
        ..PROFILE
    };
    assert_refused(&mut reopened, profile, LimitKind::Cells)?;
    assert_eq!(reopened.cell(summary, a1("A1")).unwrap().cached, None);

    profile.max_cells = 1025;
    let run = reopened.recalculate_with_limits(RecalcMode::Full, &profile, &CancelToken::new());
    assert_eq!(run.result?.recalculated, 1);
    assert_eq!(
        reopened.cell(summary, a1("A1")).unwrap().cached,
        Some(Number(1024.0))
    );
    Ok(())
}

#[test]
fn unicode_formula_round_trips_at_8192_characters_and_is_refused_at_8193() -> Result<()> {
    let body = format!(r#"LEN("{}")"#, "界".repeat(8185));
    assert_eq!(body.chars().count(), 8192);
    let formula = format!("  ={body}  ");
    PROFILE.check_formula(&formula)?;
    let mut book = Workbook::new();
    let addr = a1("A1");
    book.set_formula(0, addr, &formula)?;
    let run = book.recalculate_with_limits(RecalcMode::Full, &PROFILE, &CancelToken::new());
    assert_eq!(run.result?.recalculated, 1);
    let bytes = book.to_bytes()?;
    let mut reopened = Workbook::from_bytes(&bytes)?;
    let cell = reopened.cell(0, addr).unwrap();
    assert_eq!(cell.formula.as_deref(), Some(body.as_str()));
    assert_eq!(cell.cached, Some(Number(8185.0)));
    let before = reopened.to_bytes()?;
    assert_refused(
        &mut reopened,
        LimitProfile {
            max_formula_chars: 8191,
            ..PROFILE
        },
        LimitKind::FormulaLength,
    )?;

    let over = body.replacen('界', "界界", 1);
    assert_eq!(over.chars().count(), 8193);
    assert!(matches!(
        PROFILE.check_formula(&over),
        Err(RecalcError::LimitExceeded {
            kind: LimitKind::FormulaLength,
            ..
        })
    ));
    assert_eq!(
        reopened.set_formula(0, addr, &over),
        Err(Error::Unsupported("formula exceeds 8192 characters".into()))
    );
    assert_eq!(reopened.to_bytes()?, before);
    let oversized = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |xml| {
        assert!(xml.contains(&body));
        xml.replacen(&body, &over, 1)
    });
    assert_eq!(
        Workbook::from_bytes(&oversized).unwrap_err(),
        Error::Unsupported("xl/worksheets/sheet1.xml: formula exceeds 8192 characters".into())
    );
    Ok(())
}
