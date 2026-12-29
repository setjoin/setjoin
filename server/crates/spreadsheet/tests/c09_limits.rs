#![forbid(unsafe_code)]

mod support;

use std::time::Duration;

use setjoin_spreadsheet::{
    CancelReason, CancelToken, CellAddr, CellLocation, CellValue, LimitKind, LimitProfile,
    RecalcError, RecalcMode, RecalcTelemetry, Workbook,
};
use support::{a1, replace_part_text};

const PROFILE: LimitProfile = LimitProfile::EXCEL_LTSC_2024;

fn assert_limit(error: RecalcError, expected: LimitKind) {
    assert!(
        matches!(&error, RecalcError::LimitExceeded { kind, .. } if *kind == expected),
        "expected {expected:?}, got {error:?}"
    );
}

// Debug includes every cell, formula, cache, dirty seed and live spill, even
// when an edit would force the writer to omit caches from the XLSX package.
fn snapshot(book: &Workbook) -> (String, Vec<u8>) {
    (format!("{book:?}"), book.to_bytes().expect("serialize"))
}

fn refused(
    book: &mut Workbook,
    mode: RecalcMode,
    profile: LimitProfile,
    token: &CancelToken,
) -> (RecalcError, RecalcTelemetry) {
    let before = snapshot(book);
    let outcome = book.recalculate_with_limits(mode, &profile, token);
    let error = outcome.result.expect_err("must refuse");
    assert_eq!(before, snapshot(book), "refusal changed the workbook");
    (error, outcome.telemetry)
}

fn computed() -> Workbook {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), CellValue::Number(7.0))
        .unwrap();
    book.set_formula(0, a1("B1"), "=SUM(A1,1)").unwrap();
    book.set_formula(0, a1("C2"), "=SUM(B1,SUM(A1,2))").unwrap();
    book.recalculate().unwrap();
    book
}

#[test]
fn ltsc_boundaries_are_inclusive_and_count_function_arguments_from_the_ast() {
    assert_eq!(PROFILE, LimitProfile::default());
    PROFILE.check_grid(1_048_576, 16_384).unwrap();
    assert_limit(
        PROFILE.check_grid(1_048_577, 1).unwrap_err(),
        LimitKind::Rows,
    );
    assert_limit(
        PROFILE.check_grid(1, 16_385).unwrap_err(),
        LimitKind::Columns,
    );
    let args = |count| format!("=SUM({})", vec!["1"; count].join(","));
    PROFILE.check_formula(&args(255)).unwrap();
    assert_limit(
        PROFILE.check_formula(&args(256)).unwrap_err(),
        LimitKind::Arguments,
    );
    let nested = |count| format!("{}1{}", "SUM(".repeat(count), ")".repeat(count));
    PROFILE.check_formula(&nested(64)).unwrap();
    assert_limit(
        PROFILE.check_formula(&nested(65)).unwrap_err(),
        LimitKind::NestingDepth,
    );
    let long = |count| format!("=\"{}\"", "界".repeat(count));
    PROFILE.check_formula(&long(8190)).unwrap();
    assert_limit(
        PROFILE.check_formula(&long(8191)).unwrap_err(),
        LimitKind::FormulaLength,
    );

    let small = LimitProfile {
        max_arguments: 2,
        ..PROFILE
    };
    small
        .check_formula(r#"=SUM("a,""b,(c)",SUM({1,2;3,4},1))"#)
        .unwrap();
    assert_limit(
        small.check_formula("=SUM(1,,)").unwrap_err(),
        LimitKind::Arguments,
    );
    assert_limit(
        PROFILE.check_formula(&"1+".repeat(500)).unwrap_err(),
        LimitKind::NestingDepth,
    );
}

#[test]
fn each_profile_limit_preserves_a_calculated_workbook() {
    let mut book = computed();
    let token = CancelToken::new();
    for (profile, kind) in [
        (
            LimitProfile {
                max_rows: 1,
                ..PROFILE
            },
            LimitKind::Rows,
        ),
        (
            LimitProfile {
                max_columns: 2,
                ..PROFILE
            },
            LimitKind::Columns,
        ),
        (
            LimitProfile {
                max_arguments: 1,
                ..PROFILE
            },
            LimitKind::Arguments,
        ),
        (
            LimitProfile {
                max_nesting_depth: 1,
                ..PROFILE
            },
            LimitKind::NestingDepth,
        ),
        (
            LimitProfile {
                max_formula_chars: 9,
                ..PROFILE
            },
            LimitKind::FormulaLength,
        ),
        (
            LimitProfile {
                max_cells: 2,
                ..PROFILE
            },
            LimitKind::Cells,
        ),
        (
            LimitProfile {
                max_estimated_bytes: 1,
                ..PROFILE
            },
            LimitKind::EstimatedBytes,
        ),
        (
            LimitProfile {
                max_work_units: 1,
                ..PROFILE
            },
            LimitKind::WorkUnits,
        ),
    ] {
        for mode in [RecalcMode::Full, RecalcMode::Incremental] {
            let (error, telemetry) = refused(&mut book, mode, profile, &token);
            assert_limit(error, kind);
            assert_eq!(telemetry.evaluations, 0);
        }
    }
}

#[test]
fn named_formulas_and_unpopulated_range_endpoints_are_checked() {
    let mut book = computed();
    book.set_defined_name("Total", "=SUM(A1:A100,1,2)").unwrap();
    book.set_formula(0, a1("D1"), "=Total").unwrap();
    for (profile, kind) in [
        (
            LimitProfile {
                max_rows: 99,
                ..PROFILE
            },
            LimitKind::Rows,
        ),
        (
            LimitProfile {
                max_arguments: 2,
                ..PROFILE
            },
            LimitKind::Arguments,
        ),
    ] {
        let (error, _) = refused(
            &mut book,
            RecalcMode::Incremental,
            profile,
            &CancelToken::new(),
        );
        assert_limit(error, kind);
    }
}

#[test]
fn repeated_formula_prefixes_stay_invalid_after_normalization() -> setjoin_spreadsheet::Result<()> {
    PROFILE.check_formula("= 1=1")?;
    for formula in ["==1", "= =1", "===1"] {
        assert!(matches!(
            PROFILE.check_formula(formula),
            Err(RecalcError::Syntax(_))
        ));
        let mut book = computed();
        book.set_formula(0, a1("D1"), formula)?;
        let (error, _) = refused(&mut book, RecalcMode::Full, PROFILE, &CancelToken::new());
        assert!(matches!(error, RecalcError::Syntax(_)));
        let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(
            reopened.evaluate_cell(0, a1("D1"))?,
            CellValue::Error("#VALUE!".into())
        );
    }
    Ok(())
}

#[test]
fn syntax_and_cycles_are_distinct_from_limits_and_preserve_caches() {
    let mut book = computed();
    let token = CancelToken::new();
    book.set_formula(0, a1("D1"), "=SUM(1,").unwrap();
    let (error, _) = refused(&mut book, RecalcMode::Full, PROFILE, &token);
    assert!(matches!(error, RecalcError::Syntax(_)));
    book.set_formula(0, a1("D1"), "=D1").unwrap();
    let (error, telemetry) = refused(&mut book, RecalcMode::Full, PROFILE, &token);
    assert_eq!(
        error,
        RecalcError::Cycle(vec![CellLocation {
            sheet_index: 0,
            address: a1("D1")
        }])
    );
    assert_eq!(telemetry.evaluations, 2);
}

#[test]
fn full_and_incremental_refuse_excess_arguments_without_publishing() {
    let mut book = computed();
    let formula = format!("=SUM({})", vec!["1"; 256].join(","));
    book.set_formula(0, a1("D2"), &formula).unwrap();
    for mode in [RecalcMode::Full, RecalcMode::Incremental] {
        let (error, _) = refused(&mut book, mode, PROFILE, &CancelToken::new());
        assert_limit(error, LimitKind::Arguments);
    }
}

#[test]
fn spilled_output_cannot_cross_profile_edges() {
    let mut book = computed();
    book.set_array_formula(0, a1("D2"), "={1,2;3,4}").unwrap();
    let token = CancelToken::new();
    for (profile, kind) in [
        (
            LimitProfile {
                max_rows: 2,
                ..PROFILE
            },
            LimitKind::Rows,
        ),
        (
            LimitProfile {
                max_columns: 4,
                ..PROFILE
            },
            LimitKind::Columns,
        ),
    ] {
        let (error, telemetry) = refused(&mut book, RecalcMode::Full, profile, &token);
        assert_limit(error, kind);
        assert_eq!(telemetry.evaluations, 3);
    }
    book.recalculate().unwrap();
    let restricted = LimitProfile {
        max_rows: 2,
        ..PROFILE
    };
    let (error, _) = refused(&mut book, RecalcMode::Incremental, restricted, &token);
    assert_limit(error, LimitKind::Rows);
}

#[test]
fn cancellation_during_a_dirty_run_discards_staged_results_and_keeps_seeds() {
    let mut book = computed();
    book.set_cell_value(0, a1("A1048576"), CellValue::Number(1.0))
        .unwrap();
    book.set_formula(0, a1("C2"), "=SUM(A1:A1048576)+B1")
        .unwrap();
    book.recalculate().unwrap();
    book.set_cell_value(0, a1("A1"), CellValue::Number(4.0))
        .unwrap();
    let before = snapshot(&book);
    let token = CancelToken::new();
    let handle = token.clone();
    let outcome =
        book.recalculate_with_progress(RecalcMode::Incremental, &PROFILE, &token, |stats| {
            if stats.evaluations == 2 {
                handle.cancel();
            }
        });
    assert_eq!(
        outcome.result,
        Err(RecalcError::Cancelled(CancelReason::Requested))
    );
    assert_eq!(
        outcome.telemetry.cancellation_reason,
        Some(CancelReason::Requested)
    );
    assert_eq!(outcome.telemetry.evaluations, 2);
    assert_eq!(snapshot(&book), before);
    let retry =
        book.recalculate_with_limits(RecalcMode::Incremental, &PROFILE, &CancelToken::new());
    assert_eq!(retry.result.unwrap().recalculated, 2);
    assert_eq!(
        book.cell(0, a1("C2")).unwrap().cached,
        Some(CellValue::Number(10.0))
    );
}

#[test]
fn cancellation_and_wall_clock_deadline_preserve_dirty_spills_and_allow_retry() {
    let mut book = computed();
    book.set_array_formula(0, a1("D1"), "={1,2;3,4}").unwrap();
    book.recalculate().unwrap();
    book.set_cell_value(0, a1("A1"), CellValue::Number(10.0))
        .unwrap();
    let token = CancelToken::new();
    let handle = token.clone();
    std::thread::spawn(move || handle.cancel()).join().unwrap();
    assert!(token.is_cancelled());
    let expired = LimitProfile {
        max_elapsed: Some(Duration::ZERO),
        ..PROFILE
    };
    for (profile, token, reason) in [
        (PROFILE, token, CancelReason::Requested),
        (expired, CancelToken::new(), CancelReason::Deadline),
    ] {
        let (error, telemetry) = refused(&mut book, RecalcMode::Incremental, profile, &token);
        assert_eq!(error, RecalcError::Cancelled(reason));
        assert_eq!(telemetry.cancellation_reason, Some(reason));
        assert_eq!(telemetry.evaluations, 0);
    }
    let retry =
        book.recalculate_with_limits(RecalcMode::Incremental, &PROFILE, &CancelToken::new());
    assert_eq!(retry.result.unwrap().recalculated, 2);
    assert_eq!(
        book.cell(0, a1("C2")).unwrap().cached,
        Some(CellValue::Number(23.0))
    );
    assert_eq!(
        book.spilled_value(0, a1("E2")),
        Some(&CellValue::Number(4.0))
    );
}

#[test]
fn large_range_work_and_memory_stop_after_staging_and_ignore_imported_caches() {
    let mut book = Workbook::new();
    for row in 1..=4096 {
        book.set_cell_value(0, CellAddr::new(row, 1).unwrap(), CellValue::Number(1.0))
            .unwrap();
    }
    book.set_formula(0, a1("B1"), "=1+1").unwrap();
    book.set_formula(0, a1("C1"), "=B1+SUM(A:A)").unwrap();
    book.recalculate().unwrap();
    let raw = replace_part_text(
        &book.to_bytes().unwrap(),
        "xl/worksheets/sheet1.xml",
        |xml| xml.replace("<f>1+1</f><v>2</v>", "<f>1+1</f><v>999</v>"),
    );
    let original = raw.clone();
    let mut imported = Workbook::from_bytes(&raw).unwrap();
    assert_eq!(
        imported.cell(0, a1("B1")).unwrap().cached,
        Some(CellValue::Number(999.0))
    );
    let token = CancelToken::new();
    let success = imported
        .clone()
        .recalculate_with_limits(RecalcMode::Full, &PROFILE, &token);
    assert_eq!(success.result.unwrap().recalculated, 2);
    let stats = success.telemetry;
    assert_eq!(stats.evaluations, 2);
    assert_eq!(stats.cancellation_reason, None);
    assert!(stats.peak_cells >= 4098 + 4096);
    assert!(stats.peak_estimated_bytes > stats.peak_cells);
    assert!(stats.work_units > 4096);
    assert!(stats.elapsed > Duration::ZERO);

    let exact = LimitProfile {
        max_work_units: stats.work_units,
        max_estimated_bytes: stats.peak_estimated_bytes,
        ..PROFILE
    };
    for (profile, kind) in [
        (
            LimitProfile {
                max_work_units: stats.work_units - 1,
                ..exact
            },
            LimitKind::WorkUnits,
        ),
        (
            LimitProfile {
                max_estimated_bytes: stats.peak_estimated_bytes - 1,
                ..exact
            },
            LimitKind::EstimatedBytes,
        ),
    ] {
        let (error, telemetry) = refused(&mut imported, RecalcMode::Incremental, profile, &token);
        assert_limit(error, kind);
        assert_eq!(telemetry.evaluations, 2);
        assert_eq!(raw, original);
    }
    let retry = imported.recalculate_with_limits(RecalcMode::Incremental, &exact, &token);
    assert_eq!(retry.result.unwrap().recalculated, 2);
    assert_eq!(
        imported.cell(0, a1("C1")).unwrap().cached,
        Some(CellValue::Number(4098.0))
    );
    assert_eq!(raw, original);
}

#[test]
fn lambda_invocations_check_the_callee_and_every_argument() {
    let profile = LimitProfile {
        max_rows: 10,
        max_arguments: 2,
        max_nesting_depth: 3,
        ..PROFILE
    };
    profile.check_formula("=LAMBDA(x,x)(A10)").unwrap();
    assert_limit(
        profile.check_formula("=LAMBDA(x,x)(A1048576)").unwrap_err(),
        LimitKind::Rows,
    );
    assert_limit(
        profile.check_formula("=LAMBDA(x,A1048576)(1)").unwrap_err(),
        LimitKind::Rows,
    );
    assert_limit(
        profile.check_formula("=LAMBDA(x,x)(1,2,3)").unwrap_err(),
        LimitKind::Arguments,
    );
    profile.check_formula("=LAMBDA(x,x)(1)(2)").unwrap();
    assert_limit(
        profile.check_formula("=LAMBDA(x,x)(1)(2)(3)").unwrap_err(),
        LimitKind::NestingDepth,
    );
    assert_limit(
        profile
            .check_formula("=LAMBDA(x,x)(SUM(SUM(SUM(1))))")
            .unwrap_err(),
        LimitKind::NestingDepth,
    );
}
