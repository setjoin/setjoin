use super::*;
use setjoin_spreadsheet::ExcelDate;
use CellValue::{Boolean, Number, Text};
use Classification::*;
use LocalResult::*;

const SCOPE: Scope = Scope {
    tenant_id: 1,
    run_id: 2,
};
const CANDIDATE: &str = "synthetic-grid-42";
const EXACT: Tolerance = Tolerance {
    absolute: 0.0,
    relative: 0.0,
};

fn sample(id: u8) -> Sample {
    Sample {
        input: Input {
            sample_id: u64::from(id),
            workbook_sha256: [id; 32],
            steps_sha256: [42; 32],
        },
        reference_copy: u64::from(id),
        candidate_copy: u64::from(id).saturating_add(1000),
    }
}

fn fixture(target: &'static str, spelling: &'static str, ids: [u8; 3]) -> Fixture<'static> {
    let [normal, boundary, error] = ids;
    Fixture {
        scope: SCOPE,
        target,
        spelling,
        tolerance: Some(EXACT),
        normal: sample(normal),
        boundary: sample(boundary),
        error_input: sample(error),
    }
}

fn delta() -> Fixture<'static> {
    fixture(MICROSOFT_365.build, "XLOOKUP", [1, 2, 3])
}

fn plan(fixtures: &[Fixture<'static>]) -> Result<Plan<'static>, Error> {
    Plan::load(
        SCOPE,
        LTSC_2024.build,
        MICROSOFT_365.build,
        CANDIDATE,
        fixtures,
    )
}

fn pair<'a>(f: Fixture<'a>, s: Sample, cells: &'a [CellValue]) -> (Capture<'a>, Capture<'a>) {
    let grid = Grid {
        rows: cells.len(),
        columns: 1,
        cells,
    };
    let capture = |build: &'a str, copy_id| Capture {
        scope: SCOPE,
        build,
        environment: Environment {
            role: "editor",
            language: "en",
            region: "US",
            settings: "automatic-1900",
        },
        input: s.input,
        copy_id,
        read_only: ReadOnlyOpen::Cached,
        incremental: grid,
        full: grid,
        reopened: grid,
    };
    (
        capture(f.target, s.reference_copy),
        capture(CANDIDATE, s.candidate_copy),
    )
}

fn compare_normal(
    plan: &Plan<'_>,
    f: Fixture<'_>,
    reference: &Capture<'_>,
    candidate: &Capture<'_>,
) -> Result<LocalResult, Error> {
    plan.review(
        SCOPE,
        f.target,
        f.spelling,
        Case::Normal,
        Some((reference, candidate)),
    )
    .map(|review| review.local)
}

#[test]
fn named_targets_only_and_no_preview_promotion() -> Result<(), Error> {
    for (ltsc, m365) in [
        (LTSC_2024.build, "latest"),
        (LTSC_2024.build, "19127.20265"),
        (MICROSOFT_365.build, LTSC_2024.build),
        (LTSC_2024.build, LTSC_2024.build),
    ] {
        assert_eq!(
            Plan::load(SCOPE, ltsc, m365, CANDIDATE, &[]).err(),
            Some(Error::Build)
        );
    }
    let p = plan(&[])?;
    for (class, count) in [
        (LtscBaseline, 22),
        (AddedIn365, 10),
        (ChangedBehavior, 7),
        (PreviewOnly, 1),
    ] {
        assert_eq!(p.rows(class).count(), count);
        for entry in p.rows(class) {
            assert_eq!(entry.class, class);
            assert!(!entry.requires.license.is_empty());
            assert!(!entry.requires.availability.is_empty());
            if class != LtscBaseline {
                assert_eq!(
                    LTSC_2024.lookup(entry.name).is_some(),
                    class == ChangedBehavior
                );
            }
        }
    }
    let preview = fixture(MICROSOFT_365.build, "_xlfn.FORMATNUMBER", [1, 2, 3]);
    let review = p.review(SCOPE, preview.target, preview.spelling, Case::Normal, None)?;
    assert_eq!(review.pending, PendingNative::SeparatePreview);
    assert_eq!(review.local, MissingSample);
    assert_eq!(
        plan(&[preview]).err(),
        Some(Error::PreviewRequiresSeparateBuild)
    );
    for (target, name) in [
        (LTSC_2024.build, "TRIMRANGE"),
        (MICROSOFT_365.build, "_xlfn.LEN"),
    ] {
        assert_eq!(
            p.review(SCOPE, target, name, Case::Normal, None),
            Err(Error::UnknownName)
        );
    }
    Ok(())
}

#[test]
fn offline_refusal_cannot_prove_service_or_license_availability() -> Result<(), Error> {
    let f = fixture(MICROSOFT_365.build, "_xlfn.translate", [1, 2, 3]);
    let p = plan(&[f])?;
    let cells = [CellValue::Error("#BLOCKED!".into())];
    let (r, c) = pair(f, f.error_input, &cells);
    let review = p.review(
        SCOPE,
        f.target,
        "_XLFN.TRANSLATE",
        Case::ErrorInput,
        Some((&r, &c)),
    )?;
    assert_eq!(review.local, SyntheticMatch);
    assert_eq!(review.pending, PendingNative::Microsoft365);
    assert_eq!(review.target, MICROSOFT_365.build);
    assert_eq!(review.candidate_build, CANDIDATE);
    assert_eq!(review.spelling, "_xlfn.TRANSLATE");
    assert_eq!(review.case, Case::ErrorInput);
    assert_eq!(review.input, Some(f.error_input.input));
    assert!(review
        .entry
        .requires
        .service
        .is_some_and(|s| s.contains("Translator")));
    assert_eq!(
        p.review(SCOPE, f.target, "TRANSLATE", Case::ErrorInput, None)?
            .local,
        MissingSample
    );
    assert_eq!(
        p.review(SCOPE, f.target, f.spelling, Case::Boundary, None)?
            .local,
        MissingCapture
    );
    assert_eq!(compare_normal(&p, f, &r, &c), Err(Error::WrongCapture));
    Ok(())
}

#[test]
fn boundary_comparison_rejects_drift_across_the_full_result() -> Result<(), Error> {
    let mut f = fixture(MICROSOFT_365.build, "PERCENTOF", [1, 2, 3]);
    f.tolerance = Some(Tolerance {
        absolute: 0.01,
        relative: 0.0,
    });
    let p = plan(&[f])?;
    let full = [Number(0.5)];
    let below = [Number(0.491)];
    let above = [Number(0.509)];
    let (mut r, mut c) = pair(f, f.boundary, &full);
    // Both captures agree, and both endpoints are close to full calculation.
    // Incremental and reopened results still disagree with each other.
    for run in [&mut r, &mut c] {
        run.incremental.cells = &below;
        run.reopened.cells = &above;
    }
    let review = p.review(SCOPE, f.target, f.spelling, Case::Boundary, Some((&r, &c)))?;
    assert_eq!(review.input, Some(f.boundary.input));
    assert_eq!(review.local, InconsistentRecalculation);
    Ok(())
}

#[test]
fn changed_probe_cannot_replace_or_replay_a_control() -> Result<(), Error> {
    let control = fixture(LTSC_2024.build, "XLOOKUP", [4, 5, 6]);
    let f = delta();
    let p = plan(&[control, f])?;
    let control_cells = [Number(4.0)];
    let (r, c) = pair(control, control.normal, &control_cells);
    let baseline = || {
        p.review(
            SCOPE,
            control.target,
            "xlookup",
            Case::Normal,
            Some((&r, &c)),
        )
    };
    let before = baseline()?;
    assert_eq!(before.local, SyntheticMatch);
    assert_eq!(before.pending, PendingNative::Ltsc2024);
    assert_eq!(compare_normal(&p, f, &r, &c), Err(Error::WrongCapture));
    let delta_cells = [Number(2.0)];
    let (reference, mut candidate) = pair(f, f.normal, &delta_cells);
    let refusal = [CellValue::Error("#VALUE!".into())];
    candidate.incremental.cells = &refusal;
    assert_eq!(
        compare_normal(&p, f, &reference, &candidate)?,
        IncrementalDifference
    );
    assert_eq!(baseline()?, before);
    Ok(())
}

#[test]
fn reject_reused_artifacts_and_conflicting_alias_policies() {
    let f = delta();
    let alias = fixture(MICROSOFT_365.build, "_xlfn.XLOOKUP", [4, 5, 6]);
    assert!(plan(&[f, alias]).is_ok());
    for mut other in [alias, fixture(LTSC_2024.build, "XLOOKUP", [4, 5, 6])] {
        other.normal.input.sample_id = f.boundary.input.sample_id;
        assert_eq!(plan(&[f, other]).err(), Some(Error::DuplicateSample));
        other.normal = sample(4);
        other.normal.input.workbook_sha256 = f.error_input.input.workbook_sha256;
        assert_eq!(plan(&[f, other]).err(), Some(Error::DuplicateSample));
        other.normal = sample(4);
        other.normal.candidate_copy = f.normal.reference_copy;
        assert_eq!(plan(&[f, other]).err(), Some(Error::DuplicateSample));
    }
    let mut invalid = alias;
    invalid.tolerance = None;
    assert_eq!(plan(&[f, invalid]).err(), Some(Error::InvalidTolerance));
    invalid = alias;
    invalid.spelling = "xlookup";
    assert_eq!(plan(&[f, invalid]).err(), Some(Error::DuplicateSample));
    invalid.normal.input.steps_sha256 = [0; 32];
    assert_eq!(plan(&[invalid]).err(), Some(Error::InvalidSample));
    invalid = alias;
    invalid.boundary.reference_copy = invalid.boundary.candidate_copy;
    assert_eq!(plan(&[invalid]).err(), Some(Error::DuplicateSample));
}

#[test]
fn reject_cross_scope_and_mismatched_capture_provenance() -> Result<(), Error> {
    let f = delta();
    let p = plan(&[f])?;
    let cells = [Boolean(true)];
    let (r, c) = pair(f, f.normal, &cells);
    for scope in [
        Scope {
            tenant_id: 9,
            ..SCOPE
        },
        Scope { run_id: 3, ..SCOPE },
    ] {
        assert_eq!(plan(&[Fixture { scope, ..f }]).err(), Some(Error::Scope));
        assert_eq!(
            p.review(scope, f.target, f.spelling, Case::Normal, None),
            Err(Error::Scope)
        );
        let foreign = Capture { scope, ..c };
        assert_eq!(compare_normal(&p, f, &r, &foreign), Err(Error::Scope));
    }
    let mut wrong_book = c;
    wrong_book.input.workbook_sha256 = [9; 32];
    let mut wrong_steps = c;
    wrong_steps.input.steps_sha256 = [9; 32];
    let mut wrong_region = c;
    wrong_region.environment.region = "GB";
    for invalid in [
        r,
        wrong_book,
        wrong_steps,
        wrong_region,
        Capture {
            copy_id: r.copy_id,
            ..c
        },
        Capture {
            build: "other",
            ..c
        },
    ] {
        assert_eq!(
            compare_normal(&p, f, &r, &invalid),
            Err(Error::WrongCapture)
        );
    }
    Ok(())
}

#[test]
fn compare_opening_types_errors_extents_and_each_post_edit_phase() -> Result<(), Error> {
    let f = delta();
    let p = plan(&[f])?;
    let cells = [CellValue::Error("#DIV/0!".into()), Boolean(true)];
    let (r, c) = pair(f, f.normal, &cells);
    let check = |actual: &Capture<'_>| compare_normal(&p, f, &r, actual);
    assert_eq!(
        check(&Capture {
            read_only: ReadOnlyOpen::Refused,
            ..c
        })?,
        ReadOnlyDifference
    );
    let mut changed = c;
    changed.incremental = Grid {
        rows: 1,
        columns: 2,
        cells: &cells,
    };
    assert_eq!(check(&changed)?, IncrementalDifference);
    let other_error = [CellValue::Error("#N/A".into()), Boolean(true)];
    changed = c;
    changed.full.cells = &other_error;
    assert_eq!(check(&changed)?, FullDifference);
    let text = [Text("#DIV/0!".into()), Boolean(true)];
    changed = c;
    changed.reopened.cells = &text;
    assert_eq!(check(&changed)?, ReopenDifference);
    let mut stale = r;
    stale.reopened = changed.reopened;
    assert_eq!(
        compare_normal(&p, f, &stale, &changed)?,
        InconsistentRecalculation
    );
    Ok(())
}

#[test]
fn dates_do_not_inherit_numeric_tolerance() -> Result<(), Box<dyn std::error::Error>> {
    let first = CellValue::Date(ExcelDate::from_serial(45000.0)?);
    let second = CellValue::Date(ExcelDate::from_serial(45001.0)?);
    let cells = [first];
    let different = [second];
    let grid = Grid {
        rows: 1,
        columns: 1,
        cells: &cells,
    };
    let tolerance = Some(Tolerance {
        absolute: 2.0,
        relative: 0.0,
    });
    for values in [&different, &[Number(45000.0)]] {
        assert_eq!(
            grid.matches(
                Grid {
                    cells: values,
                    ..grid
                },
                tolerance
            ),
            Ok(false)
        );
    }
    Ok(())
}

#[test]
fn numeric_policy_is_frozen_and_nonfinite_values_always_fail() -> Result<(), Error> {
    let mut f = delta();
    let cells = [Number(100.0), Number(0.0)];
    let (r, c) = pair(f, f.normal, &cells);
    f.tolerance = None;
    assert_eq!(
        compare_normal(&plan(&[f])?, f, &r, &c),
        Err(Error::MissingTolerance)
    );
    for (absolute, relative) in [
        (-1.0, 0.0),
        (0.0, f64::NAN),
        (f64::INFINITY, 0.0),
        (0.0, 1.0),
    ] {
        f.tolerance = Some(Tolerance { absolute, relative });
        assert_eq!(plan(&[f]).err(), Some(Error::InvalidTolerance));
    }
    f.tolerance = Some(Tolerance {
        absolute: 0.01,
        relative: 0.001,
    });
    let p = plan(&[f])?;
    let within = [Number(100.09), Number(0.009)];
    let (_, close) = pair(f, f.normal, &within);
    assert_eq!(compare_normal(&p, f, &r, &close)?, SyntheticMatch);
    let outside = [Number(100.2), Number(0.009)];
    let (_, far) = pair(f, f.normal, &outside);
    assert_eq!(compare_normal(&p, f, &r, &far)?, IncrementalDifference);
    for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let invalid = [Number(value), Number(0.0)];
        let mut bad = c;
        bad.read_only = ReadOnlyOpen::Refused;
        bad.reopened.cells = &invalid;
        assert_eq!(compare_normal(&p, f, &r, &bad), Err(Error::NonFinite));
    }
    let high = [Number(f64::MAX)];
    let low = [Number(f64::MIN)];
    let (max, _) = pair(f, f.normal, &high);
    let (_, min) = pair(f, f.normal, &low);
    assert_eq!(compare_normal(&p, f, &max, &min), Err(Error::NonFinite));
    Ok(())
}

#[test]
fn enforce_limits_before_iteration_and_reject_malformed_grids() -> Result<(), Error> {
    let f = delta();
    assert_eq!(plan(&vec![f; MAX_FIXTURES + 1]).err(), Some(Error::Limit));
    let p = plan(&[f])?;
    let long = "a".repeat(MAX_LABEL_BYTES + 1);
    assert_eq!(
        p.review(SCOPE, f.target, &long, Case::Normal, None),
        Err(Error::UnknownName)
    );
    let cells = [Boolean(true)];
    let (r, mut c) = pair(f, f.normal, &cells);
    c.full.rows = usize::MAX;
    c.full.columns = 2;
    assert_eq!(compare_normal(&p, f, &r, &c), Err(Error::InvalidGrid));
    for (cells, error) in [
        (vec![], Error::InvalidGrid),
        (vec![Boolean(true); MAX_CELLS + 1], Error::Limit),
        (vec![Text("x".repeat(MAX_TEXT_BYTES + 1))], Error::Limit),
        (
            vec![CellValue::Error("#INVALID!".into())],
            Error::InvalidGrid,
        ),
    ] {
        let (_, bad) = pair(f, f.normal, &cells);
        assert_eq!(compare_normal(&p, f, &r, &bad), Err(error));
    }
    Ok(())
}
