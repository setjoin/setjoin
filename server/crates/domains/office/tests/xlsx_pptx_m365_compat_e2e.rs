//! Synthetic Office captures. M365 warnings stay separate from LTSC qualification.

use setjoin_contracts::ids::{Digest, NodeId, VersionId};
use setjoin_office::{
    office_compat_oracle::{
        evaluate_gradient, EngineRun, FallbackDecision, FixtureDimension, FixtureKey,
        GoldenCapture, Metrics, ModuleRun, Office2024Ltsc, OfficeApp, GRADIENT,
    },
    pptx_coauthor_policy::DeckScope,
    pptx_compat_365 as pptx, xlsx_m365_compat as xlsx,
    xlsx_web_func_policy::{FormulaError, WebFunctionPolicy},
};
use setjoin_presentation_format::compat_365::{DeltaGroup, Effect, Operation, M365};
use setjoin_spreadsheet::{
    compat_365::{LTSC_2024, MICROSOFT_365},
    CellValue,
};

const SCOPE: xlsx::Scope = xlsx::Scope {
    tenant_id: 1,
    run_id: 7,
};
const CANDIDATE: &str = "grid-candidate";

fn fixture(target: &'static str, spelling: &'static str) -> xlsx::Fixture<'static> {
    let sample = |id: u8| xlsx::Sample {
        input: xlsx::Input {
            sample_id: u64::from(id),
            workbook_sha256: [id; 32],
            steps_sha256: [9; 32],
        },
        reference_copy: u64::from(id),
        candidate_copy: u64::from(id) + 10,
    };
    xlsx::Fixture {
        scope: SCOPE,
        target,
        spelling,
        tolerance: Some(xlsx::Tolerance {
            absolute: 0.0,
            relative: 0.0,
        }),
        normal: sample(1),
        boundary: sample(2),
        error_input: sample(3),
    }
}

fn workbook_plan(f: xlsx::Fixture<'static>) -> Result<xlsx::Plan<'static>, xlsx::Error> {
    xlsx::Plan::load(SCOPE, LTSC_2024.build, MICROSOFT_365.build, CANDIDATE, &[f])
}

fn capture<'a>(
    input: xlsx::Input,
    build: &'static str,
    copy_id: u64,
    cells: &'a [CellValue],
) -> xlsx::Capture<'a> {
    let grid = xlsx::Grid {
        rows: cells.len(),
        columns: 1,
        cells,
    };
    xlsx::Capture {
        scope: SCOPE,
        build,
        copy_id,
        input,
        environment: xlsx::Environment {
            role: "editor",
            language: "en",
            region: "US",
            settings: "automatic",
        },
        read_only: xlsx::ReadOnlyOpen::Cached,
        incremental: grid,
        full: grid,
        reopened: grid,
    }
}

#[test]
fn m365_offline_service_warning_survives_a_matching_error_capture() -> Result<(), xlsx::Error> {
    use xlsx::{Case, Classification, LocalResult, PendingNative};

    let f = fixture(MICROSOFT_365.build, "_xlfn.STOCKHISTORY");
    let plan = workbook_plan(f)?;
    let review = |captures| {
        plan.review(
            SCOPE,
            f.target,
            "_xlfn.stockhistory",
            Case::Normal,
            captures,
        )
    };
    assert_eq!(review(None)?.local, LocalResult::MissingCapture);

    let denial = WebFunctionPolicy::default()
        .verify(f.spelling, &["SYNTH", "43000"])
        .expect_err("no stock data provider configured");
    assert_eq!(denial, FormulaError::Blocked);
    let sample = f.normal;
    let expected = [CellValue::Error("#BLOCKED!".into())];
    let actual = [CellValue::Error(denial.as_str().into())];
    let reference = capture(sample.input, f.target, sample.reference_copy, &expected);
    let candidate = capture(sample.input, CANDIDATE, sample.candidate_copy, &actual);
    let matched = review(Some((&reference, &candidate)))?;
    assert_eq!(matched.local, LocalResult::SyntheticMatch);
    assert_eq!(matched.pending, PendingNative::Microsoft365);
    assert_eq!(matched.entry.name, "STOCKHISTORY");
    assert_eq!(matched.entry.class, Classification::AddedIn365);
    assert_eq!(
        matched.entry.requires.service,
        Some("Connected stock data provider with market coverage")
    );
    assert!(matched.entry.boundary.contains(denial.as_str()));

    let stale = [CellValue::Number(42.0)];
    let mut cached = candidate;
    cached.reopened.cells = &stale;
    let warning = review(Some((&reference, &cached)))?;
    assert_eq!(warning.local, LocalResult::ReopenDifference);
    assert_eq!(warning.pending, PendingNative::Microsoft365);
    assert_eq!(warning.input, Some(sample.input));
    let refused = xlsx::Capture {
        read_only: xlsx::ReadOnlyOpen::Refused,
        ..cached
    };
    assert_eq!(
        review(Some((&reference, &refused)))?.local,
        LocalResult::ReadOnlyDifference
    );
    assert_eq!(
        review(Some((&reference, &reference))),
        Err(xlsx::Error::WrongCapture)
    );

    let preview = fixture(f.target, "FORMATNUMBER");
    let row = plan.review(SCOPE, f.target, preview.spelling, Case::Normal, None)?;
    assert_eq!(row.local, LocalResult::MissingSample);
    assert_eq!(row.pending, PendingNative::SeparatePreview);
    assert_eq!(
        workbook_plan(preview).err(),
        Some(xlsx::Error::PreviewRequiresSeparateBuild)
    );
    Ok(())
}

const LTSC_BUILD: &str = "16.0.17932.20114";
const CLEAN: Metrics = Metrics {
    critical_failures: 0,
    regressed_fixtures: 0,
    untested_fixtures: 0,
};

fn key(dimension: FixtureDimension) -> FixtureKey<'static> {
    FixtureKey {
        dimension,
        fixture_sha256: "0101010101010101010101010101010101010101010101010101010101010101",
    }
}

// One synthetic document per app. Hold unrelated dimensions constant.
fn module<'a>(app: OfficeApp) -> ModuleRun<'a> {
    let mut golden = Office2024Ltsc {
        ltsc_build_id: LTSC_BUILD,
        fixtures: Default::default(),
    };
    let mut baseline = EngineRun {
        engine_commit_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        fixtures: Default::default(),
    };
    for &dimension in app.required_dimensions() {
        let checks: &[&str] = match dimension {
            FixtureDimension::SlideTransitions => &["duration"],
            FixtureDimension::FormulaValues => &["4"],
            _ => &["unchanged"],
        };
        golden.fixtures.insert(
            key(dimension),
            GoldenCapture {
                checks,
                critical: false,
            },
        );
        baseline.fixtures.insert(key(dimension), checks);
    }
    let candidate = EngineRun {
        engine_commit_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        fixtures: baseline.fixtures.clone(),
    };
    ModuleRun {
        app,
        golden: Some(golden),
        baseline,
        candidate,
    }
}

#[test]
fn ltsc_formula_loss_is_critical_even_on_a_tie() -> Result<(), xlsx::Error> {
    use xlsx::{Case, Classification, LocalResult, PendingNative};

    let f = fixture(LTSC_2024.build, "XLOOKUP");
    let plan = workbook_plan(f)?;
    let delta = plan.review(SCOPE, MICROSOFT_365.build, f.spelling, Case::Normal, None)?;
    assert_eq!(delta.entry.class, Classification::ChangedBehavior);
    assert_eq!(delta.pending, PendingNative::Microsoft365);
    assert_eq!(delta.local, LocalResult::MissingSample);

    let sample = f.normal;
    let cells = [CellValue::Number(4.0)];
    let reference = capture(sample.input, f.target, sample.reference_copy, &cells);
    let lookup_error = "#N/A";
    let wrong = [CellValue::Error(lookup_error.into())];
    let mut candidate = capture(sample.input, CANDIDATE, sample.candidate_copy, &cells);
    candidate.reopened.cells = &wrong;
    let result = plan.review(
        SCOPE,
        f.target,
        f.spelling,
        Case::Normal,
        Some((&reference, &candidate)),
    )?;
    assert_eq!(result.local, LocalResult::ReopenDifference);
    assert_eq!(result.pending, PendingNative::Ltsc2024);
    assert_eq!(result.entry.class, Classification::LtscBaseline);

    let observed = [lookup_error];
    let mut runs = GRADIENT.map(module);
    let formula = key(FixtureDimension::FormulaValues);
    runs[2].baseline.fixtures.insert(formula, &observed);
    runs[2].candidate.fixtures.remove(&formula);
    let incomplete = evaluate_gradient(&runs).unwrap()[2];
    assert_eq!(incomplete.decision, FallbackDecision::BlockedIncomplete);
    assert_eq!(
        incomplete.metrics,
        Some(Metrics {
            untested_fixtures: 1,
            ..CLEAN
        })
    );

    runs[2].candidate.fixtures.insert(formula, &observed);
    let reports = evaluate_gradient(&runs).unwrap();
    assert_eq!(reports[2].decision, FallbackDecision::RollbackToBaseline);
    assert_eq!(
        reports[2].metrics,
        Some(Metrics {
            critical_failures: 1,
            ..CLEAN
        })
    );
    Ok(())
}

fn deck_plan() -> pptx::Plan<'static> {
    let scope = DeckScope {
        tenant_id: 1,
        deck_id: NodeId::new(2).unwrap(),
        source_version: VersionId::new(3).unwrap(),
    };
    pptx::Plan {
        setup: pptx::Setup {
            scope,
            sample_id: "legacy-fade",
            sample_sha256: Digest([1; 32]),
            procedure: "play-and-edit",
            role: "editor",
            language: "en",
            region: "US",
            configuration: "isolated",
            font_set: "standard",
            device: "display",
            resolution: (1920, 1080),
            fps: 60,
            scale_percent: 100,
        },
        ltsc_build: LTSC_BUILD,
        m365_build: "365-current",
        candidate_build: "deck-candidate",
        m365_inventory: M365,
    }
}

fn deck_pair<'a>(
    plan: &pptx::Plan<'a>,
    edition: pptx::Edition,
    reference: &'a [pptx::Observation<'a>],
    candidate: &'a [pptx::Observation<'a>],
) -> pptx::Pair<'a> {
    let (build, copy_id) = match edition {
        pptx::Edition::Ltsc2024 => (plan.ltsc_build, 1),
        pptx::Edition::M365 => (plan.m365_build, 3),
    };
    let reference = pptx::Capture {
        setup: plan.setup,
        edition,
        build,
        copy_id,
        deck_opened: true,
        observations: reference,
    };
    pptx::Pair {
        reference,
        candidate: pptx::Capture {
            build: plan.candidate_build,
            copy_id: copy_id + 1,
            observations: candidate,
            ..reference
        },
    }
}

#[test]
fn smooth_fade_edition_warnings_and_ltsc_rollback_are_independent() -> Result<(), pptx::Error> {
    use pptx::{Edition, Finding, Observation};

    let plan = deck_plan();
    let scope = plan.setup.scope;
    let fade = Observation {
        effect: Effect::Transition("fade", "smooth"),
        open: true,
        play: true,
        select: true,
        re_edit: Some("duration"),
        playback: Some(pptx::Playback {
            trigger_ms: 100,
            start_ms: 120,
            keyframes_sha256: Digest([2; 32]),
        }),
    };
    let modern = Observation {
        re_edit: Some("duration-and-sound"),
        ..fade
    };
    let legacy = Observation {
        effect: Effect::Media("legacy-narration"),
        select: false,
        re_edit: None,
        playback: None,
        ..fade
    };
    let ltsc = [fade];
    let current = [modern, legacy];
    let probes = [
        fade,
        Observation {
            select: true,
            ..legacy
        },
    ];
    let mut baseline = deck_pair(&plan, Edition::Ltsc2024, &ltsc, &ltsc);
    let m365 = deck_pair(&plan, Edition::M365, &current, &probes);
    let rows = pptx::review(scope, &plan, Some(baseline), Some(m365))?;
    let row = |effect| rows.iter().find(|r| r.comparison.effect == effect).unwrap();
    let transition = row(fade.effect);
    assert_eq!(transition.comparison.group(), Some(DeltaGroup::Changed));
    assert_eq!(transition.ltsc_2024, Finding::Consistent);
    assert_eq!(transition.m365, Finding::BehaviorMismatch);
    let narration = row(legacy.effect);
    assert_eq!(
        narration.comparison.group(),
        Some(DeltaGroup::LegacyPlayOnly)
    );
    assert_eq!(
        narration.m365,
        Finding::OperationMismatch(Operation::Select)
    );
    assert_eq!(narration.ltsc_2024, Finding::Pending);

    // The same candidate behavior satisfies LTSC until the re-edit mode changes.
    let mut runs = GRADIENT.map(module);
    let transitions = key(FixtureDimension::SlideTransitions);
    let observed = [baseline.candidate.observations[0].re_edit.unwrap()];
    runs[1].candidate.fixtures.insert(transitions, &observed);
    let reports = evaluate_gradient(&runs).unwrap();
    assert_eq!(reports.len(), GRADIENT.len());
    assert!(reports
        .iter()
        .all(|r| r.decision == FallbackDecision::PromoteCandidate && r.metrics == Some(CLEAN)));

    let changed = [modern];
    baseline.candidate.observations = &changed;
    let rows = pptx::review(scope, &plan, Some(baseline), None)?;
    let transition = rows
        .iter()
        .find(|r| r.comparison.effect == fade.effect)
        .unwrap();
    assert_eq!(transition.ltsc_2024, Finding::BehaviorMismatch);
    assert_eq!(transition.m365, Finding::Pending);
    let observed = [baseline.candidate.observations[0].re_edit.unwrap()];
    runs[1].candidate.fixtures.insert(transitions, &observed);
    let reports = evaluate_gradient(&runs).unwrap();
    assert_eq!(reports[0].decision, FallbackDecision::PromoteCandidate);
    assert_eq!(reports[1].decision, FallbackDecision::RollbackToBaseline);
    assert_eq!(
        reports[1].metrics,
        Some(Metrics {
            regressed_fixtures: 1,
            ..CLEAN
        })
    );
    assert_eq!(reports[2].decision, FallbackDecision::BlockedIncomplete);
    assert_eq!(reports[2].metrics, None);
    Ok(())
}
