//! Exercise ARCH-048 admission and compatibility recommendations with synthetic evidence.

use setjoin_office::{
    craft_sidecar_catalog::{
        lookup, validate_candidate, validate_catalog, CraftAdmissionError,
        CraftAppTier::{CoreOfficeEngine, OperatorDesktopOnly, ThirdPartySidecar},
        CraftLicense, CraftSidecarAppEntry, CRAFT_SIDECAR_CATALOG,
    },
    office_compat_oracle::{
        evaluate_gradient, EngineRun,
        FallbackDecision::{BlockedIncomplete, KeepCurrent, PromoteCandidate, RollbackToBaseline},
        FixtureDimension::{self, FormulaValues, RoundTripXmlLossless, SlideTransitions},
        FixtureKey, GoldenCapture, InvalidGradient, Metrics, ModuleRun, Office2024Ltsc, OfficeApp,
        OfficeApp::{GridSet, SlideSet, WordSet},
        GRADIENT,
    },
    sidecar_admin_policy::{
        ArtifactPin, ArtifactQualification, BundledAsset, PolicyError, ResolvedDependency,
        SidecarAdminEntry, SidecarAdminPolicy,
    },
};

const DUAL: &str = "MIT OR Apache-2.0";
const BASE: &str = "0123456789abcdef0123456789abcdef01234567";
const NEXT: &str = "abcdef0123456789abcdef0123456789abcdef01";
const ARCHIVE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn release(app: &CraftSidecarAppEntry) -> (ArtifactPin<'static>, ArtifactQualification<'static>) {
    let pin = ArtifactPin {
        app_id: app.id,
        upstream_commit_sha: NEXT,
        source_archive_sha256: ARCHIVE,
    };
    let evidence = ArtifactQualification {
        app_id: app.id,
        repo_name: app.repo,
        artifact_kind: app.tier,
        upstream_commit_sha: NEXT,
        source_archive_sha256: ARCHIVE,
        declared_spdx: DUAL,
        mit_license_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        apache_license_sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        resolved_dependencies: vec![ResolvedDependency {
            name: "codec",
            spdx: "MIT",
            classes: &[],
        }],
        bundled_assets: vec![BundledAsset {
            name: "icon.svg",
            provenance: "upstream artwork",
            spdx: "Apache-2.0 OR MIT",
        }],
    };
    (pin, evidence)
}

fn status<'a>(policy: &'a SidecarAdminPolicy, id: &str) -> &'a SidecarAdminEntry {
    policy
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.app_id == id)
        .expect("catalog app missing from admin snapshot")
}

#[test]
fn all_twenty_registrations_start_and_stay_off_after_qualification() {
    let mut policy = SidecarAdminPolicy::default_off();
    assert_eq!(validate_catalog(CRAFT_SIDECAR_CATALOG), Ok(()));
    assert_eq!(CRAFT_SIDECAR_CATALOG.len(), 20);
    assert_eq!(policy.snapshot().entries.len(), 20);

    for app in CRAFT_SIDECAR_CATALOG {
        let id = app.id;
        let tier = match id {
            "wordcraft" | "gridcraft" | "deckcraft" | "pdfcraft" => CoreOfficeEngine,
            "photocraft" | "filmcraft" | "lightcraft" | "vectorcraft" | "effectcraft"
            | "cadcraft" | "figcraft" | "designcraft" | "soundcraft" | "texturecraft"
            | "anicraft" | "materialcraft" | "loopcraft" | "stencilcraft" | "fontcraft" => {
                ThirdPartySidecar
            }
            "boxcraft" => OperatorDesktopOnly,
            _ => panic!("unexpected catalog app {id}"),
        };
        assert_eq!(app.tier, tier, "{id}");
        assert_eq!(app.license, CraftLicense::MitOrApache2, "{id}");
        assert!(!app.default_enabled, "{id}");
        assert_eq!(app.sidecar_allowed_in_server, id != "boxcraft", "{id}");
        assert_eq!(
            validate_candidate(id, app.license, tier, true, app.sidecar_allowed_in_server),
            Err(CraftAdmissionError::MustDefaultOff),
            "{id}"
        );
        let initial = SidecarAdminEntry {
            app_id: id,
            repo_name: app.repo,
            license: DUAL,
            tier,
            server_eligible: app.sidecar_allowed_in_server,
            enabled: false,
            forbidden_dependencies: None,
            qualification: Err(PolicyError::MissingQualification),
        };
        assert_eq!(status(&policy, id), &initial);
        let (pin, evidence) = release(app);
        let decision = policy.evaluate_activation_request(pin, Some(&evidence));
        if id == "boxcraft" {
            assert_eq!(decision, Err(PolicyError::DesktopOnly));
        } else {
            assert_eq!(decision, Ok(()), "{id}");
        }
        assert_eq!(
            status(&policy, id),
            &SidecarAdminEntry {
                forbidden_dependencies: Some(false),
                qualification: Ok(()),
                ..initial
            }
        );
    }
    assert!(policy.snapshot().entries.iter().all(|entry| !entry.enabled));
}

#[test]
fn boxcraft_cannot_be_promoted_by_claiming_a_server_tier() {
    let app = lookup("boxcraft").expect("desktop registration");
    let (pin, mut evidence) = release(app);
    let mut policy = SidecarAdminPolicy::default_off();
    for tier in [OperatorDesktopOnly, CoreOfficeEngine, ThirdPartySidecar] {
        assert_eq!(
            validate_candidate(app.id, app.license, tier, false, true),
            Err(CraftAdmissionError::ServerSidecarForbidden)
        );
        evidence.artifact_kind = tier;
        assert_eq!(
            policy.evaluate_activation_request(pin, Some(&evidence)),
            Err(PolicyError::DesktopOnly)
        );
        let entry = status(&policy, app.id);
        assert!(!entry.server_eligible && !entry.enabled);
        if tier != OperatorDesktopOnly {
            assert_eq!(entry.qualification, Err(PolicyError::WrongArtifact));
        }
    }
}

#[test]
fn catalog_and_release_require_the_exact_dual_license() {
    let mut policy = SidecarAdminPolicy::default_off();
    for app in CRAFT_SIDECAR_CATALOG {
        for license in [CraftLicense::Apache2Only, CraftLicense::Agpl3Only] {
            assert_eq!(
                validate_catalog(&[CraftSidecarAppEntry { license, ..*app }]),
                Err(CraftAdmissionError::DisallowedLicense),
                "{} {license:?}",
                app.id
            );
        }
        let (pin, mut evidence) = release(app);
        for spdx in [
            "MIT",
            "Apache-2.0",
            "Apache-2.0 OR MIT",
            "AGPL-3.0-only",
            "MIT OR GPL-3.0-only",
            "",
        ] {
            evidence.declared_spdx = spdx;
            let decision = policy.evaluate_activation_request(pin, Some(&evidence));
            let entry = status(&policy, app.id);
            assert_eq!(
                entry.qualification,
                Err(PolicyError::DisallowedLicense),
                "{} {spdx:?}",
                app.id
            );
            let expected = if app.id == "boxcraft" {
                PolicyError::DesktopOnly
            } else {
                PolicyError::DisallowedLicense
            };
            assert_eq!(decision, Err(expected), "{} {spdx:?}", app.id);
            assert!(!entry.enabled);
        }
    }
}

#[test]
fn a_dual_license_label_cannot_admit_an_excluded_app() {
    let id = "tokencraft";
    assert_eq!(lookup(id), None);
    assert_eq!(
        validate_candidate(
            id,
            CraftLicense::MitOrApache2,
            ThirdPartySidecar,
            false,
            true
        ),
        Err(CraftAdmissionError::DisallowedLicense)
    );
    let (mut pin, mut evidence) = release(lookup("photocraft").expect("third-party registration"));
    pin.app_id = id;
    evidence.app_id = id;
    evidence.repo_name = "storytold/tokencraft";
    let mut policy = SidecarAdminPolicy::default_off();
    assert_eq!(
        policy.evaluate_activation_request(pin, Some(&evidence)),
        Err(PolicyError::UnregisteredApp)
    );
    assert_eq!(
        policy.snapshot(),
        SidecarAdminPolicy::default_off().snapshot()
    );
}

#[test]
fn dependency_and_asset_checks_replace_a_previous_pass() {
    let app = lookup("photocraft").expect("third-party registration");
    let (pin, mut evidence) = release(app);
    let mut policy = SidecarAdminPolicy::default_off();
    for allowed in ["MIT", DUAL, "Apache-2.0 OR MIT"] {
        evidence.resolved_dependencies[0].spdx = allowed;
        evidence.bundled_assets[0].spdx = allowed;
        assert_eq!(
            policy.evaluate_activation_request(pin, Some(&evidence)),
            Ok(())
        );
    }
    for spdx in ["Apache-2.0", "MIT OR GPL-3.0-only", ""] {
        evidence.resolved_dependencies[0].spdx = spdx;
        assert_eq!(
            policy.evaluate_activation_request(pin, Some(&evidence)),
            Err(PolicyError::ForbiddenDependency)
        );
        assert_eq!(status(&policy, app.id).forbidden_dependencies, Some(true));
        evidence.resolved_dependencies[0].spdx = DUAL;
        evidence.bundled_assets[0].spdx = spdx;
        assert_eq!(
            policy.evaluate_activation_request(pin, Some(&evidence)),
            Err(PolicyError::InvalidAsset)
        );
        assert_eq!(status(&policy, app.id).forbidden_dependencies, Some(false));
        evidence.bundled_assets[0].spdx = DUAL;
    }
    assert_eq!(
        policy.evaluate_activation_request(pin, None),
        Err(PolicyError::MissingQualification)
    );
    assert_eq!(
        policy.snapshot(),
        SidecarAdminPolicy::default_off().snapshot()
    );
}

const CLEAN: Metrics = Metrics {
    critical_failures: 0,
    untested_fixtures: 0,
    regressed_fixtures: 0,
};

fn key(dimension: FixtureDimension) -> FixtureKey<'static> {
    FixtureKey {
        dimension,
        fixture_sha256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    }
}

fn run(app: OfficeApp) -> ModuleRun<'static> {
    let mut golden = Office2024Ltsc {
        ltsc_build_id: "16.0.17932.20114",
        fixtures: Default::default(),
    };
    let mut baseline = EngineRun {
        engine_commit_sha: BASE,
        fixtures: Default::default(),
    };
    for &dimension in app.required_dimensions() {
        let capture = GoldenCapture {
            checks: &["42", "7"],
            critical: false,
        };
        golden.fixtures.insert(key(dimension), capture);
        baseline.fixtures.insert(key(dimension), capture.checks);
    }
    let candidate = EngineRun {
        engine_commit_sha: NEXT,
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
fn oracle_recommendations_leave_pinned_engines_off() -> Result<(), InvalidGradient> {
    assert_eq!(GRADIENT, [WordSet, SlideSet, GridSet]);
    assert_eq!(
        GRADIENT.map(OfficeApp::engine_id),
        ["wordcraft", "deckcraft", "gridcraft"]
    );
    let mut policy = SidecarAdminPolicy::default_off();
    let mut runs = GRADIENT.map(run);
    runs[0].baseline.engine_commit_sha = NEXT;
    for module in &runs {
        let app = lookup(module.app.engine_id()).expect("registered Office engine");
        assert_eq!(app.tier, CoreOfficeEngine);
        let (pin, mut evidence) = release(app);
        evidence.upstream_commit_sha = module.candidate.engine_commit_sha;
        assert_eq!(
            policy.evaluate_activation_request(pin, Some(&evidence)),
            Ok(())
        );
    }
    let reports = evaluate_gradient(&runs)?;
    assert_eq!(reports.len(), runs.len());
    for (report, module) in reports.iter().zip(&runs) {
        assert_eq!(report.app, module.app);
        assert_eq!(report.metrics, Some(CLEAN));
        let entry = status(&policy, report.app.engine_id());
        assert_eq!(entry.qualification, Ok(()));
        assert!(!entry.enabled);
    }
    assert_eq!(reports[0].decision, KeepCurrent);
    assert_eq!(reports[1].decision, PromoteCandidate);
    assert_eq!(reports[2].decision, PromoteCandidate);

    // A fidelity pass cannot qualify a release with a different pinned revision.
    let app = lookup(reports[1].app.engine_id()).expect("registered SlideSet engine");
    let (pin, evidence) = release(app);
    let stale = ArtifactPin {
        upstream_commit_sha: BASE,
        ..pin
    };
    assert_eq!(
        policy.evaluate_activation_request(stale, Some(&evidence)),
        Err(PolicyError::InvalidCommit)
    );
    assert_eq!(
        status(&policy, app.id).qualification,
        Err(PolicyError::InvalidCommit)
    );
    assert!(policy.snapshot().entries.iter().all(|entry| !entry.enabled));
    Ok(())
}

#[test]
fn only_nonempty_ordered_prefixes_can_be_evaluated() -> Result<(), InvalidGradient> {
    let runs = GRADIENT.map(run);
    for len in 1..=runs.len() {
        assert_eq!(evaluate_gradient(&runs[..len])?.len(), len);
    }
    assert_eq!(evaluate_gradient(&[]), Err(InvalidGradient));
    assert_eq!(evaluate_gradient(&runs[1..]), Err(InvalidGradient));
    assert_eq!(
        evaluate_gradient(&[run(WordSet), run(GridSet)]),
        Err(InvalidGradient)
    );
    assert_eq!(
        evaluate_gradient(&[run(WordSet), run(WordSet)]),
        Err(InvalidGradient)
    );
    Ok(())
}

#[test]
fn a_failed_stage_blocks_only_its_successors() -> Result<(), InvalidGradient> {
    let check = |runs: &[ModuleRun<'_>], decision, metrics| {
        let reports = evaluate_gradient(runs)?;
        assert_eq!(reports[0].decision, PromoteCandidate);
        assert_eq!(reports[0].metrics, Some(CLEAN));
        assert_eq!(reports[1].decision, decision);
        assert_eq!(reports[1].metrics, metrics);
        assert_eq!(reports[2].decision, BlockedIncomplete);
        assert_eq!(reports[2].metrics, None);
        Ok::<(), InvalidGradient>(())
    };
    let mut runs = GRADIENT.map(run);
    let transition = key(SlideTransitions);
    assert!(runs[1].candidate.fixtures.remove(&transition).is_some());
    let incomplete = Metrics {
        untested_fixtures: 1,
        ..CLEAN
    };
    check(&runs, BlockedIncomplete, Some(incomplete))?;

    runs[1].candidate.fixtures.insert(transition, &["42", "8"]);
    let regression = Metrics {
        regressed_fixtures: 1,
        ..CLEAN
    };
    check(&runs, RollbackToBaseline, Some(regression))?;

    runs[1].golden = None;
    check(&runs, BlockedIncomplete, None)
}

#[test]
fn tied_formula_and_xml_errors_force_rollback() -> Result<(), InvalidGradient> {
    for dimension in [FormulaValues, RoundTripXmlLossless] {
        let mut runs = GRADIENT.map(run);
        let fixture = key(dimension);
        let wrong: &[&str] = &["42", "8"];
        assert!(runs[2].baseline.fixtures.insert(fixture, wrong).is_some());
        runs[2].candidate.fixtures.insert(fixture, wrong);
        let report = evaluate_gradient(&runs)?[2];
        assert_eq!(report.decision, RollbackToBaseline, "{dimension:?}");
        assert_eq!(
            report.metrics,
            Some(Metrics {
                critical_failures: 1,
                ..CLEAN
            })
        );
    }
    Ok(())
}
