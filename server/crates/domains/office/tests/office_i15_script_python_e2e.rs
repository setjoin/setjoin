//! I15 (#1052) reviews synthetic workbook observations without executing automation.

use std::num::NonZeroU64;

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office::{
    xlsx_automation_review::{
        review, Approval, Behavior, Capture, Differences, Error, Finding, Kind, Output, Path,
        Pending, Probe, Requirement, Review, Run, Sample, Scope, Trigger,
    },
    xlsx_external_refresh::WorkbookOrigin,
    xlsx_m365_compat::Environment,
};

fn id(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).expect("positive fixture ID")
}

fn trial<'a>(kind: Kind, requirement: Requirement) -> (Approval<'a>, Capture<'a>, Capture<'a>) {
    let sample = Sample {
        scope: Scope {
            actor: ActorId::new(21).expect("actor"),
            origin: WorkbookOrigin {
                tenant_id: id(22),
                space: SpaceId::new(23).expect("space"),
                file: NodeId::new(24).expect("workbook"),
                version: VersionId::new(25).expect("revision"),
            },
            item_id: id(26),
            kind,
            requirement,
        },
        sample_id: id(27),
        workbook_sha256: Digest([1; 32]),
        steps_sha256: Digest([2; 32]),
        environment: Environment {
            role: "editor",
            language: "en",
            region: "GB",
            settings: "automatic calculation",
        },
    };
    let approval = Approval {
        sample,
        reference: Run {
            copy_id: id(28),
            build: "reference-1",
        },
        candidate: Run {
            copy_id: id(29),
            build: "candidate-2",
        },
        service_available: false,
    };
    let capture = |run| Capture {
        sample,
        run,
        behavior: Behavior {
            trigger: match kind {
                Kind::Script => Trigger::CellChange,
                Kind::CloudConnector => Trigger::Schedule,
                Kind::Python => Trigger::Recalculate,
            },
            inputs_sha256: Digest([3; 32]),
            output: Output::Number(12.5),
            retry_delays_ms: &[],
            offline: Probe::Cached(Digest([4; 32])),
            replay: Probe::Denied,
            revoked: Probe::Denied,
            sent_data: false,
            acquired_system_access: false,
        },
    };
    let reference = capture(approval.reference);
    let candidate = capture(approval.candidate);
    (approval, reference, candidate)
}

fn compare(
    approval: &Approval<'_>,
    reference: &Capture<'_>,
    candidate: &Capture<'_>,
) -> Result<Finding, Error> {
    review(
        approval.sample.scope,
        Some(approval),
        Some((reference, candidate)),
    )
    .map(|report| report.finding)
}

#[test]
fn script_approval_pins_the_calculation_settings_before_comparing_triggers() {
    let (mut approval, mut reference, mut candidate) =
        trial(Kind::Script, Requirement::WorkbookOnly);
    let scope = approval.sample.scope;
    assert_eq!(
        review(scope, None, Some((&reference, &candidate))),
        Ok(Review {
            item_id: id(26),
            sample_id: None,
            kind: Kind::Script,
            path: Path::WorkbookOnly,
            finding: Finding::KeepOriginal(Pending::NoApproval),
        })
    );
    approval.sample.environment.settings = "manual calculation";
    reference.sample = approval.sample;
    candidate.behavior.trigger = Trigger::Manual;
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Err(Error::WrongCapture)
    );
    candidate.sample = approval.sample;
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Ok(Finding::Differences(Differences {
            trigger: true,
            ..Differences::default()
        }))
    );
    candidate.behavior.trigger = Trigger::CellChange;
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Ok(Finding::LocalEquivalent)
    );
    candidate.behavior.sent_data = true;
    compare(&approval, &reference, &candidate).expect_err("workbook script transferred data");
}

#[test]
fn matching_captures_cannot_override_an_unsupported_processing_path() {
    for (kind, requirement) in [
        (Kind::Script, Requirement::SystemAccess),
        (Kind::CloudConnector, Requirement::WorkbookOnly),
        (Kind::Python, Requirement::WorkbookUpload),
        (Kind::Python, Requirement::Unknown),
    ] {
        let (mut approval, reference, candidate) = trial(kind, requirement);
        approval.service_available = true;
        assert_eq!(
            review(
                approval.sample.scope,
                Some(&approval),
                Some((&reference, &candidate))
            ),
            Ok(Review {
                item_id: id(26),
                sample_id: Some(id(27)),
                kind,
                path: Path::Unsupported,
                finding: Finding::KeepOriginal(Pending::Unsupported),
            })
        );
    }
}

#[test]
fn connector_service_change_requires_fresh_approval_and_both_captures() {
    let (mut approval, mut reference, mut candidate) =
        trial(Kind::CloudConnector, Requirement::CloudService(id(30)));
    let mut scope = approval.sample.scope;
    scope.requirement = Requirement::CloudService(id(31));
    assert_eq!(
        review(scope, Some(&approval), None),
        Err(Error::ScopeMismatch)
    );
    approval.sample.scope = scope;
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Ok(Finding::KeepOriginal(Pending::ServiceUnavailable))
    );
    approval.service_available = true;
    assert_eq!(
        review(scope, Some(&approval), None)
            .expect("pending evidence")
            .finding,
        Finding::KeepOriginal(Pending::MissingCapture)
    );
    let stale = reference.sample;
    reference.sample = approval.sample;
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Err(Error::ScopeMismatch)
    );
    candidate.sample = approval.sample;
    reference.sample = stale;
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Err(Error::ScopeMismatch)
    );
    reference.sample = approval.sample;
    assert_eq!(
        review(scope, Some(&approval), Some((&reference, &candidate))),
        Ok(Review {
            item_id: id(26),
            sample_id: Some(id(27)),
            kind: Kind::CloudConnector,
            path: Path::CloudRequired(id(31)),
            finding: Finding::CloudSampleMatch,
        })
    );
    candidate.behavior.revoked = candidate.behavior.offline;
    compare(&approval, &reference, &candidate).expect_err("revocation forbids cached data");
}

#[test]
fn connector_retry_count_and_individual_delays_have_inclusive_limits() {
    let (mut approval, mut reference, mut candidate) =
        trial(Kind::CloudConnector, Requirement::CloudService(id(30)));
    approval.service_available = true;
    reference.behavior.retry_delays_ms = &[300_000; 8];
    candidate.behavior = reference.behavior;
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Ok(Finding::CloudSampleMatch)
    );
    candidate.behavior.retry_delays_ms = &[300_000; 7];
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Ok(Finding::Differences(Differences {
            retries: true,
            ..Differences::default()
        }))
    );
    for delays in [&[0; 9][..], &[0, 300_001, 0][..]] {
        candidate.behavior.retry_delays_ms = delays;
        assert_eq!(
            compare(&approval, &reference, &candidate),
            Err(Error::InvalidBehavior)
        );
    }
}

#[test]
fn python_build_limit_counts_utf8_bytes_on_both_registered_copies() {
    let limit = "é".repeat(64);
    let over = format!("{limit}x");
    let (mut approval, mut reference, mut candidate) =
        trial(Kind::Python, Requirement::WorkbookOnly);
    approval.reference.build = &limit;
    reference.run = approval.reference;
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Ok(Finding::LocalEquivalent)
    );
    approval.reference.build = &over;
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Err(Error::InvalidSample)
    );
    approval.reference = reference.run;
    approval.candidate.build = &over;
    candidate.run = approval.candidate;
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Err(Error::InvalidSample)
    );
}

#[test]
fn python_accepts_finite_extremes_for_both_live_and_offline_results() {
    let (approval, mut reference, mut candidate) = trial(Kind::Python, Requirement::WorkbookOnly);
    for output in [Output::Number(f64::MIN), Output::Number(f64::MAX)] {
        reference.behavior.output = output;
        reference.behavior.offline = Probe::Computed(output);
        candidate.behavior = reference.behavior;
        assert_eq!(
            compare(&approval, &reference, &candidate),
            Ok(Finding::LocalEquivalent)
        );
    }
}

#[test]
fn python_distinguishes_table_text_and_error_results_with_the_same_digest() {
    let (approval, mut reference, mut candidate) = trial(Kind::Python, Requirement::WorkbookOnly);
    let digest = Digest([5; 32]);
    reference.behavior.output = Output::Table(digest);
    reference.behavior.offline = Probe::Computed(Output::Table(digest));
    candidate.behavior.output = Output::Text(digest);
    candidate.behavior.offline = Probe::Computed(Output::Error(digest));
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Ok(Finding::Differences(Differences {
            output: true,
            offline: true,
            ..Differences::default()
        }))
    );
}

#[test]
fn python_rejects_malformed_results_in_either_run_and_in_offline_calculations() {
    let (approval, mut reference, mut candidate) = trial(Kind::Python, Requirement::WorkbookOnly);
    let valid = reference.behavior;
    let empty = Digest([0; 32]);
    for output in [
        Output::Number(f64::NAN),
        Output::Number(f64::INFINITY),
        Output::Number(f64::NEG_INFINITY),
        Output::Text(empty),
        Output::Table(empty),
        Output::Error(empty),
    ] {
        reference.behavior.output = output;
        candidate.behavior = valid;
        assert_eq!(
            compare(&approval, &reference, &candidate),
            Err(Error::InvalidBehavior)
        );
        reference.behavior = valid;
        candidate.behavior.output = output;
        assert_eq!(
            compare(&approval, &reference, &candidate),
            Err(Error::InvalidBehavior)
        );
        candidate.behavior = valid;
        candidate.behavior.offline = Probe::Computed(output);
        compare(&approval, &reference, &candidate).expect_err("invalid offline result");
    }
}

#[test]
fn cloud_python_can_reuse_cached_results_but_cannot_recalculate_offline_or_on_replay() {
    let (mut approval, mut reference, mut candidate) =
        trial(Kind::Python, Requirement::CloudService(id(32)));
    approval.service_available = true;
    reference.behavior.replay = reference.behavior.offline;
    candidate.behavior = reference.behavior;
    assert_eq!(
        compare(&approval, &reference, &candidate),
        Ok(Finding::CloudSampleMatch)
    );
    let computed = Probe::Computed(reference.behavior.output);
    candidate.behavior.offline = computed;
    compare(&approval, &reference, &candidate).expect_err("cloud calculation while offline");
    candidate.behavior = reference.behavior;
    candidate.behavior.replay = computed;
    compare(&approval, &reference, &candidate).expect_err("replay must not recompute");
}
