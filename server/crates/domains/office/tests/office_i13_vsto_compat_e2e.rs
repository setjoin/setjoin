//! I13 (#1126) compares synthetic VSTO evidence. No Office host or add-in runs here.

use setjoin_contracts::ids::{ActorId, Digest};
use setjoin_office::vsto_runtime::{
    Capture, Dependency, Error, Fallback,
    Finding::{Failed, Pending, SyntheticMatch},
    Host, Isolation, Observation, Plan, Recovery, Scope, Setup,
    Step::{self, Close, DocumentOpen, Event, Initialize},
    StepReview, MAX_EVENTS,
};

const fn observed(step: Step<'static>, result: u8) -> Observation<'static> {
    Observation {
        step,
        succeeded: true,
        result_sha256: Digest([result; 32]),
    }
}

const TRACE: [Observation<'static>; 6] = [
    observed(Initialize, 1),
    observed(DocumentOpen, 2),
    observed(Event("SheetChange"), 3),
    observed(Event("SheetChange"), 4),
    observed(Event("BeforeSave"), 5),
    observed(Close, 6),
];

fn contained(fallback: Fallback<'_>) -> Isolation<'_> {
    Isolation {
        fallback,
        document_unchanged: true,
        host_usable: true,
    }
}

fn restored(baseline: u8) -> Recovery {
    Recovery {
        before_install: Digest([baseline; 32]),
        after_uninstall: Digest([baseline; 32]),
        registration_removed: true,
        clean_restart: true,
    }
}

fn trial<'a>() -> (Plan<'a>, Capture<'a>, Capture<'a>) {
    let setup = Setup {
        scope: Scope {
            tenant_id: 17,
            actor: ActorId::new(23).expect("fixture actor"),
            run_id: 41,
        },
        approval_id: "lab-review-13",
        host: Host::OriginalVsto,
        isolated_windows_office: true,
        synthetic: true,
        add_in_id: "Example.Totals",
        package_sha256: Digest([11; 32]),
        windows_build: "22631",
        dotnet_version: "4.8",
        vsto_runtime_version: "10.0.6",
        dependencies: &[
            Dependency {
                name: "Interop",
                version: "16.0",
            },
            Dependency {
                name: "Totals.Core",
                version: "2.1",
            },
        ],
        sample_id: "quarterly-totals",
        sample_sha256: Digest([12; 32]),
        procedure_sha256: Digest([13; 32]),
        role: "editor",
        language: "en-US",
        region: "US",
        configuration: "Excel-x64",
    };
    let plan = Plan {
        setup,
        reference_build: "office-baseline",
        candidate_build: "office-update",
        events: &["SheetChange", "SheetChange", "BeforeSave"],
        missing_dependency: "Totals.Core",
        restricted_capability: "Export",
    };
    let reference = Capture {
        setup,
        build: plan.reference_build,
        copy_id: 101,
        trace: Some(&TRACE),
        missing_dependency: Some(contained(Fallback::LoadBlocked("Totals.Core"))),
        restricted_capability: Some(contained(Fallback::CapabilityDenied("Export"))),
        abnormal_exit: Some(contained(Fallback::AbnormalExitContained)),
        uninstall: Some(restored(21)),
    };
    let candidate = Capture {
        build: plan.candidate_build,
        copy_id: 102,
        uninstall: Some(restored(22)),
        ..reference
    };
    (plan, reference, candidate)
}

#[test]
fn repeated_callbacks_bind_results_to_each_occurrence() -> Result<(), Error> {
    let (plan, reference, mut candidate) = trial();
    let scope = plan.setup.scope;
    let review = plan.compare(scope, Some(&reference), Some(&candidate))?;
    assert_eq!(review.scope, scope);
    assert_eq!(review.lifecycle.len(), TRACE.len());
    for (row, item) in review.lifecycle.iter().zip(TRACE) {
        assert_eq!(row.expected, Some(item.step));
        assert_eq!(row.reference, Some(item));
        assert_eq!(row.candidate, Some(item));
        assert_eq!(row.finding, SyntheticMatch);
    }
    assert_eq!(review.missing_dependency, SyntheticMatch);
    assert_eq!(review.restricted_capability, SyntheticMatch);
    assert_eq!(review.abnormal_exit, SyntheticMatch);
    assert_eq!(review.reference_uninstall, SyntheticMatch);
    assert_eq!(review.candidate_uninstall, SyntheticMatch);

    let mut swapped = TRACE;
    swapped.swap(2, 3);
    candidate.trace = Some(&swapped);
    let drift = plan.compare(scope, Some(&reference), Some(&candidate))?;
    assert_eq!(drift.lifecycle.len(), TRACE.len());
    let findings = [
        SyntheticMatch,
        SyntheticMatch,
        Failed,
        Failed,
        SyntheticMatch,
        SyntheticMatch,
    ];
    for (index, row) in drift.lifecycle.iter().enumerate() {
        assert_eq!(row.reference, Some(TRACE[index]));
        assert_eq!(row.candidate, Some(swapped[index]));
        assert_eq!(row.finding, findings[index], "step {index}");
    }
    Ok(())
}

#[test]
fn both_hosts_must_follow_the_planned_callback_order() -> Result<(), Error> {
    let (plan, mut reference, mut candidate) = trial();
    let mut early_save = TRACE;
    early_save.swap(3, 4);
    reference.trace = Some(&early_save);
    candidate.trace = Some(&early_save);
    let review = plan.compare(plan.setup.scope, Some(&reference), Some(&candidate))?;
    for index in [3, 4] {
        let row = &review.lifecycle[index];
        assert_eq!(row.expected, Some(TRACE[index].step));
        assert_eq!(row.reference, Some(early_save[index]));
        assert_eq!(row.candidate, Some(early_save[index]));
        assert_eq!(row.finding, Failed);
    }
    assert_eq!(review.lifecycle[5].finding, SyntheticMatch);
    Ok(())
}

#[test]
fn missing_close_and_callback_after_close_survive_as_separate_findings() -> Result<(), Error> {
    let (plan, mut reference, mut candidate) = trial();
    let mut extended = TRACE.to_vec();
    extended.push(observed(Event("SheetChange"), 7));
    reference.trace = Some(&TRACE[..5]);
    candidate.trace = Some(&extended);
    let review = plan.compare(plan.setup.scope, Some(&reference), Some(&candidate))?;
    assert_eq!(review.lifecycle.len(), 7);
    assert_eq!(review.lifecycle[4].finding, SyntheticMatch);
    assert_eq!(
        review.lifecycle[5..],
        [
            StepReview {
                expected: Some(Close),
                reference: None,
                candidate: Some(TRACE[5]),
                finding: Failed,
            },
            StepReview {
                expected: None,
                reference: None,
                candidate: Some(extended[6]),
                finding: Failed,
            },
        ]
    );
    Ok(())
}

#[test]
fn absent_reference_cannot_hide_failed_or_truncated_candidate_evidence() -> Result<(), Error> {
    let (plan, _, mut candidate) = trial();
    let mut partial = TRACE;
    partial[2].succeeded = false;
    candidate.trace = Some(&partial[..4]);
    candidate.missing_dependency = Some(contained(Fallback::LoadBlocked("Interop")));
    candidate.abnormal_exit = Some(contained(Fallback::Uncontained));
    let review = plan.compare(plan.setup.scope, None, Some(&candidate))?;
    assert_eq!(
        review
            .lifecycle
            .iter()
            .map(|row| row.finding)
            .collect::<Vec<_>>(),
        [Pending, Pending, Failed, Pending, Failed, Failed]
    );
    assert_eq!(review.missing_dependency, Failed);
    assert_eq!(review.restricted_capability, Pending);
    assert_eq!(review.abnormal_exit, Failed);
    assert_eq!(review.reference_uninstall, Pending);
    assert_eq!(review.candidate_uninstall, SyntheticMatch);
    Ok(())
}

#[test]
fn fault_containment_and_uninstall_are_independent_of_trace_availability() -> Result<(), Error> {
    let (plan, mut reference, mut candidate) = trial();
    reference.trace = None;
    reference.restricted_capability = Some(Isolation {
        document_unchanged: false,
        ..contained(Fallback::CapabilityDenied("Export"))
    });
    reference.uninstall = Some(Recovery {
        after_uninstall: restored(22).after_uninstall,
        ..restored(21)
    });
    candidate.missing_dependency = None;
    candidate.abnormal_exit = Some(Isolation {
        host_usable: false,
        ..contained(Fallback::AbnormalExitContained)
    });
    let review = plan.compare(plan.setup.scope, Some(&reference), Some(&candidate))?;
    assert_eq!(review.lifecycle.len(), TRACE.len());
    assert!(review.lifecycle.iter().all(|row| row.finding == Pending));
    assert_eq!(review.missing_dependency, Pending);
    assert_eq!(review.restricted_capability, Failed);
    assert_eq!(review.abnormal_exit, Failed);
    assert_eq!(review.reference_uninstall, Failed);
    assert_eq!(review.candidate_uninstall, SyntheticMatch);
    Ok(())
}

#[test]
fn matching_events_cannot_override_the_approved_environment_or_copy_identity() {
    let (plan, reference, candidate) = trial();
    let rejection = |run| {
        plan.compare(plan.setup.scope, Some(&reference), Some(&run))
            .expect_err("substituted candidate")
    };
    for host in [Host::NativeCom, Host::OfficeJs, Host::Rewrite] {
        let mut run = candidate;
        run.setup.host = host;
        assert_eq!(rejection(run), Error::IneligibleHost);
    }
    let mut run = candidate;
    run.setup.scope.run_id += 1;
    assert_eq!(rejection(run), Error::WrongScope);
    let mut run = candidate;
    run.setup.vsto_runtime_version = "10.0.7";
    assert_eq!(rejection(run), Error::InvalidSetup);
    let mut dependencies = candidate.setup.dependencies.to_vec();
    dependencies.reverse();
    let mut run = candidate;
    run.setup.dependencies = &dependencies;
    assert_eq!(rejection(run), Error::InvalidSetup);
    let mut run = candidate;
    run.build = reference.build;
    assert_eq!(rejection(run), Error::WrongBuild);
    let mut run = candidate;
    run.copy_id = reference.copy_id;
    assert_eq!(rejection(run), Error::InvalidCopy);
}

#[test]
fn malformed_lone_probes_are_rejected_before_review() {
    let (plan, reference, _) = trial();
    let mut invalid = TRACE;
    invalid[3].step = Event("Sheet Change");
    for run in [
        Capture {
            trace: Some(&invalid),
            ..reference
        },
        Capture {
            restricted_capability: Some(contained(Fallback::CapabilityDenied(""))),
            ..reference
        },
        Capture {
            uninstall: Some(restored(0)),
            ..reference
        },
    ] {
        assert_eq!(
            plan.compare(plan.setup.scope, Some(&run), None),
            Err(Error::InvalidObservation)
        );
    }
}

#[test]
fn maximum_callback_count_leaves_room_for_close_only() -> Result<(), Error> {
    let (mut plan, mut reference, mut candidate) = trial();
    let scope = plan.setup.scope;
    plan.events = &["SheetChange"; MAX_EVENTS];
    let mut trace = vec![TRACE[0], TRACE[1]];
    trace.extend([TRACE[2]; MAX_EVENTS]);
    trace.push(TRACE[5]);
    let mut extra = trace.clone();
    extra.push(TRACE[2]);
    reference.trace = Some(&trace);
    candidate.trace = Some(&trace);
    let review = plan.compare(scope, Some(&reference), Some(&candidate))?;
    assert_eq!(review.lifecycle.len(), MAX_EVENTS + 3);
    let close = &review.lifecycle[MAX_EVENTS + 2];
    assert_eq!(close.expected, Some(Close));
    assert_eq!(close.finding, SyntheticMatch);
    candidate.trace = Some(&extra);
    assert_eq!(
        plan.compare(scope, Some(&reference), Some(&candidate)),
        Err(Error::Limit)
    );
    Ok(())
}
