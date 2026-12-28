use super::*;
use Evidence::IsolatedWindowsCom as Com;
use Side::{Candidate, Reference};
use Step::*;

const HASH: Digest = Digest([7; 32]);
const OBJECT: &str = "sheet-1";
const STEPS: [Step<'static>; 10] = [
    Startup,
    Discover,
    Load,
    Command {
        id: "SetTotal",
        input: Value::Number(42.0),
    },
    Invoke {
        object: OBJECT,
        member: "Select",
        dispatch: Dispatch::Method,
        input: Value::Sha256(HASH),
    },
    Invoke {
        object: OBJECT,
        member: "Value",
        dispatch: Dispatch::PropertyPut,
        input: Value::Number(42.0),
    },
    Event {
        object: OBJECT,
        name: "Changed",
    },
    Event {
        object: OBJECT,
        name: "Recalculated",
    },
    Release { object: OBJECT },
    Unload,
];

fn plan<'a>() -> Plan<'a> {
    Plan {
        setup: Setup {
            scope: Scope {
                tenant: MailboxId::new(1).unwrap(),
                actor: ActorId::new(2).unwrap(),
                space: SpaceId::new(3).unwrap(),
                document: NodeId::new(4).unwrap(),
                version: VersionId::new(5).unwrap(),
            },
            sample_id: "sample-17",
            sample_sha256: Digest([1; 32]),
            package_sha256: Digest([2; 32]),
            clsid: [3; 16],
            package_bitness: Bitness::X64,
            role: "editor",
            language: "zh-CN",
            region: "CN",
            configuration: "isolated-1",
        },
        reference_build: "16.0.1",
        candidate_build: "candidate-2",
        steps: &STEPS,
    }
}

fn trace() -> [Observation<'static>; 10] {
    STEPS.map(|step| Observation {
        step,
        result: Ok(Value::Sha256(HASH)),
    })
}

fn capture<'a>(id: u64, observations: &'a [Observation<'a>]) -> Capture<'a> {
    let plan = plan();
    Capture {
        setup: plan.setup,
        build: if id == 1 {
            plan.reference_build
        } else {
            plan.candidate_build
        },
        host_bitness: Bitness::X64,
        copy_id: id,
        observations,
        session: Session::Completed(HASH),
    }
}

fn compare(left: &Capture<'_>, right: &Capture<'_>) -> Result<Review<'static>, Error> {
    let plan = plan();
    review(plan.setup.scope, Some(&plan), Com(left), Com(right))
}

#[test]
fn retains_ordered_results_and_detects_each_output_difference() -> Result<(), Error> {
    let original = trace();
    let left = capture(1, &original);
    let report = compare(&left, &capture(2, &original))?;
    assert_eq!(report.finding, Finding::Consistent);
    assert_eq!(report.setup, plan().setup);
    assert_eq!((report.reference_copy_id, report.candidate_copy_id), (1, 2));
    assert_eq!(report.rows.len(), STEPS.len());
    for (i, expected) in original.iter().enumerate() {
        let mut changed = original;
        changed[i].result = Ok(Value::Number(43.0));
        let report = compare(&left, &capture(2, &changed))?;
        assert_eq!(report.finding, Finding::Different);
        assert_eq!(report.rows[i].step, expected.step);
        assert_eq!(report.rows[i].reference, Some(expected.result));
        assert_eq!(report.rows[i].candidate, Some(changed[i].result));
    }
    Ok(())
}

#[test]
fn missing_or_substitute_evidence_never_counts_as_com() {
    let plan = plan();
    let scope = plan.setup.scope;
    let observations = trace();
    let left = capture(1, &observations);
    let right = capture(2, &observations);
    assert_eq!(
        review(scope, None, Com(&left), Com(&right)),
        Err(Error::Pending(Missing::Approval))
    );
    for missing in [
        Missing::WindowsHost,
        Missing::Isolation,
        Missing::OriginalPackage,
        Missing::Capture,
    ] {
        assert_eq!(
            review(
                scope,
                Some(&plan),
                Com(&left),
                Evidence::Unavailable(missing)
            ),
            Err(Error::Pending(missing))
        );
    }
    for (evidence, reason) in [
        (Evidence::OfficeJs, Error::Substitute),
        (Evidence::Reimplementation, Error::Substitute),
        (Evidence::HostCrash, Error::HostCrash),
        (Evidence::AccessViolation, Error::AccessViolation),
    ] {
        assert_eq!(
            review(scope, Some(&plan), evidence, Com(&right)),
            Err(reason)
        );
        assert_eq!(
            review(scope, Some(&plan), Com(&left), evidence),
            Err(reason)
        );
    }
}

#[test]
fn binds_current_scope_both_copies_and_original_package() {
    let plan = plan();
    let observations = trace();
    let mut left = capture(1, &observations);
    let mut right = capture(2, &observations);
    let mut scope = plan.setup.scope;
    scope.tenant = MailboxId::new(7).unwrap();
    assert_eq!(
        review(scope, Some(&plan), Com(&left), Com(&right)),
        Err(Error::WrongScope)
    );
    left.setup.scope = scope;
    assert_eq!(compare(&left, &right), Err(Error::WrongScope));
    left.setup = plan.setup;
    right.setup.scope.actor = ActorId::new(8).unwrap();
    assert_eq!(compare(&left, &right), Err(Error::WrongScope));
    right.setup = plan.setup;
    right.setup.scope.version = VersionId::new(9).unwrap();
    assert_eq!(compare(&left, &right), Err(Error::WrongScope));

    for change in [
        Setup {
            package_sha256: HASH,
            ..plan.setup
        },
        Setup {
            sample_sha256: HASH,
            ..plan.setup
        },
        Setup {
            clsid: [8; 16],
            ..plan.setup
        },
        Setup {
            package_bitness: Bitness::X86,
            ..plan.setup
        },
        Setup {
            role: "owner",
            ..plan.setup
        },
        Setup {
            language: "en",
            ..plan.setup
        },
        Setup {
            region: "US",
            ..plan.setup
        },
        Setup {
            configuration: "other",
            ..plan.setup
        },
    ] {
        right.setup = change;
        assert_eq!(compare(&left, &right), Err(Error::InvalidSetup));
    }
    right.setup = plan.setup;
    right.host_bitness = Bitness::X86;
    assert_eq!(compare(&left, &right), Err(Error::WrongBitness));
    right.host_bitness = Bitness::X64;
    right.build = left.build;
    assert_eq!(compare(&left, &right), Err(Error::WrongBuild));
    right.build = plan.candidate_build;
    for id in [0, left.copy_id] {
        right.copy_id = id;
        assert_eq!(compare(&left, &right), Err(Error::InvalidCopy));
    }
}

#[test]
fn equal_traces_cannot_redefine_procedure_or_omit_steps() {
    for i in 0..STEPS.len() {
        let mut missing = trace().to_vec();
        missing.remove(i);
        assert_eq!(
            compare(&capture(1, &missing), &capture(2, &missing)),
            Err(Error::UnexpectedStep(Reference, i))
        );
    }
    let mut swapped = trace();
    swapped.swap(6, 7);
    assert_eq!(
        compare(&capture(1, &swapped), &capture(2, &swapped)),
        Err(Error::UnexpectedStep(Reference, 6))
    );
    let original = trace();
    let left = capture(1, &original);
    assert_eq!(
        compare(&left, &capture(2, &swapped)),
        Err(Error::UnexpectedStep(Candidate, 6))
    );
    for (index, step) in [
        (
            3,
            Command {
                id: "SetTotal",
                input: Value::Number(0.0),
            },
        ),
        (
            5,
            Invoke {
                object: "sheet-2",
                member: "Value",
                dispatch: Dispatch::PropertyPut,
                input: Value::Number(42.0),
            },
        ),
        (8, Release { object: "sheet-2" }),
    ] {
        let mut changed = original;
        changed[index].step = step;
        assert_eq!(
            compare(&left, &capture(2, &changed)),
            Err(Error::UnexpectedStep(Candidate, index))
        );
    }
    let mut extra = original.to_vec();
    extra.push(original[9]);
    assert_eq!(
        compare(&left, &capture(2, &extra)),
        Err(Error::UnexpectedStep(Candidate, 10))
    );
}

#[test]
fn failure_preserves_cleanup_alignment_and_compares_session() -> Result<(), Error> {
    let mut failed = trace().to_vec();
    failed[5].result = Err(-1);
    failed.drain(6..8);
    let mut left = capture(1, &failed);
    left.session = Session::Restored(HASH);
    let mut right = capture(2, &failed);
    right.session = left.session;
    let report = compare(&left, &right)?;
    assert_eq!(report.finding, Finding::SameFailure);
    assert_eq!(report.rows[5].candidate, Some(Err(-1)));
    assert_eq!(report.rows[6].candidate, None);
    assert_eq!(report.rows[8].candidate, Some(failed[6].result));

    right.session = Session::Closed(HASH);
    assert_eq!(compare(&left, &right)?.finding, Finding::Different);
    right.session = Session::Restored(Digest([9; 32]));
    assert_eq!(compare(&left, &right)?.finding, Finding::Different);
    right.session = Session::Completed(HASH);
    assert_eq!(
        compare(&left, &right),
        Err(Error::InvalidSession(Candidate))
    );
    let mut other = failed.clone();
    other[5].result = Err(-2);
    right.observations = &other;
    right.session = left.session;
    assert_eq!(compare(&left, &right)?.finding, Finding::Different);
    let complete = trace();
    let mixed = compare(&left, &capture(2, &complete))?;
    assert_eq!(mixed.finding, Finding::Different);
    assert_eq!(mixed.rows[7].reference, None);
    assert_eq!(mixed.rows[7].candidate, Some(complete[7].result));
    Ok(())
}

#[test]
fn stops_at_failure_and_requires_teardown_only_after_loading() -> Result<(), Error> {
    let original = trace();
    let left = capture(1, &original);
    let mut failed = original;
    failed[2].result = Err(-1);
    let mut right = capture(2, &failed[..3]);
    right.session = Session::Closed(HASH);
    assert_eq!(compare(&left, &right)?.finding, Finding::Different);
    right.observations = &failed;
    assert!(matches!(
        compare(&left, &right),
        Err(Error::UnexpectedStep(Candidate, _))
    ));

    let mut failed = original;
    failed[3].result = Err(-1);
    for trace in [&failed[..4], &failed[..]] {
        let mut right = capture(2, trace);
        right.session = Session::Restored(HASH);
        assert_eq!(
            compare(&left, &right),
            Err(Error::UnexpectedStep(Candidate, 8))
        );
    }
    for i in [8, 9] {
        let mut broken = original;
        broken[i].result = Err(-1);
        assert_eq!(
            compare(&left, &capture(2, &broken)),
            Err(Error::CleanupFailed(Candidate, i))
        );
    }
    let mut denied = original;
    denied[4].result = Err(E_ACCESSDENIED);
    assert_eq!(
        compare(&left, &capture(2, &denied)),
        Err(Error::AccessViolation)
    );
    Ok(())
}

#[test]
fn rejects_invalid_values_even_on_both_sides() {
    for result in [
        Ok(Value::Number(f64::NAN)),
        Ok(Value::Number(f64::INFINITY)),
        Ok(Value::Number(f64::NEG_INFINITY)),
        Ok(Value::Sha256(Digest([0; 32]))),
        Err(0),
        Err(1),
    ] {
        let mut bad = trace();
        bad[4].result = result;
        assert_eq!(
            compare(&capture(1, &bad), &capture(2, &bad)),
            Err(Error::InvalidResult(Reference, 4))
        );
    }
    let original = trace();
    let mut right = capture(2, &original);
    right.session = Session::Completed(Digest([0; 32]));
    assert_eq!(
        compare(&capture(1, &original), &right),
        Err(Error::InvalidSession(Candidate))
    );
}

#[test]
fn trusted_plan_also_requires_valid_order_property_event_and_bounds() {
    let mut plan = plan();
    let scope = plan.setup.scope;
    let mut steps = STEPS;
    steps[5] = STEPS[4];
    plan.steps = &steps;
    assert_eq!(plan.validate(scope), Err(Error::InvalidProcedure));
    let mut steps = STEPS;
    steps[6..8].fill(STEPS[4]);
    plan.steps = &steps;
    assert_eq!(plan.validate(scope), Err(Error::InvalidProcedure));
    let mut steps = STEPS;
    steps.swap(1, 2);
    plan.steps = &steps;
    assert_eq!(plan.validate(scope), Err(Error::InvalidProcedure));
    let mut steps = STEPS;
    steps[3] = Command {
        id: "SetTotal",
        input: Value::Number(f64::INFINITY),
    };
    plan.steps = &steps;
    assert_eq!(plan.validate(scope), Err(Error::InvalidProcedure));

    let mut steps = STEPS.to_vec();
    steps.splice(6..6, std::iter::repeat_n(STEPS[6], MAX_STEPS - STEPS.len()));
    let id = "x".repeat(MAX_ID_BYTES);
    plan.setup.sample_id = &id;
    plan.steps = &steps;
    assert_eq!(plan.validate(scope), Ok(()));
    let oversized = "x".repeat(MAX_ID_BYTES + 1);
    plan.setup.sample_id = &oversized;
    assert_eq!(plan.validate(scope), Err(Error::InvalidSetup));
    plan.setup.sample_id = &id;
    let too_many = [Startup; MAX_STEPS + 1];
    plan.steps = &too_many;
    assert_eq!(plan.validate(scope), Err(Error::Limit));
    let extra = [trace()[0]; MAX_STEPS + 1];
    assert_eq!(
        compare(&capture(1, &trace()), &capture(2, &extra)),
        Err(Error::Limit)
    );
}
