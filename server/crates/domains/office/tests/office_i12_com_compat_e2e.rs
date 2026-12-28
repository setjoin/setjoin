//! I12 (#1125) compares synthetic legacy COM traces without activating an add-in.

use setjoin_contracts::ids::{ActorId, Digest, MailboxId, NodeId, SpaceId, VersionId};
use setjoin_office::com_addin::{
    review, Bitness, Capture, Dispatch, Error, Evidence, Finding, Missing, Observation, Plan,
    Review, Scope, Session, Setup, Side, Step, Value,
};

const OBJECT: &str = "range-7";
const NO_ARGS: Value = Value::Sha256(Digest([4; 32]));
const VOID: Value = Value::Sha256(Digest([5; 32]));
const FINAL: Digest = Digest([6; 32]);
const BASELINE: Digest = Digest([7; 32]);
const E_FAIL: i32 = -2_147_467_259;
const E_ACCESSDENIED: i32 = -2_147_024_891;
const DISP_E_MEMBERNOTFOUND: i32 = -2_147_352_573;

const STEPS: [Step<'static>; 10] = [
    Step::Startup,
    Step::Discover,
    Step::Load,
    Step::Command {
        id: "UpdateBudget",
        input: Value::Number(125.0),
    },
    Step::Invoke {
        object: OBJECT,
        member: "Select",
        dispatch: Dispatch::Method,
        input: NO_ARGS,
    },
    Step::Invoke {
        object: OBJECT,
        member: "Value",
        dispatch: Dispatch::PropertyPut,
        input: Value::Number(125.0),
    },
    Step::Event {
        object: OBJECT,
        name: "Changed",
    },
    Step::Invoke {
        object: OBJECT,
        member: "Value",
        dispatch: Dispatch::PropertyGet,
        input: NO_ARGS,
    },
    Step::Release { object: OBJECT },
    Step::Unload,
];

fn plan() -> Plan<'static> {
    Plan {
        setup: Setup {
            scope: Scope {
                tenant: MailboxId::new(11).expect("tenant"),
                actor: ActorId::new(12).expect("actor"),
                space: SpaceId::new(13).expect("space"),
                document: NodeId::new(14).expect("workbook"),
                version: VersionId::new(15).expect("version"),
            },
            sample_id: "budget",
            sample_sha256: Digest([1; 32]),
            package_sha256: Digest([2; 32]),
            clsid: [3; 16],
            package_bitness: Bitness::X86,
            role: "editor",
            language: "en",
            region: "GB",
            configuration: "isolated",
        },
        reference_build: "office-16",
        candidate_build: "candidate-1",
        steps: &STEPS,
    }
}

fn trace() -> [Observation<'static>; STEPS.len()] {
    let mut observations = STEPS.map(|step| Observation {
        step,
        result: Ok(VOID),
    });
    observations[7].result = Ok(Value::Number(125.0));
    observations
}

fn captures<'a>(plan: &Plan<'a>, observations: &'a [Observation<'a>]) -> [Capture<'a>; 2] {
    [(plan.reference_build, 41), (plan.candidate_build, 42)].map(|(build, copy_id)| Capture {
        setup: plan.setup,
        build,
        host_bitness: Bitness::X86,
        copy_id,
        observations,
        session: Session::Completed(FINAL),
    })
}

fn compare<'a>(
    plan: &Plan<'a>,
    reference: &Capture<'_>,
    candidate: &Capture<'_>,
) -> Result<Review<'a>, Error> {
    review(
        plan.setup.scope,
        Some(plan),
        Evidence::IsolatedWindowsCom(reference),
        Evidence::IsolatedWindowsCom(candidate),
    )
}

#[test]
fn successful_dispatch_compares_readback_and_session_independently() -> Result<(), Error> {
    let plan = plan();
    let original = trace();
    let [reference, mut candidate] = captures(&plan, &original);
    let report = compare(&plan, &reference, &candidate)?;
    assert_eq!(report.finding, Finding::Consistent);
    assert_eq!(report.setup, plan.setup);
    assert_eq!(report.reference_build, "office-16");
    assert_eq!(report.candidate_build, "candidate-1");
    assert_eq!(
        (report.reference_copy_id, report.candidate_copy_id),
        (41, 42)
    );
    assert_eq!(report.rows.len(), original.len());
    for (row, observed) in report.rows.iter().zip(original) {
        assert_eq!(row.step, observed.step);
        assert_eq!(row.reference, Some(observed.result));
        assert_eq!(row.candidate, Some(observed.result));
    }

    candidate.session = Session::Completed(BASELINE);
    let stale = compare(&plan, &reference, &candidate)?;
    assert_eq!(stale.rows, report.rows);
    assert_eq!(stale.finding, Finding::Different);
    assert_eq!(stale.reference_session, Session::Completed(FINAL));
    assert_eq!(stale.candidate_session, Session::Completed(BASELINE));

    candidate.session = reference.session;
    let mut changed = trace();
    changed[7].result = Ok(Value::Number(124.0));
    candidate.observations = &changed;
    let drift = compare(&plan, &reference, &candidate)?;
    assert_eq!(drift.finding, Finding::Different);
    assert_eq!(drift.rows[7].reference, Some(Ok(Value::Number(125.0))));
    assert_eq!(drift.rows[7].candidate, Some(Ok(Value::Number(124.0))));
    Ok(())
}

#[test]
fn failed_load_stops_before_command_and_has_no_teardown() -> Result<(), Error> {
    let plan = plan();
    let original = trace();
    let [reference, mut candidate] = captures(&plan, &original);
    let mut failed = trace();
    failed[2].result = Err(E_FAIL);
    candidate.observations = &failed[..3];
    candidate.session = Session::Closed(BASELINE);
    let report = compare(&plan, &reference, &candidate)?;
    assert_eq!(report.finding, Finding::Different);
    assert_eq!(report.rows.len(), STEPS.len());
    assert_eq!(report.rows[2].candidate, Some(Err(E_FAIL)));
    for row in &report.rows[3..] {
        assert!(row.reference.is_some());
        assert_eq!(row.candidate, None);
    }

    let teardown = [failed[0], failed[1], failed[2], failed[8], failed[9]];
    for extra in [&failed[..4], &teardown[..]] {
        candidate.observations = extra;
        assert_eq!(
            compare(&plan, &reference, &candidate),
            Err(Error::UnexpectedStep(Side::Candidate, STEPS.len()))
        );
    }
    Ok(())
}

#[test]
fn failed_put_skips_event_and_readback_but_requires_teardown() -> Result<(), Error> {
    let plan = plan();
    let mut failed = trace();
    failed[5].result = Err(E_FAIL);
    let mut stopped = failed.to_vec();
    stopped.drain(6..8);
    let [mut reference, mut candidate] = captures(&plan, &stopped);
    reference.session = Session::Restored(BASELINE);
    candidate.session = reference.session;
    let report = compare(&plan, &reference, &candidate)?;
    assert_eq!(report.finding, Finding::SameFailure);
    assert_eq!(report.rows[5].reference, Some(Err(E_FAIL)));
    assert_eq!(report.rows[5].candidate, Some(Err(E_FAIL)));
    for i in [6, 7] {
        assert_eq!(report.rows[i].step, STEPS[i]);
        assert_eq!(
            (report.rows[i].reference, report.rows[i].candidate),
            (None, None)
        );
    }
    for i in [8, 9] {
        assert_eq!(report.rows[i].step, STEPS[i]);
        assert_eq!(report.rows[i].candidate, Some(Ok(VOID)));
    }

    candidate.session = Session::Closed(BASELINE);
    assert_eq!(
        compare(&plan, &reference, &candidate)?.finding,
        Finding::Different
    );
    candidate.session = Session::Completed(FINAL);
    assert_eq!(
        compare(&plan, &reference, &candidate),
        Err(Error::InvalidSession(Side::Candidate))
    );
    candidate.session = reference.session;
    let mut other = stopped.clone();
    other[5].result = Err(DISP_E_MEMBERNOTFOUND);
    candidate.observations = &other;
    assert_eq!(
        compare(&plan, &reference, &candidate)?.finding,
        Finding::Different
    );

    for (observations, index) in [(&failed[..], 8), (&stopped[..6], 8), (&stopped[..7], 9)] {
        candidate.observations = observations;
        assert_eq!(
            compare(&plan, &reference, &candidate),
            Err(Error::UnexpectedStep(Side::Candidate, index))
        );
    }
    for (offset, index) in [(6, 8), (7, 9)] {
        let mut broken = stopped.clone();
        broken[offset].result = Err(E_FAIL);
        let candidate = Capture {
            observations: &broken,
            ..candidate
        };
        assert_eq!(
            compare(&plan, &reference, &candidate),
            Err(Error::CleanupFailed(Side::Candidate, index))
        );
    }
    Ok(())
}

#[test]
fn even_matching_traces_require_a_valid_load_and_release_sequence() {
    for (first, second) in [(1, 2), (2, 3), (3, 4), (7, 8), (8, 9)] {
        let mut steps = STEPS;
        steps.swap(first, second);
        let plan = Plan {
            steps: &steps,
            ..plan()
        };
        let mut observations = trace();
        observations.swap(first, second);
        let [reference, candidate] = captures(&plan, &observations);
        assert_eq!(
            compare(&plan, &reference, &candidate),
            Err(Error::InvalidProcedure),
            "swapped steps {first} and {second}"
        );
    }
}

#[test]
fn matching_captures_cannot_redefine_the_approved_invocation() {
    let plan = plan();
    for (object, member, dispatch, input) in [
        (
            "range-8",
            "Value",
            Dispatch::PropertyPut,
            Value::Number(125.0),
        ),
        (
            OBJECT,
            "Formula",
            Dispatch::PropertyPut,
            Value::Number(125.0),
        ),
        (OBJECT, "Value", Dispatch::Method, Value::Number(125.0)),
        (OBJECT, "Value", Dispatch::PropertyPut, Value::Number(126.0)),
    ] {
        let mut altered = trace();
        altered[5].step = Step::Invoke {
            object,
            member,
            dispatch,
            input,
        };
        let [reference, candidate] = captures(&plan, &altered);
        assert_eq!(
            compare(&plan, &reference, &candidate),
            Err(Error::UnexpectedStep(Side::Reference, 5)),
            "{:?}",
            altered[5].step
        );
    }
    let original = trace();
    let [reference, mut candidate] = captures(&plan, &original);
    let mut reordered = original;
    reordered.swap(6, 7);
    candidate.observations = &reordered;
    assert_eq!(
        compare(&plan, &reference, &candidate),
        Err(Error::UnexpectedStep(Side::Candidate, 6))
    );
}

#[test]
fn review_requires_the_approved_package_scope_build_and_distinct_copies() {
    let plan = plan();
    let original = trace();
    let [reference, candidate] = captures(&plan, &original);
    let mut current = plan.setup.scope;
    current.version = VersionId::new(16).expect("new version");
    assert_eq!(
        review(
            current,
            Some(&plan),
            Evidence::IsolatedWindowsCom(&reference),
            Evidence::IsolatedWindowsCom(&candidate),
        ),
        Err(Error::WrongScope)
    );
    let reject = |error, change: fn(&mut Capture<'_>)| {
        let [reference, mut candidate] = captures(&plan, &original);
        change(&mut candidate);
        assert_eq!(compare(&plan, &reference, &candidate), Err(error));
    };
    reject(Error::WrongScope, |c| {
        c.setup.scope.actor = ActorId::new(17).expect("other actor")
    });
    reject(Error::InvalidSetup, |c| {
        c.setup.package_sha256 = Digest([8; 32])
    });
    reject(Error::InvalidSetup, |c| c.setup.clsid = [9; 16]);
    reject(Error::WrongBitness, |c| c.host_bitness = Bitness::X64);
    reject(Error::WrongBuild, |c| c.build = "office-16");
    reject(Error::InvalidCopy, |c| c.copy_id = 41);
}

#[test]
fn missing_evidence_stays_pending_and_substitutes_or_host_failures_block_review() {
    let plan = plan();
    let original = trace();
    let [reference, candidate] = captures(&plan, &original);
    let scope = plan.setup.scope;
    let left = Evidence::IsolatedWindowsCom(&reference);
    let right = Evidence::IsolatedWindowsCom(&candidate);
    assert_eq!(
        review(scope, None, left, right),
        Err(Error::Pending(Missing::Approval))
    );
    for reason in [
        Missing::OriginalPackage,
        Missing::Isolation,
        Missing::WindowsHost,
        Missing::Capture,
    ] {
        assert_eq!(
            review(scope, Some(&plan), left, Evidence::Unavailable(reason)),
            Err(Error::Pending(reason))
        );
    }
    for (evidence, error) in [
        (Evidence::OfficeJs, Error::Substitute),
        (Evidence::Reimplementation, Error::Substitute),
        (Evidence::HostCrash, Error::HostCrash),
        (Evidence::AccessViolation, Error::AccessViolation),
    ] {
        assert_eq!(review(scope, Some(&plan), left, evidence), Err(error));
        assert_eq!(review(scope, Some(&plan), evidence, right), Err(error));
    }
}

#[test]
fn access_denial_and_invalid_results_never_count_as_matching_failures() {
    let plan = plan();
    for index in [2, 4, 5, 7, 8, 9] {
        let invalid_result = Error::InvalidResult(Side::Reference, index);
        for (result, error) in [
            (Err(E_ACCESSDENIED), Error::AccessViolation),
            (Err(0), invalid_result),
            (Ok(Value::Number(f64::NAN)), invalid_result),
            (Ok(Value::Sha256(Digest([0; 32]))), invalid_result),
        ] {
            let mut invalid = trace();
            invalid[index].result = result;
            let [reference, candidate] = captures(&plan, &invalid);
            assert_eq!(compare(&plan, &reference, &candidate), Err(error));
        }
    }
}
