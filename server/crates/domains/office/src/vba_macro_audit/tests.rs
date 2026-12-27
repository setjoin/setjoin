use super::*;
use LocalReview::{Compared, InventoryOnly};
use Recommendation::{KeepOriginalEnvironment, ReviewForMigration};

const SCOPE: Scope = Scope {
    tenant_id: 1,
    review_id: 7,
};
const SAMPLE: Sample<'static> = Sample {
    scope: SCOPE,
    id: "fixture-1",
    input_sha256: Digest([1; 32]),
    host: Host::Excel,
    kind: Kind::VbaFunction,
    name: "Module1.Total",
    origin: Origin::Synthetic,
};
const INVENTORY: Inventory<'static> = Inventory {
    syntax: Some(&["ForEach"]),
    object_model: Some(&["Range.Value"]),
    user_defined_functions: Some(&["Tax"]),
    cross_process: Some(&[]),
    external: Some(&[]),
};
const PLAN: Plan<'static> = Plan {
    sample: SAMPLE,
    lab_id: "lab1",
    role: "editor",
    language: "zh",
    region: "CN",
    config_sha256: Digest([2; 32]),
    steps: &["open", "calculate"],
};
const TRACE: Trace<'static> = Trace {
    arguments: &[Value::Integer(2), Value::Number(1.25)],
    returned: Some(Value::Number(2.5)),
    triggers: &["open", "change", "change"],
};
const REFERENCE: Capture<'static> = Capture {
    plan: PLAN,
    environment: Environment::IsolatedWindowsOffice,
    build: "16.0.1234",
    copy_id: "copy-1",
    trace: Some(TRACE),
};
const CANDIDATE: Capture<'static> = Capture {
    environment: Environment::IsolatedCandidate,
    build: "candidate-42",
    copy_id: "copy-2",
    ..REFERENCE
};
const APPROVAL: Approval<'static> = Approval {
    id: "approval-1",
    plan: PLAN,
    reference_build: REFERENCE.build,
    candidate_build: CANDIDATE.build,
    decision: None,
};
const CASE: Case<'static> = Case {
    sample: SAMPLE,
    inventory: INVENTORY,
    reference: Some(REFERENCE),
    candidate: Some(CANDIDATE),
};

fn review<'a>(case: &'a Case<'a>, approvals: &[Approval<'a>]) -> Result<Finding<'a>, Error> {
    audit(SCOPE, std::slice::from_ref(case), approvals)?
        .pop()
        .ok_or(Error::SampleCount)
}

fn pending(case: &Case<'_>, approvals: &[Approval<'_>], reason: Pending) -> Result<(), Error> {
    let finding = review(case, approvals)?;
    assert_eq!(finding.local, InventoryOnly(reason));
    assert_eq!(finding.recommendation(), KeepOriginalEnvironment);
    Ok(())
}

#[test]
fn joins_by_sample_and_keeps_static_inventory_in_case_order() -> Result<(), Error> {
    let legacy = Sample {
        id: "fixture-2",
        name: "Sheet1.Start",
        kind: Kind::LegacyMacroSheet,
        ..SAMPLE
    };
    let plan = Plan {
        sample: legacy,
        ..PLAN
    };
    let cases = [
        CASE,
        Case {
            sample: legacy,
            reference: Some(Capture { plan, ..REFERENCE }),
            candidate: Some(Capture { plan, ..CANDIDATE }),
            ..CASE
        },
        Case {
            sample: Sample {
                id: "fixture-3",
                origin: Origin::UserSubmitted,
                ..SAMPLE
            },
            reference: None,
            candidate: None,
            ..CASE
        },
    ];
    let findings = audit(SCOPE, &cases, &[Approval { plan, ..APPROVAL }, APPROVAL])?;
    let [function, sheet, user] = findings.as_slice() else {
        return Err(Error::SampleCount);
    };
    assert_eq!(function.sample, SAMPLE);
    assert_eq!(function.inventory, INVENTORY);
    assert_eq!(function.recommendation(), ReviewForMigration);
    assert_eq!(sheet.sample, legacy);
    assert_eq!(sheet.recommendation(), ReviewForMigration);
    assert_eq!(user.local, InventoryOnly(Pending::UncontrolledOrigin));
    assert_eq!(user.recommendation(), KeepOriginalEnvironment);
    Ok(())
}

#[test]
fn no_authority_or_incomplete_scope_never_compares() -> Result<(), Error> {
    pending(&CASE, &[], Pending::NoApproval)?;
    for origin in [Origin::UserSubmitted, Origin::Unknown] {
        let sample = Sample { origin, ..SAMPLE };
        let plan = Plan { sample, ..PLAN };
        let case = Case {
            sample,
            reference: Some(Capture { plan, ..REFERENCE }),
            candidate: Some(Capture { plan, ..CANDIDATE }),
            ..CASE
        };
        pending(&case, &[], Pending::UncontrolledOrigin)?;
        assert_eq!(
            review(&case, &[Approval { plan, ..APPROVAL }]),
            Err(Error::InvalidApproval)
        );
    }
    for inventory in [
        Inventory {
            syntax: None,
            ..INVENTORY
        },
        Inventory {
            object_model: None,
            ..INVENTORY
        },
        Inventory {
            user_defined_functions: None,
            ..INVENTORY
        },
        Inventory {
            cross_process: None,
            ..INVENTORY
        },
        Inventory {
            external: None,
            ..INVENTORY
        },
    ] {
        pending(
            &Case { inventory, ..CASE },
            &[APPROVAL],
            Pending::UnknownDependencies,
        )?;
    }
    Ok(())
}

#[test]
fn local_matches_leave_external_requirements_open() -> Result<(), Error> {
    for inventory in [
        Inventory {
            cross_process: Some(&["ComBridge"]),
            ..INVENTORY
        },
        Inventory {
            external: Some(&[
                Requirement::Server,
                Requirement::SecondDevice,
                Requirement::Peripheral,
                Requirement::License,
            ]),
            ..INVENTORY
        },
    ] {
        let case = Case { inventory, ..CASE };
        let finding = review(&case, &[APPROVAL])?;
        assert_eq!(finding.inventory, inventory);
        assert!(
            matches!(finding.local, Compared { differences, .. } if differences == Differences::default())
        );
        assert_eq!(finding.recommendation(), KeepOriginalEnvironment);
    }
    Ok(())
}

#[test]
fn requires_independent_isolated_native_and_candidate_captures() -> Result<(), Error> {
    use Pending::*;
    let check = |reference, candidate, reason| {
        let case = Case {
            reference,
            candidate,
            ..CASE
        };
        pending(&case, &[APPROVAL], reason)
    };
    check(None, Some(CANDIDATE), MissingReference)?;
    check(Some(REFERENCE), None, MissingCandidate)?;

    let simulated = Capture {
        environment: Environment::Simulation,
        ..REFERENCE
    };
    let unsafe_lab = Capture {
        environment: Environment::Unisolated,
        ..CANDIDATE
    };
    check(Some(simulated), Some(CANDIDATE), WrongEnvironment)?;
    check(Some(REFERENCE), Some(unsafe_lab), WrongEnvironment)?;

    let reused = Capture {
        copy_id: "COPY-1",
        ..CANDIDATE
    };
    check(Some(REFERENCE), Some(reused), SharedCopy)?;
    let unapproved = Capture {
        build: "unapproved",
        ..REFERENCE
    };
    check(Some(unapproved), Some(CANDIDATE), DifferentPlanOrBuild)?;

    let missing = Trace {
        returned: None,
        ..TRACE
    };
    for trace in [None, Some(missing)] {
        let reference = Capture { trace, ..REFERENCE };
        let candidate = Capture { trace, ..CANDIDATE };
        check(Some(reference), Some(CANDIDATE), NotReproduced)?;
        check(Some(REFERENCE), Some(candidate), NotReproduced)?;
    }
    Ok(())
}

#[test]
fn even_consistent_captures_cannot_change_the_approved_procedure() -> Result<(), Error> {
    for plan in [
        Plan {
            steps: &["calculate", "open"],
            ..PLAN
        },
        Plan {
            role: "owner",
            ..PLAN
        },
        Plan {
            language: "en",
            ..PLAN
        },
        Plan {
            region: "US",
            ..PLAN
        },
        Plan {
            lab_id: "lab2",
            ..PLAN
        },
        Plan {
            config_sha256: Digest([9; 32]),
            ..PLAN
        },
    ] {
        let case = Case {
            reference: Some(Capture { plan, ..REFERENCE }),
            candidate: Some(Capture { plan, ..CANDIDATE }),
            ..CASE
        };
        pending(&case, &[APPROVAL], Pending::DifferentPlanOrBuild)?;
    }
    Ok(())
}

#[test]
fn word_event_requires_a_reference_trigger_and_preserves_order_and_repeats() -> Result<(), Error> {
    let sample = Sample {
        host: Host::Word,
        kind: Kind::VbaEvent,
        name: "Document.Open",
        ..SAMPLE
    };
    let plan = Plan { sample, ..PLAN };
    let approvals = [Approval { plan, ..APPROVAL }];
    let trace = Trace {
        returned: None,
        triggers: &["Document.Open", "change", "change"],
        ..TRACE
    };
    let event = |before, after| Case {
        sample,
        reference: Some(Capture {
            plan,
            trace: Some(before),
            ..REFERENCE
        }),
        candidate: Some(Capture {
            plan,
            trace: Some(after),
            ..CANDIDATE
        }),
        ..CASE
    };
    let missing = Trace {
        triggers: &["change"],
        ..trace
    };
    pending(&event(missing, trace), &approvals, Pending::NotReproduced)?;
    pending(&event(trace, missing), &approvals, Pending::NotReproduced)?;
    assert_eq!(
        review(&event(trace, trace), &approvals)?.recommendation(),
        ReviewForMigration
    );
    for triggers in [
        &["change", "Document.Open", "change"][..],
        &["Document.Open", "change"],
    ] {
        let case = event(trace, Trace { triggers, ..trace });
        let finding = review(&case, &approvals)?;
        assert_eq!(finding.recommendation(), KeepOriginalEnvironment);
        let Compared { differences, .. } = finding.local else {
            return Err(Error::InvalidTrace);
        };
        assert_eq!(
            differences,
            Differences {
                trigger_order: true,
                ..Differences::default()
            }
        );
    }
    Ok(())
}

#[test]
fn only_the_exact_approved_difference_gets_a_decision_reference() -> Result<(), Error> {
    let changed = Trace {
        arguments: &[Value::Integer(2)],
        returned: Some(Value::Integer(3)),
        ..TRACE
    };
    let candidate = Capture {
        trace: Some(changed),
        ..CANDIDATE
    };
    let case = Case {
        candidate: Some(candidate),
        ..CASE
    };
    let finding = review(&case, &[APPROVAL])?;
    assert_eq!(finding.recommendation(), KeepOriginalEnvironment);
    assert_eq!(
        finding.local,
        Compared {
            approval_id: APPROVAL.id,
            reference: &REFERENCE,
            candidate: &candidate,
            differences: Differences {
                arguments: true,
                returned: true,
                trigger_order: false
            },
            decision_id: None,
        }
    );
    let decision = Decision {
        id: "decision-7",
        reference: TRACE,
        candidate: changed,
    };
    let approvals = [Approval {
        decision: Some(decision),
        ..APPROVAL
    }];
    let reviewed = review(&case, &approvals)?;
    assert_eq!(reviewed.recommendation(), ReviewForMigration);
    assert!(matches!(
        reviewed.local,
        Compared {
            decision_id: Some("decision-7"),
            ..
        }
    ));
    let drift = Trace {
        returned: Some(Value::Integer(4)),
        ..changed
    };
    let other = Case {
        candidate: Some(Capture {
            trace: Some(drift),
            ..CANDIDATE
        }),
        ..CASE
    };
    assert_eq!(
        review(&other, &approvals)?.recommendation(),
        KeepOriginalEnvironment
    );
    Ok(())
}

#[test]
fn rejects_cross_tenant_review_and_sample_substitution() {
    for scope in [
        Scope {
            tenant_id: 2,
            ..SCOPE
        },
        Scope {
            review_id: 8,
            ..SCOPE
        },
    ] {
        let plan = Plan {
            sample: Sample { scope, ..SAMPLE },
            ..PLAN
        };
        assert_eq!(audit(scope, &[CASE], &[]), Err(Error::ScopeMismatch));
        assert_eq!(
            review(&CASE, &[Approval { plan, ..APPROVAL }]),
            Err(Error::ScopeMismatch)
        );
        let case = Case {
            candidate: Some(Capture { plan, ..CANDIDATE }),
            ..CASE
        };
        assert_eq!(review(&case, &[]), Err(Error::ScopeMismatch));
    }
    for sample in [
        Sample {
            input_sha256: Digest([3; 32]),
            ..SAMPLE
        },
        Sample {
            name: "Other",
            ..SAMPLE
        },
        Sample {
            id: "other",
            ..SAMPLE
        },
        Sample {
            kind: Kind::VbaSub,
            ..SAMPLE
        },
    ] {
        let plan = Plan { sample, ..PLAN };
        assert_eq!(
            review(&CASE, &[Approval { plan, ..APPROVAL }]),
            Err(Error::InvalidApproval)
        );
        let case = Case {
            reference: Some(Capture { plan, ..REFERENCE }),
            ..CASE
        };
        assert_eq!(review(&case, &[APPROVAL]), Err(Error::InvalidCapture));
    }
}

#[test]
fn rejects_ambiguous_batches_invalid_labels_and_excessive_inventory() {
    assert_eq!(audit(SCOPE, &[], &[]), Err(Error::SampleCount));
    assert_eq!(
        audit(SCOPE, &[CASE; MAX_SAMPLES + 1], &[]),
        Err(Error::SampleCount)
    );
    assert_eq!(
        audit(SCOPE, &[CASE, CASE], &[]),
        Err(Error::DuplicateSample)
    );
    assert_eq!(
        audit(SCOPE, &[CASE, CASE], &[APPROVAL, APPROVAL]),
        Err(Error::InvalidApproval)
    );
    let long = "x".repeat(MAX_LABEL_BYTES + 1);
    for sample in [
        Sample {
            name: &long,
            ..SAMPLE
        },
        Sample {
            name: "bad\nname",
            ..SAMPLE
        },
        Sample {
            input_sha256: Digest([0; 32]),
            ..SAMPLE
        },
        Sample {
            kind: Kind::LegacyMacroSheet,
            host: Host::Word,
            ..SAMPLE
        },
    ] {
        assert_eq!(
            review(&Case { sample, ..CASE }, &[]),
            Err(Error::InvalidSample)
        );
    }
    let names: Vec<_> = (0..=MAX_DEPENDENCIES_PER_KIND)
        .map(|n| format!("dep{n}"))
        .collect();
    let labels: Vec<_> = names.iter().map(String::as_str).collect();
    for inventory in [
        Inventory {
            object_model: Some(&["Obj", "obj"]),
            ..INVENTORY
        },
        Inventory {
            syntax: Some(&labels),
            ..INVENTORY
        },
        Inventory {
            external: Some(&[Requirement::Server, Requirement::Server]),
            ..INVENTORY
        },
    ] {
        assert_eq!(
            review(&Case { inventory, ..CASE }, &[]),
            Err(Error::InvalidInventory)
        );
    }
}

#[test]
fn accepts_complete_evidence_at_the_limits() -> Result<(), Error> {
    let build = "b".repeat(MAX_LABEL_BYTES);
    let plan = Plan {
        steps: &["step"; MAX_STEPS],
        ..PLAN
    };
    let trace = Some(Trace {
        arguments: &[Value::Empty; MAX_ARGUMENTS],
        triggers: &["change"; MAX_TRIGGERS],
        ..TRACE
    });
    let case = Case {
        reference: Some(Capture {
            plan,
            trace,
            ..REFERENCE
        }),
        candidate: Some(Capture {
            plan,
            trace,
            build: &build,
            ..CANDIDATE
        }),
        ..CASE
    };
    let approval = Approval {
        plan,
        candidate_build: &build,
        ..APPROVAL
    };
    assert_eq!(
        review(&case, &[approval])?.recommendation(),
        ReviewForMigration
    );
    Ok(())
}

#[test]
fn rejects_invalid_traces_even_in_decisions_and_never_truncates() {
    for trace in [
        Trace {
            arguments: &[Value::Number(f64::NAN)],
            ..TRACE
        },
        Trace {
            returned: Some(Value::Number(f64::INFINITY)),
            ..TRACE
        },
        Trace {
            returned: Some(Value::TextSha256(Digest([0; 32]))),
            ..TRACE
        },
        Trace {
            arguments: &[Value::Empty; MAX_ARGUMENTS + 1],
            ..TRACE
        },
        Trace {
            triggers: &["open"; MAX_TRIGGERS + 1],
            ..TRACE
        },
    ] {
        let case = Case {
            candidate: Some(Capture {
                trace: Some(trace),
                ..CANDIDATE
            }),
            ..CASE
        };
        assert_eq!(review(&case, &[APPROVAL]), Err(Error::InvalidTrace));
        let decision = Some(Decision {
            id: "d1",
            reference: trace,
            candidate: TRACE,
        });
        assert_eq!(
            review(
                &CASE,
                &[Approval {
                    decision,
                    ..APPROVAL
                }]
            ),
            Err(Error::InvalidTrace)
        );
    }
    for steps in [&[][..], &["step"; MAX_STEPS + 1]] {
        let plan = Plan { steps, ..PLAN };
        let case = Case {
            candidate: Some(Capture { plan, ..CANDIDATE }),
            ..CASE
        };
        assert_eq!(review(&case, &[APPROVAL]), Err(Error::InvalidPlan));
    }
}
