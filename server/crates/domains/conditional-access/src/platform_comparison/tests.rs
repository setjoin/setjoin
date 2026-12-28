use super::*;

const SCOPE: Scope<'static> = Scope {
    tenant_id: 7,
    application: "synthetic-editor",
    sample_id: "fixture-9",
    sample_digest: Digest([5; 32]),
    role: "editor",
    language: "zh",
    region: "CN",
};
const WINDOWS: Environment<'static> = Environment {
    platform: Platform::Windows,
    device_id: 1,
    configuration: "isolated-profile-a",
};
const ORIGINAL: Run<'static> = Run {
    scope: SCOPE,
    environment: WINDOWS,
    copy_id: 1,
    build: "original-12",
    steps: "procedure-8",
};
const PAIR: Pair<'static> = Pair {
    reference: ORIGINAL,
    candidate: Run {
        copy_id: 2,
        build: "candidate-14",
        ..ORIGINAL
    },
};

fn matching(check: Check) -> Observation<'static> {
    let value = match check {
        Check::Deployment => Value::Deployment(Deployment::Available),
        Check::Scaling => Value::ScalePercent(150),
        _ => Value::Detail("fixture-result"),
    };
    Observation {
        check,
        reference: value,
        actual: value,
        review: Review::Accepted,
    }
}

fn target<'a>(pair: Pair<'a>, observations: &'a [Observation<'a>]) -> Target<'a> {
    Target {
        environment: WINDOWS,
        source: Source::ApprovedIsolatedOriginal,
        evidence: Some(Evidence { pair, observations }),
        approvals: &[],
    }
}

fn row(target: Target<'_>) -> Result<Row<'_>, Error> {
    let rows = verify(SCOPE, &[target])?;
    assert_eq!(rows.iter().filter(|r| r.target().is_some()).count(), 1);
    rows.into_iter()
        .find(|r| r.target().is_some())
        .ok_or(Error::InvalidScope)
}

#[test]
fn empty_plan_keeps_all_platforms_and_checks_pending() -> Result<(), Error> {
    let rows = verify(SCOPE, &[])?;
    assert_eq!(
        rows.iter().map(Row::platform).collect::<Vec<_>>(),
        PLATFORMS
    );
    for row in rows {
        assert!(row.target().is_none());
        assert_eq!(row.deployment(), None);
        for check in LOCAL.into_iter().chain(DEPENDENCIES) {
            assert_eq!(row.verdict(check), Verdict::Pending);
        }
    }
    Ok(())
}

#[test]
fn local_results_do_not_transfer_to_dependencies_or_other_devices() -> Result<(), Error> {
    let local = LOCAL.map(matching);
    let measured = target(PAIR, &local);
    let unmeasured = Target {
        environment: Environment {
            device_id: 2,
            ..WINDOWS
        },
        evidence: None,
        ..measured
    };
    let rows = verify(SCOPE, &[measured, unmeasured])?;
    assert_eq!(rows.len(), 7);
    for row in rows {
        let observed = row.target().is_some_and(|t| t.environment == WINDOWS);
        for check in LOCAL {
            let expected = if observed {
                Verdict::Matched
            } else {
                Verdict::Pending
            };
            assert_eq!(row.verdict(check), expected);
        }
        for check in DEPENDENCIES {
            assert_eq!(row.verdict(check), Verdict::Pending);
        }
    }
    let dependencies = DEPENDENCIES.map(matching);
    let external = row(target(PAIR, &dependencies))?;
    assert_eq!(external.verdict(Check::License), Verdict::Matched);
    assert_eq!(external.verdict(Check::Offline), Verdict::Pending);
    Ok(())
}

#[test]
fn missing_prerequisites_simulation_and_unknown_platform_never_qualify() -> Result<(), Error> {
    let observations = [matching(Check::Deployment)];
    for source in [
        Source::MissingEnvironment,
        Source::MissingAuthorization,
        Source::MissingOriginal,
        Source::Simulation,
    ] {
        let result = row(Target {
            source,
            ..target(PAIR, &observations)
        })?;
        assert_eq!(result.verdict(Check::Deployment), Verdict::Pending);
        assert_eq!(result.deployment(), None);
    }
    let environment = Environment {
        platform: Platform::Unknown,
        ..WINDOWS
    };
    let mut pair = PAIR;
    pair.reference.environment = environment;
    pair.candidate.environment = environment;
    let result = row(Target {
        environment,
        ..target(pair, &observations)
    })?;
    assert_eq!(result.platform(), Platform::Unknown);
    assert_eq!(result.verdict(Check::Deployment), Verdict::Pending);
    assert_eq!(result.deployment(), None);
    Ok(())
}

#[test]
fn matching_denials_preserve_each_deployment_boundary() -> Result<(), Error> {
    for outcome in [
        Deployment::CannotInstall,
        Deployment::WorkloadDisabled,
        Deployment::UserUnauthorized,
        Deployment::Available,
    ] {
        let value = Value::Deployment(outcome);
        let observations = [Observation {
            reference: value,
            actual: value,
            ..matching(Check::Deployment)
        }];
        let result = row(target(PAIR, &observations))?;
        assert_eq!(result.verdict(Check::Deployment), Verdict::Matched);
        assert_eq!(result.deployment(), Some(outcome));
    }
    Ok(())
}

#[test]
fn unverified_availability_is_retained_only_as_evidence() -> Result<(), Error> {
    for review in [Review::Pending, Review::Rejected, Review::Accepted] {
        let reported = Observation {
            reference: Value::Deployment(Deployment::UserUnauthorized),
            review,
            ..matching(Check::Deployment)
        };
        let observations = [reported];
        let result = row(target(PAIR, &observations))?;
        assert_eq!(result.deployment(), None);
        assert_eq!(result.observation(Check::Deployment), Some(&reported));
    }
    Ok(())
}

#[test]
fn review_cannot_override_an_unexplained_difference() -> Result<(), Error> {
    for (review, expected) in [
        (Review::Pending, Verdict::Pending),
        (Review::Rejected, Verdict::Rejected),
        (Review::Accepted, Verdict::UnexplainedDifference),
        (
            Review::Intentional { decision_id: 3 },
            Verdict::UnexplainedDifference,
        ),
    ] {
        let observations = [Observation {
            actual: Value::ScalePercent(125),
            review,
            ..matching(Check::Scaling)
        }];
        let result = row(target(PAIR, &observations))?;
        assert_eq!(result.verdict(Check::Scaling), expected);
        let retained = result.target().and_then(|t| t.evidence);
        assert_eq!(
            retained.map(|e| e.observations),
            Some(observations.as_slice())
        );
        assert_eq!(retained.map(|e| e.pair), Some(PAIR));
    }
    Ok(())
}

#[test]
fn approval_binds_the_decision_values_builds_and_scope() -> Result<(), Error> {
    let difference = Observation {
        actual: Value::Detail("alternate-font"),
        review: Review::Intentional { decision_id: 4 },
        ..matching(Check::Fonts)
    };
    let observations = [difference];
    let measured = target(PAIR, &observations);
    let approval = Approval {
        pair: PAIR,
        difference,
    };
    let evaluate = |item| {
        row(Target {
            approvals: &[item],
            ..measured
        })
        .map(|r| r.verdict(Check::Fonts))
    };
    assert_eq!(
        evaluate(approval)?,
        Verdict::ApprovedDifference { decision_id: 4 }
    );
    let mut changed = approval;
    changed.difference.review = Review::Intentional { decision_id: 5 };
    assert_eq!(evaluate(changed)?, Verdict::UnexplainedDifference);
    changed = approval;
    changed.difference.actual = Value::Detail("third-font");
    assert_eq!(evaluate(changed)?, Verdict::UnexplainedDifference);
    changed = approval;
    changed.pair.candidate.build = "candidate-15";
    assert_eq!(evaluate(changed)?, Verdict::UnexplainedDifference);
    changed = approval;
    changed.pair.reference.scope.tenant_id = 99;
    assert_eq!(evaluate(changed), Err(Error::ScopeMismatch));
    Ok(())
}

#[test]
fn both_copies_must_match_the_selected_scope_and_procedure() {
    for scope in [
        Scope {
            tenant_id: 8,
            ..SCOPE
        },
        Scope {
            application: "other",
            ..SCOPE
        },
        Scope {
            sample_id: "fixture-10",
            ..SCOPE
        },
        Scope {
            sample_digest: Digest([6; 32]),
            ..SCOPE
        },
        Scope {
            role: "admin",
            ..SCOPE
        },
        Scope {
            language: "de",
            ..SCOPE
        },
        Scope {
            region: "DE",
            ..SCOPE
        },
    ] {
        let mut pair = PAIR;
        pair.reference.scope = scope;
        assert_eq!(row(target(pair, &[])).unwrap_err(), Error::ScopeMismatch);
    }
    for environment in [
        Environment {
            platform: Platform::Mac,
            ..WINDOWS
        },
        Environment {
            device_id: 2,
            ..WINDOWS
        },
        Environment {
            configuration: "other",
            ..WINDOWS
        },
    ] {
        let mut pair = PAIR;
        pair.candidate.environment = environment;
        assert_eq!(row(target(pair, &[])).unwrap_err(), Error::ScopeMismatch);
    }
    let mut pair = PAIR;
    pair.candidate.steps = "procedure-9";
    assert_eq!(row(target(pair, &[])).unwrap_err(), Error::DifferentSteps);
    pair = PAIR;
    pair.candidate.copy_id = ORIGINAL.copy_id;
    assert_eq!(row(target(pair, &[])).unwrap_err(), Error::InvalidCopies);
}

#[test]
fn duplicate_devices_checks_and_reused_copies_fail_closed() {
    let first = target(PAIR, &[]);
    assert_eq!(
        verify(SCOPE, &[first, first]).unwrap_err(),
        Error::DuplicateTarget
    );
    let observations = [matching(Check::Cache); 2];
    assert_eq!(
        row(target(PAIR, &observations)).unwrap_err(),
        Error::DuplicateCheck
    );

    let environment = Environment {
        platform: Platform::Web,
        ..WINDOWS
    };
    let mut pair = PAIR;
    pair.reference.environment = environment;
    pair.candidate.environment = environment;
    let second = Target {
        environment,
        ..target(pair, &[])
    };
    assert_eq!(
        verify(SCOPE, &[first, second]).unwrap_err(),
        Error::InvalidCopies
    );
}

#[test]
fn rejects_malformed_scope_values_and_oversized_lists() {
    let invalid = Scope {
        sample_digest: Digest([0; 32]),
        ..SCOPE
    };
    assert_eq!(verify(invalid, &[]).unwrap_err(), Error::InvalidScope);
    let too_long = "字".repeat(43);
    for text in ["", " padded", "line\nbreak", &too_long] {
        let pair = Pair {
            reference: Run {
                build: text,
                ..ORIGINAL
            },
            ..PAIR
        };
        assert_eq!(row(target(pair, &[])).unwrap_err(), Error::InvalidLabel);
    }
    for actual in [Value::ScalePercent(0), Value::Detail("NaN")] {
        let observations = [Observation {
            actual,
            ..matching(Check::Scaling)
        }];
        assert_eq!(
            row(target(PAIR, &observations)).unwrap_err(),
            Error::InvalidValue
        );
    }
    let oversized = [matching(Check::Offline); 15];
    assert_eq!(row(target(PAIR, &oversized)).unwrap_err(), Error::Limit);
    let approvals = [Approval {
        pair: PAIR,
        difference: matching(Check::Cache),
    }; 15];
    let item = Target {
        approvals: &approvals,
        ..target(PAIR, &[])
    };
    assert_eq!(row(item).unwrap_err(), Error::Limit);
    assert_eq!(verify(SCOPE, &[item; 65]).unwrap_err(), Error::Limit);
}
