//! I05 (#1049) audits redacted inventories and synthetic captures without running macros.

use setjoin_contracts::ids::Digest;
use setjoin_office::vba_macro_audit::{
    audit, Approval, Capture, Case, Decision, Differences, Environment, Error, Host, Inventory,
    Kind, LocalReview, Origin, Pending, Plan, Recommendation, Requirement, Sample, Scope, Trace,
    Value, MAX_DEPENDENCIES_PER_KIND, MAX_LABEL_BYTES, MAX_SAMPLES,
};

const SCOPE: Scope = Scope {
    tenant_id: 17,
    review_id: 1049,
};
const VBA: Sample<'static> = Sample {
    scope: SCOPE,
    id: "vba-total",
    input_sha256: Digest([5; 32]),
    host: Host::Excel,
    kind: Kind::VbaFunction,
    name: "Totals.Net",
    origin: Origin::Synthetic,
};
const XLM: Sample<'static> = Sample {
    id: "xlm-close",
    kind: Kind::LegacyMacroSheet,
    name: "Macro1.Auto_Close",
    ..VBA
};
const LOCAL: Inventory<'static> = Inventory {
    syntax: Some(&["If"]),
    object_model: Some(&["Range.Value"]),
    user_defined_functions: Some(&["RoundNet"]),
    cross_process: Some(&[]),
    external: Some(&[]),
};
const TOTAL: Trace<'static> = Trace {
    arguments: &[Value::Integer(15), Value::Integer(3)],
    returned: Some(Value::Integer(12)),
    triggers: &[],
};
const CLOSE: Trace<'static> = Trace {
    arguments: &[],
    returned: None,
    triggers: &["Macro1.Auto_Close", "Save"],
};

fn approved<'a>(
    sample: Sample<'a>,
    trace: Trace<'a>,
    approval_id: &'a str,
) -> (Case<'a>, Approval<'a>) {
    let plan = Plan {
        sample,
        lab_id: "lab-05",
        role: "editor",
        language: "en",
        region: "GB",
        config_sha256: Digest([6; 32]),
        steps: &["Open", "Calculate", "Close"],
    };
    let reference = Capture {
        plan,
        environment: Environment::IsolatedWindowsOffice,
        build: "office-16",
        copy_id: "baseline",
        trace: Some(trace),
    };
    let candidate = Capture {
        environment: Environment::IsolatedCandidate,
        build: "candidate-5",
        copy_id: "trial",
        ..reference
    };
    let case = Case {
        sample,
        inventory: LOCAL,
        reference: Some(reference),
        candidate: Some(candidate),
    };
    let approval = Approval {
        id: approval_id,
        plan,
        reference_build: reference.build,
        candidate_build: candidate.build,
        decision: None,
    };
    (case, approval)
}

fn inventories<'a>(group: Option<&'a [&'a str]>) -> [Inventory<'a>; 4] {
    [
        Inventory {
            syntax: group,
            ..LOCAL
        },
        Inventory {
            object_model: group,
            ..LOCAL
        },
        Inventory {
            user_defined_functions: group,
            ..LOCAL
        },
        Inventory {
            cross_process: group,
            ..LOCAL
        },
    ]
}

#[test]
fn each_dependency_group_has_its_own_limit_and_duplicate_check() -> Result<(), Error> {
    let (function, vba_approval) = approved(VBA, TOTAL, "approve-net");
    let (mut sheet, xlm_approval) = approved(XLM, CLOSE, "approve-close");
    let approvals = [xlm_approval, vba_approval];
    let mut names = vec!["D".repeat(MAX_LABEL_BYTES)];
    names.extend((0..MAX_DEPENDENCIES_PER_KIND).map(|i| format!("Dep{i}")));
    let labels: Vec<_> = names.iter().map(String::as_str).collect();
    let full = Some(&labels[..MAX_DEPENDENCIES_PER_KIND]);
    sheet.inventory = Inventory {
        syntax: full,
        object_model: full,
        user_defined_functions: full,
        cross_process: full,
        external: Some(&[]),
    };
    let cases = [function, sheet];
    let findings = audit(SCOPE, &cases, &approvals)?;
    assert_eq!(findings.len(), 2);
    for ((finding, case), approval) in findings.iter().zip(&cases).zip(approvals.iter().rev()) {
        assert_eq!(finding.sample, case.sample);
        assert_eq!(finding.inventory, case.inventory);
        assert_eq!(
            finding.local,
            LocalReview::Compared {
                approval_id: approval.id,
                reference: case.reference.as_ref().expect("reference capture"),
                candidate: case.candidate.as_ref().expect("candidate capture"),
                differences: Differences::default(),
                decision_id: None,
            }
        );
    }
    assert_eq!(
        findings[0].recommendation(),
        Recommendation::ReviewForMigration
    );
    assert_eq!(
        findings[1].recommendation(),
        Recommendation::KeepOriginalEnvironment
    );

    let too_long = "D".repeat(MAX_LABEL_BYTES + 1);
    for invalid in [
        labels.as_slice(),
        &["Dep0", "dEP0"],
        &[too_long.as_str()],
        &["Range.Value()"],
        &[""],
    ] {
        for inventory in inventories(Some(invalid)) {
            let invalid_sheet = Case { inventory, ..sheet };
            assert_eq!(
                audit(SCOPE, &[function, invalid_sheet], &approvals),
                Err(Error::InvalidInventory),
                "{inventory:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn approvals_and_captures_are_bound_to_the_full_macro_name() -> Result<(), Error> {
    let name = "M".repeat(MAX_LABEL_BYTES);
    let longer = format!("{name}X");
    for (sample, trace) in [(VBA, TOTAL), (XLM, CLOSE)] {
        let named = Sample {
            name: &name,
            ..sample
        };
        let (case, approval) = approved(named, trace, "named-review");
        let cases = [case];
        let findings = audit(SCOPE, &cases, &[approval])?;
        assert_eq!(findings[0].sample.name, name.as_str());
        assert_eq!(
            findings[0].recommendation(),
            Recommendation::ReviewForMigration
        );

        let (original, original_approval) = approved(sample, trace, "named-review");
        let renamed = Case {
            candidate: original.candidate,
            ..case
        };
        assert_eq!(
            audit(SCOPE, &[renamed], &[approval]),
            Err(Error::InvalidCapture)
        );
        assert_eq!(
            audit(SCOPE, &cases, &[original_approval]),
            Err(Error::InvalidApproval)
        );

        let (overlong, _) = approved(
            Sample {
                name: &longer,
                ..sample
            },
            trace,
            "overlong",
        );
        assert_eq!(audit(SCOPE, &[overlong], &[]), Err(Error::InvalidSample));
    }
    Ok(())
}

#[test]
fn unassessed_dependencies_prevent_comparison_even_with_matching_captures() -> Result<(), Error> {
    let event = Sample {
        id: "vba-open",
        host: Host::Word,
        kind: Kind::VbaEvent,
        name: "Document_Open",
        input_sha256: Digest([7; 32]),
        ..VBA
    };
    let procedure = Sample {
        id: "vba-styles",
        kind: Kind::VbaSub,
        name: "Styles.Apply",
        ..event
    };
    let opened = Trace {
        triggers: &["Document_Open", "Styles.Apply"],
        ..CLOSE
    };
    let unknown_external = Inventory {
        external: None,
        ..LOCAL
    };
    for (mut case, approval) in [
        approved(VBA, TOTAL, "net"),
        approved(event, opened, "open"),
        approved(procedure, opened, "styles"),
        approved(XLM, CLOSE, "close"),
    ] {
        let complete = [case];
        let findings = audit(SCOPE, &complete, &[approval])?;
        assert_eq!(
            findings[0].recommendation(),
            Recommendation::ReviewForMigration
        );

        for inventory in inventories(None).into_iter().chain([unknown_external]) {
            case.inventory = inventory;
            let cases = [case];
            let findings = audit(SCOPE, &cases, &[approval])?;
            assert_eq!(findings[0].inventory, inventory);
            assert_eq!(
                findings[0].local,
                LocalReview::InventoryOnly(Pending::UnknownDependencies)
            );
            assert_eq!(
                findings[0].recommendation(),
                Recommendation::KeepOriginalEnvironment
            );
        }
    }
    Ok(())
}

#[test]
fn an_exact_xlm_decision_cannot_clear_external_requirements() -> Result<(), Error> {
    use Recommendation::{KeepOriginalEnvironment, ReviewForMigration};
    use Requirement::{License, Peripheral, SecondDevice, Server};

    let (mut sheet, mut approval) = approved(XLM, CLOSE, "approve-close");
    let changed = Trace {
        returned: Some(Value::Empty),
        triggers: &[],
        ..CLOSE
    };
    sheet.candidate.as_mut().expect("candidate capture").trace = Some(changed);
    approval.decision = Some(Decision {
        id: "close-difference",
        reference: CLOSE,
        candidate: changed,
    });
    let requirements: [(&[Requirement], Recommendation); 6] = [
        (&[], ReviewForMigration),
        (&[Server], KeepOriginalEnvironment),
        (&[SecondDevice], KeepOriginalEnvironment),
        (&[Peripheral], KeepOriginalEnvironment),
        (&[License], KeepOriginalEnvironment),
        (
            &[Server, SecondDevice, Peripheral, License],
            KeepOriginalEnvironment,
        ),
    ];
    for (external, expected) in requirements {
        sheet.inventory.external = Some(external);
        let cases = [sheet];
        let findings = audit(SCOPE, &cases, &[approval])?;
        assert_eq!(findings[0].inventory.external, Some(external));
        assert_eq!(
            findings[0].local,
            LocalReview::Compared {
                approval_id: "approve-close",
                reference: sheet.reference.as_ref().expect("reference capture"),
                candidate: sheet.candidate.as_ref().expect("candidate capture"),
                differences: Differences {
                    arguments: false,
                    returned: true,
                    trigger_order: true,
                },
                decision_id: Some("close-difference"),
            }
        );
        assert_eq!(findings[0].recommendation(), expected, "{external:?}");
    }
    sheet.inventory.external = Some(&[License, Server, License]);
    assert_eq!(
        audit(SCOPE, &[sheet], &[approval]),
        Err(Error::InvalidInventory)
    );
    Ok(())
}

#[test]
fn named_inventory_accepts_a_full_batch_and_rejects_an_invalid_tail() -> Result<(), Error> {
    let ids: Vec<_> = (0..=MAX_SAMPLES).map(|i| format!("entry-{i}")).collect();
    let mut cases: Vec<_> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| Case {
            sample: Sample {
                id,
                ..if i % 2 == 0 { VBA } else { XLM }
            },
            inventory: LOCAL,
            reference: None,
            candidate: None,
        })
        .collect();
    assert_eq!(audit(SCOPE, &cases, &[]), Err(Error::SampleCount));
    cases.truncate(MAX_SAMPLES);
    let findings = audit(SCOPE, &cases, &[])?;
    assert_eq!(findings.len(), MAX_SAMPLES);
    for (finding, case) in findings.iter().zip(&cases) {
        assert_eq!(finding.sample, case.sample);
        assert_eq!(
            finding.local,
            LocalReview::InventoryOnly(Pending::NoApproval)
        );
        assert_eq!(
            finding.recommendation(),
            Recommendation::KeepOriginalEnvironment
        );
    }
    let last = MAX_SAMPLES - 1;
    cases[last].sample = Sample {
        host: Host::Word,
        ..XLM
    };
    assert_eq!(audit(SCOPE, &cases, &[]), Err(Error::InvalidSample));
    cases[last].sample = Sample {
        id: "ENTRY-0",
        ..XLM
    };
    assert_eq!(audit(SCOPE, &cases, &[]), Err(Error::DuplicateSample));
    Ok(())
}
