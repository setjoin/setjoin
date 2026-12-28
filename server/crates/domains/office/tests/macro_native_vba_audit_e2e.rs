//! Synthetic evidence for native replacements (#1048) and legacy macro review (#1049).

use setjoin_contracts::ids::{ActorId, Digest};
use setjoin_office::{
    native_macro_replay::{
        preflight, Action, Approver, EffectApproval, EffectScope, Error, Outcome, Rollback, Scope,
        Step, Target, Trace, MAX_STEPS,
    },
    vba_macro_audit as audit,
};
use sha2::{Digest as _, Sha256};

const WORKBOOK: Digest = Digest([1; 32]);
const REPORT: &[u8] = b"total,42\n";
const WRITE: Action = Action::WriteDrive(Target {
    tenant_id: 7,
    id: 31,
});
const SEND: Action = Action::SendMail(Target {
    tenant_id: 7,
    id: 32,
});

fn workflow() -> Scope {
    Scope {
        tenant_id: 7,
        actor: ActorId::new(11).expect("actor"),
        workflow_id: 23,
        revision: 4,
    }
}

fn trace<A>(steps: &[Step<A>]) -> Trace<'_, A> {
    Trace {
        scope: workflow(),
        initial_state_sha256: WORKBOOK,
        steps,
    }
}

fn report_digest() -> Digest {
    Digest(Sha256::digest(REPORT).into())
}

fn staged<A>(action: Action) -> Step<A> {
    Step {
        action,
        input_sha256: report_digest(),
        outcome: Outcome::Staged,
    }
}

fn grant(step: usize, action: Action, name: &str) -> EffectApproval<'_> {
    EffectApproval {
        displayed: Some(EffectScope {
            workflow: workflow(),
            step,
            action,
            payload_sha256: report_digest(),
        }),
        approved_by: Some(Approver {
            tenant_id: 7,
            actor: ActorId::new(12).expect("reviewer"),
            name,
        }),
    }
}

#[test]
fn repeated_writes_require_distinct_decisions_through_the_last_allowed_step() -> Result<(), Error> {
    let catalog = [staged::<Digest>(WRITE); MAX_STEPS + 1];
    let mut capture = [staged::<&[u8]>(WRITE); MAX_STEPS + 1];
    let approvals: Vec<_> = (1..=MAX_STEPS + 1)
        .map(|step| grant(step, WRITE, "Lee"))
        .collect();
    for count in [0, MAX_STEPS + 1] {
        assert_eq!(
            preflight(
                workflow(),
                Some(trace(&catalog[..count])),
                &approvals[..count]
            ),
            Err(Error::StepCount)
        );
    }

    let reference = Some(trace(&catalog[..MAX_STEPS]));
    let last_index = MAX_STEPS - 1;
    assert_eq!(
        preflight(workflow(), None, &approvals[..MAX_STEPS]),
        Err(Error::UnapprovedWorkflow)
    );
    assert_eq!(
        preflight(workflow(), reference, &approvals[..last_index]),
        Err(Error::MissingApproval(MAX_STEPS))
    );
    assert_eq!(
        preflight(workflow(), reference, &approvals),
        Err(Error::UnusedApproval)
    );
    let mut decisions = approvals[..MAX_STEPS].to_vec();
    decisions[last_index] = approvals[0];
    assert_eq!(
        preflight(workflow(), reference, &decisions),
        Err(Error::DisplayMismatch(MAX_STEPS))
    );

    // The approver limit counts UTF-8 bytes, even on the final decision.
    let name = "é".repeat(48);
    let longer = format!("{name}x");
    decisions[last_index] = grant(MAX_STEPS, WRITE, &longer);
    assert_eq!(
        preflight(workflow(), reference, &decisions),
        Err(Error::MissingApproval(MAX_STEPS))
    );
    decisions[last_index] = grant(MAX_STEPS, WRITE, &name);
    let plan = preflight(workflow(), reference, &decisions)?;
    assert_eq!(plan.compare(trace(&capture)), Err(Error::StepCount));
    let receipt = plan.compare(trace(&capture[..MAX_STEPS]))?;
    assert_eq!(receipt.claim(), Some("native_action_equivalent"));
    assert_eq!(receipt.comparisons().len(), MAX_STEPS);
    let last = &receipt.comparisons()[last_index];
    assert_eq!(last.step, MAX_STEPS);
    assert_eq!(last.approved_by, decisions[last_index].approved_by);

    capture[last_index].input_sha256 = WORKBOOK;
    assert_eq!(
        plan.compare(trace(&capture[..MAX_STEPS])),
        Err(Error::InputMismatch(MAX_STEPS))
    );
    capture[last_index] = staged(SEND);
    assert_eq!(
        plan.compare(trace(&capture[..MAX_STEPS])),
        Err(Error::ActionMismatch(MAX_STEPS))
    );
    Ok(())
}

#[test]
fn rollback_must_discard_both_staged_effects_and_earns_no_claim() -> Result<(), Error> {
    let recovery = Rollback {
        error_code: 9,
        restored_state_sha256: WORKBOOK,
        discarded_effects: 2,
    };
    let expected = [
        Step {
            action: Action::RenderArtifact,
            input_sha256: WORKBOOK,
            outcome: Outcome::Artifact(report_digest()),
        },
        staged(SEND),
        staged(WRITE),
        Step {
            outcome: Outcome::RolledBack(recovery),
            ..staged(WRITE)
        },
    ];
    let grants = [
        grant(2, SEND, "Ari"),
        grant(3, WRITE, "Lee"),
        grant(4, WRITE, "Sam"),
    ];
    assert_eq!(
        preflight(workflow(), Some(trace(&expected)), &grants[..2]),
        Err(Error::MissingApproval(4))
    );
    let plan = preflight(workflow(), Some(trace(&expected)), &grants)?;
    let mut captured = [
        Step {
            action: Action::RenderArtifact,
            input_sha256: WORKBOOK,
            outcome: Outcome::Artifact(REPORT),
        },
        staged(SEND),
        staged(WRITE),
        staged(WRITE),
    ];
    assert_eq!(
        plan.compare(trace(&captured)),
        Err(Error::OutcomeMismatch(4))
    );
    for discarded_effects in [1, 3] {
        let wrong = Rollback {
            discarded_effects,
            ..recovery
        };
        let mut invalid = expected;
        invalid[3].outcome = Outcome::RolledBack(wrong);
        assert_eq!(
            preflight(workflow(), Some(trace(&invalid)), &grants),
            Err(Error::InvalidRollback(4))
        );
        captured[3].outcome = Outcome::RolledBack(wrong);
        assert_eq!(
            plan.compare(trace(&captured)),
            Err(Error::OutcomeMismatch(4))
        );
    }
    captured[3].outcome = Outcome::RolledBack(recovery);
    let receipt = plan.compare(trace(&captured))?;
    assert_eq!(receipt.rollback(), Some(recovery));
    assert_eq!(receipt.claim(), None);
    assert_eq!(receipt.comparisons()[0].native, expected[0]);
    assert_eq!(receipt.comparisons()[3].approved_by, grants[2].approved_by);
    captured[0].outcome = Outcome::Artifact(b"total,43\n");
    assert_eq!(
        plan.compare(trace(&captured)),
        Err(Error::OutcomeMismatch(1))
    );
    Ok(())
}

const REVIEW: audit::Scope = audit::Scope {
    tenant_id: 7,
    review_id: 19,
};

fn evidence(kind: audit::Kind) -> (audit::Case<'static>, audit::Approval<'static>) {
    use audit::Kind::*;
    let name = match kind {
        VbaFunction => "Total",
        VbaSub => "Export",
        VbaEvent => "Workbook_Open",
        LegacyMacroSheet => "Sheet1.Start",
    };
    let sample = audit::Sample {
        scope: REVIEW,
        id: name,
        name,
        host: audit::Host::Excel,
        kind,
        origin: audit::Origin::Synthetic,
        input_sha256: WORKBOOK,
    };
    let plan = audit::Plan {
        sample,
        lab_id: "lab-3",
        role: "editor",
        language: "en",
        region: "GB",
        config_sha256: Digest([2; 32]),
        steps: &["open", "recalculate"],
    };
    let reference = audit::Capture {
        plan,
        environment: audit::Environment::IsolatedWindowsOffice,
        build: "office-16",
        copy_id: "copy-a",
        trace: Some(audit::Trace {
            arguments: &[],
            returned: (kind == VbaFunction).then_some(audit::Value::Empty),
            triggers: &["Workbook_Open", "Calculate", "Calculate"],
        }),
    };
    let candidate = audit::Capture {
        environment: audit::Environment::IsolatedCandidate,
        build: "candidate-2",
        copy_id: "copy-b",
        ..reference
    };
    let case = audit::Case {
        sample,
        inventory: audit::Inventory {
            syntax: Some(&[]),
            object_model: Some(&["Workbook"]),
            user_defined_functions: Some(&[]),
            cross_process: Some(&[]),
            external: Some(&[]),
        },
        reference: Some(reference),
        candidate: Some(candidate),
    };
    let approval = audit::Approval {
        id: "approval-19",
        plan,
        reference_build: reference.build,
        candidate_build: candidate.build,
        decision: None,
    };
    (case, approval)
}

#[test]
fn exact_exception_cannot_replace_a_missing_vba_or_xlm_observation() -> Result<(), audit::Error> {
    use audit::{Kind, LocalReview, Pending, Recommendation};

    for kind in [
        Kind::VbaFunction,
        Kind::VbaSub,
        Kind::VbaEvent,
        Kind::LegacyMacroSheet,
    ] {
        let (case, approval) = evidence(kind);
        let cases = [case];
        let complete = audit::audit(REVIEW, &cases, &[approval])?;
        assert_eq!(
            complete[0].recommendation(),
            Recommendation::ReviewForMigration
        );
        let observed = case.reference.expect("reference").trace.expect("trace");
        let mut incomplete = observed;
        match kind {
            Kind::VbaFunction => incomplete.returned = None,
            Kind::VbaSub => incomplete.returned = Some(audit::Value::Empty),
            Kind::VbaEvent => incomplete.triggers = &["Calculate", "Calculate"],
            Kind::LegacyMacroSheet => incomplete.triggers = &[],
        }
        for (reference, candidate) in [(observed, incomplete), (incomplete, observed)] {
            let mut entry = case;
            entry.reference.as_mut().expect("reference").trace = Some(reference);
            entry.candidate.as_mut().expect("candidate").trace = Some(candidate);
            let exception = audit::Approval {
                decision: Some(audit::Decision {
                    id: "exception-1",
                    reference,
                    candidate,
                }),
                ..approval
            };
            let cases = [entry];
            let findings = audit::audit(REVIEW, &cases, &[exception])?;
            assert_eq!(
                findings[0].local,
                LocalReview::InventoryOnly(Pending::NotReproduced),
                "{kind:?}"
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
fn xlm_exception_cannot_cover_lost_triggers_or_a_peripheral() -> Result<(), audit::Error> {
    use audit::Recommendation::{KeepOriginalEnvironment, ReviewForMigration};

    let (case, mut approval) = evidence(audit::Kind::LegacyMacroSheet);
    let reference = case.reference.expect("reference");
    let before = reference.trace.expect("trace");
    let reordered = audit::Trace {
        triggers: &["Calculate", "Workbook_Open", "Calculate"],
        ..before
    };
    let shortened = audit::Trace {
        triggers: &["Workbook_Open", "Calculate"],
        ..before
    };
    approval.decision = Some(audit::Decision {
        id: "order-only",
        reference: before,
        candidate: reordered,
    });

    for (after, external, decision_id, recommendation) in [
        (reordered, &[][..], Some("order-only"), ReviewForMigration),
        (shortened, &[], None, KeepOriginalEnvironment),
        (
            reordered,
            &[audit::Requirement::Peripheral],
            Some("order-only"),
            KeepOriginalEnvironment,
        ),
    ] {
        let candidate = audit::Capture {
            trace: Some(after),
            ..case.candidate.expect("candidate")
        };
        let mut entry = case;
        entry.candidate = Some(candidate);
        entry.inventory.external = Some(external);
        let cases = [entry];
        let findings = audit::audit(REVIEW, &cases, &[approval])?;
        assert_eq!(
            findings[0].local,
            audit::LocalReview::Compared {
                approval_id: approval.id,
                reference: &reference,
                candidate: &candidate,
                differences: audit::Differences {
                    trigger_order: true,
                    ..Default::default()
                },
                decision_id,
            }
        );
        assert_eq!(findings[0].recommendation(), recommendation);
    }
    Ok(())
}

#[test]
fn submitted_xlm_stays_inventory_only_alongside_approved_vba() -> Result<(), audit::Error> {
    use audit::{Kind, LocalReview, Pending, Recommendation};

    let (function, approval) = evidence(Kind::VbaFunction);
    let (mut sheet, mut sheet_approval) = evidence(Kind::LegacyMacroSheet);
    sheet_approval.id = "sheet-approval";
    let synthetic = [function, sheet];
    let approved = audit::audit(REVIEW, &synthetic, &[approval, sheet_approval])?;
    assert_eq!(
        approved[1].recommendation(),
        Recommendation::ReviewForMigration
    );

    sheet.sample.origin = audit::Origin::UserSubmitted;
    for capture in [&mut sheet.reference, &mut sheet.candidate]
        .into_iter()
        .flatten()
    {
        capture.plan.sample = sheet.sample;
    }
    let cases = [function, sheet];
    let findings = audit::audit(REVIEW, &cases, &[approval])?;
    let [vba, xlm] = findings.as_slice() else {
        return Err(audit::Error::SampleCount);
    };
    assert_eq!(vba.recommendation(), Recommendation::ReviewForMigration);
    assert_eq!(xlm.sample, sheet.sample);
    assert_eq!(xlm.inventory, sheet.inventory);
    assert_eq!(
        xlm.local,
        LocalReview::InventoryOnly(Pending::UncontrolledOrigin)
    );
    assert_eq!(
        xlm.recommendation(),
        Recommendation::KeepOriginalEnvironment
    );

    // Neither reusing the synthetic approval nor relabeling it admits the submission.
    for origin in [audit::Origin::Synthetic, audit::Origin::UserSubmitted] {
        sheet_approval.plan.sample.origin = origin;
        assert_eq!(
            audit::audit(REVIEW, &cases, &[approval, sheet_approval]),
            Err(audit::Error::InvalidApproval)
        );
    }
    let mut invalid_host = synthetic[1];
    invalid_host.sample.host = audit::Host::Word;
    assert_eq!(
        audit::audit(REVIEW, &[function, invalid_host], &[approval]),
        Err(audit::Error::InvalidSample)
    );
    Ok(())
}
