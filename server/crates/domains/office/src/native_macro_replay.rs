//! I04 (#1048). Compare an approved business result with a native rehearsal.
//! The host authenticates the actor, resolves tenant-owned targets and supplies
//! fresh approvals separately from the capture. No VBA, dispatch or persistence.

use setjoin_contracts::ids::{ActorId, Digest};
use sha2::{Digest as _, Sha256};

pub const MAX_STEPS: usize = 64;
const EMPTY: Digest = Digest([0; 32]);

/// The catalog revision pins the specified macro and its native replacement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: u64,
    pub actor: ActorId,
    pub workflow_id: u64,
    pub revision: u64,
}

/// Tenant directory recipient or Drive destination, resolved by the host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    pub tenant_id: u64,
    pub id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Calculate,
    RenderArtifact,
    SendMail(Target),
    WriteDrive(Target),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rollback {
    pub error_code: u32,
    pub restored_state_sha256: Digest,
    pub discarded_effects: usize,
}

impl Rollback {
    fn verify(self, reference: &Trace<'_>, step: usize, staged: usize) -> Result<(), Error> {
        if step != reference.steps.len()
            || self.error_code == 0
            || self.restored_state_sha256 != reference.initial_state_sha256
            || self.discarded_effects != staged
        {
            return Err(Error::InvalidRollback(step));
        }
        Ok(())
    }
}

/// External effects may only be staged. A rollback discards the whole queue
/// and restores the initial snapshot. It cannot undo a delivered message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome<A> {
    Calculated(Digest),
    Artifact(A),
    Staged,
    RolledBack(Rollback),
}

/// Use SHA-256 of canonical typed inputs and calculation results. For sends
/// and writes the input is the exact artifact displayed for that action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Step<A = Digest> {
    pub action: Action,
    pub input_sha256: Digest,
    pub outcome: Outcome<A>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Trace<'a, A = Digest> {
    pub scope: Scope,
    pub initial_state_sha256: Digest,
    pub steps: &'a [Step<A>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectScope {
    pub workflow: Scope,
    /// One-based position in the complete workflow, including local steps.
    pub step: usize,
    pub action: Action,
    pub payload_sha256: Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Approver<'a> {
    pub tenant_id: u64,
    pub actor: ActorId,
    pub name: &'a str,
}

/// A current host decision for exactly what was displayed. Denied, revoked
/// or unknown decisions must supply no approver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectApproval<'a> {
    pub displayed: Option<EffectScope>,
    pub approved_by: Option<Approver<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    UnapprovedWorkflow,
    ScopeMismatch,
    StepCount,
    InvalidSnapshot,
    InvalidStep(usize),
    InvalidRollback(usize),
    MissingApproval(usize),
    DisplayMismatch(usize),
    UnusedApproval,
    ActionMismatch(usize),
    InputMismatch(usize),
    OutcomeMismatch(usize),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Plan<'a> {
    scope: Scope,
    initial_state_sha256: Digest,
    steps: Vec<(Step, Option<Approver<'a>>)>,
}

fn check_approval<'a>(
    required: EffectScope,
    approval: Option<&EffectApproval<'a>>,
) -> Result<Approver<'a>, Error> {
    let missing = Error::MissingApproval(required.step);
    let approval = approval.ok_or(missing)?;
    if approval.displayed != Some(required) {
        return Err(Error::DisplayMismatch(required.step));
    }
    let approver = approval.approved_by.ok_or(missing)?;
    if approver.tenant_id != required.workflow.tenant_id {
        return Err(Error::ScopeMismatch);
    }
    if approver.name.trim().is_empty()
        || approver.name.len() > 96
        || approver.name.chars().any(char::is_control)
    {
        return Err(missing);
    }
    Ok(approver)
}

/// Supply the approved reference from the trusted catalog, or None if absent
/// or revoked. Require one decision per external action in workflow order,
/// even for repeated targets or an action expected to fail.
pub fn preflight<'a>(
    scope: Scope,
    approved_workflow: Option<Trace<'_>>,
    approvals: &[EffectApproval<'a>],
) -> Result<Plan<'a>, Error> {
    let reference = approved_workflow.ok_or(Error::UnapprovedWorkflow)?;
    if scope.tenant_id == 0
        || scope.workflow_id == 0
        || scope.revision == 0
        || reference.scope != scope
    {
        return Err(Error::ScopeMismatch);
    }
    if reference.steps.is_empty() || reference.steps.len() > MAX_STEPS {
        return Err(Error::StepCount);
    }
    if reference.initial_state_sha256 == EMPTY {
        return Err(Error::InvalidSnapshot);
    }
    let mut decisions = approvals.iter();
    let mut steps = Vec::with_capacity(reference.steps.len());
    let mut staged = 0;
    for (index, &step) in reference.steps.iter().enumerate() {
        let number = index + 1;
        if step.input_sha256 == EMPTY {
            return Err(Error::InvalidStep(number));
        }
        let approver = match step.action {
            Action::Calculate | Action::RenderArtifact => None,
            Action::SendMail(target) | Action::WriteDrive(target) => {
                if target.tenant_id != scope.tenant_id || target.id == 0 {
                    return Err(Error::ScopeMismatch);
                }
                let required = EffectScope {
                    workflow: scope,
                    step: number,
                    action: step.action,
                    payload_sha256: step.input_sha256,
                };
                Some(check_approval(required, decisions.next())?)
            }
        };
        match (step.action, step.outcome) {
            (Action::Calculate, Outcome::Calculated(d)) if d != EMPTY => {}
            (Action::RenderArtifact, Outcome::Artifact(d)) if d != EMPTY => {}
            (Action::SendMail(_) | Action::WriteDrive(_), Outcome::Staged) => staged += 1,
            (_, Outcome::RolledBack(receipt)) => receipt.verify(&reference, number, staged)?,
            _ => return Err(Error::InvalidStep(number)),
        }
        steps.push((step, approver));
    }
    if decisions.next().is_some() {
        return Err(Error::UnusedApproval);
    }
    Ok(Plan {
        scope,
        initial_state_sha256: reference.initial_state_sha256,
        steps,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Comparison<'a> {
    pub step: usize,
    pub expected: Step,
    pub native: Step,
    pub approved_by: Option<Approver<'a>>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Receipt<'a> {
    scope: Scope,
    comparisons: Vec<Comparison<'a>>,
}

impl<'a> Receipt<'a> {
    pub fn scope(&self) -> Scope {
        self.scope
    }

    pub fn comparisons(&self) -> &[Comparison<'a>] {
        &self.comparisons
    }

    pub fn rollback(&self) -> Option<Rollback> {
        match self.comparisons.last()?.native.outcome {
            Outcome::RolledBack(receipt) => Some(receipt),
            _ => None,
        }
    }

    /// No legacy code ran. Even an exact match cannot establish
    /// legacy_macro_execution_compatible. Recovery alone establishes no success.
    pub fn claim(&self) -> Option<&'static str> {
        self.rollback()
            .is_none()
            .then_some("native_action_equivalent")
    }
}

impl<'a> Plan<'a> {
    /// Compare an independent native capture. Hash artifact bytes here and
    /// retain only their digest. No partial receipt survives a mismatch.
    pub fn compare(&self, native: Trace<'_, &[u8]>) -> Result<Receipt<'a>, Error> {
        if native.scope != self.scope {
            return Err(Error::ScopeMismatch);
        }
        if native.initial_state_sha256 != self.initial_state_sha256 {
            return Err(Error::InvalidSnapshot);
        }
        if native.steps.len() != self.steps.len() {
            return Err(Error::StepCount);
        }
        let mut comparisons = Vec::with_capacity(self.steps.len());
        let pairs = self.steps.iter().zip(native.steps);
        for (index, (&(expected, approved_by), actual)) in pairs.enumerate() {
            let step = index + 1;
            if actual.action != expected.action {
                return Err(Error::ActionMismatch(step));
            }
            if actual.input_sha256 != expected.input_sha256 {
                return Err(Error::InputMismatch(step));
            }
            let outcome = match actual.outcome {
                Outcome::Calculated(d) => Outcome::Calculated(d),
                Outcome::Artifact(bytes) => Outcome::Artifact(Digest(Sha256::digest(bytes).into())),
                Outcome::Staged => Outcome::Staged,
                Outcome::RolledBack(receipt) => Outcome::RolledBack(receipt),
            };
            if outcome != expected.outcome {
                return Err(Error::OutcomeMismatch(step));
            }
            comparisons.push(Comparison {
                step,
                expected,
                native: Step {
                    action: actual.action,
                    input_sha256: actual.input_sha256,
                    outcome,
                },
                approved_by,
            });
        }
        Ok(Receipt {
            scope: self.scope,
            comparisons,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIAL: Digest = Digest([1; 32]);
    const INPUT: Digest = Digest([2; 32]);
    const TOTAL: Digest = Digest([3; 32]);
    const SEND: Action = Action::SendMail(Target {
        tenant_id: 7,
        id: 21,
    });
    const WRITE: Action = Action::WriteDrive(Target {
        tenant_id: 7,
        id: 22,
    });
    const RECOVERY: Rollback = Rollback {
        error_code: 17,
        restored_state_sha256: INITIAL,
        discarded_effects: 1,
    };

    fn scope() -> Scope {
        Scope {
            tenant_id: 7,
            actor: ActorId::new(42).unwrap(),
            workflow_id: 12,
            revision: 3,
        }
    }

    fn artifact() -> Digest {
        let sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        Digest::from_hex(sha256).unwrap()
    }

    fn steps<A>(output: A) -> [Step<A>; 4] {
        [
            Step {
                action: Action::Calculate,
                input_sha256: INPUT,
                outcome: Outcome::Calculated(TOTAL),
            },
            Step {
                action: Action::RenderArtifact,
                input_sha256: TOTAL,
                outcome: Outcome::Artifact(output),
            },
            Step {
                action: SEND,
                input_sha256: artifact(),
                outcome: Outcome::Staged,
            },
            Step {
                action: WRITE,
                input_sha256: artifact(),
                outcome: Outcome::Staged,
            },
        ]
    }

    fn native() -> [Step<&'static [u8]>; 4] {
        steps(b"abc")
    }

    fn trace<A>(steps: &[Step<A>]) -> Trace<'_, A> {
        Trace {
            scope: scope(),
            initial_state_sha256: INITIAL,
            steps,
        }
    }

    fn approvals() -> [EffectApproval<'static>; 2] {
        let decisions = [(3, SEND, 53, "Ari"), (4, WRITE, 54, "Lee")];
        decisions.map(|(step, action, id, name)| EffectApproval {
            displayed: Some(EffectScope {
                workflow: scope(),
                step,
                action,
                payload_sha256: artifact(),
            }),
            approved_by: Some(Approver {
                tenant_id: 7,
                actor: ActorId::new(id).unwrap(),
                name,
            }),
        })
    }

    fn plan(grants: &[EffectApproval<'static>]) -> Result<Plan<'static>, Error> {
        preflight(scope(), Some(trace(&steps(artifact()))), grants)
    }

    #[test]
    fn deterministic_receipt_caps_the_claim_and_retains_each_decision() -> Result<(), Error> {
        let grants = approvals();
        let plan = plan(&grants)?;
        let receipt = plan.compare(trace(&native()))?;
        assert_eq!(receipt, plan.compare(trace(&native()))?);
        assert_eq!(receipt.scope(), scope());
        assert_eq!(receipt.claim(), Some("native_action_equivalent"));
        assert_ne!(receipt.claim(), Some("legacy_macro_execution_compatible"));
        assert_eq!(receipt.rollback(), None);
        assert_eq!(receipt.comparisons().len(), 4);
        for (i, row) in receipt.comparisons().iter().enumerate() {
            assert_eq!(row.step, i + 1);
            assert_eq!(row.expected, steps(artifact())[i]);
            assert_eq!(row.native, row.expected);
            let approver = if i < 2 {
                None
            } else {
                grants[i - 2].approved_by
            };
            assert_eq!(row.approved_by, approver);
        }
        Ok(())
    }

    #[test]
    fn rejects_input_calculation_artifact_order_and_effect_drift() -> Result<(), Error> {
        let plan = plan(&approvals())?;
        let mut actual = native();
        let mut changed = trace(&actual);
        changed.initial_state_sha256 = TOTAL;
        assert_eq!(plan.compare(changed), Err(Error::InvalidSnapshot));
        actual[0].input_sha256 = TOTAL;
        assert_eq!(plan.compare(trace(&actual)), Err(Error::InputMismatch(1)));
        actual = native();
        actual[0].outcome = Outcome::Calculated(INPUT);
        assert_eq!(plan.compare(trace(&actual)), Err(Error::OutcomeMismatch(1)));
        actual = native();
        actual[1].outcome = Outcome::Artifact(b"abd");
        assert_eq!(plan.compare(trace(&actual)), Err(Error::OutcomeMismatch(2)));
        actual = native();
        actual.swap(2, 3);
        assert_eq!(plan.compare(trace(&actual)), Err(Error::ActionMismatch(3)));
        actual = native();
        actual[3].input_sha256 = INPUT;
        assert_eq!(plan.compare(trace(&actual)), Err(Error::InputMismatch(4)));
        actual = native();
        actual[3].outcome = Outcome::RolledBack(RECOVERY);
        assert_eq!(plan.compare(trace(&actual)), Err(Error::OutcomeMismatch(4)));
        assert_eq!(plan.compare(trace(&actual[..3])), Err(Error::StepCount));
        Ok(())
    }

    #[test]
    fn every_effect_requires_its_own_display_and_named_approver() {
        assert_eq!(plan(&[]), Err(Error::MissingApproval(3)));
        assert_eq!(plan(&approvals()[..1]), Err(Error::MissingApproval(4)));
        for i in 0..2 {
            let mut grants = approvals();
            grants[i].displayed = None;
            assert_eq!(plan(&grants), Err(Error::DisplayMismatch(i + 3)));
            grants = approvals();
            grants[i].approved_by = None;
            assert_eq!(plan(&grants), Err(Error::MissingApproval(i + 3)));
            for name in ["", "   ", "bad\nname"] {
                grants = approvals();
                grants[i].approved_by.as_mut().unwrap().name = name;
                assert_eq!(plan(&grants), Err(Error::MissingApproval(i + 3)));
            }
        }
        let [send, write] = approvals();
        assert_eq!(plan(&[send, write, write]), Err(Error::UnusedApproval));
        assert_eq!(plan(&[write, send]), Err(Error::DisplayMismatch(3)));
        let mut repeated = steps(artifact());
        repeated[3] = repeated[2];
        assert_eq!(
            preflight(scope(), Some(trace(&repeated)), &[send, send]),
            Err(Error::DisplayMismatch(4))
        );
    }

    #[test]
    fn display_binds_the_exact_revision_actor_action_target_and_payload() {
        let [mut send, write] = approvals();
        let shown = send.displayed.unwrap();
        for changed in [
            EffectScope {
                workflow: Scope {
                    revision: 2,
                    ..scope()
                },
                ..shown
            },
            EffectScope {
                workflow: Scope {
                    actor: ActorId::new(99).unwrap(),
                    ..scope()
                },
                ..shown
            },
            EffectScope {
                action: Action::WriteDrive(Target {
                    tenant_id: 7,
                    id: 21,
                }),
                ..shown
            },
            EffectScope {
                action: Action::SendMail(Target {
                    tenant_id: 7,
                    id: 99,
                }),
                ..shown
            },
            EffectScope {
                payload_sha256: TOTAL,
                ..shown
            },
        ] {
            send.displayed = Some(changed);
            assert_eq!(plan(&[send, write]), Err(Error::DisplayMismatch(3)));
        }
    }

    #[test]
    fn denies_unapproved_workflows_and_foreign_authority_or_evidence() -> Result<(), Error> {
        let grants = approvals();
        assert_eq!(
            preflight(scope(), None, &grants),
            Err(Error::UnapprovedWorkflow)
        );
        let reference = steps(artifact());
        let admitted = plan(&grants)?;
        for foreign in [
            Scope {
                tenant_id: 8,
                ..scope()
            },
            Scope {
                actor: ActorId::new(43).unwrap(),
                ..scope()
            },
            Scope {
                workflow_id: 13,
                ..scope()
            },
        ] {
            assert_eq!(
                preflight(foreign, Some(trace(&reference)), &grants),
                Err(Error::ScopeMismatch)
            );
            let capture = native();
            let mut other = trace(&capture);
            other.scope = foreign;
            assert_eq!(admitted.compare(other), Err(Error::ScopeMismatch));
        }
        let mut foreign = grants;
        foreign[1].approved_by.as_mut().unwrap().tenant_id = 8;
        assert_eq!(plan(&foreign), Err(Error::ScopeMismatch));
        let mut other = reference;
        other[2].action = Action::SendMail(Target {
            tenant_id: 8,
            id: 21,
        });
        foreign = grants;
        foreign[0].displayed.as_mut().unwrap().action = other[2].action;
        assert_eq!(
            preflight(scope(), Some(trace(&other)), &foreign),
            Err(Error::ScopeMismatch)
        );
        let mut actual = native();
        actual[3].action = Action::WriteDrive(Target {
            tenant_id: 8,
            id: 22,
        });
        assert_eq!(
            admitted.compare(trace(&actual)),
            Err(Error::ActionMismatch(4))
        );
        Ok(())
    }

    #[test]
    fn failed_write_must_discard_the_staged_send_and_restore_the_snapshot() -> Result<(), Error> {
        let mut expected = steps(artifact());
        let mut actual = native();
        expected[3].outcome = Outcome::RolledBack(RECOVERY);
        actual[3].outcome = Outcome::RolledBack(RECOVERY);
        let reference = trace(&expected);
        assert_eq!(
            preflight(scope(), Some(reference), &approvals()[..1]),
            Err(Error::MissingApproval(4))
        );
        let plan = preflight(scope(), Some(reference), &approvals())?;
        let receipt = plan.compare(trace(&actual))?;
        assert_eq!(receipt.rollback(), Some(RECOVERY));
        assert_eq!(receipt.claim(), None);
        assert_eq!(
            plan.compare(trace(&native())),
            Err(Error::OutcomeMismatch(4))
        );
        for invalid in [
            Rollback {
                error_code: 0,
                ..RECOVERY
            },
            Rollback {
                restored_state_sha256: TOTAL,
                ..RECOVERY
            },
            Rollback {
                discarded_effects: 0,
                ..RECOVERY
            },
        ] {
            expected[3].outcome = Outcome::RolledBack(invalid);
            actual[3].outcome = Outcome::RolledBack(invalid);
            assert_eq!(
                preflight(scope(), Some(trace(&expected)), &approvals()),
                Err(Error::InvalidRollback(4))
            );
            assert_eq!(plan.compare(trace(&actual)), Err(Error::OutcomeMismatch(4)));
        }
        expected[2].outcome = Outcome::RolledBack(Rollback {
            discarded_effects: 0,
            ..RECOVERY
        });
        assert_eq!(
            preflight(scope(), Some(trace(&expected)), &approvals()),
            Err(Error::InvalidRollback(3))
        );
        Ok(())
    }

    #[test]
    fn bounds_and_invalid_evidence_fail_closed_even_on_local_steps() -> Result<(), Error> {
        let local = steps(artifact())[0];
        let batch = [local; MAX_STEPS + 1];
        for steps in [&batch[..0], &batch[..]] {
            assert_eq!(
                preflight(scope(), Some(trace(steps)), &[]),
                Err(Error::StepCount)
            );
        }
        let mut reference = trace(&batch[..MAX_STEPS]);
        let plan = preflight(scope(), Some(reference), &[])?;
        let actual = [native()[0]; MAX_STEPS];
        assert_eq!(plan.compare(trace(&actual))?.comparisons().len(), MAX_STEPS);
        reference.initial_state_sha256 = EMPTY;
        assert_eq!(
            preflight(scope(), Some(reference), &[]),
            Err(Error::InvalidSnapshot)
        );
        assert_eq!(
            preflight(scope(), Some(trace(&steps(EMPTY))), &approvals()),
            Err(Error::InvalidStep(2))
        );
        for invalid in [
            Step {
                input_sha256: EMPTY,
                ..local
            },
            Step {
                outcome: Outcome::Calculated(EMPTY),
                ..local
            },
            Step {
                outcome: Outcome::Staged,
                ..local
            },
            Step {
                action: Action::RenderArtifact,
                ..local
            },
        ] {
            assert_eq!(
                preflight(scope(), Some(trace(&[invalid])), &[]),
                Err(Error::InvalidStep(1))
            );
        }
        Ok(())
    }
}
