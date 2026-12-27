//! I04 (#1048). Compare a reviewed synthetic workflow with native actions.
//! The host supplies the authenticated case, approved mapping and current
//! approvals independently of both captures. No code execution, I/O or grants.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId};
use std::collections::BTreeSet;
use std::num::{NonZeroU16, NonZeroU64};

pub const MAX_STEPS: usize = 128;
pub const MAX_LABEL_BYTES: usize = 64;
const MISSING: Digest = Digest([0; 32]);

/// All identifiers, including effect targets and approvers, are tenant-local.
/// The workflow ID identifies one reviewed revision of the specified macro.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayCase<'a> {
    pub tenant_id: NonZeroU64,
    pub actor: ActorId,
    pub workflow_id: NonZeroU64,
    pub sample_id: NonZeroU64,
    pub sample_sha256: Digest,
    pub role: &'a str,
    pub language: &'a str,
    pub region: &'a str,
    pub configuration_sha256: Digest,
}

/// One effect per step. An audience ID pins an immutable recipient set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeAction {
    Calculate,
    RenderPdf,
    WriteFile { space: SpaceId, file: NodeId },
    Send { audience_id: NonZeroU64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Step {
    pub id: NonZeroU16,
    pub action: NativeAction,
}

/// A separate decision for this occurrence, target and exact outgoing bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Approval<'a> {
    pub case: ReplayCase<'a>,
    pub step: Step,
    pub payload_sha256: Digest,
    pub approver: ActorId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlannedStep<'a> {
    pub step: Step,
    pub approval: Option<Approval<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Response {
    Stop,
    RollBack,
    Resume,
}

/// Separate failure probe for this step. Hash the final state including
/// residual effects so equal error codes cannot hide different rollbacks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Recovery {
    pub error_code: NonZeroU16,
    pub response: Response,
    pub state_sha256: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ObservedStep {
    pub step: Step,
    pub input_sha256: Digest,
    /// Exactly one finite result for Calculate, absent for other actions.
    pub calculation: Option<f64>,
    /// For writes and sends this is the complete payload digest.
    pub artifact_sha256: Digest,
    pub recovery: Recovery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    RecordedReference,
    NativeActions,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Run<'a> {
    pub case: ReplayCase<'a>,
    pub source: Source,
    pub copy_id: NonZeroU64,
    pub build: &'a str,
}

#[derive(Clone, Copy, Debug)]
pub struct Capture<'a> {
    pub run: Run<'a>,
    /// The collector maps reference operations to the reviewed step IDs.
    pub steps: &'a [ObservedStep],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    PendingEvidence,
    InvalidProvenance,
    CaseMismatch,
    SameCopy,
    StepCount,
    StepMismatch(NonZeroU16),
    InvalidObservation(NonZeroU16),
    InvalidApproval(NonZeroU16),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Comparison<'a> {
    pub reference: &'a ObservedStep,
    pub native: &'a ObservedStep,
    pub approval: Option<&'a Approval<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Difference {
    Input,
    Calculation,
    Artifact,
    Recovery,
}

impl Comparison<'_> {
    pub fn differences(&self) -> impl Iterator<Item = Difference> {
        let (a, b) = (self.reference, self.native);
        [
            (a.input_sha256 != b.input_sha256).then_some(Difference::Input),
            (a.calculation != b.calculation).then_some(Difference::Calculation),
            (a.artifact_sha256 != b.artifact_sha256).then_some(Difference::Artifact),
            (a.recovery != b.recovery).then_some(Difference::Recovery),
        ]
        .into_iter()
        .flatten()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    BusinessMatchOnly,
    Differences,
}

/// A complete local comparison. Neither verdict qualifies original macro
/// execution, delivery, persistence or any other external dependency.
#[derive(Debug)]
#[must_use = "Inspect the verdict. A complete comparison can contain differences."]
pub struct Report<'a> {
    reference: Run<'a>,
    native: Run<'a>,
    comparisons: Vec<Comparison<'a>>,
}

impl<'a> Report<'a> {
    pub fn reference(&self) -> Run<'a> {
        self.reference
    }

    pub fn native(&self) -> Run<'a> {
        self.native
    }

    pub fn comparisons(&self) -> &[Comparison<'a>] {
        &self.comparisons
    }

    pub fn verdict(&self) -> Verdict {
        if self
            .comparisons
            .iter()
            .any(|c| c.differences().next().is_some())
        {
            Verdict::Differences
        } else {
            Verdict::BusinessMatchOnly
        }
    }
}

fn valid_label(label: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&label.len())
        && label.starts_with(|c: char| c.is_ascii_alphanumeric())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl ReplayCase<'_> {
    fn valid(self) -> bool {
        self.sample_sha256 != MISSING
            && self.configuration_sha256 != MISSING
            && valid_label(self.role)
            && valid_label(self.language)
            && valid_label(self.region)
    }
}

impl ObservedStep {
    fn valid(&self) -> bool {
        self.input_sha256 != MISSING
            && self.artifact_sha256 != MISSING
            && self.recovery.state_sha256 != MISSING
            && match self.step.action {
                NativeAction::Calculate => self.calculation.is_some_and(f64::is_finite),
                _ => self.calculation.is_none(),
            }
    }
}

impl PlannedStep<'_> {
    fn check_approval(
        &self,
        case: ReplayCase<'_>,
        reference: &ObservedStep,
        native: &ObservedStep,
    ) -> Result<(), Refusal> {
        let valid = match self.step.action {
            NativeAction::Calculate | NativeAction::RenderPdf => self.approval.is_none(),
            NativeAction::WriteFile { .. } | NativeAction::Send { .. } => {
                self.approval.as_ref().is_some_and(|approval| {
                    approval.case.valid()
                        && approval.case == case
                        && approval.step == self.step
                        && approval.payload_sha256 == reference.artifact_sha256
                        && approval.payload_sha256 == native.artifact_sha256
                })
            }
        };
        if valid {
            Ok(())
        } else {
            Err(Refusal::InvalidApproval(self.step.id))
        }
    }
}

/// Only a complete, ordered pair of captures yields a report. No partial
/// approvals escape if a later step is invalid. Compare values exactly.
pub fn verify<'a>(
    case: ReplayCase<'a>,
    plan: &'a [PlannedStep<'a>],
    reference: Option<Capture<'a>>,
    native: Option<Capture<'a>>,
) -> Result<Report<'a>, Refusal> {
    let reference = reference.ok_or(Refusal::PendingEvidence)?;
    let native = native.ok_or(Refusal::PendingEvidence)?;
    if !case.valid() {
        return Err(Refusal::InvalidProvenance);
    }
    if !(1..=MAX_STEPS).contains(&plan.len())
        || reference.steps.len() != plan.len()
        || native.steps.len() != plan.len()
    {
        return Err(Refusal::StepCount);
    }
    for (capture, source) in [
        (reference, Source::RecordedReference),
        (native, Source::NativeActions),
    ] {
        if capture.run.source != source
            || !capture.run.case.valid()
            || !valid_label(capture.run.build)
        {
            return Err(Refusal::InvalidProvenance);
        }
        if capture.run.case != case
            || capture.steps.first().map(|s| s.input_sha256) != Some(case.sample_sha256)
        {
            return Err(Refusal::CaseMismatch);
        }
    }
    if reference.run.copy_id == native.run.copy_id {
        return Err(Refusal::SameCopy);
    }

    let mut seen = BTreeSet::new();
    let mut comparisons = Vec::with_capacity(plan.len());
    for (planned, (expected, actual)) in plan.iter().zip(reference.steps.iter().zip(native.steps)) {
        let step = planned.step;
        if !seen.insert(step.id) || expected.step != step || actual.step != step {
            return Err(Refusal::StepMismatch(step.id));
        }
        if !expected.valid() || !actual.valid() {
            return Err(Refusal::InvalidObservation(step.id));
        }
        planned.check_approval(case, expected, actual)?;
        comparisons.push(Comparison {
            reference: expected,
            native: actual,
            approval: planned.approval.as_ref(),
        });
    }
    Ok(Report {
        reference: reference.run,
        native: native.run,
        comparisons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: Digest = Digest([1; 32]);
    const TOTAL: Digest = Digest([2; 32]);
    const PDF: Digest = Digest([3; 32]);
    const OTHER: Digest = Digest([4; 32]);

    fn id(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).expect("positive fixture ID")
    }

    fn actor(value: i64) -> ActorId {
        ActorId::new(value).expect("positive fixture actor")
    }

    struct Fixture {
        case: ReplayCase<'static>,
        plan: [PlannedStep<'static>; 4],
        reference: [ObservedStep; 4],
        native: [ObservedStep; 4],
        candidate: Run<'static>,
    }

    fn fixture() -> Fixture {
        let case = ReplayCase {
            tenant_id: id(7),
            actor: actor(11),
            workflow_id: id(15),
            sample_id: id(21),
            sample_sha256: SAMPLE,
            role: "analyst",
            language: "zh",
            region: "CN",
            configuration_sha256: OTHER,
        };
        let observe = |number, action, input_sha256, calculation, artifact_sha256| ObservedStep {
            step: Step {
                id: NonZeroU16::new(number).expect("positive fixture step"),
                action,
            },
            input_sha256,
            calculation,
            artifact_sha256,
            recovery: Recovery {
                error_code: NonZeroU16::MIN,
                response: Response::RollBack,
                state_sha256: input_sha256,
            },
        };
        let write = NativeAction::WriteFile {
            space: SpaceId::new(5).expect("space"),
            file: NodeId::new(9).expect("file"),
        };
        let send = NativeAction::Send { audience_id: id(8) };
        let reference = [
            observe(1, NativeAction::Calculate, SAMPLE, Some(975.0), TOTAL),
            observe(2, NativeAction::RenderPdf, TOTAL, None, PDF),
            observe(3, write, PDF, None, PDF),
            observe(4, send, PDF, None, PDF),
        ];
        let plan = reference.map(|s| PlannedStep {
            step: s.step,
            approval: match s.step.action {
                NativeAction::Calculate | NativeAction::RenderPdf => None,
                action => Some(Approval {
                    case,
                    step: s.step,
                    payload_sha256: PDF,
                    approver: if action == write {
                        actor(12)
                    } else {
                        actor(13)
                    },
                }),
            },
        });
        Fixture {
            case,
            plan,
            reference,
            native: reference,
            candidate: Run {
                case,
                source: Source::NativeActions,
                copy_id: id(2),
                build: "native-42",
            },
        }
    }

    impl Fixture {
        fn reference(&self) -> Capture<'_> {
            Capture {
                run: Run {
                    case: self.case,
                    source: Source::RecordedReference,
                    copy_id: id(1),
                    build: "16.0.1",
                },
                steps: &self.reference,
            }
        }

        fn native(&self) -> Capture<'_> {
            Capture {
                run: self.candidate,
                steps: &self.native,
            }
        }

        fn check(&self) -> Result<Report<'_>, Refusal> {
            verify(
                self.case,
                &self.plan,
                Some(self.reference()),
                Some(self.native()),
            )
        }
    }

    #[test]
    fn business_match_discloses_each_target_and_approver() -> Result<(), Refusal> {
        let f = fixture();
        let report = f.check()?;
        assert_eq!(report.verdict(), Verdict::BusinessMatchOnly);
        assert_eq!(report.reference().build, "16.0.1");
        assert_eq!(report.native(), f.candidate);
        let effects: Vec<_> = report
            .comparisons()
            .iter()
            .filter_map(|c| c.approval)
            .collect();
        assert_eq!(effects.len(), 2);
        assert_eq!(effects[0].step, f.reference[2].step);
        assert_eq!(effects[0].approver, actor(12));
        assert_eq!(effects[1].step, f.reference[3].step);
        assert_eq!(effects[1].approver, actor(13));
        Ok(())
    }

    #[test]
    fn matching_final_output_cannot_hide_intermediate_differences() -> Result<(), Refusal> {
        let mut f = fixture();
        f.native[0].calculation = Some(974.99);
        f.native[1].input_sha256 = OTHER;
        f.native[1].artifact_sha256 = OTHER;
        f.native[1].recovery.response = Response::Stop;
        let report = f.check()?;
        assert_eq!(report.verdict(), Verdict::Differences);
        let rows = report.comparisons();
        assert!(rows[0].differences().eq([Difference::Calculation]));
        assert!(rows[1].differences().eq([
            Difference::Input,
            Difference::Artifact,
            Difference::Recovery
        ]));
        assert_eq!(rows[1].reference, &f.reference[1]);
        assert_eq!(rows[1].native, &f.native[1]);
        Ok(())
    }

    #[test]
    fn rollback_state_alone_can_fail_the_comparison() -> Result<(), Refusal> {
        let mut f = fixture();
        f.native[3].recovery.state_sha256 = OTHER;
        assert_eq!(f.check()?.verdict(), Verdict::Differences);
        Ok(())
    }

    #[test]
    fn neither_capture_can_supply_missing_or_nonfinite_values() {
        for value in [
            None,
            Some(f64::NAN),
            Some(f64::INFINITY),
            Some(f64::NEG_INFINITY),
        ] {
            let mut f = fixture();
            f.native[0].calculation = value;
            assert_eq!(
                f.check().unwrap_err(),
                Refusal::InvalidObservation(f.plan[0].step.id)
            );
            f.reference[0].calculation = value;
            f.native[0].calculation = Some(975.0);
            assert_eq!(
                f.check().unwrap_err(),
                Refusal::InvalidObservation(f.plan[0].step.id)
            );
        }
        let mut f = fixture();
        f.reference[1].recovery.state_sha256 = MISSING;
        assert_eq!(
            f.check().unwrap_err(),
            Refusal::InvalidObservation(f.plan[1].step.id)
        );
    }

    #[test]
    fn effect_approvals_are_mandatory_and_bound_to_one_occurrence() {
        for index in [2, 3] {
            let mut f = fixture();
            let refusal = Refusal::InvalidApproval(f.plan[index].step.id);
            let approval = f.plan[index].approval.take().expect("effect");
            assert_eq!(f.check().unwrap_err(), refusal);
            let mut foreign = approval;
            foreign.case.tenant_id = id(8);
            f.plan[index].approval = Some(foreign);
            assert_eq!(f.check().unwrap_err(), refusal);
            f.plan[index].approval = Some(approval);
            f.native[index].artifact_sha256 = OTHER;
            assert_eq!(f.check().unwrap_err(), refusal);
        }
        let mut f = fixture();
        // Two identical writes still need distinct approvals.
        f.native[3].step.action = f.native[2].step.action;
        f.reference[3] = f.native[3];
        f.plan[3].step = f.native[3].step;
        f.plan[3].approval = f.plan[2].approval;
        assert_eq!(
            f.check().unwrap_err(),
            Refusal::InvalidApproval(f.plan[3].step.id)
        );
    }

    #[test]
    fn even_matching_captures_cannot_redirect_an_approved_send() {
        let mut f = fixture();
        f.native[3].step.action = NativeAction::Send { audience_id: id(9) };
        let step = f.plan[3].step.id;
        assert_eq!(f.check().unwrap_err(), Refusal::StepMismatch(step));
        f.reference[3] = f.native[3];
        f.plan[3].step = f.native[3].step;
        assert_eq!(f.check().unwrap_err(), Refusal::InvalidApproval(step));
    }

    #[test]
    fn missing_reference_and_nonindependent_runs_never_match() {
        let mut f = fixture();
        assert_eq!(
            verify(f.case, &f.plan, None, Some(f.native())).unwrap_err(),
            Refusal::PendingEvidence
        );
        f.candidate.copy_id = id(1);
        assert_eq!(f.check().unwrap_err(), Refusal::SameCopy);
        f.candidate.source = Source::RecordedReference;
        assert_eq!(f.check().unwrap_err(), Refusal::InvalidProvenance);
    }

    #[test]
    fn rejects_foreign_or_unpinned_inputs_and_bad_labels() {
        let mut f = fixture();
        for case in [
            ReplayCase {
                tenant_id: id(99),
                ..f.case
            },
            ReplayCase {
                actor: actor(12),
                ..f.case
            },
            ReplayCase {
                workflow_id: id(16),
                ..f.case
            },
            ReplayCase {
                region: "US",
                ..f.case
            },
            ReplayCase {
                configuration_sha256: PDF,
                ..f.case
            },
        ] {
            f.candidate.case = case;
            assert_eq!(f.check().unwrap_err(), Refusal::CaseMismatch);
        }
        f.candidate.case = f.case;
        f.native[0].input_sha256 = OTHER;
        assert_eq!(f.check().unwrap_err(), Refusal::CaseMismatch);
        f.native = f.reference;
        for label in [
            "",
            "a\nb",
            " bad",
            "01234567890123456789012345678901234567890123456789012345678901234",
        ] {
            f.candidate.build = label;
            assert_eq!(f.check().unwrap_err(), Refusal::InvalidProvenance);
        }
    }

    #[test]
    fn enforces_bounds_even_when_both_traces_agree_with_the_plan() {
        let f = fixture();
        let mut steps = [f.reference[0]; MAX_STEPS + 1];
        for (step, number) in steps.iter_mut().zip(1_u16..) {
            step.step.id = NonZeroU16::new(number).expect("fixture ID");
        }
        let plan = steps.map(|s| PlannedStep {
            step: s.step,
            approval: None,
        });
        for count in [0, MAX_STEPS, MAX_STEPS + 1] {
            let reference = Capture {
                steps: &steps[..count],
                ..f.reference()
            };
            let native = Capture {
                steps: &steps[..count],
                ..f.native()
            };
            let result = verify(f.case, &plan[..count], Some(reference), Some(native));
            if count == MAX_STEPS {
                assert_eq!(
                    result.expect("at limit").verdict(),
                    Verdict::BusinessMatchOnly
                );
            } else {
                assert_eq!(result.unwrap_err(), Refusal::StepCount);
            }
        }
    }

    #[test]
    fn rejects_truncation_reordering_and_duplicate_steps() {
        let mut f = fixture();
        let short = Capture {
            steps: &f.native[..3],
            ..f.native()
        };
        assert_eq!(
            verify(f.case, &f.plan, Some(f.reference()), Some(short)).unwrap_err(),
            Refusal::StepCount
        );
        f.native.swap(1, 2);
        assert_eq!(
            f.check().unwrap_err(),
            Refusal::StepMismatch(f.plan[1].step.id)
        );
        f.plan[1] = f.plan[0];
        f.reference[1] = f.reference[0];
        f.native = f.reference;
        assert_eq!(
            f.check().unwrap_err(),
            Refusal::StepMismatch(f.plan[0].step.id)
        );
    }
}
