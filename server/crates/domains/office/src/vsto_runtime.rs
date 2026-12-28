//! I13 Stage A (#1126). Compare decoded synthetic evidence only. The trusted
//! collector owns approval, identity, isolation, artifact hashes and redaction.
//! No result authorizes a launch or qualifies a native add-in.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest};
use std::collections::BTreeSet;

pub const MAX_ID_BYTES: usize = 96;
pub const MAX_DEPENDENCIES: usize = 32;
pub const MAX_EVENTS: usize = 128;
// Initialization, document open and close surround the named callbacks.
const MAX_STEPS: usize = MAX_EVENTS.saturating_add(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub run_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    OriginalVsto,
    NativeCom,
    OfficeJs,
    Rewrite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dependency<'a> {
    pub name: &'a str,
    pub version: &'a str,
}

/// Use opaque identifiers and the same ordered dependency manifest on both copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup<'a> {
    pub scope: Scope,
    pub approval_id: &'a str,
    pub host: Host,
    pub isolated_windows_office: bool,
    pub synthetic: bool,
    pub add_in_id: &'a str,
    pub package_sha256: Digest,
    pub windows_build: &'a str,
    pub dotnet_version: &'a str,
    pub vsto_runtime_version: &'a str,
    pub dependencies: &'a [Dependency<'a>],
    pub sample_id: &'a str,
    pub sample_sha256: Digest,
    pub procedure_sha256: Digest,
    pub role: &'a str,
    pub language: &'a str,
    pub region: &'a str,
    pub configuration: &'a str,
}

/// Independently pinned by the host. The procedure covers the normal task,
/// the three fault injections and a separate uninstall/restart probe.
pub struct Plan<'a> {
    pub setup: Setup<'a>,
    pub reference_build: &'a str,
    pub candidate_build: &'a str,
    pub events: &'a [&'a str],
    pub missing_dependency: &'a str,
    pub restricted_capability: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step<'a> {
    Initialize,
    DocumentOpen,
    Event(&'a str),
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation<'a> {
    pub step: Step<'a>,
    pub succeeded: bool,
    /// Canonical redacted user-visible result of this step.
    pub result_sha256: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback<'a> {
    LoadBlocked(&'a str),
    CapabilityDenied(&'a str),
    AbnormalExitContained,
    Uncontained,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Isolation<'a> {
    pub fallback: Fallback<'a>,
    pub document_unchanged: bool,
    pub host_usable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub before_install: Digest,
    pub after_uninstall: Digest,
    pub registration_removed: bool,
    pub clean_restart: bool,
}

/// None denotes an unmeasured probe. A recorded partial trace is a deviation.
#[derive(Clone, Copy)]
pub struct Capture<'a> {
    pub setup: Setup<'a>,
    pub build: &'a str,
    pub copy_id: u64,
    pub trace: Option<&'a [Observation<'a>]>,
    pub missing_dependency: Option<Isolation<'a>>,
    pub restricted_capability: Option<Isolation<'a>>,
    pub abnormal_exit: Option<Isolation<'a>>,
    pub uninstall: Option<Recovery>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    InvalidPlan,
    IneligibleHost,
    InvalidSetup,
    WrongBuild,
    InvalidCopy,
    InvalidObservation,
    Limit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    Pending,
    Failed,
    SyntheticMatch,
}

#[derive(Debug, PartialEq, Eq)]
pub struct StepReview<'a> {
    /// None exposes an extra observation beyond the planned close.
    pub expected: Option<Step<'a>>,
    pub reference: Option<Observation<'a>>,
    pub candidate: Option<Observation<'a>>,
    pub finding: Finding,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Review<'a> {
    pub scope: Scope,
    pub lifecycle: Vec<StepReview<'a>>,
    pub missing_dependency: Finding,
    pub restricted_capability: Finding,
    pub abnormal_exit: Finding,
    pub reference_uninstall: Finding,
    pub candidate_uninstall: Finding,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_BYTES
        && id.bytes().any(|b| b.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn nonzero(digest: Digest) -> bool {
    digest != Digest([0; 32])
}

impl Setup<'_> {
    fn validate(&self, scope: Scope) -> Result<(), Error> {
        if scope.tenant_id <= 0 || scope.run_id == 0 || self.scope != scope {
            return Err(Error::WrongScope);
        }
        if self.host != Host::OriginalVsto || !self.isolated_windows_office || !self.synthetic {
            return Err(Error::IneligibleHost);
        }
        if self.dependencies.len() > MAX_DEPENDENCIES {
            return Err(Error::Limit);
        }
        let ids = [
            self.approval_id,
            self.add_in_id,
            self.windows_build,
            self.dotnet_version,
            self.vsto_runtime_version,
            self.sample_id,
            self.role,
            self.language,
            self.region,
            self.configuration,
        ];
        let hashes = [
            self.package_sha256,
            self.sample_sha256,
            self.procedure_sha256,
        ];
        let mut names = BTreeSet::new();
        if !ids.into_iter().all(valid_id)
            || !hashes.into_iter().all(nonzero)
            || self.dependencies.is_empty()
            || self.dependencies.iter().any(|dep| {
                !valid_id(dep.name)
                    || !valid_id(dep.version)
                    || !names.insert(dep.name.to_ascii_lowercase())
            })
        {
            return Err(Error::InvalidSetup);
        }
        Ok(())
    }
}

impl Capture<'_> {
    fn validate(&self, setup: &Setup<'_>, build: &str) -> Result<(), Error> {
        self.setup.validate(setup.scope)?;
        if self.setup != *setup {
            return Err(Error::InvalidSetup);
        }
        if !valid_id(self.build) || self.build != build {
            return Err(Error::WrongBuild);
        }
        if self.copy_id == 0 {
            return Err(Error::InvalidCopy);
        }
        if let Some(trace) = self.trace {
            if trace.len() > MAX_STEPS {
                return Err(Error::Limit);
            }
            if trace.iter().any(|item| {
                !nonzero(item.result_sha256)
                    || matches!(item.step, Step::Event(name) if !valid_id(name))
            }) {
                return Err(Error::InvalidObservation);
            }
        }
        for probe in [
            self.missing_dependency,
            self.restricted_capability,
            self.abnormal_exit,
        ]
        .into_iter()
        .flatten()
        {
            if matches!(probe.fallback, Fallback::LoadBlocked(id) | Fallback::CapabilityDenied(id) if !valid_id(id))
            {
                return Err(Error::InvalidObservation);
            }
        }
        if self
            .uninstall
            .is_some_and(|r| !nonzero(r.before_install) || !nonzero(r.after_uninstall))
        {
            return Err(Error::InvalidObservation);
        }
        Ok(())
    }
}

fn isolation(
    expected: Fallback<'_>,
    left: Option<Isolation<'_>>,
    right: Option<Isolation<'_>>,
) -> Finding {
    let safe = Isolation {
        fallback: expected,
        document_unchanged: true,
        host_usable: true,
    };
    if [left, right]
        .into_iter()
        .flatten()
        .any(|probe| probe != safe)
    {
        Finding::Failed
    } else if left.is_some() && right.is_some() {
        Finding::SyntheticMatch
    } else {
        Finding::Pending
    }
}

fn recovery(probe: Option<Recovery>) -> Finding {
    match probe {
        None => Finding::Pending,
        Some(r)
            if r.before_install == r.after_uninstall
                && r.registration_removed
                && r.clean_restart =>
        {
            Finding::SyntheticMatch
        }
        Some(_) => Finding::Failed,
    }
}

impl<'a> Plan<'a> {
    /// Scope comes from the trusted caller. Validate even a lone capture before
    /// retaining any observations. Missing counterparts cannot mask known failures.
    pub fn compare(
        &self,
        scope: Scope,
        reference: Option<&Capture<'a>>,
        candidate: Option<&Capture<'a>>,
    ) -> Result<Review<'a>, Error> {
        self.setup.validate(scope)?;
        if self.events.len() > MAX_EVENTS {
            return Err(Error::Limit);
        }
        let ids = [
            self.reference_build,
            self.candidate_build,
            self.missing_dependency,
            self.restricted_capability,
        ];
        if !ids.into_iter().all(valid_id)
            || self.reference_build == self.candidate_build
            || self.events.is_empty()
            || !self.events.iter().copied().all(valid_id)
            || !self
                .setup
                .dependencies
                .iter()
                .any(|dep| dep.name == self.missing_dependency)
        {
            return Err(Error::InvalidPlan);
        }
        if let Some(run) = reference {
            run.validate(&self.setup, self.reference_build)?;
        }
        if let Some(run) = candidate {
            run.validate(&self.setup, self.candidate_build)?;
        }
        if reference
            .zip(candidate)
            .is_some_and(|(a, b)| a.copy_id == b.copy_id)
        {
            return Err(Error::InvalidCopy);
        }

        Ok(Review {
            scope,
            lifecycle: self.compare_trace(
                reference.and_then(|run| run.trace),
                candidate.and_then(|run| run.trace),
            ),
            missing_dependency: isolation(
                Fallback::LoadBlocked(self.missing_dependency),
                reference.and_then(|run| run.missing_dependency),
                candidate.and_then(|run| run.missing_dependency),
            ),
            restricted_capability: isolation(
                Fallback::CapabilityDenied(self.restricted_capability),
                reference.and_then(|run| run.restricted_capability),
                candidate.and_then(|run| run.restricted_capability),
            ),
            abnormal_exit: isolation(
                Fallback::AbnormalExitContained,
                reference.and_then(|run| run.abnormal_exit),
                candidate.and_then(|run| run.abnormal_exit),
            ),
            reference_uninstall: recovery(reference.and_then(|run| run.uninstall)),
            candidate_uninstall: recovery(candidate.and_then(|run| run.uninstall)),
        })
    }

    fn compare_trace(
        &self,
        left: Option<&[Observation<'a>]>,
        right: Option<&[Observation<'a>]>,
    ) -> Vec<StepReview<'a>> {
        let mut steps = [Step::Initialize, Step::DocumentOpen]
            .into_iter()
            .chain(self.events.iter().copied().map(Step::Event))
            .chain([Step::Close]);
        let mut rows = Vec::new();
        // Walk the union of the plan and both traces. Zipping would hide
        // missing callbacks or extra events after close.
        for index in 0..MAX_STEPS {
            let expected = steps.next();
            let reference = left.and_then(|trace| trace.get(index)).copied();
            let candidate = right.and_then(|trace| trace.get(index)).copied();
            if expected.is_none() && reference.is_none() && candidate.is_none() {
                break;
            }
            let invalid = |item: Observation<'_>| Some(item.step) != expected || !item.succeeded;
            let finding = if reference.is_some_and(invalid)
                || candidate.is_some_and(invalid)
                || (left.is_some() && reference.is_none())
                || (right.is_some() && candidate.is_none())
            {
                Finding::Failed
            } else if reference.is_none() || candidate.is_none() {
                Finding::Pending
            } else if reference != candidate {
                Finding::Failed
            } else {
                Finding::SyntheticMatch
            };
            rows.push(StepReview {
                expected,
                reference,
                candidate,
                finding,
            });
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Finding::{Failed, Pending, SyntheticMatch};
    use Step::{Close, DocumentOpen, Event, Initialize};

    const fn observed(step: Step<'static>) -> Observation<'static> {
        Observation {
            step,
            succeeded: true,
            result_sha256: Digest([4; 32]),
        }
    }

    const TRACE: [Observation<'static>; 5] = [
        observed(Initialize),
        observed(DocumentOpen),
        observed(Event("Select")),
        observed(Event("Apply")),
        observed(Close),
    ];
    const RECOVERY: Recovery = Recovery {
        before_install: Digest([5; 32]),
        after_uninstall: Digest([5; 32]),
        registration_removed: true,
        clean_restart: true,
    };

    fn isolated(fallback: Fallback<'_>) -> Isolation<'_> {
        Isolation {
            fallback,
            document_unchanged: true,
            host_usable: true,
        }
    }

    fn fixture<'a>() -> Result<(Plan<'a>, Capture<'a>, Capture<'a>), Error> {
        let setup = Setup {
            scope: Scope {
                tenant_id: 1,
                actor: ActorId::new(2).map_err(|_| Error::WrongScope)?,
                run_id: 3,
            },
            approval_id: "lab-4",
            host: Host::OriginalVsto,
            isolated_windows_office: true,
            synthetic: true,
            add_in_id: "Example.Actions",
            package_sha256: Digest([1; 32]),
            windows_build: "22631",
            dotnet_version: "4.8",
            vsto_runtime_version: "10.0.6",
            dependencies: &[Dependency {
                name: "Interop",
                version: "16.0",
            }],
            sample_id: "fixture-5",
            sample_sha256: Digest([2; 32]),
            procedure_sha256: Digest([3; 32]),
            role: "editor",
            language: "zh-CN",
            region: "CN",
            configuration: "Word-x64",
        };
        let plan = Plan {
            setup,
            reference_build: "office-16",
            candidate_build: "candidate-7",
            events: &["Select", "Apply"],
            missing_dependency: "Interop",
            restricted_capability: "Network",
        };
        let reference = Capture {
            setup,
            build: plan.reference_build,
            copy_id: 1,
            trace: Some(&TRACE),
            missing_dependency: Some(isolated(Fallback::LoadBlocked("Interop"))),
            restricted_capability: Some(isolated(Fallback::CapabilityDenied("Network"))),
            abnormal_exit: Some(isolated(Fallback::AbnormalExitContained)),
            uninstall: Some(RECOVERY),
        };
        let candidate = Capture {
            build: plan.candidate_build,
            copy_id: 2,
            ..reference
        };
        Ok((plan, reference, candidate))
    }

    #[test]
    fn reports_each_step_and_all_independent_probes() -> Result<(), Error> {
        let (plan, a, mut b) = fixture()?;
        // Restoration is relative to each host's own pre-install state.
        b.uninstall = Some(Recovery {
            before_install: Digest([6; 32]),
            after_uninstall: Digest([6; 32]),
            ..RECOVERY
        });
        let review = plan.compare(plan.setup.scope, Some(&a), Some(&b))?;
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
        Ok(())
    }

    #[test]
    fn rejects_substitutions_even_when_both_runs_agree() -> Result<(), Error> {
        let (mut plan, mut a, mut b) = fixture()?;
        let setup = plan.setup;
        for host in [Host::NativeCom, Host::OfficeJs, Host::Rewrite] {
            plan.setup.host = host;
            a.setup.host = host;
            b.setup.host = host;
            assert_eq!(
                plan.compare(setup.scope, Some(&a), Some(&b)),
                Err(Error::IneligibleHost)
            );
        }
        for invalid in [
            Setup {
                isolated_windows_office: false,
                ..setup
            },
            Setup {
                synthetic: false,
                ..setup
            },
        ] {
            plan.setup = invalid;
            assert_eq!(
                plan.compare(setup.scope, None, None),
                Err(Error::IneligibleHost)
            );
        }
        Ok(())
    }

    #[test]
    fn binds_scope_builds_package_input_and_managed_environment() -> Result<(), Error> {
        let (plan, a, mut b) = fixture()?;
        let setup = plan.setup;
        let scope = setup.scope;
        for other in [
            Scope {
                tenant_id: 2,
                ..scope
            },
            Scope {
                actor: ActorId::new(9).map_err(|_| Error::WrongScope)?,
                ..scope
            },
            Scope { run_id: 4, ..scope },
        ] {
            b.setup.scope = other;
            assert_eq!(plan.compare(scope, None, Some(&b)), Err(Error::WrongScope));
            assert_eq!(plan.compare(other, None, None), Err(Error::WrongScope));
        }
        for changed in [
            Setup {
                approval_id: "other",
                ..setup
            },
            Setup {
                add_in_id: "other",
                ..setup
            },
            Setup {
                package_sha256: Digest([9; 32]),
                ..setup
            },
            Setup {
                sample_sha256: Digest([9; 32]),
                ..setup
            },
            Setup {
                procedure_sha256: Digest([9; 32]),
                ..setup
            },
            Setup {
                vsto_runtime_version: "10.1",
                ..setup
            },
            Setup {
                dotnet_version: "4.7",
                ..setup
            },
            Setup {
                dependencies: &[Dependency {
                    name: "Interop",
                    version: "15",
                }],
                ..setup
            },
            Setup {
                language: "de",
                ..setup
            },
            Setup {
                role: "owner",
                ..setup
            },
        ] {
            b.setup = changed;
            assert_eq!(
                plan.compare(scope, Some(&a), Some(&b)),
                Err(Error::InvalidSetup)
            );
        }
        b.setup = setup;
        assert_eq!(
            plan.compare(scope, Some(&b), Some(&a)),
            Err(Error::WrongBuild)
        );
        b.copy_id = a.copy_id;
        assert_eq!(
            plan.compare(scope, Some(&a), Some(&b)),
            Err(Error::InvalidCopy)
        );
        Ok(())
    }

    #[test]
    fn identical_bad_traces_cannot_define_the_expected_sequence() -> Result<(), Error> {
        let (plan, a, b) = fixture()?;
        let mut reversed = TRACE;
        reversed.swap(2, 3);
        let mut failed = TRACE;
        failed[0].succeeded = false;
        let mut extra = TRACE.to_vec();
        extra.push(observed(Event("Apply")));
        for (trace, index) in [
            (reversed.as_slice(), 2),
            (failed.as_slice(), 0),
            (&TRACE[..4], 4),
            (extra.as_slice(), 5),
        ] {
            let left = Capture {
                trace: Some(trace),
                ..a
            };
            let right = Capture {
                trace: Some(trace),
                ..b
            };
            let report = plan.compare(plan.setup.scope, Some(&left), Some(&right))?;
            assert_eq!(
                report.lifecycle.get(index).map(|row| row.finding),
                Some(Failed)
            );
            assert_eq!(report.candidate_uninstall, SyntheticMatch);
        }
        Ok(())
    }

    #[test]
    fn compares_observed_results_at_every_position() -> Result<(), Error> {
        let (plan, a, b) = fixture()?;
        for (index, _) in TRACE.iter().enumerate() {
            let mut trace = TRACE;
            trace[index].result_sha256 = Digest([8; 32]);
            let changed = Capture {
                trace: Some(&trace),
                ..b
            };
            let review = plan.compare(plan.setup.scope, Some(&a), Some(&changed))?;
            assert_eq!(review.lifecycle[index].finding, Failed);
            assert_ne!(
                review.lifecycle[index].reference,
                review.lifecycle[index].candidate
            );
        }
        Ok(())
    }

    #[test]
    fn repeated_events_at_the_limit_still_require_close() -> Result<(), Error> {
        let (mut plan, mut a, mut b) = fixture()?;
        plan.events = &["Apply"; MAX_EVENTS];
        let mut trace = vec![observed(Initialize), observed(DocumentOpen)];
        trace.extend([observed(Event("Apply")); MAX_EVENTS]);
        trace.push(observed(Close));
        a.trace = Some(&trace);
        b.trace = Some(&trace);
        let report = plan.compare(plan.setup.scope, Some(&a), Some(&b))?;
        assert_eq!(report.lifecycle.len(), trace.len());
        assert!(report
            .lifecycle
            .iter()
            .all(|row| row.finding == SyntheticMatch));
        assert_eq!(
            report.lifecycle.last().and_then(|row| row.expected),
            Some(Close)
        );
        Ok(())
    }

    #[test]
    fn requires_specific_fallback_and_containment_even_for_matching_faults() -> Result<(), Error> {
        let (plan, mut a, mut b) = fixture()?;
        a.missing_dependency = Some(isolated(Fallback::LoadBlocked("Other")));
        a.restricted_capability = Some(Isolation {
            document_unchanged: false,
            ..isolated(Fallback::CapabilityDenied("Network"))
        });
        a.abnormal_exit = Some(Isolation {
            host_usable: false,
            ..isolated(Fallback::AbnormalExitContained)
        });
        b.missing_dependency = a.missing_dependency;
        b.restricted_capability = a.restricted_capability;
        b.abnormal_exit = a.abnormal_exit;
        let review = plan.compare(plan.setup.scope, Some(&a), Some(&b))?;
        assert_eq!(review.missing_dependency, Failed);
        assert_eq!(review.restricted_capability, Failed);
        assert_eq!(review.abnormal_exit, Failed);
        assert_eq!(review.reference_uninstall, SyntheticMatch);
        Ok(())
    }

    #[test]
    fn absent_evidence_stays_pending_and_uninstall_is_independent() -> Result<(), Error> {
        let (plan, a, mut b) = fixture()?;
        let scope = plan.setup.scope;
        let pending = plan.compare(scope, Some(&a), None)?;
        assert!(pending.lifecycle.iter().all(|row| row.finding == Pending));
        assert_eq!(pending.abnormal_exit, Pending);
        assert_eq!(pending.candidate_uninstall, Pending);
        b.restricted_capability = None;
        b.abnormal_exit = Some(isolated(Fallback::Uncontained));
        for recovery in [
            Recovery {
                after_uninstall: Digest([7; 32]),
                ..RECOVERY
            },
            Recovery {
                registration_removed: false,
                ..RECOVERY
            },
            Recovery {
                clean_restart: false,
                ..RECOVERY
            },
        ] {
            b.uninstall = Some(recovery);
            let report = plan.compare(scope, Some(&a), Some(&b))?;
            assert!(report
                .lifecycle
                .iter()
                .all(|row| row.finding == SyntheticMatch));
            assert_eq!(report.restricted_capability, Pending);
            assert_eq!(report.abnormal_exit, Failed);
            assert_eq!(report.reference_uninstall, SyntheticMatch);
            assert_eq!(report.candidate_uninstall, Failed);
        }
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_missing_and_oversized_evidence() -> Result<(), Error> {
        let (mut plan, a, b) = fixture()?;
        let scope = plan.setup.scope;
        let oversized = "x".repeat(MAX_ID_BYTES + 1);
        let duplicate = [
            Dependency {
                name: "Interop",
                version: "16",
            },
            Dependency {
                name: "INTEROP",
                version: "15",
            },
        ];
        for setup in [
            Setup {
                approval_id: "",
                ..plan.setup
            },
            Setup {
                package_sha256: Digest([0; 32]),
                ..plan.setup
            },
            Setup {
                dependencies: &duplicate,
                ..plan.setup
            },
            Setup {
                configuration: &oversized,
                ..plan.setup
            },
        ] {
            let invalid = Plan { setup, ..plan };
            assert_eq!(invalid.compare(scope, None, None), Err(Error::InvalidSetup));
        }
        let too_many = [Dependency {
            name: "Interop",
            version: "16",
        }; MAX_DEPENDENCIES + 1];
        let invalid = Capture {
            setup: Setup {
                dependencies: &too_many,
                ..b.setup
            },
            ..b
        };
        assert_eq!(plan.compare(scope, None, Some(&invalid)), Err(Error::Limit));
        let long_trace = [observed(Close); MAX_STEPS + 1];
        let invalid = Capture {
            trace: Some(&long_trace),
            ..b
        };
        assert_eq!(plan.compare(scope, None, Some(&invalid)), Err(Error::Limit));
        let mut trace = TRACE;
        trace[1].result_sha256 = Digest([0; 32]);
        let invalid = Capture {
            trace: Some(&trace),
            ..b
        };
        assert_eq!(
            plan.compare(scope, Some(&a), Some(&invalid)),
            Err(Error::InvalidObservation)
        );
        plan.events = &["Apply"; MAX_EVENTS + 1];
        assert_eq!(plan.compare(scope, None, None), Err(Error::Limit));
        plan.events = &[];
        assert_eq!(plan.compare(scope, None, None), Err(Error::InvalidPlan));
        Ok(())
    }
}
