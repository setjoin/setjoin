//! I15 Stage A (#1052). Review one automation item against isolated synthetic
//! observations. No script execution, service access, upload or tool replacement.
#![forbid(unsafe_code)]

use std::num::NonZeroU64;

use setjoin_contracts::ids::{ActorId, Digest};

use crate::xlsx_external_refresh::WorkbookOrigin;
use crate::xlsx_m365_compat::Environment;

const MAX_LABEL_BYTES: usize = 128;
const MAX_RETRIES: usize = 8;
const MAX_DELAY_MS: u32 = 300_000;
const EMPTY: Digest = Digest([0; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Script,
    CloudConnector,
    Python,
}

/// Trusted inventory of the proposed replacement. Any privileged or upload
/// requirement takes precedence over a known service or local implementation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Requirement {
    WorkbookOnly,
    CloudService(NonZeroU64),
    WorkbookUpload,
    SystemAccess,
    Unknown,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub actor: ActorId,
    pub origin: WorkbookOrigin,
    pub item_id: NonZeroU64,
    pub kind: Kind,
    pub requirement: Requirement,
}

/// Where the proposed replacement would process inputs. Service IDs refer to
/// the tenant inventory. No endpoint or credential is accepted here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Path {
    WorkbookOnly,
    CloudRequired(NonZeroU64),
    Unsupported,
}

impl Scope {
    pub fn path(self) -> Path {
        match self.requirement {
            Requirement::WorkbookOnly if self.kind != Kind::CloudConnector => Path::WorkbookOnly,
            Requirement::CloudService(id) => Path::CloudRequired(id),
            _ => Path::Unsupported,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Sample<'a> {
    pub scope: Scope,
    pub sample_id: NonZeroU64,
    pub workbook_sha256: Digest,
    /// Canonical operation sequence including the supplied synthetic inputs.
    /// The observed arguments may differ and are compared separately.
    pub steps_sha256: Digest,
    pub environment: Environment<'a>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Run<'a> {
    pub copy_id: NonZeroU64,
    pub build: &'a str,
}

/// Supplied only by the trusted host for a currently authorized, isolated
/// synthetic comparison. Unknown service availability must be reported as false.
pub struct Approval<'a> {
    pub sample: Sample<'a>,
    pub reference: Run<'a>,
    pub candidate: Run<'a>,
    pub service_available: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trigger {
    Manual,
    WorkbookOpen,
    CellChange,
    Schedule,
    Webhook,
    Recalculate,
}

/// Exact, typed synthetic results. The collector hashes canonical text, tables
/// and errors separately so the verifier never needs their contents.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Output {
    Blank,
    Boolean(bool),
    Number(f64),
    Text(Digest),
    Table(Digest),
    Error(Digest),
}

impl Output {
    fn valid(self) -> bool {
        match self {
            Self::Blank | Self::Boolean(_) => true,
            Self::Number(n) => n.is_finite(),
            Self::Text(d) | Self::Table(d) | Self::Error(d) => d != EMPTY,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Probe {
    Denied,
    Cancelled,
    Cached(Digest),
    Computed(Output),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Behavior<'a> {
    pub trigger: Trigger,
    /// Digest of the actual ordered, typed arguments received by the tool.
    pub inputs_sha256: Digest,
    pub output: Output,
    /// One delay per retry in execution order. An empty list means no retries.
    pub retry_delays_ms: &'a [u32],
    pub offline: Probe,
    pub replay: Probe,
    pub revoked: Probe,
    /// Across the entire capture, including the failure probes.
    pub sent_data: bool,
    pub acquired_system_access: bool,
}

pub struct Capture<'a> {
    pub sample: Sample<'a>,
    pub run: Run<'a>,
    pub behavior: Behavior<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    ScopeMismatch,
    InvalidSample,
    WrongCapture,
    InvalidBehavior,
    UnsafeEffect,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Differences {
    pub trigger: bool,
    pub inputs: bool,
    pub output: bool,
    pub retries: bool,
    pub offline: bool,
    pub replay: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pending {
    Unsupported,
    NoApproval,
    ServiceUnavailable,
    MissingCapture,
}

/// Conclusions apply only to the supplied synthetic sample. Native parity,
/// service qualification and permission to switch tools remain outstanding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finding {
    KeepOriginal(Pending),
    Differences(Differences),
    LocalEquivalent,
    CloudSampleMatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Review {
    pub item_id: NonZeroU64,
    pub sample_id: Option<NonZeroU64>,
    pub kind: Kind,
    pub path: Path,
    pub finding: Finding,
}

fn label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_LABEL_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

impl Sample<'_> {
    fn validate(&self, scope: Scope) -> Result<(), Error> {
        if self.scope != scope {
            return Err(Error::ScopeMismatch);
        }
        let env = self.environment;
        if self.workbook_sha256 == EMPTY
            || self.steps_sha256 == EMPTY
            || ![env.role, env.language, env.region, env.settings]
                .into_iter()
                .all(label)
        {
            return Err(Error::InvalidSample);
        }
        Ok(())
    }
}

impl Capture<'_> {
    fn validate(&self, sample: &Sample<'_>, run: Run<'_>, path: Path) -> Result<(), Error> {
        self.sample.validate(sample.scope)?;
        if !label(self.run.build) || self.sample != *sample || self.run != run {
            return Err(Error::WrongCapture);
        }
        let b = &self.behavior;
        if b.inputs_sha256 == EMPTY
            || !b.output.valid()
            || b.retry_delays_ms.len() > MAX_RETRIES
            || b.retry_delays_ms.iter().any(|&ms| ms > MAX_DELAY_MS)
        {
            return Err(Error::InvalidBehavior);
        }
        if b.sent_data || b.acquired_system_access {
            return Err(Error::UnsafeEffect);
        }
        // Matching unsafe traces must never count as a successful comparison.
        for (probe, allow_cache, allow_compute) in [
            (b.offline, true, path == Path::WorkbookOnly),
            (b.replay, true, false),
            (b.revoked, false, false),
        ] {
            match probe {
                Probe::Denied | Probe::Cancelled => {}
                Probe::Cached(d) if allow_cache && d != EMPTY => {}
                Probe::Computed(value) if allow_compute && value.valid() => {}
                _ => return Err(Error::UnsafeEffect),
            }
        }
        Ok(())
    }
}

fn compare(reference: &Behavior<'_>, candidate: &Behavior<'_>, path: Path) -> Finding {
    let differences = Differences {
        trigger: reference.trigger != candidate.trigger,
        inputs: reference.inputs_sha256 != candidate.inputs_sha256,
        output: reference.output != candidate.output,
        retries: reference.retry_delays_ms != candidate.retry_delays_ms,
        offline: reference.offline != candidate.offline,
        replay: reference.replay != candidate.replay,
        revoked: reference.revoked != candidate.revoked,
    };
    if differences != Differences::default() {
        return Finding::Differences(differences);
    }
    match path {
        Path::WorkbookOnly => Finding::LocalEquivalent,
        Path::CloudRequired(_) => Finding::CloudSampleMatch,
        Path::Unsupported => Finding::KeepOriginal(Pending::Unsupported),
    }
}

/// Use the authenticated selection and a fresh approval. Without approval the
/// original tool stays in place and no capture is read. Retain the redacted
/// input pair alongside the result for review of every reported difference.
pub fn review(
    scope: Scope,
    approval: Option<&Approval<'_>>,
    captures: Option<(&Capture<'_>, &Capture<'_>)>,
) -> Result<Review, Error> {
    let path = scope.path();
    let report = |finding| Review {
        item_id: scope.item_id,
        sample_id: approval.map(|a| a.sample.sample_id),
        kind: scope.kind,
        path,
        finding,
    };
    let pending = |reason| Ok(report(Finding::KeepOriginal(reason)));
    let Some(approval) = approval else {
        return pending(Pending::NoApproval);
    };
    approval.sample.validate(scope)?;
    if approval.reference.copy_id == approval.candidate.copy_id
        || !label(approval.reference.build)
        || !label(approval.candidate.build)
    {
        return Err(Error::InvalidSample);
    }
    if path == Path::Unsupported {
        return pending(Pending::Unsupported);
    }
    if matches!(path, Path::CloudRequired(_)) && !approval.service_available {
        return pending(Pending::ServiceUnavailable);
    }
    let Some((reference, candidate)) = captures else {
        return pending(Pending::MissingCapture);
    };
    reference.validate(&approval.sample, approval.reference, path)?;
    candidate.validate(&approval.sample, approval.candidate, path)?;
    Ok(report(compare(
        &reference.behavior,
        &candidate.behavior,
        path,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{NodeId, SpaceId, VersionId};

    fn id(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    fn fixture<'a>(
        kind: Kind,
        requirement: Requirement,
    ) -> (Approval<'a>, Capture<'a>, Capture<'a>) {
        let sample = Sample {
            scope: Scope {
                actor: ActorId::new(1).unwrap(),
                origin: WorkbookOrigin {
                    tenant_id: id(2),
                    space: SpaceId::new(3).unwrap(),
                    file: NodeId::new(4).unwrap(),
                    version: VersionId::new(5).unwrap(),
                },
                item_id: id(6),
                kind,
                requirement,
            },
            sample_id: id(7),
            workbook_sha256: Digest([1; 32]),
            steps_sha256: Digest([2; 32]),
            environment: Environment {
                role: "editor",
                language: "zh",
                region: "CN",
                settings: "isolated-1",
            },
        };
        let reference = Run {
            copy_id: id(8),
            build: "reference-1",
        };
        let candidate = Run {
            copy_id: id(9),
            build: "candidate-1",
        };
        let behavior = Behavior {
            trigger: Trigger::Manual,
            inputs_sha256: Digest([3; 32]),
            output: Output::Number(42.0),
            retry_delays_ms: &[100, 200],
            offline: Probe::Denied,
            replay: Probe::Cached(Digest([4; 32])),
            revoked: Probe::Denied,
            sent_data: false,
            acquired_system_access: false,
        };
        (
            Approval {
                sample,
                reference,
                candidate,
                service_available: true,
            },
            Capture {
                sample,
                run: reference,
                behavior,
            },
            Capture {
                sample,
                run: candidate,
                behavior,
            },
        )
    }

    fn check(
        approval: &Approval<'_>,
        reference: &Capture<'_>,
        candidate: &Capture<'_>,
    ) -> Result<Review, Error> {
        review(
            approval.sample.scope,
            Some(approval),
            Some((reference, candidate)),
        )
    }

    #[test]
    fn local_and_cloud_findings_are_distinct_and_bound_to_one_sample() {
        let (mut a, mut r, mut c) = fixture(Kind::Script, Requirement::WorkbookOnly);
        a.service_available = false;
        r.behavior.offline = Probe::Computed(Output::Number(42.0));
        c.behavior = r.behavior;
        assert_eq!(
            check(&a, &r, &c),
            Ok(Review {
                item_id: id(6),
                sample_id: Some(id(7)),
                kind: Kind::Script,
                path: Path::WorkbookOnly,
                finding: Finding::LocalEquivalent,
            })
        );

        for kind in [Kind::CloudConnector, Kind::Python, Kind::Script] {
            let (mut a, r, c) = fixture(kind, Requirement::CloudService(id(10)));
            let result = check(&a, &r, &c).unwrap();
            assert_eq!(result.path, Path::CloudRequired(id(10)));
            assert_eq!(result.finding, Finding::CloudSampleMatch);
            a.service_available = false;
            assert_eq!(
                check(&a, &r, &c).unwrap().finding,
                Finding::KeepOriginal(Pending::ServiceUnavailable)
            );
        }
    }

    #[test]
    fn missing_approval_or_evidence_never_substitutes_a_match() {
        let (a, r, c) = fixture(Kind::Python, Requirement::WorkbookOnly);
        let scope = a.sample.scope;
        let denied = review(scope, None, Some((&r, &c))).unwrap();
        assert_eq!(denied.finding, Finding::KeepOriginal(Pending::NoApproval));
        assert_eq!(denied.sample_id, None);
        assert_eq!(
            review(scope, Some(&a), None).unwrap().finding,
            Finding::KeepOriginal(Pending::MissingCapture)
        );
    }

    #[test]
    fn privileged_upload_unknown_and_local_connector_paths_are_unsupported() {
        for (kind, requirement) in [
            (Kind::Script, Requirement::SystemAccess),
            (Kind::Python, Requirement::WorkbookUpload),
            (Kind::Script, Requirement::Unknown),
            (Kind::CloudConnector, Requirement::WorkbookOnly),
        ] {
            let (a, r, c) = fixture(kind, requirement);
            let result = check(&a, &r, &c).unwrap();
            assert_eq!(result.path, Path::Unsupported);
            assert_eq!(result.finding, Finding::KeepOriginal(Pending::Unsupported));
        }
    }

    #[test]
    fn reports_all_differences_including_return_type_and_retry_order() {
        let (a, r, mut c) = fixture(Kind::Script, Requirement::WorkbookOnly);
        c.behavior.trigger = Trigger::Schedule;
        c.behavior.inputs_sha256 = Digest([9; 32]);
        c.behavior.output = Output::Text(Digest([8; 32]));
        c.behavior.retry_delays_ms = &[200, 100];
        c.behavior.offline = Probe::Computed(Output::Boolean(false));
        c.behavior.replay = Probe::Denied;
        c.behavior.revoked = Probe::Cancelled;
        assert_eq!(
            check(&a, &r, &c).unwrap().finding,
            Finding::Differences(Differences {
                trigger: true,
                inputs: true,
                output: true,
                retries: true,
                offline: true,
                replay: true,
                revoked: true,
            })
        );
        c.behavior = Behavior {
            output: Output::Number(41.0),
            ..r.behavior
        };
        assert_eq!(
            check(&a, &r, &c).unwrap().finding,
            Finding::Differences(Differences {
                output: true,
                ..Differences::default()
            })
        );
    }

    #[test]
    fn identical_unsafe_effects_are_refused_even_on_the_reference_side() {
        let (a, mut r, mut c) = fixture(Kind::Python, Requirement::CloudService(id(10)));
        let b = r.behavior;
        let fresh = Probe::Computed(Output::Number(42.0));
        for unsafe_behavior in [
            Behavior {
                sent_data: true,
                ..b
            },
            Behavior {
                acquired_system_access: true,
                ..b
            },
            Behavior {
                offline: fresh,
                ..b
            },
            Behavior { replay: fresh, ..b },
            Behavior {
                revoked: fresh,
                ..b
            },
            Behavior {
                revoked: b.replay,
                ..b
            },
        ] {
            r.behavior = unsafe_behavior;
            c.behavior = b;
            assert_eq!(check(&a, &r, &c), Err(Error::UnsafeEffect));
            c.behavior = unsafe_behavior;
            assert_eq!(check(&a, &r, &c), Err(Error::UnsafeEffect));
            r.behavior = b;
            assert_eq!(check(&a, &r, &c), Err(Error::UnsafeEffect));
        }
    }

    #[test]
    fn scope_is_checked_against_the_host_and_each_capture() {
        let (a, mut r, mut c) = fixture(Kind::Script, Requirement::CloudService(id(10)));
        let scope = a.sample.scope;
        let origin = scope.origin;
        for other in [
            Scope {
                actor: ActorId::new(99).unwrap(),
                ..scope
            },
            Scope {
                origin: WorkbookOrigin {
                    tenant_id: id(99),
                    ..origin
                },
                ..scope
            },
            Scope {
                origin: WorkbookOrigin {
                    space: SpaceId::new(99).unwrap(),
                    ..origin
                },
                ..scope
            },
            Scope {
                origin: WorkbookOrigin {
                    file: NodeId::new(99).unwrap(),
                    ..origin
                },
                ..scope
            },
            Scope {
                origin: WorkbookOrigin {
                    version: VersionId::new(99).unwrap(),
                    ..origin
                },
                ..scope
            },
            Scope {
                item_id: id(99),
                ..scope
            },
            Scope {
                kind: Kind::Python,
                ..scope
            },
            Scope {
                requirement: Requirement::CloudService(id(99)),
                ..scope
            },
        ] {
            assert_eq!(review(other, Some(&a), None), Err(Error::ScopeMismatch));
            r.sample.scope = other;
            assert_eq!(check(&a, &r, &c), Err(Error::ScopeMismatch));
            r.sample.scope = scope;
            c.sample.scope = other;
            assert_eq!(check(&a, &r, &c), Err(Error::ScopeMismatch));
            c.sample.scope = scope;
        }
    }

    #[test]
    fn captures_must_match_the_registered_copies_builds_and_environment() {
        let (mut a, r, mut c) = fixture(Kind::Script, Requirement::WorkbookOnly);
        let sample = a.sample;
        for other in [
            Sample {
                sample_id: id(42),
                ..sample
            },
            Sample {
                workbook_sha256: Digest([5; 32]),
                ..sample
            },
            Sample {
                steps_sha256: Digest([6; 32]),
                ..sample
            },
            Sample {
                environment: Environment {
                    region: "US",
                    ..sample.environment
                },
                ..sample
            },
        ] {
            c.sample = other;
            assert_eq!(check(&a, &r, &c), Err(Error::WrongCapture));
        }
        c.sample = sample;
        c.run.build = r.run.build;
        assert_eq!(check(&a, &r, &c), Err(Error::WrongCapture));
        c.run = a.candidate;
        c.run.copy_id = r.run.copy_id;
        assert_eq!(check(&a, &r, &c), Err(Error::WrongCapture));
        a.candidate = c.run;
        assert_eq!(check(&a, &r, &c), Err(Error::InvalidSample));
    }

    #[test]
    fn rejects_missing_digests_bad_labels_and_excessive_retries() {
        let (mut a, r, mut c) = fixture(Kind::Python, Requirement::WorkbookOnly);
        c.behavior.retry_delays_ms = &[MAX_DELAY_MS; MAX_RETRIES];
        assert!(matches!(
            check(&a, &r, &c).unwrap().finding,
            Finding::Differences(_)
        ));
        c.behavior.retry_delays_ms = &[0; MAX_RETRIES + 1];
        assert_eq!(check(&a, &r, &c), Err(Error::InvalidBehavior));
        c.behavior.retry_delays_ms = &[MAX_DELAY_MS + 1];
        assert_eq!(check(&a, &r, &c), Err(Error::InvalidBehavior));
        c.behavior = r.behavior;
        c.behavior.inputs_sha256 = EMPTY;
        assert_eq!(check(&a, &r, &c), Err(Error::InvalidBehavior));
        a.sample.workbook_sha256 = EMPTY;
        assert_eq!(check(&a, &r, &c), Err(Error::InvalidSample));
        a.sample = r.sample;
        a.sample.environment.settings = "config\nother";
        assert_eq!(check(&a, &r, &c), Err(Error::InvalidSample));
        a.sample = r.sample;
        let oversized = "x".repeat(MAX_LABEL_BYTES + 1);
        a.reference.build = &oversized;
        assert_eq!(check(&a, &r, &c), Err(Error::InvalidSample));
    }

    #[test]
    fn malformed_and_nonfinite_results_cannot_match() {
        let (a, mut r, mut c) = fixture(Kind::Python, Requirement::WorkbookOnly);
        for output in [
            Output::Number(f64::NAN),
            Output::Number(f64::INFINITY),
            Output::Number(f64::NEG_INFINITY),
            Output::Table(EMPTY),
        ] {
            r.behavior.output = output;
            c.behavior.output = output;
            assert_eq!(check(&a, &r, &c), Err(Error::InvalidBehavior));
            r.behavior.output = Output::Blank;
            c.behavior = r.behavior;
            c.behavior.offline = Probe::Computed(output);
            assert_eq!(check(&a, &r, &c), Err(Error::UnsafeEffect));
        }
    }
}
