//! J05 (#1055) synthetic platform comparisons. No I/O, admission or rollout.
//! The host authenticates the scope, selects the devices, verifies provenance
//! and supplies redacted records and independent decisions. A match describes
//! only one check on one device, even when both applications deny access.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use setjoin_contracts::ids::Digest;

pub const MAX_TARGETS: usize = 64;
pub const MAX_LABEL_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Platform {
    Web,
    Windows,
    Mac,
    Mobile,
    VirtualDesktop,
    IsolatedNetwork,
    Unknown,
}

pub const PLATFORMS: [Platform; 6] = [
    Platform::Web,
    Platform::Windows,
    Platform::Mac,
    Platform::Mobile,
    Platform::VirtualDesktop,
    Platform::IsolatedNetwork,
];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Check {
    Version,
    Deployment,
    InputMethod,
    Fonts,
    Language,
    Scaling,
    Cache,
    Accessibility,
    Offline,
    OriginalToolFallback,
    Server,
    SecondDevice,
    Peripheral,
    License,
}

pub const LOCAL: [Check; 10] = [
    Check::Version,
    Check::Deployment,
    Check::InputMethod,
    Check::Fonts,
    Check::Language,
    Check::Scaling,
    Check::Cache,
    Check::Accessibility,
    Check::Offline,
    Check::OriginalToolFallback,
];

pub const DEPENDENCIES: [Check; 4] = [
    Check::Server,
    Check::SecondDevice,
    Check::Peripheral,
    Check::License,
];

const MAX_CHECKS: usize = LOCAL.len().saturating_add(DEPENDENCIES.len());

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    pub application: &'a str,
    pub sample_id: &'a str,
    pub sample_digest: Digest,
    pub role: &'a str,
    pub language: &'a str,
    pub region: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Environment<'a> {
    pub platform: Platform,
    pub device_id: u64,
    pub configuration: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Run<'a> {
    pub scope: Scope<'a>,
    pub environment: Environment<'a>,
    pub copy_id: u64,
    pub build: &'a str,
    /// Canonical redacted procedure or immutable procedure reference.
    pub steps: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pair<'a> {
    pub reference: Run<'a>,
    pub candidate: Run<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Deployment {
    Available,
    CannotInstall,
    WorkloadDisabled,
    UserUnauthorized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Value<'a> {
    Deployment(Deployment),
    ScalePercent(u16),
    Detail(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Review {
    Pending,
    Accepted,
    Rejected,
    Intentional { decision_id: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation<'a> {
    pub check: Check,
    pub reference: Value<'a>,
    pub actual: Value<'a>,
    pub review: Review,
}

#[derive(Clone, Copy, Debug)]
pub struct Evidence<'a> {
    pub pair: Pair<'a>,
    pub observations: &'a [Observation<'a>],
}

/// Trusted approval for exactly these runs, values, check and decision ID.
#[derive(Clone, Copy, Debug)]
pub struct Approval<'a> {
    pub pair: Pair<'a>,
    pub difference: Observation<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    ApprovedIsolatedOriginal,
    MissingEnvironment,
    MissingAuthorization,
    MissingOriginal,
    Simulation,
}

/// Supply source and approvals from the host independently of the evidence.
#[derive(Clone, Copy, Debug)]
pub struct Target<'a> {
    pub environment: Environment<'a>,
    pub source: Source,
    pub approvals: &'a [Approval<'a>],
    pub evidence: Option<Evidence<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Pending,
    Matched,
    Rejected,
    UnexplainedDifference,
    ApprovedDifference { decision_id: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    InvalidScope,
    InvalidLabel,
    ScopeMismatch,
    InvalidCopies,
    DifferentSteps,
    DuplicateTarget,
    DuplicateCheck,
    InvalidValue,
    InvalidApproval,
}

#[derive(Debug)]
pub struct Row<'a> {
    platform: Platform,
    target: Option<Target<'a>>,
    verdicts: BTreeMap<Check, Verdict>,
}

impl<'a> Row<'a> {
    pub fn platform(&self) -> Platform {
        self.platform
    }

    /// None identifies a missing platform. Keep the original trace for review.
    pub fn target(&self) -> Option<&Target<'a>> {
        self.target.as_ref()
    }

    pub fn verdict(&self, check: Check) -> Verdict {
        self.verdicts
            .get(&check)
            .copied()
            .unwrap_or(Verdict::Pending)
    }

    /// Raw redacted values remain available even when review failed.
    pub fn observation(&self, check: Check) -> Option<&Observation<'a>> {
        self.target()?
            .evidence?
            .observations
            .iter()
            .find(|o| o.check == check)
    }

    /// Only a reviewed match or an approved difference establishes a result.
    /// A match may itself be a denial.
    pub fn deployment(&self) -> Option<Deployment> {
        match (
            self.verdict(Check::Deployment),
            self.observation(Check::Deployment)?.actual,
        ) {
            (Verdict::Matched | Verdict::ApprovedDifference { .. }, Value::Deployment(result)) => {
                Some(result)
            }
            _ => None,
        }
    }
}

fn label(value: &str) -> Result<(), Error> {
    if !(1..=MAX_LABEL_BYTES).contains(&value.len())
        || value.trim() != value
        || value.contains(char::is_control)
    {
        return Err(Error::InvalidLabel);
    }
    Ok(())
}

impl Pair<'_> {
    fn validate(&self, scope: Scope<'_>, environment: Environment<'_>) -> Result<(), Error> {
        for run in [&self.reference, &self.candidate] {
            // Both expected records have already passed the byte limits.
            if run.scope != scope || run.environment != environment {
                return Err(Error::ScopeMismatch);
            }
            label(run.build)?;
            label(run.steps)?;
            if run.copy_id == 0 {
                return Err(Error::InvalidCopies);
            }
        }
        if self.reference.copy_id == self.candidate.copy_id {
            return Err(Error::InvalidCopies);
        }
        if self.reference.steps != self.candidate.steps {
            return Err(Error::DifferentSteps);
        }
        Ok(())
    }
}

impl Observation<'_> {
    fn validate(&self) -> Result<(), Error> {
        for value in [self.reference, self.actual] {
            match (self.check, value) {
                (Check::Deployment, Value::Deployment(_))
                | (Check::Scaling, Value::ScalePercent(1..)) => {}
                (Check::Deployment | Check::Scaling, _) => return Err(Error::InvalidValue),
                (_, Value::Detail(text)) => label(text)?,
                _ => return Err(Error::InvalidValue),
            }
        }
        if let Review::Intentional { decision_id } = self.review {
            if decision_id == 0 || self.reference == self.actual {
                return Err(Error::InvalidApproval);
            }
        }
        Ok(())
    }

    fn verdict(&self, pair: &Pair<'_>, approvals: &[Approval<'_>]) -> Verdict {
        match self.review {
            Review::Pending => Verdict::Pending,
            Review::Rejected => Verdict::Rejected,
            Review::Accepted if self.reference == self.actual => Verdict::Matched,
            Review::Intentional { decision_id }
                if approvals
                    .iter()
                    .any(|a| a.pair == *pair && a.difference == *self) =>
            {
                Verdict::ApprovedDifference { decision_id }
            }
            _ => Verdict::UnexplainedDifference,
        }
    }
}

impl<'a> Target<'a> {
    fn verify(&self, scope: Scope<'_>, copies: &mut BTreeSet<u64>) -> Result<Row<'a>, Error> {
        let env = self.environment;
        if self.approvals.len() > MAX_CHECKS {
            return Err(Error::Limit);
        }
        for approval in self.approvals {
            approval.pair.validate(scope, env)?;
            approval.difference.validate()?;
            if !matches!(approval.difference.review, Review::Intentional { .. }) {
                return Err(Error::InvalidApproval);
            }
        }

        let mut verdicts = BTreeMap::new();
        if let Some(evidence) = self.evidence {
            if evidence.observations.len() > MAX_CHECKS {
                return Err(Error::Limit);
            }
            let pair = evidence.pair;
            pair.validate(scope, env)?;
            if !copies.insert(pair.reference.copy_id) || !copies.insert(pair.candidate.copy_id) {
                return Err(Error::InvalidCopies);
            }
            for observation in evidence.observations {
                observation.validate()?;
                let verdict = if env.platform != Platform::Unknown
                    && self.source == Source::ApprovedIsolatedOriginal
                {
                    observation.verdict(&pair, self.approvals)
                } else {
                    Verdict::Pending
                };
                if verdicts.insert(observation.check, verdict).is_some() {
                    return Err(Error::DuplicateCheck);
                }
            }
        }
        Ok(Row {
            platform: env.platform,
            target: Some(*self),
            verdicts,
        })
    }
}

/// One row per requested device and a pending placeholder per absent platform.
/// An empty inventory plans the six unmeasured platforms. No aggregate pass.
pub fn verify<'a>(scope: Scope<'_>, targets: &[Target<'a>]) -> Result<Vec<Row<'a>>, Error> {
    if targets.len() > MAX_TARGETS {
        return Err(Error::Limit);
    }
    if scope.tenant_id <= 0 || scope.sample_digest == Digest([0; 32]) {
        return Err(Error::InvalidScope);
    }
    for text in [
        scope.application,
        scope.sample_id,
        scope.role,
        scope.language,
        scope.region,
    ] {
        label(text)?;
    }

    let mut rows = Vec::new();
    let mut devices = BTreeSet::new();
    let mut copies = BTreeSet::new();
    for target in targets {
        let env = target.environment;
        if env.device_id == 0 {
            return Err(Error::InvalidScope);
        }
        label(env.configuration)?;
        if !devices.insert((env.platform, env.device_id)) {
            return Err(Error::DuplicateTarget);
        }
        rows.push(target.verify(scope, &mut copies)?);
    }
    for platform in PLATFORMS {
        if !rows.iter().any(|row| row.platform == platform) {
            rows.push(Row {
                platform,
                target: None,
                verdicts: BTreeMap::new(),
            });
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests;
