//! I05 Stage A. Inventory named VBA and Excel 4.0 macro sheets and review
//! previously captured synthetic observations. No macro source, execution,
//! Office automation, file access or migration authority.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::Digest;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SAMPLES: usize = 64;
pub const MAX_LABEL_BYTES: usize = 96;
pub const MAX_DEPENDENCIES_PER_KIND: usize = 32;
const MAX_EXTERNAL_REQUIREMENTS: usize = 4;
pub const MAX_STEPS: usize = 32;
pub const MAX_ARGUMENTS: usize = 32;
pub const MAX_TRIGGERS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: u64,
    pub review_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    Excel,
    Word,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    VbaFunction,
    VbaSub,
    VbaEvent,
    LegacyMacroSheet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Synthetic,
    UserSubmitted,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample<'a> {
    pub scope: Scope,
    pub id: &'a str,
    pub input_sha256: Digest,
    pub host: Host,
    pub kind: Kind,
    pub name: &'a str,
    pub origin: Origin,
}

/// Redacted dependency labels. None means unassessed, Some(&[]) means
/// assessed and absent. External requirements remain unverified in Stage A.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inventory<'a> {
    pub syntax: Option<&'a [&'a str]>,
    pub object_model: Option<&'a [&'a str]>,
    pub user_defined_functions: Option<&'a [&'a str]>,
    pub cross_process: Option<&'a [&'a str]>,
    pub external: Option<&'a [Requirement]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Requirement {
    Server,
    SecondDevice,
    Peripheral,
    License,
}

/// Both captures independently identify the original input and procedure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan<'a> {
    pub sample: Sample<'a>,
    pub lab_id: &'a str,
    pub role: &'a str,
    pub language: &'a str,
    pub region: &'a str,
    pub config_sha256: Digest,
    pub steps: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    Empty,
    Boolean(bool),
    Integer(i64),
    Number(f64),
    TextSha256(Digest),
    Error(i32),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Trace<'a> {
    pub arguments: &'a [Value],
    /// None records a procedure with no return value, distinct from Empty.
    pub returned: Option<Value>,
    /// Ordered labels, including the named event itself for event samples.
    pub triggers: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Environment {
    IsolatedWindowsOffice,
    IsolatedCandidate,
    Simulation,
    Unisolated,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Capture<'a> {
    pub plan: Plan<'a>,
    pub environment: Environment,
    pub build: &'a str,
    pub copy_id: &'a str,
    /// Absent if the operation could not be reproduced.
    pub trace: Option<Trace<'a>>,
}

/// An approved difference covers only this exact pair under the pinned plan.
#[derive(Clone, Copy, Debug)]
pub struct Decision<'a> {
    pub id: &'a str,
    pub reference: Trace<'a>,
    pub candidate: Trace<'a>,
}

#[derive(Clone, Copy, Debug)]
pub struct Approval<'a> {
    pub id: &'a str,
    pub plan: Plan<'a>,
    pub reference_build: &'a str,
    pub candidate_build: &'a str,
    pub decision: Option<Decision<'a>>,
}

#[derive(Clone, Copy, Debug)]
pub struct Case<'a> {
    pub sample: Sample<'a>,
    pub inventory: Inventory<'a>,
    pub reference: Option<Capture<'a>>,
    pub candidate: Option<Capture<'a>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pending {
    UncontrolledOrigin,
    UnknownDependencies,
    NoApproval,
    MissingReference,
    MissingCandidate,
    WrongEnvironment,
    SharedCopy,
    DifferentPlanOrBuild,
    NotReproduced,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Differences {
    pub arguments: bool,
    pub returned: bool,
    pub trigger_order: bool,
}

#[derive(Debug, PartialEq)]
pub enum LocalReview<'a> {
    InventoryOnly(Pending),
    Compared {
        approval_id: &'a str,
        reference: &'a Capture<'a>,
        candidate: &'a Capture<'a>,
        differences: Differences,
        decision_id: Option<&'a str>,
    },
}

#[derive(Debug, PartialEq)]
pub struct Finding<'a> {
    pub sample: Sample<'a>,
    pub inventory: Inventory<'a>,
    pub local: LocalReview<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recommendation {
    KeepOriginalEnvironment,
    ReviewForMigration,
}

impl Finding<'_> {
    pub fn recommendation(&self) -> Recommendation {
        let LocalReview::Compared {
            differences,
            decision_id,
            ..
        } = &self.local
        else {
            return Recommendation::KeepOriginalEnvironment;
        };
        if (differences == &Differences::default() || decision_id.is_some())
            && matches!(self.inventory.cross_process, Some([]))
            && matches!(self.inventory.external, Some([]))
        {
            Recommendation::ReviewForMigration
        } else {
            Recommendation::KeepOriginalEnvironment
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    SampleCount,
    ScopeMismatch,
    InvalidSample,
    DuplicateSample,
    InvalidInventory,
    InvalidPlan,
    InvalidApproval,
    InvalidCapture,
    InvalidTrace,
}

fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LABEL_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn labels(items: &[&str], limit: usize) -> bool {
    items.len() <= limit && items.iter().all(|s| label(s))
}

impl Inventory<'_> {
    fn validate(&self) -> Result<bool, Error> {
        let mut known = self.external.is_some();
        for group in [
            self.syntax,
            self.object_model,
            self.user_defined_functions,
            self.cross_process,
        ] {
            let Some(items) = group else {
                known = false;
                continue;
            };
            let mut seen = BTreeSet::new();
            if !labels(items, MAX_DEPENDENCIES_PER_KIND)
                || !items.iter().all(|s| seen.insert(s.to_ascii_lowercase()))
            {
                return Err(Error::InvalidInventory);
            }
        }
        if let Some(items) = self.external {
            let mut seen = BTreeSet::new();
            if items.len() > MAX_EXTERNAL_REQUIREMENTS
                || !items.iter().all(|item| seen.insert(item))
            {
                return Err(Error::InvalidInventory);
            }
        }
        Ok(known)
    }
}

impl Sample<'_> {
    fn validate(&self, scope: Scope) -> Result<(), Error> {
        if self.scope != scope || scope.tenant_id == 0 || scope.review_id == 0 {
            return Err(Error::ScopeMismatch);
        }
        if !label(self.id)
            || !label(self.name)
            || self.input_sha256 == Digest([0; 32])
            || (self.host == Host::Word && self.kind == Kind::LegacyMacroSheet)
        {
            return Err(Error::InvalidSample);
        }
        Ok(())
    }
}

impl Plan<'_> {
    fn validate(&self, scope: Scope) -> Result<(), Error> {
        self.sample.validate(scope)?;
        if ![self.lab_id, self.role, self.language, self.region]
            .into_iter()
            .all(label)
            || self.config_sha256 == Digest([0; 32])
            || self.steps.is_empty()
            || !labels(self.steps, MAX_STEPS)
        {
            return Err(Error::InvalidPlan);
        }
        Ok(())
    }
}

impl Trace<'_> {
    // An approved difference cannot stand in for a missing observation.
    fn reproduced(&self, sample: &Sample<'_>) -> bool {
        match sample.kind {
            Kind::VbaFunction => self.returned.is_some(),
            Kind::VbaEvent => self.returned.is_none() && self.triggers.contains(&sample.name),
            Kind::VbaSub => self.returned.is_none() && !self.triggers.is_empty(),
            Kind::LegacyMacroSheet => self.returned.is_some() || !self.triggers.is_empty(),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        if self.arguments.len() > MAX_ARGUMENTS || !labels(self.triggers, MAX_TRIGGERS) {
            return Err(Error::InvalidTrace);
        }
        for value in self.arguments.iter().chain(self.returned.iter()) {
            match value {
                Value::Number(n) if !n.is_finite() => return Err(Error::InvalidTrace),
                Value::TextSha256(d) if *d == Digest([0; 32]) => return Err(Error::InvalidTrace),
                _ => {}
            }
        }
        Ok(())
    }
}

impl Approval<'_> {
    fn validate(&self, scope: Scope) -> Result<(), Error> {
        self.plan.validate(scope)?;
        if self.plan.sample.origin != Origin::Synthetic
            || ![self.id, self.reference_build, self.candidate_build]
                .into_iter()
                .all(label)
        {
            return Err(Error::InvalidApproval);
        }
        if let Some(decision) = self.decision {
            if !label(decision.id) {
                return Err(Error::InvalidApproval);
            }
            decision.reference.validate()?;
            decision.candidate.validate()?;
        }
        Ok(())
    }
}

impl<'a> Case<'a> {
    fn review(
        &'a self,
        scope: Scope,
        approval: Option<&Approval<'a>>,
    ) -> Result<LocalReview<'a>, Error> {
        use LocalReview::InventoryOnly;
        use Pending::*;

        let known = self.inventory.validate()?;
        for capture in [&self.reference, &self.candidate].into_iter().flatten() {
            capture.plan.validate(scope)?;
            if capture.plan.sample != self.sample
                || !label(capture.copy_id)
                || !label(capture.build)
            {
                return Err(Error::InvalidCapture);
            }
            if let Some(trace) = capture.trace {
                trace.validate()?;
            }
        }
        if self.sample.origin != Origin::Synthetic {
            return Ok(InventoryOnly(UncontrolledOrigin));
        }
        if !known {
            return Ok(InventoryOnly(UnknownDependencies));
        }
        let Some(approval) = approval else {
            return Ok(InventoryOnly(NoApproval));
        };
        let Some(reference) = &self.reference else {
            return Ok(InventoryOnly(MissingReference));
        };
        let Some(candidate) = &self.candidate else {
            return Ok(InventoryOnly(MissingCandidate));
        };
        if reference.environment != Environment::IsolatedWindowsOffice
            || candidate.environment != Environment::IsolatedCandidate
        {
            return Ok(InventoryOnly(WrongEnvironment));
        }
        if reference.copy_id.eq_ignore_ascii_case(candidate.copy_id) {
            return Ok(InventoryOnly(SharedCopy));
        }
        if reference.plan != approval.plan
            || candidate.plan != approval.plan
            || reference.build != approval.reference_build
            || candidate.build != approval.candidate_build
        {
            return Ok(InventoryOnly(DifferentPlanOrBuild));
        }
        let (Some(before), Some(after)) = (reference.trace, candidate.trace) else {
            return Ok(InventoryOnly(NotReproduced));
        };
        if !before.reproduced(&self.sample) || !after.reproduced(&self.sample) {
            return Ok(InventoryOnly(NotReproduced));
        }
        let differences = Differences {
            arguments: before.arguments != after.arguments,
            returned: before.returned != after.returned,
            trigger_order: before.triggers != after.triggers,
        };
        let decision_id = approval
            .decision
            .filter(|d| {
                differences != Differences::default()
                    && d.reference == before
                    && d.candidate == after
            })
            .map(|d| d.id);
        Ok(LocalReview::Compared {
            approval_id: approval.id,
            reference,
            candidate,
            differences,
            decision_id,
        })
    }
}

/// The host supplies the authenticated scope and current approvals separately
/// from the redacted inventory and captures. An invalid batch yields no findings.
/// Missing approvals still allow static inventory. Results follow case order.
pub fn audit<'a>(
    scope: Scope,
    cases: &'a [Case<'a>],
    approvals: &[Approval<'a>],
) -> Result<Vec<Finding<'a>>, Error> {
    if cases.is_empty() || cases.len() > MAX_SAMPLES || approvals.len() > cases.len() {
        return Err(Error::SampleCount);
    }
    let mut approved = BTreeMap::new();
    for approval in approvals {
        approval.validate(scope)?;
        if approved.insert(approval.plan.sample.id, approval).is_some() {
            return Err(Error::InvalidApproval);
        }
    }
    let mut findings = Vec::with_capacity(cases.len());
    let mut seen = BTreeSet::new();
    for case in cases {
        case.sample.validate(scope)?;
        if !seen.insert(case.sample.id.to_ascii_lowercase()) {
            return Err(Error::DuplicateSample);
        }
        let approval = approved.remove(case.sample.id);
        if approval.is_some_and(|a| a.plan.sample != case.sample) {
            return Err(Error::InvalidApproval);
        }
        findings.push(Finding {
            sample: case.sample,
            inventory: case.inventory,
            local: case.review(scope, approval)?,
        });
    }
    if !approved.is_empty() {
        return Err(Error::InvalidApproval);
    }
    Ok(findings)
}

#[cfg(test)]
mod tests;
