//! I12 Stage A (#1125). Compare redacted synthetic traces in memory. The trusted
//! collector owns approval, isolation, original package identity and capture.
//! No COM activation, command dispatch or native qualification occurs here.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest, MailboxId, NodeId, SpaceId, VersionId};

pub const MAX_STEPS: usize = 64;
pub const MAX_ID_BYTES: usize = 96;
const E_ACCESSDENIED: i32 = -2_147_024_891;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant: MailboxId,
    pub actor: ActorId,
    pub space: SpaceId,
    pub document: NodeId,
    pub version: VersionId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bitness {
    X86,
    X64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup<'a> {
    pub scope: Scope,
    pub sample_id: &'a str,
    pub sample_sha256: Digest,
    pub package_sha256: Digest,
    pub clsid: [u8; 16],
    pub package_bitness: Bitness,
    pub role: &'a str,
    pub language: &'a str,
    pub region: &'a str,
    pub configuration: &'a str,
}

/// Use a digest of the canonical encoding for nonnumeric values, including
/// an explicit empty argument list or a void return. Never include raw data.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    Number(f64),
    Sha256(Digest),
}

impl Value {
    fn valid(self) -> bool {
        match self {
            Self::Number(n) => n.is_finite(),
            Self::Sha256(hash) => hash != Digest([0; 32]),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dispatch {
    Method,
    PropertyGet,
    PropertyPut,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Step<'a> {
    Startup,
    Discover,
    Load,
    Command {
        id: &'a str,
        input: Value,
    },
    Invoke {
        object: &'a str,
        member: &'a str,
        dispatch: Dispatch,
        input: Value,
    },
    Event {
        object: &'a str,
        name: &'a str,
    },
    Release {
        object: &'a str,
    },
    Unload,
}

/// The approved procedure is independent of both traces.
pub struct Plan<'a> {
    pub setup: Setup<'a>,
    pub reference_build: &'a str,
    pub candidate_build: &'a str,
    pub steps: &'a [Step<'a>],
}

/// An error carries the signed failure HRESULT. The collector must signal
/// host loss or a policy violation separately, never as an ordinary failure.
pub type Outcome = Result<Value, i32>;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Observation<'a> {
    pub step: Step<'a>,
    pub result: Outcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Session {
    Completed(Digest),
    Restored(Digest),
    Closed(Digest),
}

pub struct Capture<'a> {
    pub setup: Setup<'a>,
    pub build: &'a str,
    pub host_bitness: Bitness,
    pub copy_id: u64,
    pub observations: &'a [Observation<'a>],
    /// Digest the final session state independently of command output.
    pub session: Session,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    Approval,
    Isolation,
    OriginalPackage,
    WindowsHost,
    Capture,
}

#[derive(Clone, Copy)]
pub enum Evidence<'a> {
    Unavailable(Missing),
    OfficeJs,
    Reimplementation,
    HostCrash,
    AccessViolation,
    IsolatedWindowsCom(&'a Capture<'a>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Reference,
    Candidate,
}

/// Trace errors use zero-based positions in the approved procedure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Pending(Missing),
    Substitute,
    HostCrash,
    AccessViolation,
    WrongScope,
    InvalidSetup,
    WrongBuild,
    WrongBitness,
    InvalidCopy,
    Limit,
    InvalidProcedure,
    UnexpectedStep(Side, usize),
    InvalidResult(Side, usize),
    CleanupFailed(Side, usize),
    InvalidSession(Side),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    Consistent,
    SameFailure,
    Different,
}

#[derive(Debug, PartialEq)]
pub struct Row<'a> {
    pub step: Step<'a>,
    /// None marks a step skipped after failure, never a missing measurement.
    pub reference: Option<Outcome>,
    pub candidate: Option<Outcome>,
}

#[derive(Debug, PartialEq)]
pub struct Review<'a> {
    pub setup: Setup<'a>,
    pub reference_build: &'a str,
    pub candidate_build: &'a str,
    pub reference_copy_id: u64,
    pub candidate_copy_id: u64,
    pub rows: Vec<Row<'a>>,
    pub reference_session: Session,
    pub candidate_session: Session,
    pub finding: Finding,
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl Setup<'_> {
    fn valid(self) -> bool {
        self.sample_sha256 != Digest([0; 32])
            && self.package_sha256 != Digest([0; 32])
            && self.clsid != [0; 16]
            && [
                self.sample_id,
                self.role,
                self.language,
                self.region,
                self.configuration,
            ]
            .into_iter()
            .all(valid_id)
    }
}

impl Step<'_> {
    fn valid(self) -> bool {
        match self {
            Self::Startup | Self::Discover | Self::Load | Self::Unload => true,
            Self::Command { id, input } => valid_id(id) && input.valid(),
            Self::Invoke {
                object,
                member,
                input,
                ..
            } => valid_id(object) && valid_id(member) && input.valid(),
            Self::Event { object, name } => valid_id(object) && valid_id(name),
            Self::Release { object } => valid_id(object),
        }
    }
}

impl Plan<'_> {
    fn validate(&self, scope: Scope) -> Result<(), Error> {
        use Step::*;
        if self.setup.scope != scope {
            return Err(Error::WrongScope);
        }
        if !self.setup.valid() {
            return Err(Error::InvalidSetup);
        }
        if !valid_id(self.reference_build)
            || !valid_id(self.candidate_build)
            || self.reference_build == self.candidate_build
        {
            return Err(Error::WrongBuild);
        }
        if self.steps.len() > MAX_STEPS {
            return Err(Error::Limit);
        }
        let [Startup, Discover, Load, Command { .. }, body @ .., Release { object }, Unload] =
            self.steps
        else {
            return Err(Error::InvalidProcedure);
        };
        if !self.steps.iter().copied().all(Step::valid) {
            return Err(Error::InvalidProcedure);
        }
        let mut property = false;
        let mut event = false;
        for step in body {
            match step {
                Invoke {
                    object: target,
                    dispatch,
                    ..
                } if target == object => {
                    property |= matches!(dispatch, Dispatch::PropertyGet | Dispatch::PropertyPut);
                }
                Event { object: source, .. } if source == object => event = true,
                _ => return Err(Error::InvalidProcedure),
            }
        }
        if !property || !event {
            return Err(Error::InvalidProcedure);
        }
        Ok(())
    }
}

impl<'a> Evidence<'a> {
    fn capture(self, plan: &Plan<'_>, build: &str) -> Result<&'a Capture<'a>, Error> {
        let capture = match self {
            Self::Unavailable(reason) => return Err(Error::Pending(reason)),
            Self::OfficeJs | Self::Reimplementation => return Err(Error::Substitute),
            Self::HostCrash => return Err(Error::HostCrash),
            Self::AccessViolation => return Err(Error::AccessViolation),
            Self::IsolatedWindowsCom(run) => run,
        };
        if capture.setup.scope != plan.setup.scope {
            return Err(Error::WrongScope);
        }
        if !capture.setup.valid() || capture.setup != plan.setup {
            return Err(Error::InvalidSetup);
        }
        if !valid_id(capture.build) || capture.build != build {
            return Err(Error::WrongBuild);
        }
        if capture.host_bitness != plan.setup.package_bitness {
            return Err(Error::WrongBitness);
        }
        if capture.copy_id == 0 {
            return Err(Error::InvalidCopy);
        }
        Ok(capture)
    }
}

impl Capture<'_> {
    fn align(&self, plan: &Plan<'_>, side: Side) -> Result<[Option<Outcome>; MAX_STEPS], Error> {
        if self.observations.len() > MAX_STEPS {
            return Err(Error::Limit);
        }
        let mut aligned = [None; MAX_STEPS];
        let mut observations = self.observations.iter();
        let mut loaded = false;
        let mut failed = false;
        for (index, (step, slot)) in plan.steps.iter().zip(&mut aligned).enumerate() {
            let cleanup = matches!(step, Step::Release { .. } | Step::Unload);
            // After an ordinary failure only a loaded add-in needs teardown.
            if failed && !(loaded && cleanup) {
                continue;
            }
            let observed = observations
                .next()
                .ok_or(Error::UnexpectedStep(side, index))?;
            if !observed.step.valid() || &observed.step != step {
                return Err(Error::UnexpectedStep(side, index));
            }
            match observed.result {
                Ok(value) if !value.valid() => return Err(Error::InvalidResult(side, index)),
                Ok(_) => loaded |= matches!(step, Step::Load),
                Err(hr) if hr >= 0 => return Err(Error::InvalidResult(side, index)),
                Err(E_ACCESSDENIED) => return Err(Error::AccessViolation),
                Err(_) if cleanup => return Err(Error::CleanupFailed(side, index)),
                Err(_) => failed = true,
            }
            *slot = Some(observed.result);
        }
        if observations.next().is_some() {
            return Err(Error::UnexpectedStep(side, plan.steps.len()));
        }
        let digest = match (failed, self.session) {
            (false, Session::Completed(hash))
            | (true, Session::Restored(hash) | Session::Closed(hash)) => hash,
            _ => return Err(Error::InvalidSession(side)),
        };
        if digest == Digest([0; 32]) {
            return Err(Error::InvalidSession(side));
        }
        Ok(aligned)
    }
}

/// Supply the current authenticated scope and only a trusted, approved
/// synthetic plan. Even a consistent pair is local evidence only.
pub fn review<'a>(
    scope: Scope,
    approved: Option<&Plan<'a>>,
    reference: Evidence<'_>,
    candidate: Evidence<'_>,
) -> Result<Review<'a>, Error> {
    let plan = approved.ok_or(Error::Pending(Missing::Approval))?;
    plan.validate(scope)?;
    let left = reference.capture(plan, plan.reference_build)?;
    let right = candidate.capture(plan, plan.candidate_build)?;
    if left.copy_id == right.copy_id {
        return Err(Error::InvalidCopy);
    }
    let before = left.align(plan, Side::Reference)?;
    let after = right.align(plan, Side::Candidate)?;
    let finding = if before != after || left.session != right.session {
        Finding::Different
    } else if matches!(left.session, Session::Completed(_)) {
        Finding::Consistent
    } else {
        Finding::SameFailure
    };
    let rows = plan
        .steps
        .iter()
        .zip(before)
        .zip(after)
        .map(|((&step, reference), candidate)| Row {
            step,
            reference,
            candidate,
        })
        .collect();
    Ok(Review {
        setup: plan.setup,
        reference_build: plan.reference_build,
        candidate_build: plan.candidate_build,
        reference_copy_id: left.copy_id,
        candidate_copy_id: right.copy_id,
        rows,
        reference_session: left.session,
        candidate_session: right.session,
        finding,
    })
}

#[cfg(test)]
mod tests;
