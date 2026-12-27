//! I08 Stage A (#1155). One synthetic comparison of an original Office.js
//! package. The trusted collector pins both runs and supplies fresh grants,
//! ordered observations and independent reopen evidence. No host calls or I/O.
#![forbid(unsafe_code)]

use crate::version_relay::File;
use setjoin_contracts::ids::{ActorId, Digest, OperationId};
use setjoin_spreadsheet::CellAddr;

const MAX_LABEL_BYTES: usize = 96;
const MAX_WORD_OFFSET: u32 = 1_000_000;
const MAX_CELLS: u32 = 4096;
const EMPTY: Digest = Digest([0; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    Word,
    Excel,
    PowerPoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Half-open UTF-16 offsets in the synthetic document body.
    WordRange {
        start: u32,
        end: u32,
    },
    ExcelArea {
        sheet: u32,
        first: CellAddr,
        last: CellAddr,
    },
    SlideObject {
        slide: u32,
        shape: u32,
    },
}

impl Target {
    fn valid_for(self, host: Host) -> bool {
        match (host, self) {
            (Host::Word, Self::WordRange { start, end }) => start < end && end <= MAX_WORD_OFFSET,
            (Host::Excel, Self::ExcelArea { sheet, first, last }) => {
                let span = |a: u32, b: u32| b.checked_sub(a)?.checked_add(1);
                let rows = span(first.row(), last.row());
                let cols = span(first.column(), last.column());
                sheet != 0
                    && rows
                        .zip(cols)
                        .and_then(|(r, c)| r.checked_mul(c))
                        .is_some_and(|cells| cells <= MAX_CELLS)
            }
            (Host::PowerPoint, Self::SlideObject { slide, shape }) => slide != 0 && shape != 0,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    ApprovedIsolatedOriginal,
    Unavailable,
    Unapproved,
    Rewrite,
}

/// Redacted identifiers and canonical SHA-256 observations only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample<'a> {
    pub source: Source,
    pub add_in: &'a str,
    pub add_in_version: &'a str,
    pub package_sha256: Digest,
    pub host: Host,
    pub target: Target,
    pub sample_id: &'a str,
    pub input_sha256: Digest,
    pub steps_sha256: Digest,
    pub role: &'a str,
    pub language: &'a str,
    pub region: &'a str,
    pub settings_sha256: Digest,
}

/// A separate file and one operation per build. Revisions are local to the copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run<'a> {
    pub sample: Sample<'a>,
    pub build: &'a str,
    pub file: File,
    pub actor: ActorId,
    pub operation: OperationId,
    pub base_revision: u64,
    pub permission_epoch: u64,
}

impl Run<'_> {
    fn validate(&self) -> Result<(), Error> {
        let s = &self.sample;
        if s.source != Source::ApprovedIsolatedOriginal {
            return Err(Error::OriginalRequired);
        }
        let labels = [
            s.add_in,
            s.add_in_version,
            s.sample_id,
            s.role,
            s.language,
            s.region,
            self.build,
        ];
        let digests = [
            s.package_sha256,
            s.input_sha256,
            s.steps_sha256,
            s.settings_sha256,
        ];
        if labels.iter().any(|&label| {
            label.is_empty()
                || label.len() > MAX_LABEL_BYTES
                || label.trim() != label
                || label.chars().any(char::is_control)
        }) || digests.contains(&EMPTY)
            || self.file.tenant_id <= 0
            || self.operation == OperationId([0; 16])
            || self.permission_epoch == 0
            || self.base_revision == 0
            || self.base_revision.checked_add(1).is_none()
            || !s.target.valid_for(s.host)
        {
            return Err(Error::InvalidRun);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub revision: u64,
    pub file_sha256: Digest,
}

/// Supply the active binding independently of the add-in's trace or receipt.
pub struct Live<'a> {
    pub run: &'a Run<'a>,
    pub permission_epoch: u64,
    pub can_read_write: bool,
    pub head: Snapshot,
}

/// Successful call results in script order. The trigger digest covers the
/// complete ordered host callback log, including arguments and results.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Selected(Target),
    Read(Digest),
    Edited(Digest),
    Triggered(Host, Digest),
}

pub struct Trace<'a> {
    pub run: &'a Run<'a>,
    pub events: &'a [Event],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Calls {
    pub read: Digest,
    pub edited: Digest,
    pub callbacks: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receipt {
    Unknown,
    Failed(OperationId),
    Committed {
        operation: OperationId,
        saved: Snapshot,
        reopened: Snapshot,
        target: Target,
        value: Digest,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Fresh,
    Reserved(Calls),
    Failed(Calls),
    Saved(Calls, Snapshot),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    PlanOnce,
    AwaitReceipt,
    Replay(Snapshot),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    OriginalRequired,
    InvalidRun,
    ScopeMismatch,
    Denied,
    Conflict,
    InvalidTrace,
    ReplayMismatch,
    Failed,
    InvalidReceipt,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Trial<'a> {
    pub run: Run<'a>,
    pub state: State,
}

impl Trial<'_> {
    fn check(&self, live: &Live<'_>, trace: &Trace<'_>) -> Result<Calls, Error> {
        live.run.validate()?;
        trace.run.validate()?;
        if live.run != &self.run || trace.run != &self.run {
            return Err(Error::ScopeMismatch);
        }
        if !live.can_read_write || live.permission_epoch != self.run.permission_epoch {
            return Err(Error::Denied);
        }
        if live.head.revision == 0 || live.head.file_sha256 == EMPTY {
            return Err(Error::Conflict);
        }
        use Event::*;
        let [Selected(target), Read(read), Edited(edited), Triggered(host, callbacks)] =
            trace.events
        else {
            return Err(Error::InvalidTrace);
        };
        if *target != self.run.sample.target
            || *host != self.run.sample.host
            || [*read, *edited, *callbacks].contains(&EMPTY)
            || read == edited
        {
            return Err(Error::InvalidTrace);
        }
        let calls = Calls {
            read: *read,
            edited: *edited,
            callbacks: *callbacks,
        };
        match self.state {
            State::Reserved(old) | State::Saved(old, _) | State::Failed(old) if old != calls => {
                Err(Error::ReplayMismatch)
            }
            State::Failed(_) => Err(Error::Failed),
            _ => Ok(calls),
        }
    }

    fn prepare(&mut self, live: &Live<'_>, trace: &Trace<'_>) -> Result<Action, Error> {
        let calls = self.check(live, trace)?;
        let base = Snapshot {
            revision: self.run.base_revision,
            file_sha256: self.run.sample.input_sha256,
        };
        match self.state {
            State::Saved(_, saved) if live.head == saved => Ok(Action::Replay(saved)),
            State::Reserved(_) if live.head == base => Ok(Action::AwaitReceipt),
            State::Fresh if live.head == base => {
                self.state = State::Reserved(calls);
                Ok(Action::PlanOnce)
            }
            _ => Err(Error::Conflict),
        }
    }

    fn settle(
        &mut self,
        live: &Live<'_>,
        trace: &Trace<'_>,
        receipt: Receipt,
    ) -> Result<State, Error> {
        let calls = self.check(live, trace)?;
        if !matches!(self.state, State::Reserved(_) | State::Saved(_, _)) {
            return Err(Error::InvalidReceipt);
        }
        let next = match receipt {
            Receipt::Unknown => State::Reserved(calls),
            Receipt::Failed(operation) if operation == self.run.operation => State::Failed(calls),
            Receipt::Failed(_) => return Err(Error::InvalidReceipt),
            Receipt::Committed {
                operation,
                saved,
                reopened,
                target,
                value,
            } => {
                if operation != self.run.operation
                    || self.run.base_revision.checked_add(1) != Some(saved.revision)
                    || saved != live.head
                    || saved != reopened
                    || saved.file_sha256 == EMPTY
                    || saved.file_sha256 == self.run.sample.input_sha256
                    || target != self.run.sample.target
                    || value != calls.edited
                {
                    return Err(Error::InvalidReceipt);
                }
                State::Saved(calls, saved)
            }
        };
        if matches!(self.state, State::Saved(..)) && self.state != next {
            return Err(Error::ReplayMismatch);
        }
        self.state = next;
        Ok(next)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalResult {
    Pending,
    Failed,
    Difference,
    SyntheticMatch,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Review<'a> {
    pub reference: &'a Trial<'a>,
    pub candidate: &'a Trial<'a>,
    pub local: LocalResult,
}

pub struct Comparison<'a> {
    reference: Trial<'a>,
    candidate: Trial<'a>,
}

impl<'a> Comparison<'a> {
    pub fn new(reference: Run<'a>, candidate: Run<'a>) -> Result<Self, Error> {
        reference.validate()?;
        candidate.validate()?;
        if reference.sample != candidate.sample
            || reference.file.tenant_id != candidate.file.tenant_id
            || reference.file.space != candidate.file.space
            || reference.actor != candidate.actor
            || reference.file.node == candidate.file.node
            || reference.operation == candidate.operation
        {
            return Err(Error::ScopeMismatch);
        }
        Ok(Self {
            reference: Trial {
                run: reference,
                state: State::Fresh,
            },
            candidate: Trial {
                run: candidate,
                state: State::Fresh,
            },
        })
    }

    fn trial(&mut self, file: File) -> Result<&mut Trial<'a>, Error> {
        if file == self.reference.run.file {
            Ok(&mut self.reference)
        } else if file == self.candidate.run.file {
            Ok(&mut self.candidate)
        } else {
            Err(Error::ScopeMismatch)
        }
    }

    /// Reserve before returning the sole plan per copy. Retain this comparison
    /// across retries. A lost acknowledgement never releases the reservation.
    pub fn prepare(&mut self, live: &Live<'_>, trace: &Trace<'_>) -> Result<Action, Error> {
        self.trial(live.run.file)?.prepare(live, trace)
    }

    /// The trace here is the operation binding from the receipt. An unknown
    /// outcome can only be resolved by a later receipt for that same edit.
    pub fn settle(
        &mut self,
        live: &Live<'_>,
        trace: &Trace<'_>,
        receipt: Receipt,
    ) -> Result<State, Error> {
        self.trial(live.run.file)?.settle(live, trace, receipt)
    }

    /// Exact local comparison only. Copy-local revision numbers need not match.
    pub fn review(&self) -> Review<'_> {
        let local = match (self.reference.state, self.candidate.state) {
            (State::Failed(_), _) | (_, State::Failed(_)) => LocalResult::Failed,
            (State::Saved(a, x), State::Saved(b, y)) => {
                if a == b && x.file_sha256 == y.file_sha256 {
                    LocalResult::SyntheticMatch
                } else {
                    LocalResult::Difference
                }
            }
            _ => LocalResult::Pending,
        };
        Review {
            reference: &self.reference,
            candidate: &self.candidate,
            local,
        }
    }
}

#[cfg(test)]
mod tests;
