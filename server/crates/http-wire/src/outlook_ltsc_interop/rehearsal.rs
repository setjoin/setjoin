//! A09 (#980) synthetic comparison. The scripted write sends one message to
//! the isolated mailbox itself. The read fetches that delivered copy's body.
//! This checks supplied observations only. It cannot authorize a client run,
//! certify a native connection or approve a rollout.

use super::{
    verify_continuity, verify_direct, Continuity, DirectMatrix, DirectTrial, Error, Observation,
    Reopen, Scope, Status, Transport,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Sample {
    pub id: u64,
    /// Shared role, language, region, configuration and operation sequence.
    pub settings_sha256: [u8; 32],
    pub body_sha256: [u8; 32],
    pub body_bytes: u64,
}

/// Stable opaque identifiers within one isolated copy. Reusing a display
/// name or an OST path after recreation does not preserve the identifier.
#[derive(Clone, Copy)]
pub struct Profile<'a> {
    /// Globally distinct isolated copy. Profile and message IDs are local.
    pub copy: u64,
    /// Independently pinned account and store for this copy.
    pub scope: Scope<'a>,
    pub id: u64,
    pub ost: Option<u64>,
}

impl Profile<'_> {
    fn validate(&self) -> Result<(), Error> {
        if self.copy == 0 || self.id == 0 || self.ost == Some(0) {
            return Err(Error::MissingEvidence);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum Start<'a> {
    Fresh,
    Reopened {
        before: Profile<'a>,
        admin_adjusted: bool,
        cache_unsupported: bool,
        delta_sync_completed: bool,
        full_redownload: bool,
    },
    Unobserved,
}

/// Record the entire path, including retries. A source relay followed by a
/// successful reply from the target still counts as ViaSource.
#[derive(Clone, Copy)]
pub enum Route {
    Native { copy: u64, profile: u64 },
    ViaSource,
    Proxy,
    EwsOnly,
    Imap,
    LocalCache,
    Unobserved,
}

#[derive(Clone, Copy)]
pub struct Probe<'a> {
    pub route: Route,
    pub result: Observation<'a>,
}

/// Server-side totals for the sample across all attempts, including retries.
#[derive(Clone, Copy)]
pub struct Delivery {
    pub copy: u64,
    pub sample: u64,
    pub submissions: u32,
    pub deliveries: u32,
    pub inbox_message: u64,
    pub body_sha256: [u8; 32],
}

impl Delivery {
    fn matches(&self, run: &Run<'_>) -> bool {
        self.copy == run.active.copy
            && self.sample == run.sample.id
            && self.inbox_message != 0
            && self.body_sha256 == run.sample.body_sha256
    }
}

#[derive(Clone, Copy)]
pub struct Download {
    pub copy: u64,
    pub inbox_message: u64,
    /// Digest and length of the actual response body.
    pub body_sha256: [u8; 32],
    pub body_bytes: u64,
    pub cache_miss: Option<bool>,
}

#[derive(Clone, Copy)]
pub struct Run<'a> {
    pub server_build: u64,
    pub sample: Sample,
    pub active: Profile<'a>,
    pub start: Start<'a>,
    pub transport: Transport,
    pub autodiscover: Probe<'a>,
    pub mailbox: Probe<'a>,
    pub directory: Probe<'a>,
    pub send: Probe<'a>,
    pub delivery: Option<Delivery>,
    pub fetch: Probe<'a>,
    pub download: Option<Download>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub protocols: DirectMatrix,
    pub send: Status,
    pub uncached_read: Status,
    pub continuity: Continuity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Comparison {
    pub reference: Report,
    pub candidate: Report,
}

impl Comparison {
    /// Both synthetic copies must independently match the fresh profile script.
    pub fn matches_fresh_script(&self) -> bool {
        [self.reference, self.candidate].iter().all(|report| {
            report.protocols.passed()
                && report.send == Status::Passed
                && report.uncached_read == Status::Passed
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComparisonError {
    IncomparableCopies,
    Reference(Error),
    Candidate(Error),
}

/// Preserve an observed failure even when another observation is missing.
fn combine(left: Status, right: Status) -> Status {
    match (left, right) {
        (Status::Failed, _) | (_, Status::Failed) => Status::Failed,
        (Status::NotRun, _) | (_, Status::NotRun) => Status::NotRun,
        (Status::Passed, Status::Passed) => Status::Passed,
    }
}

impl Run<'_> {
    fn via(&self, route: Route, status: Status) -> Status {
        let path = match route {
            Route::Native { copy, profile }
                if copy == self.active.copy && profile == self.active.id =>
            {
                Status::Passed
            }
            Route::Unobserved => Status::NotRun,
            _ => Status::Failed,
        };
        combine(status, path)
    }

    fn continuity(&self) -> Result<Continuity, Error> {
        let active = self.active;
        let Start::Reopened {
            before,
            admin_adjusted,
            cache_unsupported,
            delta_sync_completed,
            full_redownload,
        } = self.start
        else {
            return verify_continuity(active.scope, active.scope, Reopen::default());
        };
        before.validate()?;
        if before.copy != active.copy {
            return Err(Error::IdentityMismatch);
        }
        verify_continuity(
            before.scope,
            active.scope,
            Reopen {
                same_profile: Some(before.id == active.id),
                admin_adjusted,
                cache_unsupported,
                same_ost: before.ost.is_some() && before.ost == active.ost,
                delta_sync_completed,
                full_redownload,
            },
        )
    }

    fn delivery_status(&self) -> Status {
        let Some(sent) = self.delivery else {
            return Status::NotRun;
        };
        if sent.matches(self) && sent.submissions == 1 && sent.deliveries == 1 {
            Status::Passed
        } else {
            Status::Failed
        }
    }

    fn download_status(&self) -> Status {
        let Some(body) = self.download else {
            return Status::NotRun;
        };
        if body.copy != self.active.copy
            || body.inbox_message == 0
            || body.body_sha256 != self.sample.body_sha256
            || body.body_bytes != self.sample.body_bytes
            || body.cache_miss == Some(false)
        {
            return Status::Failed;
        }
        match self.delivery {
            Some(sent) if !sent.matches(self) || sent.inbox_message != body.inbox_message => {
                Status::Failed
            }
            Some(_) if body.cache_miss == Some(true) => Status::Passed,
            _ => Status::NotRun,
        }
    }

    fn check(&self) -> Result<Report, Error> {
        let sample = self.sample;
        if self.server_build == 0
            || sample.id == 0
            || sample.settings_sha256 == [0; 32]
            || sample.body_sha256 == [0; 32]
            || sample.body_bytes == 0
        {
            return Err(Error::MissingEvidence);
        }
        self.active.validate()?;
        let scope = self.active.scope;
        let mut protocols = verify_direct(
            scope,
            DirectTrial {
                fresh_isolated_profile: matches!(self.start, Start::Fresh),
                transport: self.transport,
                autodiscover: self.autodiscover.result,
                mailbox: self.mailbox.result,
                directory: self.directory.result,
            },
        )?;
        protocols.autodiscover = self.via(self.autodiscover.route, protocols.autodiscover);
        protocols.mailbox = self.via(self.mailbox.route, protocols.mailbox);
        protocols.directory = self.via(self.directory.route, protocols.directory);

        // Always check authenticated scope, even after a route or protocol failed.
        let submission = self.via(self.send.route, self.send.result.verify(scope)?);
        let fetch = self.via(self.fetch.route, self.fetch.result.verify(scope)?);
        Ok(Report {
            protocols,
            send: combine(submission, self.delivery_status()),
            uncached_read: combine(fetch, self.download_status()),
            continuity: self.continuity()?,
        })
    }
}

/// Pin the same synthetic input on independent copies. Each side verifies its
/// own authenticated account and store against the shared LTSC and CU pins.
pub fn compare(reference: &Run<'_>, candidate: &Run<'_>) -> Result<Comparison, ComparisonError> {
    if reference.active.copy == candidate.active.copy || reference.sample != candidate.sample {
        return Err(ComparisonError::IncomparableCopies);
    }
    Ok(Comparison {
        reference: reference.check().map_err(ComparisonError::Reference)?,
        candidate: candidate.check().map_err(ComparisonError::Candidate)?,
    })
}
