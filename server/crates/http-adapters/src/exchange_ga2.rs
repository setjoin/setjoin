//! Stage A (#1530). Grade sanitized black-box observations for ARCH-048 §5,
//! journeys 1–6 only. The caller authenticates the run and per-cell digest pins.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::Deserialize;
use setjoin_contracts::json::{parse_json, Object};
use sha2::{Digest, Sha256};

use crate::exchange_ga_scorecard::{
    ExchangeClient, ExchangeProtocol, Journey, OPEN_SPEC_REFERENCES,
};

pub const JOURNEYS: [Journey; 6] = [
    Journey::AutodiscoverSignIn,
    Journey::AttachmentsAndSearch,
    Journey::SharedMailboxSendAndRevoke,
    Journey::CalendarScheduleAndCancel,
    Journey::OfflineRestartAndSync,
    Journey::AdDisableCrossProtocolRevocation,
];
pub const MAX_CELLS: usize = 24;
pub const MAX_EVIDENCE_BYTES: usize = 4096;
pub const MAX_ID_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub tenant_id: i64,
    pub run_id: String,
    pub commit_sha: String,
}

/// Independent manifest entry paired with the exact bytes it identifies.
pub struct Evidence<'a> {
    pub client: ExchangeClient,
    pub journey: Journey,
    pub sha256: &'a str,
    pub bytes: &'a [u8],
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    pub failing_test_id: String,
    /// Positive issue number in the Setjoin tracker.
    pub tracking_issue: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Missing,
    Pass,
    Fail(Gap),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Cell {
    pub client: ExchangeClient,
    pub journey: Journey,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    NotReady,
    Ready,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Scorecard {
    run: Run,
    cells: Vec<Cell>,
}

impl Scorecard {
    pub fn run(&self) -> &Run {
        &self.run
    }

    /// Includes missing results and the six non-blocking iOS Mail outcomes.
    pub fn cells(&self) -> &[Cell] {
        &self.cells
    }

    /// ARCH-048 requires a record for every pair, but only Outlook must pass.
    pub fn gate(&self) -> Gate {
        if self.cells.iter().any(|cell| {
            cell.outcome == Outcome::Missing
                || (cell.client.required() && cell.outcome != Outcome::Pass)
        }) {
            Gate::NotReady
        } else {
            Gate::Ready
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    InvalidRun,
    TooManyCells,
    DuplicateCell,
    InvalidSize,
    DigestMismatch,
    InvalidDocument,
    WrongCell,
    RunMismatch,
    CleanRoom,
    InvalidGap,
    SharedSendAllowed,
    MissingDisable,
    DuplicateProtocol(ExchangeProtocol),
    NoBaseline(ExchangeProtocol),
    Allowed(ExchangeProtocol),
    StaleSession(ExchangeProtocol),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    run: Object<Run>,
    client: ExchangeClient,
    no_binary_decompilation: bool,
    open_spec: String,
    observation: Observation,
    gap: Option<Object<Gap>>,
}

// An observation determines its own journey. A generic pass label cannot
// replace a missing step or carry protocol rows on an unrelated journey.
#[derive(Deserialize)]
enum Observation {
    AutodiscoverSignIn(Object<SignIn>),
    AttachmentsAndSearch(Object<Mail>),
    SharedMailboxSendAndRevoke(Object<Shared>),
    CalendarScheduleAndCancel(Object<Calendar>),
    OfflineRestartAndSync(Object<Offline>),
    AdDisableCrossProtocolRevocation(Box<Object<Revocation>>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignIn {
    discovered: bool,
    signed_in: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mail {
    attachment_sent: bool,
    attachment_retrieved: bool,
    search_found_message: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Shared {
    sent: bool,
    access_revoked: bool,
    subsequent_send: Access,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Calendar {
    scheduled: bool,
    cancelled: bool,
    attendees_updated: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offline {
    worked_offline: bool,
    cache_survived_restart: bool,
    synced_after_reconnect: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revocation {
    ad_disabled: bool,
    client_observed: bool,
    protocols: [Object<Probe>; ExchangeProtocol::ALL.len()],
}

#[derive(Deserialize, PartialEq, Eq)]
enum Access {
    Allowed,
    Denied,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    run: Object<Run>,
    protocol: ExchangeProtocol,
    before_disable: Access,
    after_disable: Access,
    stale_session_leak: bool,
}

impl Revocation {
    fn verify(&self, run: &Run) -> Result<bool, Rejection> {
        if !self.ad_disabled {
            return Err(Rejection::MissingDisable);
        }
        // A fixed-size array and unique members of the closed protocol set
        // require all six denials, including NSPI separately from MAPI/HTTP.
        let mut seen = BTreeSet::new();
        for Object(row) in &self.protocols {
            if &row.run.0 != run {
                return Err(Rejection::RunMismatch);
            }
            if !seen.insert(row.protocol) {
                return Err(Rejection::DuplicateProtocol(row.protocol));
            }
            if row.after_disable != Access::Denied {
                return Err(Rejection::Allowed(row.protocol));
            }
            if row.stale_session_leak {
                return Err(Rejection::StaleSession(row.protocol));
            }
            if row.before_disable != Access::Allowed {
                return Err(Rejection::NoBaseline(row.protocol));
            }
        }
        Ok(self.client_observed)
    }
}

impl Observation {
    fn grade(&self, run: &Run) -> Result<(Journey, bool), Rejection> {
        Ok(match self {
            Self::AutodiscoverSignIn(Object(s)) => {
                (Journey::AutodiscoverSignIn, s.discovered && s.signed_in)
            }
            Self::AttachmentsAndSearch(Object(m)) => (
                Journey::AttachmentsAndSearch,
                m.attachment_sent && m.attachment_retrieved && m.search_found_message,
            ),
            Self::SharedMailboxSendAndRevoke(Object(s)) => {
                if s.subsequent_send != Access::Denied {
                    return Err(Rejection::SharedSendAllowed);
                }
                (
                    Journey::SharedMailboxSendAndRevoke,
                    s.sent && s.access_revoked,
                )
            }
            Self::CalendarScheduleAndCancel(Object(c)) => (
                Journey::CalendarScheduleAndCancel,
                c.scheduled && c.cancelled && c.attendees_updated,
            ),
            Self::OfflineRestartAndSync(Object(o)) => (
                Journey::OfflineRestartAndSync,
                o.worked_offline && o.cache_survived_restart && o.synced_after_reconnect,
            ),
            Self::AdDisableCrossProtocolRevocation(ad) => {
                (Journey::AdDisableCrossProtocolRevocation, ad.0.verify(run)?)
            }
        })
    }
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len())
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl Evidence<'_> {
    fn verify(&self, expected: &Run) -> Result<Outcome, Rejection> {
        if !(1..=MAX_EVIDENCE_BYTES).contains(&self.bytes.len()) {
            return Err(Rejection::InvalidSize);
        }
        if self.sha256.len() != 64 || format!("{:x}", Sha256::digest(self.bytes)) != self.sha256 {
            return Err(Rejection::DigestMismatch);
        }
        let Object(artifact) =
            parse_json::<Object<Artifact>>(self.bytes).map_err(|_| Rejection::InvalidDocument)?;
        if &artifact.run.0 != expected {
            return Err(Rejection::RunMismatch);
        }
        if !artifact.no_binary_decompilation
            || !OPEN_SPEC_REFERENCES.contains(&artifact.open_spec.as_str())
        {
            return Err(Rejection::CleanRoom);
        }
        let (journey, passed) = artifact.observation.grade(expected)?;
        if artifact.client != self.client || journey != self.journey {
            return Err(Rejection::WrongCell);
        }
        match (passed, artifact.gap) {
            (true, None) => Ok(Outcome::Pass),
            (false, Some(Object(gap)))
                if valid_id(&gap.failing_test_id) && gap.tracking_issue > 0 =>
            {
                Ok(Outcome::Fail(gap))
            }
            _ => Err(Rejection::InvalidGap),
        }
    }
}

/// Reject corrupt evidence and revocation leaks immediately, even on the
/// probe. Ordinary journey failures and missing cells remain visible together.
pub fn verify(expected: &Run, evidence: &[Evidence<'_>]) -> Result<Scorecard, Rejection> {
    if expected.tenant_id <= 0
        || !valid_id(&expected.run_id)
        || expected.commit_sha.len() != 40
        || expected.commit_sha.bytes().all(|b| b == b'0')
        || !expected
            .commit_sha
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Rejection::InvalidRun);
    }
    if evidence.len() > MAX_CELLS {
        return Err(Rejection::TooManyCells);
    }
    let mut cells: Vec<_> = ExchangeClient::ALL
        .into_iter()
        .flat_map(|client| {
            JOURNEYS.map(|journey| Cell {
                client,
                journey,
                outcome: Outcome::Missing,
            })
        })
        .collect();
    for entry in evidence {
        let cell = cells
            .iter_mut()
            .find(|cell| cell.client == entry.client && cell.journey == entry.journey)
            .ok_or(Rejection::WrongCell)?;
        if cell.outcome != Outcome::Missing {
            return Err(Rejection::DuplicateCell);
        }
        cell.outcome = entry.verify(expected)?;
    }
    Ok(Scorecard {
        run: expected.clone(),
        cells,
    })
}

#[cfg(test)]
mod tests;
