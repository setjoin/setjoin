//! Synthetic quick capture. All IDs are local to one ledger and its trusted
//! resolver. No fetches, HTML rendering, task writes or permission caching.
#![forbid(unsafe_code)]

mod guard;
#[cfg(test)]
mod tests;

pub use guard::{Access, Caller, CreateGrant, LedgerScope, ResolvedLink, WebSelection};

use crate::canonical::{validate_href, LINK_MAX};
use crate::request_digest;
use setjoin_contracts::ids::{ActorId, OperationId};
use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;

pub type Id = NonZeroU64;

/// Completed captures and offline reservations share this budget.
pub const MAX_RECEIPTS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Destination {
    Section(Id),
    TaskList(Id),
}

/// Each variant has its own authorization namespace, even for equal IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reference {
    File(Id),
    Task(Id),
    PrivateOriginal(Id),
    SharedCopy(Id),
    Email(Id),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordId {
    scope: LedgerScope,
    index: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Location {
    pub destination: Destination,
    pub record: RecordId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureError {
    Unavailable,
    InvalidUrl,
    InvalidText,
    InvalidDestination,
    InvalidOperation,
    PreviewChanged,
    IdempotencyConflict,
    Offline,
    LedgerFull,
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "capture unavailable",
            Self::InvalidUrl => "unsupported clip URL",
            Self::InvalidText => "expected bounded plain text",
            Self::InvalidDestination => "unsupported capture destination",
            Self::InvalidOperation => "missing operation ID",
            Self::PreviewChanged => "review the capture again",
            Self::IdempotencyConflict => "operation ID already used for a different capture",
            Self::Offline => "capture offline, retry after reconnecting",
            Self::LedgerFull => "capture ledger full",
        })
    }
}

impl std::error::Error for CaptureError {}

// A narrow subset of canonical Notes links for display only. Reject ambiguous
// authorities, credentials, ports, query secrets, fragments and encoded paths.
fn check_url(url: &str) -> Result<(), CaptureError> {
    let invalid = CaptureError::InvalidUrl;
    if url.len() > LINK_MAX || !url.is_ascii() || validate_href(url).is_err() {
        return Err(invalid);
    }
    let (scheme, rest) = url.split_once("://").ok_or(invalid)?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        || host.len() > 253
        || !host.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.len() >= 2 && suffix.bytes().all(|c| c.is_ascii_alphabetic())
        })
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        || !path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/-._~".contains(&c))
        || path.split('/').any(|part| matches!(part, "." | ".."))
    {
        return Err(invalid);
    }
    Ok(())
}

fn plain_text(raw: &str) -> Result<String, CaptureError> {
    guard::validate_text(raw)?;
    Ok(raw.replace("\r\n", "\n").replace('\r', "\n"))
}

pub enum Input<'a> {
    Quick(&'a str),
    Web(Id),
    Link(Reference),
}

/// Only Quick and Web copy text. Links never carry source titles or bodies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Scope {
    Quick(String),
    Web {
        selection: Id,
        url: String,
        text: String,
    },
    Link(Reference),
}

fn clip(access: &impl Access, selection: Id) -> Result<Scope, CaptureError> {
    let source = guard::selection(access, selection)?;
    check_url(source.url)?;
    Ok(Scope::Web {
        selection,
        url: source.url.to_owned(),
        text: plain_text(source.text)?,
    })
}

pub struct Preview {
    grant: CreateGrant,
    scope: Scope,
}

/// A task can be created only from an authorized note. Its entire payload
/// here is a revocable link. Task-to-section capture follows the same rule.
pub fn preview(
    access: &impl Access,
    destination: Destination,
    input: Input<'_>,
) -> Result<Preview, CaptureError> {
    let grant = guard::target(access, destination)?;
    if matches!(destination, Destination::TaskList(_))
        && !matches!(
            &input,
            Input::Link(Reference::PrivateOriginal(_) | Reference::SharedCopy(_))
        )
    {
        return Err(CaptureError::InvalidDestination);
    }
    let scope = match input {
        Input::Quick(text) => Scope::Quick(plain_text(text)?),
        Input::Web(id) => clip(access, id)?,
        Input::Link(reference) => {
            guard::link(access, reference).ok_or(CaptureError::Unavailable)?;
            Scope::Link(reference)
        }
    };
    Ok(Preview { grant, scope })
}

impl Preview {
    pub fn destination(&self) -> Destination {
        self.grant.destination
    }

    /// Use this for initial display and each redisplay of an offline preview.
    pub fn scope(&self, access: &impl Access) -> Result<&Scope, CaptureError> {
        if self.grant.caller != access.caller() {
            return Err(CaptureError::Unavailable);
        }
        if guard::target(access, self.destination())? != self.grant {
            return Err(CaptureError::PreviewChanged);
        }
        match &self.scope {
            Scope::Link(reference) => {
                guard::link(access, *reference).ok_or(CaptureError::Unavailable)?;
            }
            Scope::Web { selection, .. } if clip(access, *selection)? != self.scope => {
                return Err(CaptureError::PreviewChanged);
            }
            _ => {}
        }
        Ok(&self.scope)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Connection {
    Online,
    Offline,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Created(Location),
    Duplicate(Location),
}

/// Inaccessible links and clips expose no source ID, URL, title or text.
#[derive(Debug, Eq, PartialEq)]
pub enum View<'a> {
    Quick(&'a str),
    Web {
        selection: Id,
        url: &'a str,
        text: &'a str,
    },
    Link {
        reference: Reference,
        text: &'a str,
    },
    Unavailable,
    Detached,
}

#[derive(PartialEq, Eq)]
enum Fingerprint {
    Quick(String),
    Web(Id, String),
    Link(Reference),
}

impl Scope {
    fn fingerprint(&self) -> Fingerprint {
        match self {
            Self::Quick(text) => Fingerprint::Quick(request_digest("quick", &[("text", text)])),
            Self::Web {
                selection,
                url,
                text,
            } => Fingerprint::Web(
                *selection,
                request_digest("clip", &[("url", url), ("text", text)]),
            ),
            Self::Link(reference) => Fingerprint::Link(*reference),
        }
    }
}

struct Receipt {
    destination: Destination,
    generation: Id,
    fingerprint: Fingerprint,
    // None reserves the key after an offline failure without storing copy text.
    record: Option<RecordId>,
}

pub struct CaptureLedger {
    scope: LedgerScope,
    receipts: BTreeMap<(ActorId, [u8; 16]), Receipt>,
    // Append-only IDs. Detaching clears the payload without freeing its ID.
    records: Vec<(Destination, Option<Scope>)>,
}

impl CaptureLedger {
    pub fn new(scope: LedgerScope) -> Self {
        Self {
            scope,
            receipts: BTreeMap::new(),
            records: Vec::new(),
        }
    }

    pub fn offline_failed(&self, access: &impl Access, operation: OperationId) -> bool {
        let caller = access.caller();
        self.scope == caller.scope
            && self
                .receipts
                .get(&(caller.actor, operation.0))
                .is_some_and(|receipt| receipt.record.is_none())
    }

    /// Discover unresolved failures without disclosing sources or destinations.
    pub fn offline_failures(&self, access: &impl Access) -> Vec<OperationId> {
        let caller = access.caller();
        if self.scope != caller.scope {
            return Vec::new();
        }
        self.receipts
            .iter()
            .take(MAX_RECEIPTS)
            .filter_map(|(&(owner, operation), receipt)| {
                (owner == caller.actor && receipt.record.is_none())
                    .then_some(OperationId(operation))
            })
            .collect()
    }

    pub fn confirm(
        &mut self,
        access: &impl Access,
        operation: OperationId,
        preview: &Preview,
        destination: Destination,
        connection: Connection,
    ) -> Result<Outcome, CaptureError> {
        if operation.0 == [0; 16] {
            return Err(CaptureError::InvalidOperation);
        }
        if self.scope != preview.grant.caller.scope {
            return Err(CaptureError::Unavailable);
        }
        let scope = preview.scope(access)?;
        if destination != preview.destination() {
            return Err(CaptureError::PreviewChanged);
        }
        let fingerprint = scope.fingerprint();
        let key = (preview.grant.caller.actor, operation.0);
        let generation = preview.grant.generation;
        if let Some(receipt) = self.receipts.get(&key) {
            if receipt.destination != destination
                || receipt.generation != generation
                || receipt.fingerprint != fingerprint
            {
                return Err(CaptureError::IdempotencyConflict);
            }
            if let Some(record) = receipt.record {
                let location = Location {
                    destination,
                    record,
                };
                if !self.readable(access, location) {
                    return Err(CaptureError::Unavailable);
                }
                return Ok(Outcome::Duplicate(location));
            }
        } else if self.receipts.len() >= MAX_RECEIPTS {
            return Err(CaptureError::LedgerFull);
        }
        let record = match connection {
            Connection::Offline => None,
            Connection::Online => {
                // Each reservation can transition to a record only once.
                if self.records.len() >= MAX_RECEIPTS {
                    return Err(CaptureError::LedgerFull);
                }
                let id = RecordId {
                    scope: self.scope,
                    index: self.records.len(),
                };
                self.records.push((destination, Some(scope.clone())));
                Some(id)
            }
        };
        self.receipts.insert(
            key,
            Receipt {
                destination,
                generation,
                fingerprint,
                record,
            },
        );
        let record = record.ok_or(CaptureError::Offline)?;
        Ok(Outcome::Created(Location {
            destination,
            record,
        }))
    }

    pub fn read<'a>(
        &'a self,
        access: &'a impl Access,
        location: Location,
    ) -> Result<View<'a>, CaptureError> {
        if !self.readable(access, location) {
            return Err(CaptureError::Unavailable);
        }
        let (_, scope) = self
            .records
            .get(location.record.index)
            .filter(|(destination, _)| *destination == location.destination)
            .ok_or(CaptureError::Unavailable)?;
        Ok(match scope {
            None => View::Detached,
            Some(Scope::Quick(text)) => View::Quick(text),
            Some(Scope::Link(reference)) => match guard::link(access, *reference) {
                Some(text) => View::Link {
                    reference: *reference,
                    text,
                },
                None => View::Unavailable,
            },
            Some(
                web @ Scope::Web {
                    selection,
                    url,
                    text,
                },
            ) => {
                if clip(access, *selection).as_ref() == Ok(web) {
                    View::Web {
                        selection: *selection,
                        url,
                        text,
                    }
                } else {
                    View::Unavailable
                }
            }
        })
    }

    fn readable(&self, access: &impl Access, location: Location) -> bool {
        self.scope == access.caller().scope
            && self.scope == location.record.scope
            && access.can_read(location)
    }

    /// Detachment requires edit access to the result, even after source loss.
    /// A retry of the original operation cannot resurrect a detached link.
    pub fn detach(&mut self, access: &impl Access, location: Location) -> Result<(), CaptureError> {
        if !self.readable(access, location) || !access.can_edit(location) {
            return Err(CaptureError::Unavailable);
        }
        let (_, scope) = self
            .records
            .get_mut(location.record.index)
            .filter(|(destination, _)| *destination == location.destination)
            .ok_or(CaptureError::Unavailable)?;
        if matches!(scope, Some(Scope::Quick(_))) {
            return Err(CaptureError::Unavailable);
        }
        *scope = None;
        Ok(())
    }
}
