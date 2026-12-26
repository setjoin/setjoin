//! Synthetic quick capture. All IDs are local to one ledger and its trusted
//! resolver. No fetches, HTML rendering, task writes or permission caching.
#![forbid(unsafe_code)]

use crate::canonical::{validate_href, LINK_MAX, SEARCH_TEXT_BYTES_MAX, TEXT_NODE_MAX};
use crate::request_digest;
use setjoin_contracts::ids::{ActorId, OperationId};
use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;

pub type Id = NonZeroU64;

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
pub struct RecordId(usize);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Location {
    pub destination: Destination,
    pub record: RecordId,
}

/// The clipper binds a stable selection ID to both the source URL and the
/// explicitly selected plain text. Never infer provenance from pasted markup.
pub struct WebSelection<'a> {
    pub url: &'a str,
    pub text: &'a str,
}

/// Bind to one authenticated caller per operation. Deny missing, deleted and
/// inaccessible resources alike. Resolve only that caller's authorized text,
/// excluding any nested quotations they cannot read.
pub trait Access {
    fn actor(&self) -> ActorId;
    fn can_create(&self, destination: Destination) -> bool;
    fn can_read(&self, location: Location) -> bool;
    fn can_edit(&self, location: Location) -> bool;
    fn web_selection(&self, id: Id) -> Option<WebSelection<'_>>;
    fn resolve(&self, reference: Reference) -> Option<&str>;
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

// No HTML parser in this slice. Fail closed on markup and directional
// overrides. Render every returned string as text, never as HTML or Markdown.
fn plain_text(raw: &str) -> Result<String, CaptureError> {
    if raw.len() > SEARCH_TEXT_BYTES_MAX
        || raw.trim().is_empty()
        || raw.chars().count() > TEXT_NODE_MAX
        || raw.chars().any(|c| {
            (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
                || matches!(c, '<' | '>' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return Err(CaptureError::InvalidText);
    }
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
    let source = access
        .web_selection(selection)
        .ok_or(CaptureError::Unavailable)?;
    check_url(source.url)?;
    Ok(Scope::Web {
        selection,
        url: source.url.to_owned(),
        text: plain_text(source.text)?,
    })
}

pub struct Preview {
    actor: ActorId,
    destination: Destination,
    scope: Scope,
}

/// A task can be created only from an authorized note. Its entire payload
/// here is a revocable link. Task-to-section capture follows the same rule.
pub fn preview(
    access: &impl Access,
    destination: Destination,
    input: Input<'_>,
) -> Result<Preview, CaptureError> {
    if !access.can_create(destination) {
        return Err(CaptureError::Unavailable);
    }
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
            access.resolve(reference).ok_or(CaptureError::Unavailable)?;
            Scope::Link(reference)
        }
    };
    Ok(Preview {
        actor: access.actor(),
        destination,
        scope,
    })
}

impl Preview {
    pub fn destination(&self) -> Destination {
        self.destination
    }

    /// Use this for initial display and each redisplay of an offline preview.
    pub fn scope(&self, access: &impl Access) -> Result<&Scope, CaptureError> {
        if self.actor != access.actor() || !access.can_create(self.destination) {
            return Err(CaptureError::Unavailable);
        }
        match &self.scope {
            Scope::Link(reference) => {
                access
                    .resolve(*reference)
                    .ok_or(CaptureError::Unavailable)?;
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
    fingerprint: Fingerprint,
    // None reserves the key after an offline failure without storing copy text.
    record: Option<RecordId>,
}

#[derive(Default)]
pub struct CaptureLedger {
    receipts: BTreeMap<(ActorId, [u8; 16]), Receipt>,
    // Append-only IDs. Detaching clears the payload without freeing its ID.
    records: Vec<(Destination, Option<Scope>)>,
}

impl CaptureLedger {
    pub fn offline_failed(&self, access: &impl Access, operation: OperationId) -> bool {
        self.receipts
            .get(&(access.actor(), operation.0))
            .is_some_and(|receipt| receipt.record.is_none())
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
        let scope = preview.scope(access)?;
        if destination != preview.destination {
            return Err(CaptureError::PreviewChanged);
        }
        let fingerprint = scope.fingerprint();
        let key = (preview.actor, operation.0);
        if let Some(receipt) = self.receipts.get(&key) {
            if receipt.destination != destination || receipt.fingerprint != fingerprint {
                return Err(CaptureError::IdempotencyConflict);
            }
            if let Some(record) = receipt.record {
                let location = Location {
                    destination,
                    record,
                };
                if !access.can_read(location) {
                    return Err(CaptureError::Unavailable);
                }
                return Ok(Outcome::Duplicate(location));
            }
        }
        let record = match connection {
            Connection::Offline => None,
            Connection::Online => {
                let id = RecordId(self.records.len());
                self.records.push((destination, Some(scope.clone())));
                Some(id)
            }
        };
        self.receipts.insert(
            key,
            Receipt {
                destination,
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
        if !access.can_read(location) {
            return Err(CaptureError::Unavailable);
        }
        let (_, scope) = self
            .records
            .get(location.record.0)
            .filter(|(destination, _)| *destination == location.destination)
            .ok_or(CaptureError::Unavailable)?;
        Ok(match scope {
            None => View::Detached,
            Some(Scope::Quick(text)) => View::Quick(text),
            Some(Scope::Link(reference)) => match access.resolve(*reference) {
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

    /// Detachment requires edit access to the result, even after source loss.
    /// A retry of the original operation cannot resurrect a detached link.
    pub fn detach(&mut self, access: &impl Access, location: Location) -> Result<(), CaptureError> {
        if !access.can_read(location) || !access.can_edit(location) {
            return Err(CaptureError::Unavailable);
        }
        let (_, scope) = self
            .records
            .get_mut(location.record.0)
            .filter(|(destination, _)| *destination == location.destination)
            .ok_or(CaptureError::Unavailable)?;
        if matches!(scope, Some(Scope::Quick(_))) {
            return Err(CaptureError::Unavailable);
        }
        *scope = None;
        Ok(())
    }
}
