//! E13 Stage A. Check the host's current decisions before exposing a source
//! or accepting a destination. A local numeric ID alone never identifies either.
#![forbid(unsafe_code)]

use super::{CaptureError, Destination, Id, Location, Reference};
use crate::canonical::{SEARCH_TEXT_BYTES_MAX, TEXT_NODE_MAX};
use setjoin_contracts::ids::ActorId;

/// Allocate a distinct ledger ID per ledger lifetime within the tenant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LedgerScope {
    pub tenant: Id,
    pub ledger: Id,
}

/// Bind each lookup result to the verified viewer, including shared reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Caller {
    pub scope: LedgerScope,
    pub actor: ActorId,
}

/// Rotate the generation when the destination's audience or grant changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreateGrant {
    pub caller: Caller,
    pub destination: Destination,
    pub generation: Id,
}

/// The trusted clipper binds the selection to both URL and selected text.
pub struct WebSelection<'a> {
    pub caller: Caller,
    pub selection: Id,
    pub url: &'a str,
    pub text: &'a str,
}

/// Borrow only the current viewer's authorized plain-text projection.
pub struct ResolvedLink<'a> {
    pub caller: Caller,
    pub reference: Reference,
    pub text: &'a str,
}

/// One trusted, authenticated snapshot per call. Check the exact location
/// and each source independently, including task permissions and both Notes
/// and mail access for email. Omit unauthorized nested quotations. Return
/// None for missing, deleted or inaccessible sources and lookup failures.
pub trait Access {
    fn caller(&self) -> Caller;
    fn create_grant(&self, destination: Destination) -> Option<CreateGrant>;
    fn can_read(&self, location: Location) -> bool;
    fn can_edit(&self, location: Location) -> bool;
    fn web_selection(&self, id: Id) -> Option<WebSelection<'_>>;
    fn resolve(&self, reference: Reference) -> Option<ResolvedLink<'_>>;
}

pub(super) fn target(
    access: &impl Access,
    destination: Destination,
) -> Result<CreateGrant, CaptureError> {
    access
        .create_grant(destination)
        .filter(|grant| grant.caller == access.caller() && grant.destination == destination)
        .ok_or(CaptureError::Unavailable)
}

pub(super) fn selection(access: &impl Access, id: Id) -> Result<WebSelection<'_>, CaptureError> {
    access
        .web_selection(id)
        .filter(|source| source.caller == access.caller() && source.selection == id)
        .ok_or(CaptureError::Unavailable)
}

pub(super) fn link(access: &impl Access, reference: Reference) -> Option<&str> {
    let source = access.resolve(reference)?;
    if source.caller != access.caller() || source.reference != reference {
        return None;
    }
    validate_text(source.text).ok()?;
    Some(source.text)
}

// Check bytes before any scan. Render only as text, never HTML or Markdown.
pub(super) fn validate_text(raw: &str) -> Result<(), CaptureError> {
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
    Ok(())
}
